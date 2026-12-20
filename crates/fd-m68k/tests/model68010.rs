//! The 68010 model against the `m68k` crate set to a 68010 (the oracle): every opword with
//! representative extension words is run on the oracle and classified (executes, illegal
//! instruction, line A, line F), and the model's verdict is compared with it both ways. See
//! `docs/internals/M68K.md` ("The 68010 model").
//!
//! ```sh
//! cargo test --release -p fd-m68k --test model68010 -- --nocapture
//! FD_MODEL_SHOW=20 cargo test --release -p fd-m68k --test model68010 -- --nocapture   # samples per class
//! ```

use std::collections::BTreeMap;

use fd_core::{BlockEnd, FuncGraph, FuncGraphBuilder, Va};
use fd_ir::{Function, Memory, TrapKind};
use fd_m68k::{
    AMIGAOS, CodeSlice, Error, Fault, Flow, ISA, LiftOptions, LiftScratch, Model, Op, Operand, decode,
    decode_for, fault, lacks, lift,
};
use m68k::{AddressBus, CpuCore, CpuType, StepResult};

const PAGE_BASE: u32 = 0x0004_0000;
const PAGE_LEN: u32 = 0x1_0000;
const PC_OFFSET: u32 = 0x8000;
/// Supervisor mode, interrupt mask 7: no privilege violation.
const SR_HIGH: u16 = 0x27;
const USER_STACK: u32 = 0x00fb_6440;

/// The oracle's memory: the IR interpreter's memory (a background of seeded noise).
struct Bus {
    mem: Memory,
}

impl Bus {
    fn read(&mut self, address: u32, len: usize) -> u32 {
        let mut bytes = [0u8; 4];
        self.mem.read(u64::from(address), &mut bytes[..len]);
        bytes[..len].iter().fold(0, |acc, &b| acc << 8 | u32::from(b))
    }

    fn write(&mut self, address: u32, len: usize, value: u32) {
        let bytes = value.to_be_bytes();
        for i in 0..len {
            let at = address.wrapping_add(i as u32);
            self.mem.write(u64::from(at), &bytes[4 - len + i..4 - len + i + 1]);
        }
    }
}

impl AddressBus for Bus {
    fn read_byte(&mut self, address: u32) -> u8 {
        self.read(address, 1) as u8
    }
    fn read_word(&mut self, address: u32) -> u16 {
        self.read(address, 2) as u16
    }
    fn read_long(&mut self, address: u32) -> u32 {
        self.read(address, 4)
    }
    fn write_byte(&mut self, address: u32, value: u8) {
        self.write(address, 1, u32::from(value));
    }
    fn write_word(&mut self, address: u32, value: u16) {
        self.write(address, 2, u32::from(value));
    }
    fn write_long(&mut self, address: u32, value: u32) {
        self.write(address, 4, value);
    }
}

/// What the oracle did with one instruction.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Verdict {
    /// It executed (an address error, a trap, a breakpoint or a divide by zero is a way of
    /// executing).
    Runs,
    Illegal,
    LineA,
    LineF,
}

struct Oracle {
    core: CpuCore,
    bus: Bus,
    runs: u32,
    /// The vector of the exception the last run took (a privilege violation, a division by zero, an
    /// address error...), if any.
    vector: Option<u32>,
}

impl Oracle {
    fn new() -> Oracle {
        let mut core = CpuCore::new();
        core.set_cpu_type(CpuType::M68010);
        Oracle { core, bus: Bus { mem: Memory::new(0) }, runs: 0, vector: None }
    }

    /// Runs `bytes` as one instruction: the verdict, and the program counter advance when the
    /// instruction ran to its end (no exception).
    fn run(&mut self, bytes: &[u8], seed: u64) -> (Verdict, Option<u32>) {
        self.run_in(SR_HIGH, bytes, seed)
    }

    /// [`run`](Self::run) with the high byte of the status register `sr_high`.
    fn run_in(&mut self, sr_high: u16, bytes: &[u8], seed: u64) -> (Verdict, Option<u32>) {
        let pc = PAGE_BASE + (self.runs % 2) * PAGE_LEN + PC_OFFSET;
        self.runs += 1;
        self.vector = None;
        let core = &mut self.core;
        self.bus.mem.reset(seed);
        self.bus.mem.write(u64::from(pc), bytes);
        core.run_mode = 0;
        core.stopped = 0;
        core.exception_processing = false;
        core.set_sr(sr_high << 8);
        // Address registers point into the zone the noise fills, even; data registers are small.
        for i in 0..8 {
            core.dar[i] = 1 + i as u32;
            core.dar[8 + i] = 0x0005_8000 + 0x40 * i as u32;
        }
        core.dar[15] = 0x0005_a000;
        core.set_usp(USER_STACK);
        core.vbr = 0x00f8_0000;
        core.last_exception_vector = None;
        core.invalidate_prefetch();
        core.jump(pc);
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| core.step(&mut self.bus)));
        let Ok(result) = ran else { return (Verdict::Runs, None) };
        let vector = core.last_exception_vector.take();
        self.vector = vector;
        match (result, vector) {
            (StepResult::IllegalInstruction { .. }, _) => (Verdict::Illegal, None),
            (StepResult::AlineTrap { .. }, _) => (Verdict::LineA, None),
            (StepResult::FlineTrap { .. }, _) => (Verdict::LineF, None),
            (StepResult::Ok { .. }, None) => (Verdict::Runs, Some(core.pc.wrapping_sub(pc))),
            _ => (Verdict::Runs, None),
        }
    }
}

/// Five extension words, all the same value: a position of the extension word is covered whatever
/// the instruction reads before it. They hold the brief index format with and without the scale,
/// bit 8 set (the full format of the 68020: the 68010 ignores it), reserved bits of it, the high
/// byte of the immediates the family refuses, and the control registers of `movec`.
const FILLS: [u16; 20] = [
    0x0000, 0x0100, 0x0170, 0x0200, 0x0600, 0x0800, 0x0e00, 0x1000, 0x1100, 0x81f0, 0x8e00, 0x0038, 0x00ff,
    0xffff, 0x0001, 0x0801, 0x0002, 0x0003, 0x0802, 0x0804,
];

/// The words the family decoder refuses and the 68010 executes anyway: the immediate byte of
/// `ori`/`andi`/`eori` to CCR has its high byte ignored, so does the bit number of a static bit
/// operation, and `btst #n,#imm` works. And `moves` ignores bits 10 to 0 of its extension word,
/// which the PRM fixes at zero (`ext` is that word).
fn hardware_ignores(opword: u16, ext: u16) -> bool {
    let (mode, reg) = (opword >> 3 & 7, opword & 7);
    let memory_alterable = (2..=6).contains(&mode) || mode == 7 && reg < 2;
    let moves = opword & 0xff00 == 0x0e00 && opword >> 6 & 3 != 3 && memory_alterable && ext & 0x07ff != 0;
    opword & 0xff00 == 0x0800 || matches!(opword, 0x003c | 0x023c | 0x0a3c) || moves
}

fn bytes_of(opword: u16, fill: u16) -> Vec<u8> {
    let mut bytes = opword.to_be_bytes().to_vec();
    bytes.extend(fill.to_be_bytes().repeat(5));
    bytes
}

#[test]
fn the_model_agrees_with_the_oracle() {
    let show: usize = std::env::var("FD_MODEL_SHOW").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let mut oracle = Oracle::new();
    let mut table: BTreeMap<(&str, &str, Verdict), u32> = BTreeMap::new();
    // Disagreements by reason: how many, and the first few words.
    let mut bad: BTreeMap<String, (u32, Vec<String>)> = BTreeMap::new();
    let mut samples: BTreeMap<(&str, &str, Verdict), Vec<String>> = BTreeMap::new();
    let mut compared = 0u32;
    let mut lifted = 0u32;
    let mut kinds: BTreeMap<(Option<Fault>, Verdict), u32> = BTreeMap::new();
    for opword in 0..=0xffffu16 {
        for (n, fill) in FILLS.iter().enumerate() {
            let bytes = bytes_of(opword, *fill);
            let union = decode(&bytes, 0x1000);
            let model = decode_for(Model::M68010, &bytes, 0x1000);
            let (verdict, advance) = oracle.run(&bytes, 0x68010 + u64::from(opword));
            let key = (
                if union.is_ok() { "family-ok" } else { "family-refuses" },
                if model.is_ok() { "model-ok" } else { "model-refuses" },
                verdict,
            );
            *table.entry(key).or_default() += 1;
            let samples_of = samples.entry(key).or_default();
            if samples_of.len() < show {
                samples_of.push(format!("{opword:04x} fill {fill:04x}"));
            }
            let mut note = |what: &str| {
                let entry = bad.entry(what.split(" but ").next().unwrap_or(what).to_string()).or_default();
                entry.0 += 1;
                if entry.1.len() < 6 {
                    entry.1.push(format!("{opword:04x} fill {n} ({fill:04x}): {what}"));
                }
            };
            match (&union, &model, verdict) {
                // The model reads it as an instruction the oracle refuses: only `illegal` itself,
                // and the branches of displacement $FF (the oracle raises an illegal instruction
                // for them below the 68020; the 68010 branches by -1).
                (_, Ok(insn), Verdict::Illegal | Verdict::LineA | Verdict::LineF) => {
                    let ff = matches!(insn.op, Op::Bra | Op::Bsr | Op::Bcc) && opword & 0xff == 0xff;
                    if !(insn.op == Op::Illegal || ff) {
                        note("the model decodes it, the oracle refuses it");
                    }
                }
                // The model refuses an instruction of the family the oracle executes.
                (Ok(_), Err(_), Verdict::Runs) => note("the model refuses what the oracle executes"),
                // Neither decodes it and the oracle runs it: only what the hardware ignores.
                (Err(_), Err(_), Verdict::Runs) if !hardware_ignores(opword, *fill) => {
                    note("the oracle executes a word both decoders refuse");
                }
                _ => {}
            }
            if let (Ok(insn), Verdict::Runs, Some(advance)) = (&model, verdict, advance)
                && insn.flow == Flow::Next
                && insn.op != Op::Bcc
            {
                compared += 1;
                if advance != u32::from(insn.len) {
                    note(&format!("length {} but the oracle advanced {advance}", insn.len));
                }
            }
            if opword >> 12 == 0xa && (union.is_ok() || model.is_ok() || verdict != Verdict::LineA) {
                note("line A is not line A");
            }
            if opword >> 12 == 0xf && (model.is_ok() || !matches!(verdict, Verdict::LineF)) {
                note("line F is not refused as line F");
            }
            let kind = fault(Model::M68010, &bytes, 0x1000);
            *kinds.entry((kind, verdict)).or_default() += 1;
            if (verdict == Verdict::LineA) != (kind == Some(Fault::LineA)) {
                note("line A is not the model's line A");
            }
            if (verdict == Verdict::LineF) != (kind == Some(Fault::LineF)) {
                note("line F is not the model's line F");
            }
            if kind == Some(Fault::Illegal) && verdict != Verdict::Illegal {
                note("the model says illegal instruction, the oracle does not");
            }
            if verdict == Verdict::Illegal && union.is_ok() && model.is_err() && kind != Some(Fault::Illegal)
            {
                note("the oracle says illegal instruction on a word of the family the model lacks");
            }
            if n == 0 && (kind.is_some() || verdict != Verdict::Runs) {
                let mut code = vec![0x4e, 0x71];
                code.extend(&bytes);
                let (_, func, _) = lift_block(Model::M68010, &code, 2, BlockEnd::Invalid);
                let expected = match verdict {
                    Verdict::LineA => Some(TrapKind::LineA),
                    Verdict::LineF => Some(TrapKind::LineF),
                    Verdict::Illegal if kind.is_some() => Some(TrapKind::Illegal),
                    _ => None,
                };
                let found = traps(&func);
                match (expected, kind) {
                    (Some(kind), _) => {
                        lifted += 1;
                        if found != [(0x1002, kind)] {
                            note(&format!("lifted to {found:x?}, expected a {kind} trap at the word"));
                        }
                    }
                    (None, None) if verdict == Verdict::Illegal => {
                        if !found.is_empty() {
                            note("a reserved encoding became a trap");
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    std::panic::set_hook(hook);
    println!("fills: {}, cases: {}", FILLS.len(), 65536 * FILLS.len());
    for (key, n) in &table {
        println!("{:>14} {:>13} {:?}: {n}", key.0, key.1, key.2);
        if let Some(list) = samples.get(key) {
            for sample in list {
                println!("      {sample}");
            }
        }
    }
    println!("lengths compared on {compared} executed straight-line instructions");
    for (key, n) in &kinds {
        println!("model {:?} oracle {:?}: {n}", key.0, key.1);
    }
    println!("lifted kinds compared on {lifted} words");
    let report: Vec<String> =
        bad.iter().map(|(why, (n, list))| format!("x{n} {why}:\n    {}", list.join("\n    "))).collect();
    assert!(bad.is_empty(), "disagreements:\n{}", report.join("\n"));
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// `text` followed by zero bytes, so that every extension word is there.
fn padded(text: &str) -> Vec<u8> {
    let mut bytes = hex(text);
    bytes.extend([0u8; 14]);
    bytes
}

/// What the 68010 has over the 68000: the oracle runs it, the model decodes it with the length the
/// oracle advances, the 68000 model lacks it (an illegal instruction there) and the 68010 does not.
#[test]
fn what_a_68010_adds_is_decoded_and_the_68000_lacks_it() {
    let mut oracle = Oracle::new();
    for (word, what, len) in [
        ("4e7a0801", "movec vbr,d0", 4),
        ("4e7b0801", "movec d0,vbr", 4),
        ("4e7a1000", "movec sfc,d1", 4),
        ("4e7b2000", "movec d2,sfc", 4),
        ("4e7a3001", "movec dfc,d3", 4),
        ("4e7ba001", "movec a2,dfc", 4),
        ("4e7a0800", "movec usp,d0", 4),
        ("4e7bf800", "movec sp,usp", 4),
        ("0e100800", "moves.b d0,(a0)", 4),
        ("0e504000", "moves.w (a0),d4", 4),
        ("0e909800", "moves.l a1,(a0)", 4),
        ("0e682800", "moves.w d2,(4,a0)", 6),
        ("0e79000000058000", "moves.w (abs).l,d0", 8),
        ("4e740004", "rtd #4", 4),
        ("484b", "bkpt #3", 2),
        ("42c0", "move ccr,d0", 2),
        ("42d0", "move ccr,(a0)", 2),
    ] {
        let bytes = padded(word);
        let model = decode_for(Model::M68010, &bytes, 0x1000);
        let insn = model.unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert_eq!(usize::from(insn.len), len, "{what}");
        assert_eq!(decode_for(Model::M68000, &bytes, 0x1000), Err(Error::Invalid), "{what}");
        assert!(lacks(Model::M68000, &bytes, 0x1000) && !lacks(Model::M68010, &bytes, 0x1000), "{what}");
        assert_eq!(fault(Model::M68000, &bytes, 0x1000), Some(Fault::Illegal), "{what}");
        assert_eq!(fault(Model::M68010, &bytes, 0x1000), None, "{what}");
        let (verdict, _) = oracle.run(&bytes, 7);
        assert_eq!(verdict, Verdict::Runs, "{what}");
        assert_eq!(oracle.vector, None, "{what}");
    }
}

/// A 68010 `bkpt` takes the illegal-instruction exception: nothing after it runs. The family goes on.
#[test]
fn a_68010_breakpoint_does_not_go_on() {
    let bkpt = padded("484b");
    assert_eq!(decode_for(Model::M68010, &bkpt, 0x1000).unwrap().flow, Flow::Undefined);
    assert_eq!(decode_for(Model::M68020Plus, &bkpt, 0x1000).unwrap().flow, Flow::Next);
    assert_eq!(decode_for(Model::M68000, &bkpt, 0x1000), Err(Error::Invalid));
}

/// The control registers of a 68010 are the function codes, the user stack pointer and the vector
/// base. The cache, MMU and stack registers of the 68020 and later are illegal on it, whatever
/// the register moved.
#[test]
fn the_other_control_registers_are_illegal_on_a_68010() {
    let mut oracle = Oracle::new();
    for (code, name, has) in [
        (0x000u16, "sfc", true),
        (0x001, "dfc", true),
        (0x800, "usp", true),
        (0x801, "vbr", true),
        (0x002, "cacr", false),
        (0x003, "tc", false),
        (0x004, "itt0", false),
        (0x005, "itt1", false),
        (0x006, "dtt0", false),
        (0x007, "dtt1", false),
        (0x008, "buscr", false),
        (0x802, "caar", false),
        (0x803, "msp", false),
        (0x804, "isp", false),
        (0x805, "mmusr", false),
        (0x806, "urp", false),
        (0x807, "srp", false),
        (0x808, "pcr", false),
    ] {
        for opword in [0x4e7au16, 0x4e7b] {
            for register in [0x0000u16, 0x1000, 0x8000, 0xf000] {
                let mut bytes = opword.to_be_bytes().to_vec();
                bytes.extend((register | code).to_be_bytes());
                bytes.extend([0u8; 8]);
                let (verdict, _) = oracle.run(&bytes, 3);
                let model = decode_for(Model::M68010, &bytes, 0x1000);
                let what = format!("{opword:04x} {register:04x}|{code:03x} ({name})");
                assert_eq!(model.is_ok(), has, "{what}");
                assert_eq!(verdict == Verdict::Runs, has, "{what}: the oracle says {verdict:?}");
                if !has {
                    assert!(lacks(Model::M68010, &bytes, 0x1000), "{what}");
                    assert_eq!(fault(Model::M68010, &bytes, 0x1000), Some(Fault::Illegal), "{what}");
                    assert_eq!(verdict, Verdict::Illegal, "{what}");
                }
            }
        }
    }
    // A code no 680x0 has is invalid on every model (no exception kind of ours), and the oracle
    // refuses it too.
    for code in [0x009u16, 0x00f, 0x809, 0x80f, 0xfff, 0x400] {
        let mut bytes = vec![0x4e, 0x7a];
        bytes.extend(code.to_be_bytes());
        bytes.extend([0u8; 8]);
        assert_eq!(decode_for(Model::M68010, &bytes, 0x1000), Err(Error::Invalid), "{code:03x}");
        assert!(!lacks(Model::M68010, &bytes, 0x1000), "{code:03x}");
        assert_eq!(oracle.run(&bytes, 3).0, Verdict::Illegal, "{code:03x}");
    }
}

/// What the 68020 added over the 68010 stays lacking: refused by the model, `illegal` for `fault`,
/// and an illegal instruction for the oracle.
#[test]
fn what_a_68020_added_is_lacking() {
    let mut oracle = Oracle::new();
    for (word, what) in [
        ("83803030", "unpk d0,d1,#$3030"),
        ("81403030", "pack d0,d1,#$3030"),
        ("49c0", "extb.l d0"),
        ("4c410800", "divs.l d1,d0"),
        ("4c010000", "mulu.l d1,d0"),
        ("e9c01108", "bfextu d0{4:8},d1"),
        ("0ed00040", "cas.l d0,d1,(a0)"),
        ("0cfc00000001", "cas2"),
        ("00d00000", "cmp2.b (a0),d0"),
        ("4a48", "tst.w a0"),
        ("0c3a000100", "cmpi.b #1,(pc)"),
        ("4808000012345678", "link.l a0"),
        ("4100", "chk.l d0,d0"),
        ("51fa", "trapf"),
        ("51fc", "trapf"),
    ] {
        let bytes = padded(word);
        assert_eq!(decode_for(Model::M68010, &bytes, 0x1000), Err(Error::Invalid), "{what}");
        assert!(lacks(Model::M68010, &bytes, 0x1000), "{what}");
        assert_eq!(fault(Model::M68010, &bytes, 0x1000), Some(Fault::Illegal), "{what}");
        let verdict = oracle.run(&bytes, 5).0;
        assert_eq!(verdict, Verdict::Illegal, "{what}");
    }
    for word in ["f200", "f000", "f340", "f4d8"] {
        let bytes = padded(word);
        assert_eq!(fault(Model::M68010, &bytes, 0x1000), Some(Fault::LineF), "{word}");
        assert_eq!(oracle.run(&bytes, 5).0, Verdict::LineF, "{word}");
    }
    assert_eq!(fault(Model::M68010, &padded("a000"), 0x1000), Some(Fault::LineA));
}

/// What the 68000 has stays, and is read as the 68000 reads it: no word of the 68000 is refused
/// by the 68010 model, and the two models decode every one of the same way.
#[test]
fn what_a_68000_has_is_the_same_on_a_68010() {
    for opword in 0..=0xffffu16 {
        for fill in [0x0000u16, 0x0170, 0x0e00, 0x1c00, 0x81f0, 0xffff] {
            let bytes = bytes_of(opword, fill);
            let m68000 = decode_for(Model::M68000, &bytes, 0x1000);
            let m68010 = decode_for(Model::M68010, &bytes, 0x1000);
            if m68000.is_ok() {
                assert_eq!(m68000, m68010, "{opword:04x} {fill:04x}");
            }
            // The only words the 68010 has and the 68000 lacks are the five it added.
            if m68000.is_err() && m68010.is_ok() {
                let op = m68010.unwrap().op;
                assert!(
                    matches!(op, Op::Movec | Op::Moves | Op::Rtd | Op::Bkpt | Op::Move),
                    "{op:?} {opword:04x}"
                );
            }
            // Neither is a word the 68010 lacks one the 68000 has.
            assert_eq!(
                fault(Model::M68010, &bytes, 0x1000).is_some(),
                fault(Model::M68000, &bytes, 0x1000).is_some()
                    && !matches!(
                        m68010,
                        Ok(ref i) if matches!(i.op, Op::Movec | Op::Moves | Op::Rtd | Op::Bkpt | Op::Move)
                    ),
                "{opword:04x} {fill:04x}"
            );
        }
    }
}

/// An index extension word is the brief format on the 68010 as on the 68000, and a branch with the
/// 8-bit displacement `$FF` is a branch by -1 whose target is odd.
#[test]
fn the_68010_reads_an_index_word_and_a_branch_as_the_68000_does() {
    let scaled = decode_for(Model::M68010, &padded("20301c00"), 0x1000).unwrap();
    let Operand::Ea(fd_m68k::Ea::Indexed(x)) = scaled.ops[0] else { panic!("{scaled:?}") };
    assert_eq!((x.index.unwrap().scale, scaled.len, x.full), (1, 4, false));
    let full = decode_for(Model::M68010, &padded("203001700000"), 0x1000).unwrap();
    assert_eq!(full.len, 4);
    let bra = decode_for(Model::M68010, &padded("60ff"), 0x1000).unwrap();
    assert_eq!((bra.len, bra.flow), (2, Flow::Undefined));
    let bcc = decode_for(Model::M68010, &padded("66ff00000010"), 0x1000).unwrap();
    assert_eq!((bcc.len, bcc.flow), (2, Flow::Next));
    assert_eq!(decode_for(Model::M68020Plus, &padded("66ff00000010"), 0x1000).unwrap().len, 6);
}

/// The privilege of `move from SR`: the 68010 takes the privilege violation (vector 8) in user
/// mode, the 68000 does not. The model decodes it alike, and the lifter has no user mode: both read
/// the status register (documented, not modelled).
#[test]
fn move_from_sr_is_privileged_on_the_oracle_68010() {
    let mut oracle = Oracle::new();
    let (_, advance) = oracle.run_in(0x00, &hex("40c0000000000000"), 1);
    assert_eq!((oracle.vector, advance), (Some(8), None));
    let (verdict, advance) = oracle.run_in(SR_HIGH, &hex("40c0000000000000"), 1);
    assert_eq!((verdict, oracle.vector, advance), (Verdict::Runs, None, Some(2)));
    // move from CCR is not privileged.
    let (verdict, advance) = oracle.run_in(0x00, &hex("42c0000000000000"), 1);
    assert_eq!((verdict, oracle.vector, advance), (Verdict::Runs, None, Some(2)));
    let sr = decode_for(Model::M68010, &padded("40c0"), 0x1000).unwrap();
    assert_eq!(sr, decode_for(Model::M68000, &padded("40c0"), 0x1000).unwrap());
    let (text, func, scratch) = lift_block(Model::M68010, &hex("40c04e75"), 4, BlockEnd::Return);
    assert!(traps(&func).is_empty() && !text.contains("trapif"), "{text}");
    assert!(scratch.diagnostics.is_empty() && scratch.unlifted().is_empty());
}

#[test]
fn model_names() {
    for (text, model) in [("68010", Model::M68010), ("68000", Model::M68000), ("68020", Model::M68020Plus)] {
        assert_eq!(text.parse::<Model>(), Ok(model), "{text}");
        assert_eq!(model.to_string(), text);
    }
    assert!(Model::ALL.contains(&Model::M68010));
    let error = "68060".parse::<Model>().unwrap_err().to_string();
    assert!(error.contains("68060") && error.contains("68000") && error.contains("68010"), "{error}");
}

/// The lifter: `bkpt`, `rtd`, `move from CCR` and `movec` of the vector base are lifted on the
/// 68010 and are an `illegal` trap on the 68000; a 68020 word is an `illegal` trap on both.
#[test]
fn the_lifter_follows_the_68010() {
    let (text, func, scratch) = lift_block(Model::M68010, &hex("5280484b"), 4, BlockEnd::Trap);
    assert_eq!(traps(&func), [(0x1002, TrapKind::Breakpoint)], "{text}");
    assert_eq!(scratch.diagnostics.len(), 0);
    let (text, func, scratch) = lift_block(Model::M68000, &hex("5280484b"), 4, BlockEnd::Trap);
    assert_eq!(traps(&func), [(0x1002, TrapKind::Illegal)], "{text}");
    assert_eq!(scratch.diagnostics.len(), 1);
    // rtd #8: the stack pointer moves by 4 + 8.
    let (text, _, scratch) = lift_block(Model::M68010, &hex("4e740008"), 4, BlockEnd::Return);
    assert!(text.contains("const 0xc ") && scratch.diagnostics.is_empty(), "{text}");
    let (text, func, _) = lift_block(Model::M68000, &hex("4e740008"), 4, BlockEnd::Return);
    assert_eq!(traps(&func), [(0x1000, TrapKind::Illegal)], "{text}");
    // move ccr,d0 ; movec vbr,d1 ; rts
    let code = hex("42c04e7a18014e75");
    let (text, func, scratch) = lift_block(Model::M68010, &code, 8, BlockEnd::Return);
    assert!(
        traps(&func).is_empty() && scratch.diagnostics.is_empty() && scratch.unlifted().is_empty(),
        "{text}"
    );
    let (_, func, _) = lift_block(Model::M68000, &code, 8, BlockEnd::Return);
    assert_eq!(traps(&func), [(0x1000, TrapKind::Illegal)]);
    // movec cacr,d0 (4e7a 0002): a 68010 does not have the register.
    let (text, func, _) = lift_block(Model::M68010, &hex("4e7a00024e75"), 6, BlockEnd::Return);
    assert_eq!(traps(&func), [(0x1000, TrapKind::Illegal)], "{text}");
    // unpk: a 68020 word.
    let (_, func, _) = lift_block(Model::M68010, &hex("838030304e75"), 6, BlockEnd::Return);
    assert_eq!(traps(&func), [(0x1000, TrapKind::Illegal)]);
    // The family still reads them all.
    let (_, func, _) = lift_block(Model::M68020Plus, &hex("4e7a00024e75"), 6, BlockEnd::Return);
    assert!(traps(&func).is_empty());
}

/// `moves` and `movec` of the function codes are lifted for the 68010 model; the default model keeps
/// them an unknown effect, as it always did (its outputs do not change).
#[test]
fn moves_and_the_function_codes_are_lifted_for_the_68010_model_only() {
    // moves.l d0,-(a7) ; moves.l (a7)+,d3 ; movec d0,sfc ; movec sfc,d2 ; rts
    let code = hex("0ea708000e9f30004e7b00004e7a20004e75");
    let (text, func, scratch) = lift_block(Model::M68010, &code, 18, BlockEnd::Return);
    assert!(traps(&func).is_empty() && !text.contains("unknown"), "{text}");
    assert!(scratch.diagnostics.is_empty() && scratch.unlifted().is_empty(), "{:?}", scratch.unlifted());
    let (text, func, _) = lift_block(Model::M68020Plus, &code, 18, BlockEnd::Return);
    assert!(traps(&func).is_empty() && text.matches("unknown").count() == 4, "{text}");
}

/// A one-block graph over `bytes` at $1000, ending as `end` and covering `len` bytes, lifted with
/// `model`; the IR as text and the diagnostics.
fn lift_block(model: Model, bytes: &[u8], len: u64, end: BlockEnd) -> (String, Function, LiftScratch) {
    let mut builder = FuncGraphBuilder::new();
    builder.begin(Va(0x1000));
    builder.block(Va(0x1000), Va(0x1000 + len), end);
    let mut graph = FuncGraph::new();
    builder.finish(&mut graph).expect("a valid graph");
    let mut func = Function::new(&ISA);
    let mut scratch = LiftScratch::new();
    let code = CodeSlice { base: Va(0x1000), bytes };
    lift(&graph, &code, &AMIGAOS, &LiftOptions { model, ..LiftOptions::default() }, &mut func, &mut scratch);
    fd_ir::verify(&func).expect("the lifted IR verifies");
    let mut text = String::new();
    fd_ir::print(&func, &mut text);
    (text, func, scratch)
}

/// The traps of `func` (not the conditional ones), with their addresses and kinds.
fn traps(func: &Function) -> Vec<(u64, TrapKind)> {
    let mut out = Vec::new();
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            if func.op(inst) == fd_ir::Op::Trap {
                out.push((func.inst_va(inst).0, func.inst(inst).trap_kind()));
            }
        }
    }
    out
}
