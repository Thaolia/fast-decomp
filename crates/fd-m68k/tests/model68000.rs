//! The 68000 model against r68k (a 68000 emulator, the oracle of V1): every opword with
//! representative extension words is run on the oracle and classified (executes, illegal
//! instruction, line A, line F), and the model's verdict is compared with it both ways. See
//! `docs/internals/M68K.md` ("The 68000 model").
//!
//! ```sh
//! cargo test -p fd-m68k --test model68000 -- --nocapture
//! FD_MODEL_SHOW=20 cargo test -p fd-m68k --test model68000 -- --nocapture   # samples per class
//! ```

use std::cell::RefCell;
use std::collections::BTreeMap;

use fd_core::{BlockEnd, FuncGraph, FuncGraphBuilder, Va};
use fd_ir::{Function, Memory, TrapKind};
use fd_m68k::{
    AMIGAOS, CodeSlice, Error, Fault, Flow, ISA, LiftOptions, LiftScratch, Model, Op, Size, decode,
    decode_for, fault, lacks, lift,
};
use r68k::{
    AddressBus, AddressSpace, AutoInterruptController, Callbacks, ConfiguredCore, Core, Cycles, Exception,
    ProcessingState,
};

const PAGE_BASE: u32 = 0x0004_0000;
const PAGE_LEN: u32 = 0x1_0000;
const PC_OFFSET: u32 = 0x8000;
/// Supervisor mode, interrupt mask 7: no privilege violation.
const SR_HIGH: u16 = 0x27;
const USER_STACK: u32 = 0x00fb_6440;

/// r68k's memory: the IR interpreter's memory (a background of seeded noise).
struct Bus {
    mem: RefCell<Memory>,
}

impl Bus {
    fn read(&self, address: u32, len: usize) -> u32 {
        let mut bytes = [0u8; 4];
        self.mem.borrow_mut().read(u64::from(address), &mut bytes[..len]);
        bytes[..len].iter().fold(0, |acc, &b| acc << 8 | u32::from(b))
    }

    fn write(&mut self, address: u32, len: usize, value: u32) {
        let bytes = value.to_be_bytes();
        for i in 0..len {
            let at = address.wrapping_add(i as u32);
            self.mem.get_mut().write(u64::from(at), &bytes[4 - len + i..4 - len + i + 1]);
        }
    }
}

impl AddressBus for Bus {
    fn copy_from(&mut self, _other: &Self) {
        unreachable!("the harness never clones a core")
    }
    fn read_byte(&self, _: AddressSpace, address: u32) -> u32 {
        self.read(address, 1)
    }
    fn read_word(&self, _: AddressSpace, address: u32) -> u32 {
        self.read(address, 2)
    }
    fn read_long(&self, _: AddressSpace, address: u32) -> u32 {
        self.read(address, 4)
    }
    fn write_byte(&mut self, _: AddressSpace, address: u32, value: u32) {
        self.write(address, 1, value);
    }
    fn write_word(&mut self, _: AddressSpace, address: u32, value: u32) {
        self.write(address, 2, value);
    }
    fn write_long(&mut self, _: AddressSpace, address: u32, value: u32) {
        self.write(address, 4, value);
    }
}

#[derive(Default)]
struct Catch(Option<Exception>);

impl Callbacks for Catch {
    fn exception_callback(&mut self, _core: &mut impl Core, ex: Exception) -> r68k::Result<Cycles> {
        if self.0.is_none() {
            self.0 = Some(ex);
        }
        Ok(Cycles(1000))
    }
}

/// What the oracle did with one instruction.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Verdict {
    /// It executed (an address error, a trap or a divide by zero is a way of executing).
    Runs,
    Illegal,
    LineA,
    LineF,
}

struct Oracle {
    core: ConfiguredCore<AutoInterruptController, Bus>,
    runs: u32,
}

impl Oracle {
    fn new() -> Oracle {
        let bus = Bus { mem: RefCell::new(Memory::new(0)) };
        Oracle { core: ConfiguredCore::new_with(PAGE_BASE, AutoInterruptController::new(), bus), runs: 0 }
    }

    /// Runs `bytes` as one instruction: the verdict, and the program counter afterwards when the
    /// instruction ran to its end (no exception).
    fn run(&mut self, bytes: &[u8], seed: u64) -> (Verdict, Option<u32>) {
        self.run_in(SR_HIGH, bytes, seed)
    }

    /// [`run`](Self::run) with the high byte of the status register `sr_high`.
    fn run_in(&mut self, sr_high: u16, bytes: &[u8], seed: u64) -> (Verdict, Option<u32>) {
        let pc = PAGE_BASE + (self.runs % 2) * PAGE_LEN + PC_OFFSET;
        self.runs += 1;
        let core = &mut self.core;
        core.mem.mem.get_mut().reset(seed);
        core.mem.mem.get_mut().write(u64::from(pc), bytes);
        core.processing_state = ProcessingState::Normal;
        core.sr_to_flags(sr_high << 8);
        // Address registers point into the zone the noise fills, even; data registers are small.
        for i in 0..8 {
            core.dar[i] = 1 + i as u32;
            core.dar[8 + i] = 0x0005_8000 + 0x40 * i as u32;
        }
        core.dar[15] = 0x0005_a000;
        core.inactive_usp = USER_STACK;
        core.jump(pc);
        let mut catch = Catch::default();
        // r68k unwraps the address error of some stack accesses: that panic is an address error,
        // which is a way of executing.
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            core.execute_with_state(1, &mut catch);
        }));
        if ran.is_err() {
            return (Verdict::Runs, None);
        }
        match catch.0 {
            None => (Verdict::Runs, Some(core.pc.wrapping_sub(pc))),
            Some(Exception::IllegalInstruction(..)) => (Verdict::Illegal, None),
            Some(Exception::UnimplementedInstruction(_, _, 10)) => (Verdict::LineA, None),
            Some(Exception::UnimplementedInstruction(..)) => (Verdict::LineF, None),
            Some(_) => (Verdict::Runs, None),
        }
    }
}

/// Five extension words, all the same value: a position of the extension word is covered whatever
/// the instruction reads before it. They hold the brief index format with and without the scale,
/// bit 8 set (the full format of the 68020: the 68000 ignores it), reserved bits of it, and the
/// high byte of the immediates the family refuses.
const FILLS: [u16; 14] = [
    0x0000, 0x0100, 0x0170, 0x0200, 0x0600, 0x0800, 0x0e00, 0x1000, 0x1100, 0x81f0, 0x8e00, 0x0038, 0x00ff,
    0xffff,
];

/// The words the family decoder refuses and the 68000 executes anyway: the immediate byte of
/// `ori`/`andi`/`eori` to CCR has its high byte ignored, so does the bit number of a static bit
/// operation, and `btst #n,#imm` works. The decoder keeps them strict (data is taken for code
/// less often), for every model: they are the same in both.
fn hardware_ignores(opword: u16) -> bool {
    opword & 0xff00 == 0x0800 || matches!(opword, 0x003c | 0x023c | 0x0a3c)
}

#[test]
fn the_model_agrees_with_the_oracle() {
    let show = std::env::var("FD_MODEL_SHOW").is_ok();
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let mut oracle = Oracle::new();
    let mut table: BTreeMap<(&str, &str, Verdict), u32> = BTreeMap::new();
    let mut bad: Vec<String> = Vec::new();
    let mut compared = 0u32;
    let mut lifted = 0u32;
    let mut kinds: BTreeMap<(Option<Fault>, Verdict), u32> = BTreeMap::new();
    for opword in 0..=0xffffu16 {
        for (n, fill) in FILLS.iter().enumerate() {
            let mut bytes = opword.to_be_bytes().to_vec();
            bytes.extend(fill.to_be_bytes().repeat(5));
            let union = decode(&bytes, 0x1000);
            let model = decode_for(Model::M68000, &bytes, 0x1000);
            let (verdict, advance) = oracle.run(&bytes, 0x68000 + u64::from(opword));
            let key = (
                if union.is_ok() { "family-ok" } else { "family-refuses" },
                if model.is_ok() { "model-ok" } else { "model-refuses" },
                verdict,
            );
            *table.entry(key).or_default() += 1;
            let mut note = |what: &str| {
                if bad.len() < 20 {
                    bad.push(format!("{opword:04x} fill {n}: {what}"));
                }
            };
            match (&union, &model, verdict) {
                // The model reads it as an instruction the oracle refuses: only `illegal` itself,
                // and the branches of displacement $FF (r68k, a port of Musashi, raises an
                // illegal instruction for them; the 68000 branches by -1).
                (_, Ok(insn), Verdict::Illegal | Verdict::LineA | Verdict::LineF) => {
                    let ff = matches!(insn.op, Op::Bra | Op::Bsr | Op::Bcc) && opword & 0xff == 0xff;
                    if !(insn.op == Op::Illegal || ff) {
                        note("the model decodes it, the oracle refuses it");
                    }
                }
                // The model refuses an instruction of the family the oracle executes.
                (Ok(_), Err(_), Verdict::Runs) => note("the model refuses what the oracle executes"),
                // Neither decodes it and the oracle runs it: only what the hardware ignores.
                (Err(_), Err(_), Verdict::Runs) if !hardware_ignores(opword) => {
                    note("the oracle executes a word both decoders refuse");
                }
                // A word the oracle refuses that the model accepts the family does not: none.
                (Err(_), Ok(_), Verdict::Runs) | (Ok(_), Ok(_), Verdict::Runs) => {}
                _ => {}
            }
            // A branch to an odd address has the flow of an instruction that goes on, and the oracle
            // takes it: its program counter is the branch's target.
            if let (Ok(insn), Verdict::Runs, Some(advance)) = (&model, verdict, advance)
                && insn.flow == Flow::Next
                && insn.op != Op::Bcc
            {
                compared += 1;
                if advance != u32::from(insn.len) {
                    note(&format!("length {} but the oracle advanced {advance}", insn.len));
                }
            }
            // Line A is refused by every decoder, and the oracle takes line A for it.
            if opword >> 12 == 0xa && (union.is_ok() || model.is_ok() || verdict != Verdict::LineA) {
                note("line A is not line A");
            }
            if opword >> 12 == 0xf && (model.is_ok() || !matches!(verdict, Verdict::LineF)) {
                note("line F is not refused as line F");
            }
            // The kind of the exception the model takes, both ways: line A, line F, and the
            // instructions of the family it lacks (an illegal instruction); the default model has none.
            let kind = fault(Model::M68000, &bytes, 0x1000);
            *kinds.entry((kind, verdict)).or_default() += 1;
            if fault(Model::M68020Plus, &bytes, 0x1000).is_some() {
                note("the default model takes an exception");
            }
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
            // The lifter's trap, from a graph that ends just before the word, has that kind.
            if n == 0 && (kind.is_some() || verdict != Verdict::Runs) {
                let mut code = vec![0x4e, 0x71];
                code.extend(&bytes);
                let (_, func, _) = lift_block(Model::M68000, &code, 2, BlockEnd::Invalid);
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
                    // A reserved encoding the oracle refuses: no kind of ours, as before.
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
    if show {
        for (key, n) in &table {
            println!("{:>14} {:>13} {:?}: {n}", key.0, key.1, key.2);
        }
        println!("lengths compared on {compared} executed straight-line instructions");
        for (key, n) in &kinds {
            println!("model {:?} oracle {:?}: {n}", key.0, key.1);
        }
        println!("lifted kinds compared on {lifted} words");
    }
    assert!(compared > 500_000, "{compared}");
    // Every line A and line F word with every extension sequence, and the lacked words.
    assert_eq!(kinds[&(Some(Fault::LineA), Verdict::LineA)], 4096 * 14);
    assert_eq!(kinds[&(Some(Fault::LineF), Verdict::LineF)], 4096 * 14);
    assert!(kinds[&(Some(Fault::Illegal), Verdict::Illegal)] > 10_000);
    assert!(lifted > 8192, "{lifted}");
    assert!(bad.is_empty(), "{} disagreements, the first ones:\n{}", bad.len(), bad.join("\n"));
}

/// A 68000 does not privilege `move from SR`: the oracle in user mode runs it.
#[test]
fn move_from_sr_runs_in_user_mode_on_the_oracle() {
    let mut oracle = Oracle::new();
    let (verdict, advance) = oracle.run_in(0x00, &[0x40, 0xc0, 0, 0, 0, 0], 1);
    assert_eq!((verdict, advance), (Verdict::Runs, Some(2)));
    // The privileged ones do raise in user mode (the check above is not vacuous).
    let (verdict, _) = oracle.run_in(0x00, &[0x46, 0xc0, 0, 0, 0, 0], 1);
    assert_ne!(verdict, Verdict::Illegal);
    assert!(decode_for(Model::M68000, &[0x40, 0xc0], 0).is_ok());
}

#[test]
fn model_names() {
    for (text, model) in [
        ("68000", Model::M68000),
        ("68020", Model::M68020Plus),
        ("68020+", Model::M68020Plus),
        ("family", Model::M68020Plus),
        ("68030", Model::M68020Plus),
        ("68040", Model::M68020Plus),
    ] {
        assert_eq!(text.parse::<Model>(), Ok(model), "{text}");
    }
    assert_eq!(Model::M68000.to_string(), "68000");
    assert_eq!(Model::M68020Plus.to_string(), "68020");
    assert_eq!(Model::default(), Model::M68020Plus);
    for model in Model::ALL {
        assert_eq!(model.to_string().parse::<Model>(), Ok(model));
    }
    let error = "68060".parse::<Model>().unwrap_err().to_string();
    assert!(error.contains("68060") && error.contains("68000") && error.contains("68020"), "{error}");
}

fn at(model: Model, hex: &str) -> Result<fd_m68k::Insn, Error> {
    let bytes: Vec<u8> =
        (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    decode_for(model, &bytes, 0x1000)
}

fn scale_of(insn: &fd_m68k::Insn) -> u8 {
    let fd_m68k::Operand::Ea(fd_m68k::Ea::Indexed(x)) = insn.ops[0] else {
        panic!("an indexed source: {insn:?}")
    };
    x.index.expect("an index").scale
}

/// `move.l (0,a0,d1.l*4),d0`: the family scales the index, the 68000 ignores bits 10 and 9.
#[test]
fn the_scale_of_an_index_is_ignored_on_a_68000() {
    let word = "20301c00";
    assert_eq!(scale_of(&at(Model::M68020Plus, word).unwrap()), 4);
    let insn = at(Model::M68000, word).unwrap();
    assert_eq!(scale_of(&insn), 1);
    assert_eq!(insn.len, 4);
    // Also in the program-counter form.
    assert_eq!(scale_of(&at(Model::M68000, "203b1e00").unwrap()), 1);
    assert_eq!(scale_of(&at(Model::M68020Plus, "203b1e00").unwrap()), 8);
}

/// Bit 8 of an index extension word selects the 68020's full format, which reads more words;
/// the 68000 reads a brief format whose displacement is the low byte.
#[test]
fn the_full_format_bit_is_ignored_on_a_68000() {
    // Base displacement long, no index suppress: 8 bytes in the family.
    let full = "203001700000".to_string() + "0010";
    let family = at(Model::M68020Plus, &full).unwrap();
    assert_eq!(family.len, 8);
    let model = at(Model::M68000, &full).unwrap();
    assert_eq!(model.len, 4);
    let fd_m68k::Operand::Ea(fd_m68k::Ea::Indexed(x)) = model.ops[0] else { panic!() };
    assert!(!x.full && x.disp == 0x70 && x.mem.is_none());
    // A word the family refuses (a reserved size of the base displacement) is a brief index.
    assert_eq!(at(Model::M68020Plus, "20300100").err(), Some(Error::Invalid));
    assert_eq!(at(Model::M68000, "20300100").unwrap().len, 4);
    // Bit 3 set is reserved in the full format and ignored by the 68000.
    assert_eq!(at(Model::M68020Plus, "203001f8").err(), Some(Error::Invalid));
    assert_eq!(at(Model::M68000, "203001f8").unwrap().len, 4);
}

/// `bne` with the 8-bit displacement $FF: 32-bit in the family, -1 for the 68000 (an odd target,
/// an address error when it is reached: `bra` and `bsr` never go on, `bcc` goes on when its
/// condition fails).
#[test]
fn a_branch_with_displacement_ff_is_not_a_long_branch_on_a_68000() {
    let family = at(Model::M68020Plus, "66ff00000010").unwrap();
    assert_eq!((family.size, family.len, family.flow), (Size::Long, 6, Flow::CondJump(0x1000 + 2 + 0x10)));
    let model = at(Model::M68000, "66ff00000010").unwrap();
    assert_eq!((model.op, model.size, model.len, model.flow), (Op::Bcc, Size::Byte, 2, Flow::Next));
    assert_eq!(model.ops[0], fd_m68k::Operand::Target(0x1001));
    let bra = at(Model::M68000, "60ff").unwrap();
    assert_eq!((bra.op, bra.len, bra.flow), (Op::Bra, 2, Flow::Undefined));
    let bsr = at(Model::M68000, "61ff").unwrap();
    assert_eq!((bsr.op, bsr.len, bsr.flow), (Op::Bsr, 2, Flow::Undefined));
    // An even target is the branch it always was.
    assert_eq!(at(Model::M68000, "6004").unwrap().flow, Flow::Jump(0x1006));
    assert_eq!(at(Model::M68000, "66fe").unwrap().flow, Flow::CondJump(0x1000));
}

/// What the 68000 has stays: no word of the 68000 is refused by the model.
#[test]
fn what_a_68000_has_is_not_refused() {
    for hex in [
        "4880",     // ext.w d0
        "48c0",     // ext.l d0
        "4e56fff0", // link a6,#-16
        "4180",     // chk.w d0,d0
        "40c0",     // move sr,d0
        "44c0",     // move d0,ccr
        "023c0001", // andi.b #1,ccr
        "4e7a",     // not movec: needs its extension word
        "48e7fffe", // movem.l d0-d7/a0-a6,-(a7)
        "4cdf7fff", // movem.l (a7)+,d0-d7/a0-a6
        "4a00",     // tst.b d0
        "4a40",     // tst.w d0
        "0c000001", // cmpi.b #1,d0
        "4e75",     // rts
        "4afc",     // illegal
    ] {
        let family = at(Model::M68020Plus, hex);
        let model = at(Model::M68000, hex);
        assert_eq!(model.is_ok(), family.is_ok(), "{hex}: {family:?} {model:?}");
        assert_eq!(model, family, "{hex}");
    }
    assert_eq!(at(Model::M68000, "4afc").unwrap().op, Op::Illegal);
}

/// The words a 68000 lacks: the family has them, the model refuses them, `lacks` says so.
#[test]
fn what_a_68000_lacks_is_refused() {
    for (hex, what) in [
        ("83803030", "unpk d0,d1,#$3030"),
        ("49c0", "extb.l d0"),
        ("4c410800", "divs.l d1,d0"),
        ("4e5d", "unlk a5 (a 68000 has it: control)"),
        ("e9c01108", "bfextu d0{4:8},d1"),
        ("0ed00040", "cas.l d0,d1,(a0)"),
        ("4848", "bkpt #0"),
        ("4a48", "tst.w a0"),
        ("0c3a000100", "cmpi.b #1,(pc)"),
        ("4808000012345678", "link.l a0"),
        ("4e7400ff", "rtd"),
        ("f200", "an FPU word"),
        ("51fa", "trapf"),
        ("4100", "chk.l d0,d0"),
        ("40c0", "move sr,d0 (a 68000 has it)"),
    ] {
        let bytes: Vec<u8> =
            (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        let mut padded = bytes.clone();
        padded.extend([0u8; 12]);
        let family = decode(&padded, 0x1000);
        let model = decode_for(Model::M68000, &padded, 0x1000);
        if what.contains("a 68000 has it") {
            assert!(model.is_ok() && !lacks(Model::M68000, &padded, 0x1000), "{what}");
            continue;
        }
        if family.is_err() {
            continue;
        }
        assert_eq!(model.err(), Some(Error::Invalid), "{what}");
        assert!(lacks(Model::M68000, &padded, 0x1000), "{what}");
        assert!(!lacks(Model::M68020Plus, &padded, 0x1000), "{what}");
    }
    // Refused by every model: not "lacked".
    assert!(decode(&[0xa0, 0x00], 0).is_err());
    assert!(!lacks(Model::M68000, &[0xa0, 0x00], 0));
    assert!(!lacks(Model::M68000, &[0x4e], 0), "truncated");
}

// ---- the lifter ----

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

/// The traps of kind `illegal` of `func`, with their addresses.
fn illegal_traps(func: &Function) -> Vec<u64> {
    traps(func).into_iter().filter(|t| t.1 == TrapKind::Illegal).map(|t| t.0).collect()
}

/// `addq.l #5,d0` then `unpk d0,d1,#$3030` then `addq.l #7,d0`.
const CODE: [u8; 10] = [0x5a, 0x80, 0x83, 0x80, 0x30, 0x30, 0x5e, 0x80, 0x4e, 0x75];

/// The graph ends `Invalid` just before the word (what discovery of the strict kind leaves):
/// the model lifts the stop as a trap at the word; the family never reaches it, and a word no
/// model has keeps the unresolved jump.
#[test]
fn a_block_that_ends_invalid_before_a_reserved_word_traps() {
    let (_, model, scratch) = lift_block(Model::M68000, &CODE, 2, BlockEnd::Invalid);
    assert_eq!(illegal_traps(&model), [0x1002]);
    assert_eq!(scratch.diagnostics.len(), 1);
    // The default model has no such word: the graph is lifted as before (the word is the
    // instruction after the block, unresolved).
    let (_, family, scratch) = lift_block(Model::M68020Plus, &CODE, 2, BlockEnd::Invalid);
    assert!(illegal_traps(&family).is_empty());
    assert_eq!(scratch.diagnostics.len(), 1, "{:?}", scratch.diagnostics);
    // A line A word is a trap of its own kind for the 68000 model, at the address of the word, and
    // an unresolved jump for the family (the line A words are no instruction there).
    let line_a = [0x5a, 0x80, 0xa0, 0x00];
    let (text, func, scratch) = lift_block(Model::M68000, &line_a, 2, BlockEnd::Invalid);
    assert_eq!(traps(&func), [(0x1002, TrapKind::LineA)], "{text}");
    assert!(text.contains("trap.line_a") && !text.contains("ijump"), "{text}");
    assert_eq!(scratch.diagnostics.len(), 1, "{:?}", scratch.diagnostics);
    let (text, func, scratch) = lift_block(Model::M68020Plus, &line_a, 2, BlockEnd::Invalid);
    assert!(traps(&func).is_empty() && text.contains("ijump"), "{text}");
    assert_eq!(scratch.diagnostics.len(), 1);
    // A line F word, whether or not the family decodes it (an FPU word, then one it refuses):
    // `line_f` for the model, and for the family the unresolved jump in both cases (the family
    // reads the FPU word as an instruction, which the lifter does not reach after an `Invalid` block).
    for word in [[0xf2, 0x00], [0xf0, 0x00], [0xff, 0xff]] {
        let mut code = vec![0x5a, 0x80];
        code.extend(word);
        code.extend([0u8; 12]);
        let (text, func, scratch) = lift_block(Model::M68000, &code, 2, BlockEnd::Invalid);
        assert_eq!(traps(&func), [(0x1002, TrapKind::LineF)], "{word:x?}: {text}");
        assert_eq!(scratch.diagnostics.len(), 1, "{word:x?}");
        let (text, func, _) = lift_block(Model::M68020Plus, &code, 2, BlockEnd::Invalid);
        assert!(traps(&func).is_empty() && text.contains("ijump"), "{word:x?}: {text}");
    }
    // A reserved encoding that is neither line A nor line F (`ori` to a byte of a wrong shape): as before.
    let reserved = [0x5a, 0x80, 0x4e, 0x7f, 0, 0];
    for m in Model::ALL {
        let (text, func, scratch) = lift_block(m, &reserved, 2, BlockEnd::Invalid);
        assert!(traps(&func).is_empty() && text.contains("ijump"), "{m}: {text}");
        assert_eq!(scratch.diagnostics.len(), 1, "{m}");
    }
}

/// The graph's block holds the word inside it (the family's discovery put it there, or discovery
/// stopped on it as a trap): one trap, at the operation word, after the code before it.
#[test]
fn a_reserved_word_inside_a_block_is_one_trap_at_its_operation_word() {
    for end in [BlockEnd::Trap, BlockEnd::Invalid, BlockEnd::Return] {
        let (text, func, scratch) = lift_block(Model::M68000, &CODE, 8, end);
        assert_eq!(illegal_traps(&func), [0x1002], "{end:?}: {text}");
        assert_eq!(scratch.diagnostics.len(), 1);
        // The `addq` before it is lifted, the `addq` after it is not.
        assert!(text.contains("const 0x5 ") && !text.contains("const 0x7 "), "{text}");
        assert_eq!(text.matches("trap.").count(), 1, "{text}");
    }
    // With the family decoder the same bytes are `unpk`, lifted exactly, and no trap.
    let (_, func, scratch) = lift_block(Model::M68020Plus, &CODE, 10, BlockEnd::Return);
    assert!(illegal_traps(&func).is_empty());
    assert!(scratch.diagnostics.is_empty() && scratch.unlifted().is_empty(), "{:?}", scratch.unlifted());
}

/// The existing `illegal` is not the new kind.
#[test]
fn the_illegal_instruction_keeps_its_kind() {
    for model in Model::ALL {
        let (text, func, _) = lift_block(model, &[0x4a, 0xfc], 2, BlockEnd::Trap);
        assert!(illegal_traps(&func).is_empty() && text.contains("trap.ud"), "{model}: {text}");
    }
}

/// A branch to an odd address is an address error on a 68000 (vector 3): a trap of kind `address`
/// where the condition holds, and what follows runs where it does not. No unresolved jump, no mismatch.
#[test]
fn a_branch_to_an_odd_address_is_a_conditional_trap_on_a_68000() {
    // beq.s with displacement $FF ; addq.l #1,d0 ; rts
    let code = [0x67, 0xff, 0x52, 0x80, 0x4e, 0x75];
    let (text, _, scratch) = lift_block(Model::M68000, &code, 6, BlockEnd::Return);
    assert!(text.contains("trapif.address") && !text.contains("ijump") && !text.contains(".other"), "{text}");
    assert!(scratch.diagnostics.is_empty() && scratch.unlifted().is_empty(), "{:?}", scratch.diagnostics);
    // bra.s with displacement $FF never goes on; bsr.s likewise.
    for code in [[0x60, 0xff], [0x61, 0xff]] {
        let (text, func, scratch) = lift_block(Model::M68000, &code, 2, BlockEnd::Trap);
        assert_eq!(traps(&func), [(0x1000, TrapKind::Address)], "{text}");
        assert!(text.contains("trap.address") && !text.contains("ijump"), "{text}");
        assert!(scratch.diagnostics.is_empty() && scratch.unlifted().is_empty(), "{:?}", scratch.diagnostics);
    }
    // An odd target by an ordinary displacement is the same: bne.s +3.
    let (text, _, _) = lift_block(Model::M68000, &[0x66, 0x03, 0x4e, 0x75], 4, BlockEnd::Return);
    assert!(text.contains("trapif.address"), "{text}");
}
