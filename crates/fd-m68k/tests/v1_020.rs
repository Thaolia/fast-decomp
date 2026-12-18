//! Validity check V1 for the 68020 forms: every opword the 68000 oracle (`v1.rs`) cannot run, with
//! random extension words and random machine states, lifted alone, run in the IR interpreter and
//! compared with the `m68k` crate (a 68000 to 68060 emulator), set to a 68020. See
//! `docs/internals/M68K.md` ("Validity check V1").
//!
//! ```sh
//! cargo test --release -p fd-m68k --test v1_020 -- --nocapture            # the sweep, with its report
//! FD_V1020_VARIANTS=64 cargo test --release -p fd-m68k --test v1_020      # more cases per opword
//! FD_V1020_FILTER=bfins FD_V1020_SHOW=2 cargo test -p fd-m68k --test v1_020 -- --nocapture
//! FD_V1020_ALL=1 cargo test --release -p fd-m68k --test v1_020            # every opword, not only the 68020 forms
//! FD_V1020_CPU=68030 cargo test --release -p fd-m68k --test v1_020        # 68030 or 68040 instead
//! ```
//!
//! What is compared: the 16 integer registers, the user stack pointer, the vector base register, the
//! five condition codes (bits the IR leaves undefined are found by running it twice, undefined values
//! as all zeros then all ones), every byte either side wrote, the next PC, and which exception was
//! raised (the vector number of the emulator's exception, whose frame is then taken apart: the
//! stacked PC must be the next instruction, the stacked condition codes are compared, and the bytes
//! of the frame are not counted as written). Cases the emulator ends with an address error (a jump
//! to an odd address) are skipped, as are the unknown effects of the lifter.

use std::collections::{BTreeMap, BTreeSet};

use fd_core::{BlockEnd, CallSite, EdgeKind, FuncGraph, FuncGraphBuilder, Va};
use fd_ir::{
    AbiDesc, Effect, Function, IsaDesc, Memory, Op as IrOp, Oracle, RegId, RegSet, RegState, Trace, TrapKind,
    Ty, UndefReason, Value,
};
use fd_ir::{EventKind, Interp};
use fd_m68k::{
    Base, CodeSlice, Ea, Flow, ISA, Insn, LiftOptions, LiftScratch, Op, Operand, Size, decode, lift, op_name,
    write_insn,
};
use m68k::fpu::FloatX80;
use m68k::{AddressBus, CpuCore, CpuType, StepResult};

/// The register ids of the lifter (`fd_m68k::regs` is private; the test pins the numbering).
const SP: RegId = RegId(15);
const XF: RegId = RegId(16);
const NF: RegId = RegId(17);
const ZF: RegId = RegId(18);
const VF: RegId = RegId(19);
const CF: RegId = RegId(20);
const SR_SYS: RegId = RegId(21);
const USP: RegId = RegId(22);
const VBR_REG: RegId = RegId(25);
const FP0: RegId = RegId(30);
/// `fpcr`, `fpsr`, `fpiar`.
const FPCR: RegId = RegId(38);
/// The user stack pointer both sides start from (the CPU is in supervisor mode).
const USER_STACK: u32 = 0x00fb_6440;
/// The flags in CCR bit order, bit 4 (X) to bit 0 (C).
const FLAGS: [(u32, RegId); 5] = [(4, XF), (3, NF), (2, ZF), (1, VF), (0, CF)];

/// The supervisor byte of SR every case runs with: S set, interrupt mask 7.
const SR_HIGH: u16 = 0x27;

/// A convention that hides nothing: a call reads and writes no register, so the IR after `bsr`
/// and `jsr` holds the state the CPU holds at the callee's first instruction.
static TRANSPARENT: AbiDesc = AbiDesc {
    name: "transparent",
    isa: &ISA,
    int_args: &[],
    vec_args: &[],
    args_share_positions: false,
    stack_follows_registers: false,
    int_results: &[],
    vec_results: &[],
    callee_saved: RegSet::new(),
    sp: SP,
    shadow_space: 0,
    red_zone: 0,
    call_clobbers: RegSet::new(),
    stack_align: 2,
    return_address_bytes: 4,
    signed_index_reaches_saves: true,
    second_result_out: false,
    link: None,
    entry_values: &[],
};

// ---- random numbers ----

struct Rng(u64);

/// Register values on the edges of the arithmetic: zero and overflowing divisors, sign limits, the
/// limits of 16 bits.
const EDGES: [u32; 11] = [
    0,
    1,
    u32::MAX,
    0x8000_0000,
    0x7fff_ffff,
    0x0000_ffff,
    0x0001_0000,
    0xffff_8000,
    0x0000_8000,
    0x0000_0080,
    0xffff_ff80,
];

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn u32(&mut self) -> u32 {
        self.next() as u32
    }

    /// A register value: small one time in eight (counts, bit numbers), an edge of the arithmetic
    /// one time in eight, odd or even three times in eight (the 68020 reads misaligned data), even
    /// the rest of the time (most of them end up as addresses).
    fn reg(&mut self) -> u32 {
        let v = self.u32();
        match v & 7 {
            0 => v >> 26,
            1 => EDGES[(v >> 8) as usize % EDGES.len()],
            2..=4 => v,
            _ => v & !1,
        }
    }

    /// An extension word: one time in two a full-format index word that decodes (the 68020 modes
    /// are the point of this test), else any word (brief index words, displacements, immediates).
    fn ext(&mut self) -> u16 {
        let v = self.u32() as u16;
        if self.u32() & 1 == 0 {
            return v;
        }
        let suppress_index = self.u32() & 1 == 1;
        let allowed: &[u16] = if suppress_index { &[0, 1, 2, 3] } else { &[0, 1, 2, 3, 5, 6, 7] };
        let iis = allowed[self.u32() as usize % allowed.len()];
        let bd_size = 1 + (self.u32() % 3) as u16;
        let base_suppress = (self.u32() & 1) as u16;
        (v & 0xfe00) | 0x0100 | base_suppress << 7 | u16::from(suppress_index) << 6 | bd_size << 4 | iis
    }
}

/// The extension word `k` (0 is the first) of the instructions that have words of their own, made
/// valid: the multiplies and divides, the bit fields, `movec`, `cas`, `cas2`, `chk2`, `cmp2`, `fmovem`.
/// Random words fail to decode for them nearly always.
fn fix_word(opword: u16, k: usize, word: u16, rng: &mut Rng) -> u16 {
    match (opword, k) {
        (0x4c00..=0x4c7f, 0) => word & 0x7c07,
        (_, 0) if opword & 0xf8c0 == 0xe8c0 => {
            // bftst, bfchg, bfclr and bfset have no data register: bits 14 to 12 are zero.
            let mut w = word & if opword & 0x0100 == 0 { 0x0fff } else { 0x7fff };
            // A register offset or width leaves the neighbouring bits zero.
            if w & 0x0800 != 0 {
                w &= !0x0600;
            }
            if w & 0x0020 != 0 {
                w &= !0x0018;
            }
            w
        }
        (0x4e7a | 0x4e7b, 0) => word & 0xf000 | [0x800, 0x801][(rng.u32() & 1) as usize],
        // fmovem and fmove of control registers: a list of data registers (bits 15 and 14 set, the
        // direction in bit 13, the mode in bits 12 and 11, the mask in the low byte) or of control
        // registers (bit 15, the direction, the list in bits 12 to 10, at least one).
        (0xf200..=0xf23f, 0) => {
            let direction = 0x8000 | word & 0x2000;
            if word & 0x0100 != 0 {
                direction | (word >> 3 & 0x1c00 | 0x0400)
            } else {
                direction | 0x4000 | word & 0x18ff
            }
        }
        // cas2: two words, a register pair each (compare Dc, update Du, operand Rn).
        (0x0cfc | 0x0efc, 0 | 1) => word & 0xf1c7,
        // cas: Dc in bits 2 to 0, Du in bits 8 to 6.
        (_, 0) if opword & 0xf9c0 == 0x08c0 && opword & 0x0600 != 0 => word & 0x01c7,
        // chk2 and cmp2: a register, and bit 11 for chk2.
        (_, 0) if opword & 0xf9c0 == 0x00c0 && opword & 0x0600 != 0x0600 => word & 0xf800,
        _ => word,
    }
}

// ---- the 68000 subset ----

/// Whether the 68000 reads `insn` as the decoder (a 68020+ decoder) does. `None`: it does;
/// `Some(reason)`: it does not, or the instruction does not exist before the 68020.
fn not_68000(insn: &Insn, opword: u16) -> Option<&'static str> {
    let later = match insn.op {
        Op::Extb
        | Op::Chk2
        | Op::Cmp2
        | Op::Cas
        | Op::Cas2
        | Op::Divul
        | Op::Divsl
        | Op::Trapcc
        | Op::Rtd
        | Op::Bkpt
        | Op::Movec
        | Op::Moves
        | Op::Pack
        | Op::Unpk
        | Op::Move16
        | Op::Bftst
        | Op::Bfextu
        | Op::Bfchg
        | Op::Bfexts
        | Op::Bfclr
        | Op::Bfffo
        | Op::Bfset
        | Op::Bfins => true,
        // Coprocessor (FPU, MMU) and cache instructions are line F, unimplemented on the 68000.
        Op::Fop(_)
        | Op::Fmovecr
        | Op::Fmovem
        | Op::FmoveCtl
        | Op::Fscc
        | Op::Fdbcc
        | Op::Ftrapcc
        | Op::Fbcc
        | Op::Fnop
        | Op::Fsave
        | Op::Frestore
        | Op::Pmove(_)
        | Op::Pflusha
        | Op::Pflush
        | Op::Pload(_)
        | Op::Ptest(_)
        | Op::Cinv
        | Op::Cpush
        | Op::Pflush040(_)
        | Op::Ptest040(_) => true,
        Op::Link | Op::Chk | Op::Mulu | Op::Muls | Op::Divu | Op::Divs => insn.size == Size::Long,
        // move from CCR is a 68010 instruction.
        Op::Move => matches!(insn.ops[0], Operand::Ccr),
        // An 8-bit displacement of $FF is a 32-bit displacement from the 68020 on.
        Op::Bra | Op::Bsr | Op::Bcc => opword & 0xff == 0xff,
        _ => false,
    };
    if later {
        return Some("68010+ instruction");
    }
    for op in insn.operands() {
        let Operand::Ea(ea) = *op else { continue };
        if let Ea::Indexed(x) = ea
            && (x.full
                || x.mem.is_some()
                || x.index.is_some_and(|ix| ix.scale != 1)
                || matches!(x.base, Base::None | Base::ZPc))
        {
            return Some("68020 addressing mode");
        }
    }
    // The 68000 compares with and tests only data-alterable operands.
    let dest_only_alterable = match (insn.op, insn.ops) {
        (Op::Cmpi, [_, Operand::Ea(ea), ..]) | (Op::Tst, [Operand::Ea(ea), ..]) => {
            matches!(ea, Ea::A(_) | Ea::PcDisp(_) | Ea::Imm(_))
                || matches!(ea, Ea::Indexed(x) if matches!(x.base, Base::Pc(_)))
        }
        _ => false,
    };
    if dest_only_alterable {
        return Some("68020 addressing mode");
    }
    None
}

// ---- the IR side ----

/// Undefined values are all zeros, or all ones.
struct Fill(bool);

impl Oracle for Fill {
    fn begin_effect(&mut self, _effect: &Effect<'_>, _memory: &mut Memory) {}

    fn reg_after(&mut self, _effect: &Effect<'_>, _reg: RegId, ty: Ty) -> Value {
        self.undef(Va(0), UndefReason::Other, ty)
    }

    fn intrinsic(&mut self, _isa: &IsaDesc, _id: u32, _index: u64, _args: &[Value], _results: &mut [Value]) {}

    fn undef(&mut self, _va: Va, _reason: UndefReason, ty: Ty) -> Value {
        if self.0 { Value::ones(ty) } else { Value::zero(ty) }
    }
}

/// The machine state the comparison looks at.
#[derive(Clone, PartialEq, Eq, Debug)]
struct State {
    regs: [u32; 16],
    /// The user stack pointer (the CPU runs in supervisor mode).
    usp: u32,
    /// The vector base register.
    vbr: u32,
    /// The FPU data registers (sign and exponent, mantissa) and `fpcr`, `fpsr`, `fpiar`.
    fp: [(u16, u64); 8],
    fpctl: [u32; 3],
    ccr: u8,
    pc: u32,
    /// The exception raised, if any (then `pc` is not compared).
    trap: Option<TrapKind>,
    /// Every byte written, at its address.
    mem: BTreeMap<u32, u8>,
}

// ---- the CPU side ----

/// Where every vector of the table points; the core never runs it (one step per case).
const HANDLER: u32 = 0x0003_0000;
/// The size of the vector table the bus answers for.
const VECTORS: u32 = 1024;
/// The vector base register of a case, unless the instruction moves it.
const VBR: u32 = 0x00f8_0000;

/// The emulator's memory: the IR interpreter's memory (same background for the same seed), with every
/// write logged, and a vector table of its own.
struct Bus {
    mem: Memory,
    written: BTreeSet<u32>,
    vbr: u32,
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
            self.written.insert(at);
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
        // Only an exception reads the table, and it does so after pushing its frame.
        if !self.written.is_empty() && address.wrapping_sub(self.vbr) < VECTORS {
            return HANDLER;
        }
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

/// What a case ended with on the CPU, when it can be compared.
enum CpuEnd {
    Done(Box<State>),
    /// An address error, or an instruction the core leaves to the line F handler.
    Skip(&'static str),
    Other(String),
}

// ---- the harness ----

struct Case {
    insn: Insn,
    bytes: Vec<u8>,
    regs: [u32; 16],
    ccr: u8,
    vbr: u32,
    fp: [(u16, u64); 8],
    fpctl: [u32; 3],
    seed: u64,
    /// Bytes put in memory after the random background, on both sides: the operands of the
    /// compare and swap and of the bounds checks, which random memory would never make equal.
    poke: Vec<(u32, Vec<u8>)>,
}

impl Case {
    /// `insn` with the integer registers `regs` and the rest of the state at random.
    fn random(rng: &mut Rng, insn: Insn, bytes: Vec<u8>, regs: [u32; 16], vbr: u32) -> Case {
        let ccr = rng.u32() as u8 & 0x1f;
        let fp = std::array::from_fn(|_| (rng.u32() as u16, rng.next()));
        let fpctl = std::array::from_fn(|_| rng.u32());
        Case { insn, bytes, regs, ccr, vbr, fp, fpctl, seed: rng.next(), poke: Vec::new() }
    }
}

struct V1 {
    graph: FuncGraph,
    builder: FuncGraphBuilder,
    func: Function,
    scratch: LiftScratch,
    page: Vec<u8>,
    interp: Interp,
    trace: Trace,
    memory: Memory,
    /// One core per processor model used (a 68020 unless the instruction needs a 68040).
    cores: BTreeMap<u32, Box<CpuCore>>,
    cpu: CpuType,
    bus: Bus,
    /// Number of cases the emulator ran: the page of the next case alternates with it.
    cpu_runs: u32,
}

/// The code page: `illegal` everywhere, the instruction at `PAGE_BASE + PC_OFFSET` (or one page
/// further, see `V1::base`).
const PAGE_BASE: u32 = 0x0004_0000;
const PAGE_LEN: u32 = 0x1_0000;
const PC_OFFSET: u32 = 0x8000;

impl V1 {
    fn new(cpu: CpuType) -> V1 {
        let mut page = vec![0u8; PAGE_LEN as usize];
        for pair in page.chunks_mut(2) {
            pair.copy_from_slice(&[0x4a, 0xfc]);
        }
        V1 {
            graph: FuncGraph::new(),
            builder: FuncGraphBuilder::new(),
            func: Function::new(&ISA),
            scratch: LiftScratch::new(),
            page,
            interp: Interp::new(),
            trace: Trace::new(),
            memory: Memory::new(0),
            cores: BTreeMap::new(),
            cpu,
            bus: Bus { mem: Memory::new(0), written: BTreeSet::new(), vbr: VBR },
            cpu_runs: 0,
        }
    }

    /// The one-instruction graph of `insn`: its successors are `illegal` blocks, so a run that
    /// reaches one shows where control went.
    fn build_graph(&mut self, insn: &Insn, base: u32) -> Result<(), String> {
        let (start, end) = (insn.pc, insn.pc + u32::from(insn.len));
        let inside = |t: u32| t >= base && t + 2 <= base + PAGE_LEN && t.is_multiple_of(2);
        let reachable = |t: u32| inside(t) && !(t >= start && t < end);
        let b = &mut self.builder;
        let va = |a: u32| Va(u64::from(a));
        b.begin(va(start));
        let mut traps = Vec::new();
        match insn.flow {
            Flow::Next => {
                let block = b.block(va(start), va(end), BlockEnd::Fallthrough);
                b.edge(block, EdgeKind::Fallthrough, va(end));
                traps.push(end);
            }
            Flow::Call(_) | Flow::CallIndirect => {
                let block = b.block(va(start), va(end), BlockEnd::Fallthrough);
                b.edge(block, EdgeKind::Fallthrough, va(end));
                traps.push(end);
                let target = match insn.flow {
                    Flow::Call(t) => Some(va(t)),
                    _ => None,
                };
                b.call(block, CallSite { va: va(start), target, noreturn: false });
            }
            Flow::Jump(t) if reachable(t) => {
                let block = b.block(va(start), va(end), BlockEnd::Jump);
                b.edge(block, EdgeKind::Jump, va(t));
                traps.push(t);
            }
            Flow::Jump(t) => {
                b.block(va(start), va(end), BlockEnd::TailCall { target: Some(va(t)) });
            }
            Flow::JumpIndirect => {
                b.block(va(start), va(end), BlockEnd::TailCall { target: None });
            }
            Flow::CondJump(t) if reachable(t) => {
                let block = b.block(va(start), va(end), BlockEnd::CondJump);
                b.edge(block, EdgeKind::CondTaken, va(t));
                b.edge(block, EdgeKind::CondNotTaken, va(end));
                traps.extend([t, end]);
            }
            Flow::CondJump(t) => {
                let block = b.block(va(start), va(end), BlockEnd::CondTailCall { target: va(t) });
                b.edge(block, EdgeKind::CondNotTaken, va(end));
                traps.push(end);
            }
            Flow::Return => {
                b.block(va(start), va(end), BlockEnd::Return);
            }
            Flow::Undefined => {
                b.block(va(start), va(end), BlockEnd::Trap);
            }
            // rte is privileged: lifted as an unknown effect, and its graph ends nowhere.
            Flow::ExceptionReturn => return Err(PRIVILEGED.into()),
        }
        traps.sort_unstable();
        traps.dedup();
        for at in traps {
            b.block(va(at), va(at + 2), BlockEnd::Trap);
        }
        b.finish(&mut self.graph).map_err(|e| format!("graph: {e:?}"))
    }

    /// Lifts `case`; `Ok(false)`: the lift is not exact (an `Unknown` effect).
    fn lift(&mut self, case: &Case, base: u32) -> Result<bool, String> {
        let at = (case.insn.pc - base) as usize;
        self.page[at..at + case.bytes.len()].copy_from_slice(&case.bytes);
        let built = self.build_graph(&case.insn, base);
        let code = CodeSlice { base: Va(u64::from(base)), bytes: &self.page };
        if built.is_ok() {
            lift(
                &self.graph,
                &code,
                &TRANSPARENT,
                &LiftOptions::default(),
                &mut self.func,
                &mut self.scratch,
            );
        }
        for pair in self.page[at..at + case.bytes.len()].chunks_mut(2) {
            pair.copy_from_slice(&[0x4a, 0xfc]);
        }
        built?;
        if let Err(violations) = fd_ir::verify(&self.func) {
            let list: Vec<String> = violations.iter().map(|v| v.to_string()).collect();
            return Err(format!(
                "the lifted IR does not verify:\n{}\n{}",
                list.join("\n"),
                print_ir(&self.func)
            ));
        }
        if !self.scratch.diagnostics.is_empty() {
            return Err(format!("diagnostics: {:?}", self.scratch.diagnostics));
        }
        for block in self.func.blocks() {
            for inst in self.func.block_insts(block) {
                if matches!(self.func.op(inst), IrOp::Unknown | IrOp::Intrinsic) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
    fn entry_regs(case: &Case) -> RegState {
        let mut regs = RegState::zeroed(&ISA);
        for (i, &v) in case.regs.iter().enumerate() {
            regs.set_u64(RegId(i as u16), u64::from(v));
        }
        for (bit, reg) in FLAGS {
            regs.set_u64(reg, u64::from(case.ccr >> bit & 1));
        }
        regs.set_u64(SR_SYS, u64::from(SR_HIGH));
        regs.set_u64(USP, u64::from(USER_STACK));
        regs.set_u64(VBR_REG, u64::from(case.vbr));
        for (i, &(sign_exp, mantissa)) in case.fp.iter().enumerate() {
            let reg = RegId(FP0.0 + i as u16);
            let ty = regs.get(reg).ty();
            regs.set(reg, Value::from_limbs(ty, &[mantissa, u64::from(sign_exp)]));
        }
        for (i, &value) in case.fpctl.iter().enumerate() {
            regs.set_u64(RegId(FPCR.0 + i as u16), u64::from(value));
        }
        regs
    }

    /// Runs the lifted function with undefined values `ones` or zeros.
    fn run_ir(&mut self, case: &Case, ones: bool) -> Result<State, String> {
        let regs = Self::entry_regs(case);
        self.memory.reset(case.seed);
        self.memory.write(u64::from(case.insn.pc), &case.bytes);
        for (at, bytes) in &case.poke {
            self.memory.write(u64::from(*at), bytes);
        }
        self.memory.record_accesses(true);
        self.interp.run(&self.func, &regs, &mut self.memory, &mut Fill(ones), 1000, &mut self.trace);
        // The interpreter's memory is 64-bit: an access across 4 GiB does not wrap to 0 there.
        if self.memory.accesses().iter().any(|a| a.addr + u64::from(a.len) > 1 << 32) {
            return Err(WRAPS.into());
        }
        self.memory.record_accesses(false);
        let out = self.interp.regs();
        let mut state = State {
            regs: [0; 16],
            usp: 0,
            vbr: 0,
            fp: [(0, 0); 8],
            fpctl: [0; 3],
            ccr: 0,
            pc: 0,
            trap: None,
            mem: BTreeMap::new(),
        };
        state.usp = out[USP.index()].low_u64() as u32;
        state.vbr = out[VBR_REG.index()].low_u64() as u32;
        for i in 0..8 {
            let value = out[FP0.index() + i];
            state.fp[i] = (value.lshr(64).low_u64() as u16, value.low_u64());
        }
        for i in 0..3 {
            state.fpctl[i] = out[FPCR.index() + i].low_u64() as u32;
        }
        for i in 0..16 {
            state.regs[i] = out[i].low_u64() as u32;
        }
        for (bit, reg) in FLAGS {
            state.ccr |= (out[reg.index()].low_u64() as u8 & 1) << bit;
        }
        let start = case.insn.pc;
        let end = start + u32::from(case.insn.len);
        let mut written = BTreeSet::new();
        let mut call = None;
        let mut last = None;
        for event in &self.trace.events {
            match event.kind {
                EventKind::Store { addr, value } => {
                    for i in 0..value.bits() / 8 {
                        written.insert((addr as u32).wrapping_add(i));
                    }
                }
                EventKind::Call { target, .. } => call = Some(target as u32),
                EventKind::Unknown { .. } | EventKind::Intrinsic { .. } => {
                    return Err("an unknown effect ran".into());
                }
                ref other => last = Some((event.va.0 as u32, *other)),
            }
        }
        let (va, kind) = last.ok_or("the run did not end")?;
        match kind {
            EventKind::Trap(TrapKind::InvalidOpcode) if va != start => state.pc = va,
            EventKind::Trap(kind) => state.trap = Some(kind),
            EventKind::TailCall { target, .. } | EventKind::IndirectJump { target, .. } => {
                state.pc = target as u32
            }
            EventKind::Return { .. } => {
                // The return address is the last long the IR popped (premise P4); `rtd` pops
                // its operand after it.
                let at = state.regs[15].wrapping_sub(4 + rtd_extra(&case.insn));
                let mut bytes = [0u8; 4];
                self.memory.read(u64::from(at), &mut bytes);
                state.pc = u32::from_be_bytes(bytes);
            }
            other => return Err(format!("the run ended with {other:?}")),
        }
        if let Some(target) = call {
            // The IR models the transfer only; the CPU also pushes the return address.
            state.pc = target;
            if state.regs[15] < 4 {
                return Err(WRAPS.into());
            }
            state.regs[15] -= 4;
            self.memory.write(u64::from(state.regs[15]), &end.to_be_bytes());
            for i in 0..4 {
                written.insert(state.regs[15].wrapping_add(i));
            }
        }
        for at in written {
            let mut byte = [0u8];
            self.memory.read(u64::from(at), &mut byte);
            state.mem.insert(at, byte[0]);
        }
        Ok(state)
    }

    /// The page of the next case: the emulator may cache what it fetched at an address, and one
    /// case after another at the same address would then run on the opcode of the earlier one.
    fn base(&self) -> u32 {
        PAGE_BASE + (self.cpu_runs % 2) * PAGE_LEN
    }

    fn run_cpu(&mut self, case: &Case) -> CpuEnd {
        self.cpu_runs += 1;
        // move16 is a 68040 instruction.
        let model = if case.insn.op == Op::Move16 { CpuType::M68040 } else { self.cpu };
        let core = self.cores.entry(model as u32).or_insert_with(|| {
            let mut core = Box::new(CpuCore::new());
            core.set_cpu_type(model);
            core
        });
        let bus = &mut self.bus;
        bus.mem.reset(case.seed);
        bus.written.clear();
        bus.vbr = case.vbr;
        bus.mem.write(u64::from(case.insn.pc), &case.bytes);
        for (at, bytes) in &case.poke {
            bus.mem.write(u64::from(*at), bytes);
        }
        core.run_mode = 0;
        core.stopped = 0;
        core.exception_processing = false;
        core.set_sr(SR_HIGH << 8 | u16::from(case.ccr));
        core.dar = case.regs;
        core.set_usp(USER_STACK);
        core.vbr = case.vbr;
        core.last_exception_vector = None;
        for (i, &(sign_exp, mantissa)) in case.fp.iter().enumerate() {
            core.fpr[i] = FloatX80 { mantissa, sign_exp };
        }
        [core.fpcr, core.fpsr, core.fpiar] = case.fpctl;
        core.invalidate_prefetch();
        core.jump(case.insn.pc);
        let result = core.step(bus);
        let vector = core.last_exception_vector.take();
        let mut state = State {
            regs: core.dar,
            usp: core.get_usp(),
            vbr: core.vbr,
            fp: core.fpr.map(|f| (f.sign_exp, f.mantissa)),
            fpctl: [core.fpcr, core.fpsr, core.fpiar],
            ccr: core.get_ccr() & 0x1f,
            pc: core.pc,
            trap: None,
            mem: BTreeMap::new(),
        };
        let end = case.insn.pc + u32::from(case.insn.len);
        let mut frame = None;
        match (result, vector) {
            (StepResult::Ok { .. }, None) => {
                if core.get_sr() >> 8 != SR_HIGH {
                    return CpuEnd::Other(format!("SR changed to {:04x}", core.get_sr()));
                }
            }
            (StepResult::Ok { .. }, Some(vector)) => {
                state.trap = Some(match vector {
                    3 => return CpuEnd::Skip("address error"),
                    5 => TrapKind::DivideError,
                    6 => TrapKind::BoundRange,
                    7 => TrapKind::Overflow,
                    other => return CpuEnd::Other(format!("exception vector {other}")),
                });
                frame = Some(vector);
            }
            (StepResult::IllegalInstruction { .. }, _) => state.trap = Some(TrapKind::InvalidOpcode),
            (StepResult::FlineTrap { .. }, _) => return CpuEnd::Skip("line F"),
            (other, _) => return CpuEnd::Other(format!("{other:?}")),
        }
        if let Some(vector) = frame {
            // The group 2 frame of a 68020: SR, the next PC, the format word, the address of the
            // instruction. The IR stops before it: the condition codes it holds are those
            // stacked, and the frame is not a write of the instruction.
            let sp = state.regs[15];
            let mut bytes = [0u8; 12];
            for (i, byte) in bytes.iter_mut().enumerate() {
                bus.mem.read(u64::from(sp.wrapping_add(i as u32)), std::slice::from_mut(byte));
            }
            let word = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
            let stacked_pc = u32::from(word(2)) << 16 | u32::from(word(4));
            if word(6) != 0x2000 | (vector as u16) << 2 || stacked_pc != end {
                return CpuEnd::Other(format!("an unexpected exception frame {bytes:02x?}"));
            }
            state.ccr = bytes[1] & 0x1f;
            state.regs[15] = sp.wrapping_add(12);
            state.pc = 0;
            bus.written.retain(|&at| at.wrapping_sub(sp) >= 12);
        }
        for &at in &bus.written {
            let mut byte = [0u8];
            bus.mem.read(u64::from(at), &mut byte);
            state.mem.insert(at, byte[0]);
        }
        CpuEnd::Done(Box::new(state))
    }
}

const PRIVILEGED: &str = "an exception return";
const WRAPS: &str = "an access wraps around the 32-bit address space";

fn rtd_extra(insn: &Insn) -> u32 {
    match (insn.op, insn.ops[0]) {
        (Op::Rtd, Operand::Quick(d)) => d as u32,
        _ => 0,
    }
}

fn print_ir(func: &Function) -> String {
    let mut text = String::new();
    fd_ir::print(func, &mut text);
    text
}

fn text(insn: &Insn) -> String {
    let mut s = String::new();
    write_insn(&mut s, insn);
    s
}

/// A difference that is not the lifter's, by the rule it breaks; `None` when it is.
fn known_difference(case: &Case, ir: &State, cpu: &State, strict: bool) -> Option<&'static str> {
    // LINK An,#d with An = A7: the PRM writes `SP-4 -> SP; An -> (SP)`, so the long pushed is the
    // decremented stack pointer (Musashi does that, V1 runs it on r68k); the emulator pushes the
    // initial value on every model but the 68040. Which of the two a 68020 does is not settled
    // here: the case is counted as open, not as the emulator's defect.
    if !strict && matches!(case.insn.op, Op::Link) && matches!(case.insn.ops[0], Operand::Ea(Ea::A(15))) {
        let mut same = ir.clone();
        let sp = case.regs[15].wrapping_sub(4);
        for (i, byte) in case.regs[15].to_be_bytes().into_iter().enumerate() {
            same.mem.insert(sp.wrapping_add(i as u32), byte);
        }
        if same == *cpu {
            return Some("link a7: the long pushed is the initial a7, the PRM text says a7 - 4 (open)");
        }
    }
    // MOVEM to -(An) with An in the list: the 68000 and 68010 write its initial value, the 68020 and
    // later the value decremented by the size of the operation (68020 UM, MOVEM). The lifter keeps
    // the 68000 behaviour (M68K.md, "CPU-model choices"); only a sweep of every opword meets it.
    if case.insn.op == Op::Movem
        && let Some(Operand::Ea(Ea::PreDec(r))) =
            case.insn.ops.iter().copied().find(|o| matches!(o, Operand::Ea(Ea::PreDec(_))))
    {
        let n = case.insn.size.bytes() as usize;
        let initial = &case.regs[usize::from(r)].to_be_bytes()[4 - n..];
        let decremented = &case.regs[usize::from(r)].wrapping_sub(n as u32).to_be_bytes()[4 - n..];
        let first = ir.mem.iter().find(|(at, byte)| cpu.mem.get(at) != Some(byte)).map(|(&at, _)| at)?;
        for start in first.wrapping_sub(n as u32 - 1)..=first {
            let slot = |state: &State| -> Vec<Option<u8>> {
                (0..n).map(|i| state.mem.get(&start.wrapping_add(i as u32)).copied()).collect()
            };
            let (here, there) = (slot(ir), slot(cpu));
            if here.iter().copied().eq(initial.iter().copied().map(Some))
                && there.iter().copied().eq(decremented.iter().copied().map(Some))
            {
                let mut same = cpu.clone();
                for (i, &byte) in initial.iter().enumerate() {
                    same.mem.insert(start.wrapping_add(i as u32), byte);
                }
                if same == *ir {
                    return Some(
                        "movem to -(an) with an in the list: the 68020 writes an minus the size (CPU-model choice)",
                    );
                }
            }
        }
    }
    None
}

/// Which parts of the state differ, for grouping the disagreements.
fn signature(ir: &State, cpu: &State) -> String {
    let mut parts = Vec::new();
    let names: Vec<&str> =
        (0..16).filter(|&i| ir.regs[i] != cpu.regs[i]).map(|i| fd_m68k::reg_name(i as u8)).collect();
    if !names.is_empty() {
        parts.push(format!("regs[{}]", names.join(",")));
    }
    if ir.usp != cpu.usp {
        parts.push("usp".into());
    }
    if ir.vbr != cpu.vbr {
        parts.push("vbr".into());
    }
    for (i, name) in ["fpcr", "fpsr", "fpiar"].into_iter().enumerate() {
        if ir.fpctl[i] != cpu.fpctl[i] {
            parts.push(name.into());
        }
    }
    if ir.fp != cpu.fp {
        parts.push("fp".into());
    }
    if ir.ccr != cpu.ccr {
        let flags: String = [(4, 'X'), (3, 'N'), (2, 'Z'), (1, 'V'), (0, 'C')]
            .iter()
            .filter(|(bit, _)| (ir.ccr ^ cpu.ccr) >> bit & 1 != 0)
            .map(|&(_, c)| c)
            .collect();
        parts.push(format!("ccr[{flags}]"));
    }
    if ir.trap != cpu.trap {
        parts.push(format!("trap[{:?} vs {:?}]", ir.trap, cpu.trap));
    }
    if ir.pc != cpu.pc {
        parts.push("pc".into());
    }
    if ir.mem != cpu.mem {
        parts.push("mem".into());
    }
    parts.join(" ")
}

/// How the indexed operands of `insn` are made, for the coverage report.
fn mode_kinds(insn: &Insn) -> Vec<String> {
    insn.operands()
        .filter_map(|op| match *op {
            Operand::Ea(Ea::Indexed(x)) => Some(x),
            _ => None,
        })
        .map(|x| {
            let base = match x.base {
                Base::A(_) => "An",
                Base::Pc(_) => "PC",
                Base::None => "base suppressed",
                Base::ZPc => "PC suppressed",
            };
            let index = match x.index {
                None => "no index",
                Some(ix) if ix.scale != 1 => "scaled index",
                Some(_) => "index",
            };
            let mem = match x.mem {
                None => "",
                Some(_) if x.index.is_none() => ", memory indirect",
                Some(m) if m.post_index => ", postindexed",
                Some(_) => ", preindexed",
            };
            format!("{} {base}, {index}{mem}", if x.full { "full " } else { "brief" })
        })
        .collect()
}

#[derive(Default)]
struct Tally {
    checked: u32,
    /// Of the checked cases, those that ended in an exception.
    trapped: u32,
    /// Of the checked cases, those that left V set (a multiply or divide that overflowed).
    v_set: u32,
    /// Of the checked cases of `cas`, `cas2`, `cmp2` and `chk2`, those that left Z set (the operand
    /// equal to the compare register or to a bound: the swap happened) and C set (cmp2 and chk2: outside the bounds; cas and cas2: a borrow).
    z_set: u32,
    c_set: u32,
    skipped: BTreeMap<&'static str, u32>,
    not_exact: u32,
    /// Differences that are not the lifter's, by the rule they break.
    known: BTreeMap<&'static str, u32>,
}

fn cpu_model() -> CpuType {
    match std::env::var("FD_V1020_CPU").as_deref() {
        Ok("68030") => CpuType::M68030,
        Ok("68040") => CpuType::M68040,
        Ok("68020") | Err(_) => CpuType::M68020,
        Ok(other) => panic!("FD_V1020_CPU: 68020, 68030 or 68040, not {other}"),
    }
}

/// What the sweep and the directed cases accumulate.
#[derive(Default)]
struct Report {
    tally: BTreeMap<&'static str, Tally>,
    errors: Vec<String>,
    error_ops: BTreeMap<&'static str, u32>,
    groups: BTreeMap<(&'static str, String), u32>,
    modes: BTreeMap<String, u32>,
    /// How many mismatches to print with the IR.
    show: usize,
    /// The open questions count as mismatches.
    strict: bool,
}

impl Report {
    fn error(&mut self, name: &'static str, text: impl FnOnce() -> String) {
        *self.error_ops.entry(name).or_default() += 1;
        if self.error_ops[name] <= 2 {
            self.errors.push(text());
        }
    }

    fn skip(&mut self, name: &'static str, why: &'static str) {
        *self.tally.entry(name).or_default().skipped.entry(why).or_default() += 1;
    }

    /// Runs `case` on the IR and on the emulator and files the outcome.
    fn check(&mut self, v1: &mut V1, case: &Case, base: u32) {
        let name = op_name(case.insn.op);
        let describe = |why: &str| {
            format!(
                "{} ({:02x?}) regs {:08x?} ccr {:05b} vbr {:08x}: {why}",
                text(&case.insn),
                case.bytes,
                case.regs,
                case.ccr,
                case.vbr
            )
        };
        self.tally.entry(name).or_default();
        match v1.lift(case, base) {
            Ok(true) => {}
            Ok(false) => {
                self.tally.entry(name).or_default().not_exact += 1;
                return;
            }
            Err(e) if e == PRIVILEGED => {
                self.tally.entry(name).or_default().not_exact += 1;
                return;
            }
            Err(e) => return self.error(name, || describe(&e)),
        }
        // The emulator panics on nothing it has been given so far; if it does, that is a result.
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| v1.run_cpu(case)));
        let cpu = match ran {
            Ok(CpuEnd::Done(state)) => *state,
            Ok(CpuEnd::Skip(why)) => return self.skip(name, why),
            Ok(CpuEnd::Other(e)) => return self.error(name, || describe(&e)),
            Err(panic) => {
                let why = panic
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                return self.error(name, || describe(&format!("the emulator panicked: {why}")));
            }
        };
        let runs = v1.run_ir(case, false).and_then(|zeros| Ok((zeros, v1.run_ir(case, true)?)));
        let (zeros, ones) = match runs {
            Ok(runs) => runs,
            Err(e) if e == WRAPS => return self.skip(name, "wraps around 4 GiB"),
            Err(e) => return self.error(name, || describe(&e)),
        };
        // The bits that depend on undefined values are not compared.
        let undefined_ccr = zeros.ccr ^ ones.ccr;
        let mut ir = zeros.clone();
        let mut cpu = cpu;
        ir.ccr &= !undefined_ccr;
        cpu.ccr &= !undefined_ccr;
        if ir.trap.is_some() {
            // The IR stops before the exception frame, which holds the PC.
            ir.pc = 0;
            cpu.pc = 0;
        }
        for (at, byte) in ones.mem.iter() {
            if zeros.mem.get(at) != Some(byte) {
                ir.mem.remove(at);
                cpu.mem.remove(at);
            }
        }
        let wrote = format!(
            "ir wrote {:x?}, cpu wrote {:x?}",
            ir.mem.keys().collect::<Vec<_>>(),
            cpu.mem.keys().collect::<Vec<_>>()
        );
        // A byte rewritten with its own value counts as written on either side.
        let keys: BTreeSet<u32> = ir.mem.keys().chain(cpu.mem.keys()).copied().collect();
        for at in keys {
            let mut byte = [0u8];
            ir.mem.entry(at).or_insert_with(|| {
                v1.memory.read(u64::from(at), &mut byte);
                byte[0]
            });
            cpu.mem.entry(at).or_insert_with(|| {
                v1.bus.mem.read(u64::from(at), &mut byte);
                byte[0]
            });
        }
        if ir == cpu {
            let entry = self.tally.entry(name).or_default();
            entry.checked += 1;
            entry.trapped += u32::from(ir.trap.is_some());
            let arithmetic = name.starts_with("mul") || name.starts_with("div");
            entry.v_set += u32::from(arithmetic && ir.trap.is_none() && ir.ccr & 2 != 0);
            let compares = matches!(name, "cas" | "cas2" | "cmp2" | "chk2");
            entry.z_set += u32::from(compares && ir.ccr & 4 != 0);
            entry.c_set += u32::from(compares && ir.ccr & 1 != 0);
            for kind in mode_kinds(&case.insn) {
                *self.modes.entry(kind).or_default() += 1;
            }
        } else if let Some(known) = known_difference(case, &ir, &cpu, self.strict) {
            *self.tally.entry(name).or_default().known.entry(known).or_default() += 1;
        } else {
            *self.groups.entry((name, signature(&ir, &cpu))).or_default() += 1;
            let show = self.errors.len() < self.show;
            self.error(name, || {
                let ir_text = if show { print_ir(&v1.func) } else { String::new() };
                describe(&format!("\n  ir  {ir:x?}\n  cpu {cpu:x?}\n  {wrote}\n{ir_text}"))
            });
        }
    }

    /// A case from `bytes` (the instruction, then whatever follows) and the registers; `false` when
    /// the bytes do not decode.
    fn directed(&mut self, v1: &mut V1, rng: &mut Rng, bytes: &[u8], regs: [u32; 16]) -> bool {
        self.directed_poked(v1, rng, bytes, regs, Vec::new())
    }

    /// As `directed`, with `poke` put in memory on both sides.
    fn directed_poked(
        &mut self,
        v1: &mut V1,
        rng: &mut Rng,
        bytes: &[u8],
        regs: [u32; 16],
        poke: Vec<(u32, Vec<u8>)>,
    ) -> bool {
        let base = v1.base();
        let pc = base + PC_OFFSET;
        let Ok(insn) = decode(bytes, pc) else { return false };
        let bytes = bytes[..usize::from(insn.len)].to_vec();
        let mut case = Case::random(rng, insn, bytes, regs, VBR);
        case.poke = poke;
        self.check(v1, &case, base);
        true
    }
}

/// Where the operands of the directed compare cases live: clear of the code pages, the vector
/// table and the stacks.
const DATA: u32 = 0x0020_0000;

/// The low `n` bytes of `value`, as they go to memory.
fn bytes_of(value: u32, n: u32) -> Vec<u8> {
    value.to_be_bytes()[4 - n as usize..].to_vec()
}

fn size_mask(n: u32) -> u32 {
    if n == 4 { u32::MAX } else { (1 << (8 * n)) - 1 }
}

fn random_registers(rng: &mut Rng) -> [u32; 16] {
    let mut regs = [0u32; 16];
    for r in &mut regs {
        *r = rng.reg();
    }
    regs[15] &= !1;
    regs
}

/// The memory operand next to a register value: the same, the same in the low bytes only, one bit
/// off, or unrelated. Random memory would hardly ever make `cas` or `cas2` swap.
fn operand_near(rng: &mut Rng, register: &mut u32, n: u32) -> u32 {
    let mask = size_mask(n);
    match rng.u32() % 6 {
        0 | 1 => *register & mask,
        2 => {
            *register ^= rng.u32() & !mask;
            *register & mask
        }
        3 => (*register & mask) ^ (1 << (rng.u32() % (8 * n))),
        4 => rng.u32() & mask,
        _ => EDGES[rng.u32() as usize % EDGES.len()] & mask,
    }
}

/// `cas` on a byte, a word and a long, in every memory mode it has, with the operand equal to `Dc`
/// or not by a little, and `Du` the same register as `Dc` or another one.
fn compare_and_swap_edges(report: &mut Report, v1: &mut V1, rng: &mut Rng, rounds: u32) {
    for _ in 0..rounds {
        for (size_bits, n) in [(0x0a00u16, 1u32), (0x0c00, 2), (0x0e00, 4)] {
            for mode in 0..5 {
                let an = if rng.u32() & 3 == 0 { 7 } else { (rng.u32() % 7) as usize };
                let (dc, du) = ((rng.u32() % 8) as usize, (rng.u32() % 8) as usize);
                let mut regs = random_registers(rng);
                let start = DATA + 0x1000 + (rng.u32() & 0xf);
                regs[8 + an] = start;
                let step = if n == 1 && an == 7 { 2 } else { n };
                let displacement = (rng.u32() % 65) as i16 - 32;
                let mut bytes = Vec::new();
                let (ea, at, tail): (u16, u32, Vec<u8>) = match mode {
                    0 => (0x10 | an as u16, start, vec![]),
                    1 => (0x18 | an as u16, start, vec![]),
                    2 => (0x20 | an as u16, start - step, vec![]),
                    3 => (
                        0x28 | an as u16,
                        start.wrapping_add(displacement as u32),
                        displacement.to_be_bytes().to_vec(),
                    ),
                    _ => {
                        let at = DATA + 0x2000 + (rng.u32() & 0xf);
                        (0x39, at, at.to_be_bytes().to_vec())
                    }
                };
                bytes.extend((0x00c0 | size_bits | ea).to_be_bytes());
                bytes.extend(((du << 6 | dc) as u16).to_be_bytes());
                bytes.extend(tail);
                let operand = operand_near(rng, &mut regs[dc], n);
                report.directed_poked(v1, rng, &bytes, regs, vec![(at, bytes_of(operand, n))]);
            }
        }
    }
}

/// `cas2` on words and longs: two operands, each equal to its `Dc` or not, the address registers
/// data or address registers, the two addresses the same, near each other or apart, and compare and
/// update registers that overlap.
fn compare_and_swap_pair_edges(report: &mut Report, v1: &mut V1, rng: &mut Rng, rounds: u32) {
    for _ in 0..rounds * 4 {
        for (opword, n) in [(0x0cfcu16, 2u32), (0x0efc, 4)] {
            let dc1 = rng.u32() as usize % 8;
            let mut dc2 = rng.u32() as usize % 8;
            // One time in eight the two compare registers are the same: unknown, counted.
            if rng.u32() & 7 != 0 && dc2 == dc1 {
                dc2 = (dc2 + 1) % 8;
            }
            let (du1, du2) = (rng.u32() as usize % 8, rng.u32() as usize % 8);
            let rn1 = rng.u32() as usize % 16;
            let rn2 = if rng.u32() & 7 == 0 { rn1 } else { rng.u32() as usize % 16 };
            let mut regs = random_registers(rng);
            let first = DATA + 0x4000 + (rng.u32() & 0xf);
            let apart = [0, 1, 2, 4, 8, 0x100, 0x101][rng.u32() as usize % 7];
            regs[rn1] = first;
            regs[rn2] = first + apart;
            let (at1, at2) = (regs[rn1], regs[rn2]);
            let operand1 = operand_near(rng, &mut regs[dc1], n);
            let operand2 = operand_near(rng, &mut regs[dc2], n);
            let ext = |rn: usize, du: usize, dc: usize| ((rn << 12 | du << 6 | dc) as u16).to_be_bytes();
            let mut bytes = opword.to_be_bytes().to_vec();
            bytes.extend(ext(rn1, du1, dc1));
            bytes.extend(ext(rn2, du2, dc2));
            let poke = vec![(at1, bytes_of(operand1, n)), (at2, bytes_of(operand2, n))];
            report.directed_poked(v1, rng, &bytes, regs, poke);
        }
    }
}

/// `cmp2` and `chk2` of every size against a data and an address register, with the register on a
/// bound, next to it, between and outside, and the bounds in either order.
fn bounds_edges(report: &mut Report, v1: &mut V1, rng: &mut Rng, rounds: u32) {
    for _ in 0..rounds * 4 {
        for (size_bits, n) in [(0x0000u16, 1u32), (0x0200, 2), (0x0400, 4)] {
            for chk in [0u16, 0x0800] {
                let mask = size_mask(n);
                let register = rng.u32() as usize % 16;
                let mut an = rng.u32() as usize % 8;
                if register >= 8 && register - 8 == an {
                    an = (an + 1) % 8;
                }
                let mut regs = random_registers(rng);
                let start = DATA + 0x6000 + (rng.u32() & 0xf);
                regs[8 + an] = start;
                let pool =
                    [0, 1, mask, mask >> 1, (mask >> 1) + 1, mask - 1, (mask >> 1) - 1, rng.u32() & mask];
                let lower = pool[rng.u32() as usize % pool.len()];
                let upper = if rng.u32() & 3 == 0 { lower } else { pool[rng.u32() as usize % pool.len()] };
                let near = |rng: &mut Rng| match rng.u32() % 8 {
                    0 => lower,
                    1 => upper,
                    2 => lower.wrapping_add(1),
                    3 => lower.wrapping_sub(1),
                    4 => upper.wrapping_add(1),
                    5 => upper.wrapping_sub(1),
                    6 => rng.u32(),
                    _ => lower.wrapping_add(upper) / 2,
                } & mask;
                let value = near(rng);
                regs[register] = if register < 8 {
                    // Only the low bytes of a data register count.
                    (rng.u32() & !mask) | value
                } else {
                    match rng.u32() % 3 {
                        0 => value,
                        1 => match n {
                            1 => value as u8 as i8 as i32 as u32,
                            2 => value as u16 as i16 as i32 as u32,
                            _ => value,
                        },
                        _ => rng.reg(),
                    }
                };
                let displacement = (rng.u32() % 65) as i16 - 32;
                let (ea, at, tail): (u16, u32, Vec<u8>) = match rng.u32() % 3 {
                    0 => (0x10 | an as u16, start, vec![]),
                    1 => (
                        0x28 | an as u16,
                        start.wrapping_add(displacement as u32),
                        displacement.to_be_bytes().to_vec(),
                    ),
                    _ => {
                        let at = DATA + 0x7000 + (rng.u32() & 0xf);
                        (0x39, at, at.to_be_bytes().to_vec())
                    }
                };
                let mut bytes = (0x00c0 | size_bits | ea).to_be_bytes().to_vec();
                bytes.extend(((register as u16) << 12 | chk).to_be_bytes());
                bytes.extend(tail);
                let poke = vec![(at, bytes_of(lower, n)), (at + n, bytes_of(upper, n))];
                report.directed_poked(v1, rng, &bytes, regs, poke);
            }
        }
    }
}

/// The divides and multiplies at the edges of their ranges, every combination: the random sweep
/// reaches a zero divisor, an overflow or `-2^63 / -1` too rarely to say that it has. The operand is
/// `d1`, the quotient or low register `d2`, the remainder or high register `d3`.
fn arithmetic_edges(report: &mut Report, v1: &mut V1, rng: &mut Rng) {
    let edges = [
        0,
        1,
        2,
        u32::MAX,
        u32::MAX - 1,
        0x8000_0000,
        0x7fff_ffff,
        0x8000_0001,
        0xffff,
        0x1_0000,
        0x4000_0000,
    ];
    for opword in [0x4c01u16, 0x4c41] {
        // Signed or not, 32 or 64 bits, `Dh`/`Dr` the same register as `Dl`/`Dq` or another one.
        for ext in [0x0003u16, 0x0403, 0x0800 | 3, 0x0c00 | 3, 0x0002, 0x0800 | 2] {
            let ext = ext | 0x2000;
            for &divisor in &edges {
                for &low in &edges {
                    for &high in &edges {
                        let mut regs = [0u32; 16];
                        for r in &mut regs {
                            *r = rng.reg();
                        }
                        regs[15] &= !1;
                        (regs[1], regs[2], regs[3]) = (divisor, low, high);
                        let mut bytes = opword.to_be_bytes().to_vec();
                        bytes.extend(ext.to_be_bytes());
                        report.directed(v1, rng, &bytes, regs);
                    }
                }
            }
        }
    }
}

#[test]
fn every_68020_form_against_m68k() {
    let variants: u32 = std::env::var("FD_V1020_VARIANTS").ok().and_then(|v| v.parse().ok()).unwrap_or(16);
    let filter = std::env::var("FD_V1020_FILTER").ok();
    let all = std::env::var("FD_V1020_ALL").is_ok();
    let mut v1 = V1::new(cpu_model());
    let mut rng = Rng(0x68020);
    let mut report = Report {
        show: std::env::var("FD_V1020_SHOW").ok().and_then(|v| v.parse().ok()).unwrap_or(0),
        ..Report::default()
    };
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    for opword in 0..=0xffffu16 {
        for _ in 0..variants {
            let base = v1.base();
            let pc = base + PC_OFFSET;
            let mut bytes = opword.to_be_bytes().to_vec();
            for k in 0..12 {
                let word = rng.ext();
                let word = fix_word(opword, k, word, &mut rng);
                bytes.extend(word.to_be_bytes());
            }
            let Ok(insn) = decode(&bytes, pc) else { continue };
            bytes.truncate(usize::from(insn.len));
            if filter.as_deref().is_some_and(|f| f != op_name(insn.op)) {
                break;
            }
            // What the 68000 oracle runs is not this test's business, unless asked.
            if !all && not_68000(&insn, opword).is_none() {
                continue;
            }
            let vbr = if insn.op == Op::Movec { rng.u32() & !3 } else { VBR };
            let mut regs = [0u32; 16];
            for r in &mut regs {
                *r = rng.reg();
            }
            // The stack pointer is even: the 68020 would accept an odd one, the IR's `-(sp)` byte
            // step is the 68000's.
            regs[15] &= !1;
            let case = Case::random(&mut rng, insn, bytes, regs, vbr);
            report.check(&mut v1, &case, base);
        }
    }
    if filter.is_none() {
        arithmetic_edges(&mut report, &mut v1, &mut rng);
        // The register sweep of the compare and swap and of the bounds checks scales with the variants.
        compare_and_swap_edges(&mut report, &mut v1, &mut rng, variants * 8);
        compare_and_swap_pair_edges(&mut report, &mut v1, &mut rng, variants * 8);
        bounds_edges(&mut report, &mut v1, &mut rng, variants * 8);
    }
    std::panic::set_hook(hook);
    println!(
        "{:<10} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8}  skipped",
        "op", "checked", "trapped", "v set", "z set", "c set", "unknown", "errors"
    );
    for (name, t) in &report.tally {
        let skipped: Vec<String> = t.skipped.iter().map(|(why, n)| format!("{n} {why}")).collect();
        println!(
            "{name:<10} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8}  {}",
            t.checked,
            t.trapped,
            t.v_set,
            t.z_set,
            t.c_set,
            t.not_exact,
            report.error_ops.get(name).copied().unwrap_or(0),
            skipped.join(", ")
        );
        for (known, n) in &t.known {
            println!("    known difference x{n}: {known}");
        }
    }
    println!("indexed modes among the checked operands:");
    for (kind, n) in &report.modes {
        println!("{n:>8}  {kind}");
    }
    for ((name, signature), n) in &report.groups {
        println!("difference x{n}: {name}: {signature}");
    }
    // An operation the lifter lifts exactly must have been checked, not only skipped.
    let unchecked: Vec<&str> = report
        .tally
        .iter()
        .filter(|(name, t)| {
            t.checked == 0
                && t.not_exact == 0
                && t.skipped.is_empty()
                && t.known.is_empty()
                && !report.error_ops.contains_key(*name)
        })
        .map(|(name, _)| *name)
        .collect();
    assert!(
        report.errors.is_empty(),
        "{} mismatches, first ones:\n{}",
        report.error_ops.values().sum::<u32>(),
        report.errors.join("\n")
    );
    assert!(unchecked.is_empty(), "exact operations never checked: {unchecked:?}");
}

/// The open question of `link a7`, as a test that fails while the two oracles disagree: V1 (r68k, a
/// 68000) and the PRM's `SP-4 -> SP; An -> (SP)` push the decremented stack pointer, as the lifter
/// does; `m68k` pushes the initial one on every model but the 68040. Only a log from a 68020 could
/// say which is right.
#[test]
#[ignore = "open: link a7 pushes a7 or a7 - 4 on a 68020 (the oracles disagree, no hardware log)"]
fn link_a7_pushes_the_decremented_stack_pointer() {
    let mut v1 = V1::new(cpu_model());
    let mut rng = Rng(0x68022);
    let mut report = Report { strict: true, ..Report::default() };
    let mut regs = [0u32; 16];
    for r in &mut regs {
        *r = rng.reg();
    }
    regs[15] = 0x0010_0000;
    // link.w a7,#-8, then link.l a7,#-8
    for bytes in [&[0x4e, 0x57, 0xff, 0xf8][..], &[0x48, 0x0f, 0xff, 0xff, 0xff, 0xf8]] {
        assert!(report.directed(&mut v1, &mut rng, bytes, regs));
    }
    assert!(report.errors.is_empty(), "{}", report.errors.join("\n"));
}
