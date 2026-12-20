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
//! cargo test --release -p fd-m68k --test v1_020 every_68010 -- --nocapture  # the 68010 model against a 68010
//! FD_V1020_FPU_SHOW=3 cargo test --release -p fd-m68k --test v1_020 -- --nocapture  # a line per kind of FPU mismatch
//! ```
//!
//! What is compared: the 16 integer registers, the user stack pointer, the vector base register, the
//! five condition codes (bits the IR leaves undefined are found by running it twice, undefined values
//! as all zeros then all ones), every byte either side wrote, the next PC, and which exception was
//! raised (the vector number of the emulator's exception, whose frame is then taken apart: the
//! stacked PC must be the next instruction, the stacked condition codes are compared, and the bytes
//! of the frame are not counted as written; an FPU exception the emulator defers to the next FPU
//! instruction is found by an `fnop` run after the case). Cases the emulator ends with an address error
//! (a jump to an odd address) are skipped, as are the unknown effects of the lifter. The FPU families
//! (`fpu_arithmetic`, `fpu_move_out`, `fpu_conditionals`) are directed generators; what the emulator does
//! differently from the manual is counted as a known difference (`fpu_known_difference`).

use std::collections::{BTreeMap, BTreeSet};

use fd_core::{BlockEnd, CallSite, EdgeKind, FuncGraph, FuncGraphBuilder, Va};
use fd_ir::{
    AbiDesc, Effect, Function, IsaDesc, Memory, Op as IrOp, Oracle, RegId, RegSet, RegState, Trace, TrapKind,
    Ty, UndefReason, Value,
};
use fd_ir::{EventKind, Interp};
use fd_m68k::{
    Base, CodeSlice, Ea, Flow, ISA, Insn, LiftOptions, LiftScratch, Model, Op, Operand, Size, decode,
    decode_for, lift, op_name, write_insn,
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
const SFC_REG: RegId = RegId(27);
const DFC_REG: RegId = RegId(28);
/// The function code registers both sides start from.
const FUNCTION_CODES: (u32, u32) = (5, 3);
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
        // moves: a register and the direction; the PRM fixes the other bits at zero.
        (0x0e00..=0x0eff, 0) => word & 0xf800,
        (0x4e7a | 0x4e7b, 0) => word & 0xf000 | [0x800, 0x801, 0x000, 0x001][(rng.u32() & 3) as usize],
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
    /// The function code registers.
    sfc: u32,
    dfc: u32,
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
        let fpctl = fpu_control(rng);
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
    /// The CPU model the lifter and the decoder follow: the 68010's for a 68010, else the family.
    model: Model,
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
            model: if cpu == CpuType::M68010 { Model::M68010 } else { Model::M68020Plus },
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
            // Discovery ends a block at a breakpoint: the lifter makes it a trap.
            Flow::Next if insn.op == Op::Bkpt => {
                b.block(va(start), va(end), BlockEnd::Trap);
            }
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
                &LiftOptions { model: self.model, ..LiftOptions::default() },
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
        regs.set_u64(SFC_REG, u64::from(FUNCTION_CODES.0));
        regs.set_u64(DFC_REG, u64::from(FUNCTION_CODES.1));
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
            sfc: 0,
            dfc: 0,
            fp: [(0, 0); 8],
            fpctl: [0; 3],
            ccr: 0,
            pc: 0,
            trap: None,
            mem: BTreeMap::new(),
        };
        state.usp = out[USP.index()].low_u64() as u32;
        state.vbr = out[VBR_REG.index()].low_u64() as u32;
        state.sfc = out[SFC_REG.index()].low_u64() as u32;
        state.dfc = out[DFC_REG.index()].low_u64() as u32;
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
            // The IR has 32-bit addresses; the 68000 and 68010 packages have a 24-bit bus.
            core.address_mask = 0xffff_ffff;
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
        (core.sfc, core.dfc) = FUNCTION_CODES;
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
            sfc: core.sfc,
            dfc: core.dfc,
            fp: core.fpr.map(|f| (f.sign_exp, f.mantissa)),
            fpctl: [core.fpcr, core.fpsr, core.fpiar],
            ccr: core.get_ccr() & 0x1f,
            pc: core.pc,
            trap: None,
            mem: BTreeMap::new(),
        };
        let end = case.insn.pc + u32::from(case.insn.len);
        let mut frame = None;
        let mut fp_frame = None;
        match (result, vector) {
            (StepResult::Ok { .. }, None) => {
                if core.get_sr() >> 8 != SR_HIGH {
                    return CpuEnd::Other(format!("SR changed to {:04x}", core.get_sr()));
                }
            }
            // A floating-point exception (BSUN, SNAN, OPERR, OVFL, UNFL, DZ, INEX) the instruction
            // took itself: a conditional instruction before it ran, `fmove` out after its store.
            (StepResult::Ok { .. }, Some(vector @ 48..=54)) => {
                state.trap = Some(TrapKind::Other);
                fp_frame = Some(vector);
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
            // The core stops at a breakpoint without taking the exception (the 68010 and later run
            // a breakpoint acknowledge cycle, then the illegal-instruction exception).
            (StepResult::Breakpoint { .. }, _) => state.trap = Some(TrapKind::Breakpoint),
            (StepResult::FlineTrap { .. }, _) => return CpuEnd::Skip("line F"),
            (other, _) => return CpuEnd::Other(format!("{other:?}")),
        }
        if let Some(vector) = frame {
            // The stacked PC must be the next instruction. The group 2 frame of a 68020 is SR, the next
            // PC, the format word and the address of the instruction (12 bytes); the 68010's is SR,
            // the next PC and the format and vector word (8 bytes, format 0). The IR stops before
            // it: the condition codes it holds are those stacked, and the frame is not a write of
            // the instruction.
            let (frame_len, format) = if self.cpu == CpuType::M68010 {
                (8, (vector as u16) << 2)
            } else {
                (12, 0x2000 | (vector as u16) << 2)
            };
            let sp = state.regs[15];
            let mut bytes = [0u8; 12];
            for (i, byte) in bytes.iter_mut().enumerate() {
                bus.mem.read(u64::from(sp.wrapping_add(i as u32)), std::slice::from_mut(byte));
            }
            let word = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
            let stacked_pc = u32::from(word(2)) << 16 | u32::from(word(4));
            // A 68010 that faults at an odd address pushes its 29-word format $8 frame.
            if self.cpu == CpuType::M68010 && word(6) >> 12 == 8 {
                return CpuEnd::Skip("address error");
            }
            if word(6) != format || stacked_pc != end {
                return CpuEnd::Other(format!(
                    "an unexpected exception frame for vector {vector} at {sp:08x} (next pc {end:08x}): {bytes:02x?}"
                ));
            }
            state.ccr = bytes[1] & 0x1f;
            state.regs[15] = sp.wrapping_add(frame_len);
            state.pc = 0;
            bus.written.retain(|&at| at.wrapping_sub(sp) >= frame_len);
        }
        if let Some(vector) = fp_frame {
            // The frame size depends on the processor and on when the exception came: only its
            // first word (SR) and its place on the stack are used. It is not a write of the
            // instruction.
            let sp = state.regs[15];
            let mut head = [0u8; 8];
            bus.mem.read(u64::from(sp), &mut head);
            // Format 0 (8 bytes) before the instruction, 9 (20 bytes) in the middle of it on a
            // 68020, $A and $B (32 and 92 bytes) on a 68030.
            let len = match head[6] >> 4 {
                0 => 8,
                9 => 20,
                0xa => 32,
                0xb => 92,
                other => {
                    return CpuEnd::Other(format!("an unexpected frame format {other} for vector {vector}"));
                }
            };
            state.ccr = head[1] & 0x1f;
            state.regs[15] = sp.wrapping_add(len);
            state.pc = 0;
            bus.written.retain(|&at| at.wrapping_sub(sp) >= len);
        }
        for &at in &bus.written {
            let mut byte = [0u8];
            bus.mem.read(u64::from(at), &mut byte);
            state.mem.insert(at, byte[0]);
        }
        // An exception the 68881 raises while it computes is reported by the next FPU
        // instruction, which here is an `fnop` put after the instruction; the FPU state is the
        // one the instruction left, as the IR's trap leaves it (the probe also empties the
        // emulator's pending exception for the next case).
        if matches!(case.insn.op, Op::Fop(_)) && state.trap.is_none() {
            bus.mem.write(u64::from(end), &[0xf2, 0x80, 0, 0]);
            core.last_exception_vector = None;
            core.invalidate_prefetch();
            core.jump(end);
            core.step(bus);
            if matches!(core.last_exception_vector.take(), Some(48..=54)) {
                state.trap = Some(TrapKind::Other);
                state.pc = 0;
            }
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

/// The name a case is counted under: the operation, with `fmove` told apart by direction.
fn family(insn: &Insn) -> &'static str {
    match (insn.op, insn.ops[0], insn.ops[1]) {
        (Op::Fop(0), Operand::Fp(_), Operand::Ea(_)) => "fmove.out",
        (Op::Fop(0), Operand::Ea(_), _) => "fmove.in",
        (Op::Fop(0), Operand::Fp(_), _) => "fmove.reg",
        (op, ..) => op_name(op),
    }
}

fn text(insn: &Insn) -> String {
    let mut s = String::new();
    write_insn(&mut s, insn);
    s
}

/// The rounding precision an arithmetic opmode runs at (1 single, 2 double, 0 or 3 extended).
fn precision_of(opmode: u8, fpcr: u32) -> u32 {
    if opmode & 0x40 == 0 {
        fpcr >> 6 & 3
    } else if opmode & 4 == 0 {
        1
    } else {
        2
    }
}

fn is_nan_x80(v: (u16, u64)) -> bool {
    v.0 & 0x7fff == 0x7fff && v.1 << 1 != 0
}

/// `cpu` with the parts a known difference explains taken from `ir`: whether the two are then the
/// same state, so that nothing but those parts differed.
fn same_but(ir: &State, cpu: &State, take: impl FnOnce(&mut State, &State)) -> bool {
    let mut masked = cpu.clone();
    take(&mut masked, ir);
    masked == *ir
}

/// The differences from the emulator that are the emulator's, each stated by the rule it breaks.
/// A case is counted here only when everything but what the rule explains is equal.
fn fpu_known_difference(case: &Case, ir: &State, cpu: &State) -> Option<&'static str> {
    let Op::Fop(opmode) = case.insn.op else { return None };
    let fpcr = case.fpctl[0];
    let exception_state = |m: &mut State, i: &State| {
        m.fpctl[1] = i.fpctl[1];
        m.trap = i.trap;
        m.pc = i.pc;
    };
    // The destination register of an arithmetic operation, and the value an `fmove` out wrote.
    let dst = match case.insn.ops[1] {
        Operand::Fp(n) => Some(usize::from(n)),
        _ => None,
    };
    let rounds_to_precision = matches!(
        opmode,
        0x00 | 0x04
            | 0x20
            | 0x22
            | 0x23
            | 0x28
            | 0x40
            | 0x41
            | 0x44
            | 0x45
            | 0x58
            | 0x5a
            | 0x5c
            | 0x5e
            | 0x60
            | 0x62
            | 0x63
            | 0x64
            | 0x66
            | 0x67
            | 0x68
            | 0x6c
    ) && dst.is_some();
    // Single and double precision keep the exponent range of their format (UM 4.5.5.2, 6.1.4,
    // 6.1.5 and the default overflow results of table 6-4: the largest finite number *of the
    // precision*): a result beyond it overflows or underflows. The emulator rounds the mantissa
    // and leaves the extended exponent range.
    if rounds_to_precision
        && matches!(precision_of(opmode, fpcr), 1 | 2)
        && ir.fpctl[1] >> 8 & 0x18 != 0
        && same_but(ir, cpu, |m, i| {
            exception_state(m, i);
            m.fp[dst.unwrap_or(0)] = i.fp[dst.unwrap_or(0)];
        })
    {
        return Some(
            "a result beyond the exponent range of single or double precision (emulator: extended range)",
        );
    }
    // fsglmul and fsgldiv keep the extended exponent range; a result that underflows it is
    // denormalized to the grid of extended numbers by the IR, to a 24-bit mantissa by the emulator.
    if matches!(opmode, 0x24 | 0x27)
        && ir.fpctl[1] >> 8 & 0x08 != 0
        && same_but(ir, cpu, |m, i| {
            exception_state(m, i);
            m.fp[dst.unwrap_or(0)] = i.fp[dst.unwrap_or(0)];
        })
    {
        return Some("an fsgl result below the extended range (emulator: denormalized to 24 bits)");
    }
    // fsglmul reduces each operand to 24 bits of mantissa: of its normalized form in the IR, of
    // the mantissa as stored in the emulator, which leaves an unnormalized or denormalized operand
    // with fewer significant bits.
    if opmode == 0x27 {
        let unnormalized = |v: (u16, u64)| v.0 & 0x7fff != 0x7fff && v.1 != 0 && v.1 >> 63 == 0;
        let source = match (case.insn.ops[0], case.insn.ops[0]) {
            (Operand::Fp(n), _) => Some(case.fp[usize::from(n)]),
            (Operand::Ea(Ea::Imm(imm)), _) if case.insn.size == Size::Extended => {
                Some(((imm.value >> 80) as u16, imm.value as u64))
            }
            _ if case.insn.size == Size::Extended => {
                case.poke.iter().find(|(_, b)| b.len() == 12).map(|(_, b)| {
                    (u16::from_be_bytes([b[0], b[1]]), u64::from_be_bytes(b[4..12].try_into().unwrap()))
                })
            }
            _ => None,
        };
        if (unnormalized(case.fp[dst.unwrap_or(0)]) || source.is_some_and(unnormalized))
            && same_but(ir, cpu, |m, i| {
                exception_state(m, i);
                m.fp[dst.unwrap_or(0)] = i.fp[dst.unwrap_or(0)];
            })
        {
            return Some(
                "fsglmul with an unnormalized or denormalized operand (emulator: cut before normalizing)",
            );
        }
    }
    // FCMP of two infinities of which one has its integer bit set: the emulator compares the
    // mantissas, so they are not equal; the integer bit of an infinity means nothing (UM 3.2.1).
    if opmode == 0x38 {
        let inf_with_integer_bit = |v: (u16, u64)| v.0 & 0x7fff == 0x7fff && v.1 == INT_BIT;
        let source = match case.insn.ops[0] {
            Operand::Fp(n) => Some(case.fp[usize::from(n)]),
            Operand::Ea(Ea::Imm(imm)) if case.insn.size == Size::Extended => {
                Some(((imm.value >> 80) as u16, imm.value as u64))
            }
            _ if case.insn.size == Size::Extended => {
                case.poke.iter().find(|(_, b)| b.len() == 12).map(|(_, b)| {
                    (u16::from_be_bytes([b[0], b[1]]), u64::from_be_bytes(b[4..12].try_into().unwrap()))
                })
            }
            _ => None,
        };
        if (inf_with_integer_bit(case.fp[dst.unwrap_or(0)]) || source.is_some_and(inf_with_integer_bit))
            && same_but(ir, cpu, |m, i| m.fpctl[1] = i.fpctl[1])
        {
            return Some("fcmp of an infinity with its integer bit set (emulator: compares the mantissas)");
        }
    }
    // FCMP of a negative zero with a zero: N and Z (the manual's table, as the IR has it); the
    // emulator has Z alone for any two zeros.
    if opmode == 0x38
        && ir.fpctl[1] >> 24 & 15 == 0xc
        && cpu.fpctl[1] >> 24 & 15 == 0x4
        && same_but(ir, cpu, |m, i| m.fpctl[1] = i.fpctl[1])
    {
        return Some("fcmp of two zeros with a negative destination (emulator: Z alone)");
    }
    // FABS and FNEG change the sign of a NaN in the emulator, as of any operand; the IR keeps a
    // NaN as it is (it is passed on, quieted). What differs is the sign of the result and the N
    // condition code.
    if matches!(opmode, 0x18 | 0x1a | 0x58 | 0x5a | 0x5c | 0x5e)
        && ir.fpctl[1] >> 24 & 1 != 0
        && same_but(ir, cpu, |m, i| {
            let d = dst.unwrap_or(0);
            m.fpctl[1] = m.fpctl[1] & !0x0800_0000 | i.fpctl[1] & 0x0800_0000;
            m.fp[d].0 = m.fp[d].0 & 0x7fff | i.fp[d].0 & 0x8000;
        })
    {
        return Some("the sign of a NaN under fabs and fneg (emulator: changed like any sign)");
    }
    // FABS and FNEG do not round (UM: OVFL and INEX2 are cleared by both); the emulator rounds to
    // the precision.
    if matches!(opmode, 0x18 | 0x1a)
        && matches!(precision_of(opmode, fpcr), 1 | 2)
        && same_but(ir, cpu, |m, i| {
            exception_state(m, i);
            m.fp[dst.unwrap_or(0)] = i.fp[dst.unwrap_or(0)];
        })
    {
        return Some("fabs/fneg under single or double precision (emulator rounds the result)");
    }
    // The emulator's 68040 completes an `fmove` out whose conversion raised an enabled exception
    // ("not modelled", its documentation says); the 68881 takes it, and so does the IR.
    if opmode == 0
        && matches!(case.insn.ops[1], Operand::Ea(_))
        && matches!(cpu_model(), CpuType::M68040)
        && ir.trap == Some(TrapKind::Other)
        && cpu.trap.is_none()
        && same_but(ir, cpu, |m, i| {
            m.trap = i.trap;
            m.pc = i.pc;
        })
    {
        return Some("fmove out with an enabled exception on a 68040 (emulator: completes)");
    }
    if let (0, Operand::Fp(n), Operand::Ea(target)) = (opmode, case.insn.ops[0], case.insn.ops[1]) {
        let value = case.fp[usize::from(n)];
        // A NaN stored as an integer: the top bits of its mantissa (UM 6.1.2, table 6-2) with OPERR,
        // or SNAN alone for a signalling one; the emulator stores the most negative integer with
        // OPERR whatever the NaN.
        if is_nan_x80(value)
            && matches!(case.insn.size, Size::Byte | Size::Word | Size::Long)
            && ir.mem.keys().eq(cpu.mem.keys())
            && same_but(ir, cpu, |m, i| {
                exception_state(m, i);
                m.mem.clone_from(&i.mem);
                if let Ea::D(r) = target {
                    m.regs[usize::from(r)] = i.regs[usize::from(r)];
                }
            })
        {
            return Some("a NaN stored as an integer (emulator: the most negative integer)");
        }
        // An infinity whose integer bit is set, stored as extended: the emulator copies the
        // mantissa, the IR writes the canonical infinity.
        if value.0 & 0x7fff == 0x7fff
            && value.1 == INT_BIT
            && case.insn.size == Size::Extended
            && ir.mem.keys().eq(cpu.mem.keys())
            && same_but(ir, cpu, |m, i| m.mem.clone_from(&i.mem))
        {
            return Some("an infinity with its integer bit set stored as extended (emulator: kept)");
        }
    }
    None
}

/// A difference that is not the lifter's, by the rule it breaks; `None` when it is.
fn known_difference(case: &Case, ir: &State, cpu: &State, strict: bool) -> Option<&'static str> {
    if let Some(known) = fpu_known_difference(case, ir, cpu) {
        return Some(known);
    }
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

/// An extended register as `sign+exponent:mantissa`.
fn x(v: (u16, u64)) -> String {
    format!("{:04x}:{:016x}", v.0, v.1)
}

/// One line on a mismatch of an FPU instruction: FPCR and FPSR before, the registers that differ
/// with their value before, the IR's and the emulator's, FPSR after, and the memory that differs.
fn fpu_diff(case: &Case, ir: &State, cpu: &State) -> String {
    let mut s = format!("{} fpcr {:04x} fpsr {:08x}", text(&case.insn), case.fpctl[0], case.fpctl[1]);
    for i in 0..8 {
        if case.fp[i] != ir.fp[i] || ir.fp[i] != cpu.fp[i] {
            s += &format!(" | fp{i} {} -> ir {} cpu {}", x(case.fp[i]), x(ir.fp[i]), x(cpu.fp[i]));
        }
    }
    if ir.fpctl[1] != cpu.fpctl[1] {
        s += &format!(" | fpsr ir {:08x} cpu {:08x}", ir.fpctl[1], cpu.fpctl[1]);
    }
    if ir.fpctl[2] != cpu.fpctl[2] {
        s += &format!(" | fpiar ir {:08x} cpu {:08x}", ir.fpctl[2], cpu.fpctl[2]);
    }
    for i in 0..16 {
        if ir.regs[i] != cpu.regs[i] {
            s += &format!(
                " | {} ir {:08x} cpu {:08x} (was {:08x})",
                fd_m68k::reg_name(i as u8),
                ir.regs[i],
                cpu.regs[i],
                case.regs[i]
            );
        }
    }
    if ir.mem != cpu.mem {
        let keys: BTreeSet<u32> = ir.mem.keys().chain(cpu.mem.keys()).copied().collect();
        let d: Vec<String> = keys
            .into_iter()
            .filter(|k| ir.mem.get(k) != cpu.mem.get(k))
            .map(|k| format!("{k:x}:{:02x?}/{:02x?}", ir.mem.get(&k), cpu.mem.get(&k)))
            .collect();
        s += &format!(" | mem ir/cpu {}", d.join(" "));
    }
    if ir.trap != cpu.trap {
        s += &format!(" | trap ir {:?} cpu {:?}", ir.trap, cpu.trap);
    }
    s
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
    /// How many mismatches of each kind of an FPU instruction to print, in a line each.
    fpu_show: u32,
    fpu_lines: Vec<String>,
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
        let name = family(&case.insn);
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
        // The integer bit of an infinity is not meaningful (UM 3.2.1); the emulator passes an
        // operand's through, the IR gives the canonical zero.
        for state in [&mut ir, &mut cpu] {
            for value in &mut state.fp {
                if value.0 & 0x7fff == 0x7fff && value.1 << 1 == 0 {
                    value.1 = 0;
                }
            }
        }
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
            let sig = signature(&ir, &cpu);
            let seen = self.groups.entry((name, sig.clone())).or_default();
            *seen += 1;
            if name.starts_with('f') && *seen <= self.fpu_show {
                self.fpu_lines.push(format!("{name} [{sig}] {}", fpu_diff(case, &ir, &cpu)));
            }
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

// ---- floating-point operands and the directed cases of the FPU ----

/// FPCR, FPSR and FPIAR of a case: FPCR with the four rounding modes and the three rounding
/// precisions (the reserved one too) at random, the exception enables off most of the time; FPSR
/// with random condition codes, status and accrued bits. Only the bits the FPU implements are set.
fn fpu_control(rng: &mut Rng) -> [u32; 3] {
    let mut fpcr = rng.u32() & 0xfff0;
    if !rng.u32().is_multiple_of(8) {
        fpcr &= !0xff00;
    }
    [fpcr, rng.u32() & 0x0fff_fff8, rng.u32()]
}

const INT_BIT: u64 = 1 << 63;
const QUIET_BIT: u64 = 1 << 62;

/// An extended-precision value (sign and exponent word, mantissa) of a class that matters: zeros,
/// exponent-zero numbers with and without the integer bit, unnormalized numbers, infinities, NaNs
/// of both kinds, values near one, at the exponent limits of the three precisions, ties for 24
/// and 53 bits, integers and halves, powers of two, and plain random ones.
fn x80(rng: &mut Rng) -> (u16, u64) {
    let sign = ((rng.u32() & 1) as u16) << 15;
    let frac = rng.next();
    let below = |rng: &mut Rng, n: u32| (rng.u32() % n) as u16;
    let (e, m) = match rng.u32() % 28 {
        0 | 1 => (0, 0),
        2 => (below(rng, 0x7ffe) + 1, 0),
        3 => (0, frac & !INT_BIT),
        4 => (0, frac | INT_BIT),
        5 => (below(rng, 0x7ffe) + 1, frac & !INT_BIT | 1),
        6 => (0x7fff, 0),
        7 => (0x7fff, INT_BIT),
        8 | 9 => (0x7fff, frac | INT_BIT | QUIET_BIT),
        10 | 11 => (0x7fff, (frac | 1) & !QUIET_BIT | INT_BIT),
        12 => (0x7fff, (frac | 1) & !QUIET_BIT & !INT_BIT),
        13 => (0x3fff + below(rng, 5) - 2, frac | INT_BIT),
        14 => (0x7ffe - below(rng, 3), frac | INT_BIT),
        15 => (below(rng, 4), frac | INT_BIT),
        16 => {
            // The exponent limits of single, double and extended precision.
            const EDGES: [u16; 14] = [
                0x3f7f, 0x3f81, 0x3f82, 0x407d, 0x407e, 0x407f, 0x3bff, 0x3c01, 0x3c02, 0x43fd, 0x43fe,
                0x43ff, 0x0001, 0x7ffd,
            ];
            (EDGES[rng.u32() as usize % EDGES.len()] + below(rng, 2), frac | INT_BIT)
        }
        17 | 18 => {
            // A tie for 24 or 53 bits.
            let tie = if rng.u32() & 1 == 0 { 0x80_0000_0000 } else { 0x400 };
            let keep = if tie == 0x400 { !0x7ffu64 } else { 0xffff_ff00_0000_0000 };
            (0x3fff + below(rng, 9) - 4, (frac & keep) | INT_BIT | tie)
        }
        19 | 20 => {
            // An integer, or an integer and a half, of up to 2^33.
            let k = rng.u32() % 34;
            let mut m = (frac | INT_BIT) & (!0u64 << (63 - k));
            if rng.u32() & 1 == 0 && k < 63 {
                m |= 1 << (62 - k);
            }
            (0x3fff + k as u16, m)
        }
        21 => (0x3fff - 128 + below(rng, 256), INT_BIT),
        22 => (0x3fff + below(rng, 80) - 40, frac | INT_BIT),
        _ => (below(rng, 0x7fff), frac | INT_BIT),
    };
    (sign | e, m)
}

fn f32_bits(rng: &mut Rng) -> u32 {
    let sign = (rng.u32() & 1) << 31;
    let frac = rng.u32() & 0x7f_ffff;
    sign | match rng.u32() % 12 {
        0 => 0,
        1 => frac.max(1),
        2 => 0x7f7f_ffff,
        3 => 0x0080_0000,
        4 => 0x7f80_0000,
        5 => 0x7fc0_0000 | frac,
        6 => 0x7f80_0000 | (frac | 1) & !0x40_0000,
        7 => (rng.u32() % 600) - 300,
        8 => 0x3f80_0000 | frac,
        9 => (rng.u32() % 0xff) << 23 | frac,
        10 => 0x4b00_0000 | (frac & 0xff),
        _ => rng.u32() & 0x7fff_ffff,
    }
}

fn f64_bits(rng: &mut Rng) -> u64 {
    let sign = ((rng.u32() & 1) as u64) << 63;
    let frac = rng.next() & 0xf_ffff_ffff_ffff;
    sign | match rng.u32() % 12 {
        0 => 0,
        1 => frac.max(1),
        2 => 0x7fef_ffff_ffff_ffff,
        3 => 0x0010_0000_0000_0000,
        4 => 0x7ff0_0000_0000_0000,
        5 => 0x7ff8_0000_0000_0000 | frac,
        6 => 0x7ff0_0000_0000_0000 | (frac | 1) & !0x8_0000_0000_0000,
        7 => (rng.u32() % 600) as u64 + 0x4070_0000_0000_0000,
        8 => 0x3ff0_0000_0000_0000 | frac,
        9 => (rng.u32() as u64 % 0x7ff) << 52 | frac,
        10 => 0x4330_0000_0000_0000 | (frac & 0xff),
        _ => rng.next() & 0x7fff_ffff_ffff_ffff,
    }
}

/// An integer of `n` bytes (as `u32`): around the limits of the type, and around powers of two.
fn int_value(rng: &mut Rng, n: u32) -> u32 {
    const POOL: [u32; 16] = [
        0,
        1,
        u32::MAX,
        127,
        128,
        0xffff_ff80,
        0xffff_ff7f,
        255,
        256,
        0x7fff,
        0x8000,
        0xffff_8000,
        0xffff_7fff,
        0xffff,
        0x7fff_ffff,
        0x8000_0000,
    ];
    let v = if rng.u32() & 1 == 0 {
        POOL[rng.u32() as usize % POOL.len()]
    } else {
        rng.u32() >> (rng.u32() % 32)
    };
    v & size_mask(n)
}

/// The memory image of an operand of format `size`: 1, 2, 4, 8 or 12 bytes (the extended format
/// has a random word between the exponent and the mantissa, which the FPU ignores).
fn operand_bytes(rng: &mut Rng, size: Size) -> Vec<u8> {
    match size {
        Size::Byte => bytes_of(int_value(rng, 1), 1),
        Size::Word => bytes_of(int_value(rng, 2), 2),
        Size::Long => bytes_of(int_value(rng, 4), 4),
        Size::Single => f32_bits(rng).to_be_bytes().to_vec(),
        Size::Double => f64_bits(rng).to_be_bytes().to_vec(),
        _ => {
            let (se, m) = x80(rng);
            let mut v = se.to_be_bytes().to_vec();
            v.extend((rng.u32() as u16).to_be_bytes());
            v.extend(m.to_be_bytes());
            v
        }
    }
}

/// The format field of a command word.
fn format_bits(size: Size) -> u16 {
    match size {
        Size::Long => 0,
        Size::Single => 1,
        Size::Extended => 2,
        Size::Word => 4,
        Size::Double => 5,
        _ => 6,
    }
}

/// Memory to set on both sides: an address and its bytes.
type Pokes = Vec<(u32, Vec<u8>)>;

/// An effective address for an FPU operand of `len` bytes. `data` is the operand when it is read
/// (memory or immediate source), `None` when the instruction writes it. `registers` is the
/// register set the case starts from: address registers and the data register are set up here.
/// Returns the six bits of the operation word, the extension bytes (after the command word) and
/// the memory to set.
fn fpu_operand(
    rng: &mut Rng,
    regs: &mut [u32; 16],
    len: u32,
    data: Option<&[u8]>,
    pc: u32,
    modes: &[u32],
) -> (u16, Vec<u8>, Pokes) {
    let mode = modes[rng.u32() as usize % modes.len()];
    // a7 now and then: its byte step is two.
    let an = if rng.u32().is_multiple_of(5) { 7 } else { (rng.u32() % 7) as usize };
    let start = DATA + 0x8000 + (rng.u32() & 0xff);
    let start = if an == 7 { start & !1 } else { start };
    let step = if len == 1 && an == 7 { 2 } else { len };
    let poke = |at: u32| data.map(|d| vec![(at, d.to_vec())]).unwrap_or_default();
    match mode {
        // Dn: the operand in the low bytes
        0 => {
            let dn = (rng.u32() % 8) as usize;
            if let Some(d) = data {
                let n = d.len().min(4) as u32;
                let value = d.iter().fold(0u32, |acc, &b| acc << 8 | u32::from(b));
                regs[dn] = (rng.u32() & !size_mask(n)) | value;
            }
            (dn as u16, vec![], vec![])
        }
        1 => {
            regs[8 + an] = start;
            (0o20 | an as u16, vec![], poke(start))
        }
        2 => {
            regs[8 + an] = start;
            (0o30 | an as u16, vec![], poke(start))
        }
        3 => {
            regs[8 + an] = start + step;
            (0o40 | an as u16, vec![], poke(start))
        }
        4 => {
            let disp = (rng.u32() % 65) as i16 - 32;
            regs[8 + an] = start.wrapping_sub(disp as u32);
            (0o50 | an as u16, disp.to_be_bytes().to_vec(), poke(start))
        }
        5 => {
            let at = DATA + 0xa000 + (rng.u32() & 0xff);
            (0o71, at.to_be_bytes().to_vec(), poke(at))
        }
        6 => {
            let d = data.unwrap_or(&[]);
            let ext = if len == 1 { vec![rng.u32() as u8, d[0]] } else { d.to_vec() };
            (0o74, ext, vec![])
        }
        _ => {
            // d16(PC): the displacement counts from the extension word, after the command word.
            let at = DATA + 0xc000 + (rng.u32() & 0xff);
            let disp = at.wrapping_sub(pc + 4) as u16;
            (0o72, disp.to_be_bytes().to_vec(), poke(at))
        }
    }
}

/// Every format an operand can have, in the order of the command word's field.
const FORMATS: [Size; 6] = [Size::Long, Size::Single, Size::Extended, Size::Word, Size::Double, Size::Byte];

/// The general operations with exact semantics on every FPU: `fmove`, `fint`, `fintrz`, `fsqrt`,
/// `fabs`, `fneg`, `fdiv`, `fadd`, `fmul`, `fsub`, `fsgldiv`, `fsglmul`, `fcmp`, `ftst`.
const OPMODES: [u8; 14] =
    [0x00, 0x01, 0x03, 0x04, 0x18, 0x1a, 0x20, 0x22, 0x23, 0x28, 0x24, 0x27, 0x38, 0x3a];
/// The 68040's forms that round to single or double whatever FPCR says.
const OPMODES_040: [u8; 16] =
    [0x40, 0x44, 0x41, 0x45, 0x58, 0x5c, 0x5a, 0x5e, 0x60, 0x64, 0x62, 0x66, 0x63, 0x67, 0x68, 0x6c];

impl Report {
    #[allow(clippy::too_many_arguments)]
    /// A case from the bytes of one FPU instruction, the registers and the FPU data registers;
    /// `false` when the bytes do not decode. `fpsr_cc` sets the condition codes `N Z I NaN` and
    /// `bsun` the BSUN enable bit of FPCR.
    fn fpu_case(
        &mut self,
        v1: &mut V1,
        rng: &mut Rng,
        bytes: &[u8],
        regs: [u32; 16],
        fp: [(u16, u64); 8],
        poke: Vec<(u32, Vec<u8>)>,
        fpsr_cc: Option<u32>,
    ) -> bool {
        let mut regs = regs;
        // An exception frame needs a stack that does not wrap around.
        if regs[15] < 0x200 || regs[15] > 0xffff_fe00 {
            regs[15] = 0x00e0_0000;
        }
        let base = v1.base();
        let Ok(insn) = decode(bytes, base + PC_OFFSET) else { return false };
        let bytes = bytes[..usize::from(insn.len)].to_vec();
        let mut case = Case::random(rng, insn, bytes, regs, VBR);
        case.fp = fp;
        case.poke = poke;
        // A frame pushed on the stack that is also the operand would overwrite it: no exception
        // enabled when an instruction that can raise one in the middle of its work addresses a7.
        if matches!(case.insn.op, Op::Fop(_))
            && case.insn.operands().any(|o| {
                matches!(o, Operand::Ea(Ea::Ind(15) | Ea::PostInc(15) | Ea::PreDec(15) | Ea::Disp(15, _)))
            })
        {
            case.fpctl[0] &= !0xff00;
        }
        if let Some(cc) = fpsr_cc {
            case.fpctl[1] = case.fpctl[1] & !0x0f00_0000 | cc << 24;
            if rng.u32().is_multiple_of(4) {
                case.fpctl[0] |= 0x8000;
            }
        }
        self.check(v1, &case, base);
        true
    }
}

/// A random value of the registers' kind next to `x`: the same, its negative, one unit of the
/// last place away, or unrelated. Cancellation and exact results are rare in random operands.
fn near(rng: &mut Rng, x: (u16, u64)) -> (u16, u64) {
    match rng.u32() % 10 {
        0 => x,
        1 => (x.0 ^ 0x8000, x.1),
        2 => (x.0, x.1.wrapping_add(1)),
        3 => (x.0, x.1.wrapping_sub(1)),
        4 => (x.0 ^ 0x8000, x.1.wrapping_add(1)),
        _ => x80(rng),
    }
}

/// `fmove` in and between registers and the arithmetic: every operation of `opmodes` from a
/// register and from memory, a data register and an immediate in each format.
fn fpu_arithmetic(report: &mut Report, v1: &mut V1, rng: &mut Rng, rounds: u32, opmodes: &[u8]) {
    for _ in 0..rounds {
        for &opmode in opmodes {
            for form in [None].into_iter().chain(FORMATS.into_iter().map(Some)) {
                let pc = v1.base() + PC_OFFSET;
                let mut regs = random_registers(rng);
                let mut fp: [(u16, u64); 8] = std::array::from_fn(|_| x80(rng));
                let (dst, rx) = ((rng.u32() % 8) as u16, (rng.u32() % 8) as u16);
                let (opword, command, ext, poke) = match form {
                    None => {
                        fp[dst as usize] = near(rng, fp[rx as usize]);
                        (0xf200, rx << 10 | dst << 7 | u16::from(opmode), vec![], vec![])
                    }
                    Some(size) => {
                        let data = operand_bytes(rng, size);
                        if size == Size::Extended {
                            let x = (
                                u16::from_be_bytes([data[0], data[1]]),
                                u64::from_be_bytes(data[4..12].try_into().unwrap()),
                            );
                            fp[dst as usize] = near(rng, x);
                        }
                        let modes: &[u32] = if size.bytes() <= 4 {
                            &[0, 1, 2, 3, 4, 5, 6, 7]
                        } else {
                            &[1, 2, 3, 4, 5, 6, 7]
                        };
                        let (field, ext, poke) =
                            fpu_operand(rng, &mut regs, size.bytes(), Some(&data), pc, modes);
                        (
                            0xf200 | field,
                            0x4000 | format_bits(size) << 10 | dst << 7 | u16::from(opmode),
                            ext,
                            poke,
                        )
                    }
                };
                let mut bytes = opword.to_be_bytes().to_vec();
                bytes.extend(command.to_be_bytes());
                bytes.extend(ext);
                report.fpu_case(v1, rng, &bytes, regs, fp, poke, None);
            }
        }
    }
}

/// `fmove FPn,<ea>` in every format to a data register and to memory in every mode.
fn fpu_move_out(report: &mut Report, v1: &mut V1, rng: &mut Rng, rounds: u32) {
    for _ in 0..rounds {
        for size in FORMATS {
            for _ in 0..4 {
                let pc = v1.base() + PC_OFFSET;
                let mut regs = random_registers(rng);
                let fp: [(u16, u64); 8] = std::array::from_fn(|_| x80(rng));
                let modes: &[u32] = if size.bytes() <= 4 { &[0, 1, 2, 3, 4, 5] } else { &[1, 2, 3, 4, 5] };
                let (field, ext, _) = fpu_operand(rng, &mut regs, size.bytes(), None, pc, modes);
                let src = (rng.u32() % 8) as u16;
                let mut bytes = (0xf200 | field).to_be_bytes().to_vec();
                bytes.extend((0x6000 | format_bits(size) << 10 | src << 7).to_be_bytes());
                bytes.extend(ext);
                report.fpu_case(v1, rng, &bytes, regs, fp, vec![], None);
            }
        }
    }
}

/// `fbcc`, `fscc`, `fdbcc`, `ftrapcc` and `fnop` on every one of the 32 predicates and the 16
/// combinations of the condition codes `N Z I NaN`.
fn fpu_conditionals(report: &mut Report, v1: &mut V1, rng: &mut Rng, rounds: u32) {
    for _ in 0..rounds {
        for pred in 0..32u16 {
            for cc in 0..16u32 {
                let pc = v1.base() + PC_OFFSET;
                let fp: [(u16, u64); 8] = std::array::from_fn(|_| x80(rng));
                let mut regs = random_registers(rng);
                let disp = [2i16, 4, 6, 8, 0x10, -4, -8][rng.u32() as usize % 7];
                // fbcc.w and fbcc.l
                let mut bytes = (0xf280 | pred).to_be_bytes().to_vec();
                bytes.extend(disp.to_be_bytes());
                report.fpu_case(v1, rng, &bytes, regs, fp, vec![], Some(cc));
                let mut bytes = (0xf2c0 | pred).to_be_bytes().to_vec();
                bytes.extend(i32::from(disp).to_be_bytes());
                report.fpu_case(v1, rng, &bytes, regs, fp, vec![], Some(cc));
                // fscc
                let (field, ext, _) = fpu_operand(rng, &mut regs, 1, None, pc, &[0, 1, 2, 3, 4, 5]);
                let mut bytes = (0xf240 | field).to_be_bytes().to_vec();
                bytes.extend(pred.to_be_bytes());
                bytes.extend(ext);
                report.fpu_case(v1, rng, &bytes, regs, fp, vec![], Some(cc));
                // fdbcc: the counter on and around its edges
                let dn = (rng.u32() % 8) as usize;
                regs[dn] = [0, 1, 2, 0xffff, 0x1_0000, rng.u32()][rng.u32() as usize % 6];
                let mut bytes = (0xf248 | dn as u16).to_be_bytes().to_vec();
                bytes.extend(pred.to_be_bytes());
                bytes.extend(disp.to_be_bytes());
                report.fpu_case(v1, rng, &bytes, regs, fp, vec![], Some(cc));
                // ftrapcc without operand, with a word and with a long
                for (opword, operand) in
                    [(0xf27c, vec![]), (0xf27a, vec![0x12, 0x34]), (0xf27b, vec![1, 2, 3, 4])]
                {
                    let mut bytes = u16::to_be_bytes(opword).to_vec();
                    bytes.extend(pred.to_be_bytes());
                    bytes.extend(operand);
                    report.fpu_case(v1, rng, &bytes, regs, fp, vec![], Some(cc));
                }
            }
        }
        let regs = random_registers(rng);
        let fp: [(u16, u64); 8] = std::array::from_fn(|_| x80(rng));
        report.fpu_case(v1, rng, &[0xf2, 0x80, 0, 0], regs, fp, vec![], None);
    }
}

fn fpu_families(report: &mut Report, v1: &mut V1, rng: &mut Rng, variants: u32) {
    fpu_arithmetic(report, v1, rng, variants * 8, &OPMODES);
    if matches!(v1.cpu, CpuType::M68040) {
        fpu_arithmetic(report, v1, rng, variants * 4, &OPMODES_040);
    }
    fpu_move_out(report, v1, rng, variants * 16);
    fpu_conditionals(report, v1, rng, variants);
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
        fpu_show: std::env::var("FD_V1020_FPU_SHOW").ok().and_then(|v| v.parse().ok()).unwrap_or(0),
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
            // An exception frame needs a stack that does not wrap around.
            if matches!(insn.op, Op::Fop(_) | Op::Fbcc | Op::Fscc | Op::Fdbcc | Op::Ftrapcc | Op::Fnop)
                && (regs[15] < 0x200 || regs[15] > 0xffff_fe00)
            {
                regs[15] = 0x00e0_0000;
            }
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
        fpu_families(&mut report, &mut v1, &mut rng, variants);
    }
    std::panic::set_hook(hook);
    finish(report);
}

/// Prints the report of a sweep and fails on a mismatch, or on an exact operation never checked.
fn finish(report: Report) {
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
    for line in &report.fpu_lines {
        println!("{line}");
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

/// The 68010 model against a 68010 (the `m68k` crate): every opword the model decodes, with random
/// extension words and random states, lifted with `Model::M68010`, run in the IR interpreter and
/// compared with the emulator: everything the 68000 model accepts, and what the 68010 adds
/// (`movec` of the function codes, the user stack pointer and the vector base, `moves`, `rtd`,
/// `bkpt`, `move from CCR`). The 68000 words are also compared with r68k (`v1.rs`).
#[test]
fn every_68010_form_against_m68k() {
    let variants: u32 = std::env::var("FD_V1020_VARIANTS").ok().and_then(|v| v.parse().ok()).unwrap_or(16);
    let filter = std::env::var("FD_V1020_FILTER").ok();
    let mut v1 = V1::new(CpuType::M68010);
    let mut rng = Rng(0x68010);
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
                bytes.extend(fix_word(opword, k, word, &mut rng).to_be_bytes());
            }
            let Ok(insn) = decode_for(Model::M68010, &bytes, pc) else { continue };
            bytes.truncate(usize::from(insn.len));
            if filter.as_deref().is_some_and(|f| f != op_name(insn.op)) {
                break;
            }
            // A branch to an odd address is an address error on a 68010 (a trap of kind `address` in
            // the IR); the emulator takes it at the next fetch, which one step does not run.
            if matches!(insn.op, Op::Bra | Op::Bsr | Op::Bcc)
                && matches!(insn.ops[0], Operand::Target(t) if t & 1 != 0)
            {
                report
                    .skip(family(&insn), "branch to an odd address (the emulator faults at the next fetch)");
                continue;
            }
            let vbr = if insn.op == Op::Movec { rng.u32() & !3 } else { VBR };
            let mut regs = [0u32; 16];
            for r in &mut regs {
                *r = rng.reg();
            }
            regs[15] &= !1;
            let case = Case::random(&mut rng, insn, bytes, regs, vbr);
            report.check(&mut v1, &case, base);
        }
    }
    std::panic::set_hook(hook);
    finish(report);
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
