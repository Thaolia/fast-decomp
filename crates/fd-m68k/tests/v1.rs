//! Validity check V1 for the 68000: every opword, with random extension words and random
//! machine states, lifted alone, run in the IR interpreter and compared with r68k (a port of
//! Musashi, 68000 only). See `docs/internals/M68K.md` ("Validity check V1").
//!
//! ```sh
//! cargo test -p fd-m68k --test v1 -- --nocapture                 # the sweep, with its report
//! FD_V1_VARIANTS=16 cargo test --release -p fd-m68k --test v1    # more cases per opword
//! FD_V1_FILTER=divs cargo test -p fd-m68k --test v1 -- --nocapture
//! ```
//!
//! What is compared: the 16 integer registers, the five condition codes (bits the IR leaves
//! undefined are found by running it twice, undefined values as all zeros then all ones), every
//! byte either side wrote, the next PC, and which exception was raised. Cases r68k ends with an
//! address error are skipped (the IR does not model alignment), as are encodings the 68000 reads
//! differently from the 68020 the decoder follows (`not_68000`).
//!
//! A second sweep runs the same cases with the 68000 model (`Model::M68000`): the decoder and the
//! lifter then read what the 68000 reads, so the scaled index words and the full-format words
//! are checked by execution too; the words the model lacks are lifted as a trap of kind
//! `illegal` (`line_f` for a line F word) and r68k must raise an exception on them (illegal
//! instruction or line F; line A and the line F words the family refuses are in `model68000.rs`).
//!
//! A third sweep runs the 68010 model (`Model::M68010`) the same way: r68k is a 68000, so what the
//! 68010 adds (`movec`, `moves`, `rtd`, `bkpt`, `move from CCR`) is not run here (it is run against a
//! 68010 in `v1_020.rs`, `every_68010_form_against_m68k`), and the words the 68010 lacks (the 68020's)
//! must be exceptions on r68k.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use fd_core::{BlockEnd, CallSite, EdgeKind, FuncGraph, FuncGraphBuilder, Va};
use fd_ir::{
    AbiDesc, Effect, Function, IsaDesc, Memory, Op as IrOp, Oracle, RegId, RegSet, RegState, Trace, TrapKind,
    Ty, UndefReason, Value,
};
use fd_ir::{EventKind, Interp};
use fd_m68k::{
    Base, CodeSlice, Ea, Flow, ISA, Insn, LiftOptions, LiftScratch, Model, Op, Operand, Size, decode,
    decode_for, lacks, lift, op_name, write_insn,
};
use r68k::{
    AddressBus, AddressSpace, AutoInterruptController, Callbacks, ConfiguredCore, Core, Cycles, Exception,
    ProcessingState,
};

/// The register ids of the lifter (`fd_m68k::regs` is private; the test pins the numbering).
const SP: RegId = RegId(15);
const XF: RegId = RegId(16);
const NF: RegId = RegId(17);
const ZF: RegId = RegId(18);
const VF: RegId = RegId(19);
const CF: RegId = RegId(20);
const SR_SYS: RegId = RegId(21);
const USP: RegId = RegId(22);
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

    /// A register value: even three times in four (most of them end up as addresses), small
    /// one time in four (counts, bit numbers, divisors).
    fn reg(&mut self) -> u32 {
        let v = self.u32();
        match v & 7 {
            0 | 1 => v >> 26,
            2 => v | 1,
            _ => v & !1,
        }
    }

    /// An extension word: bits 8 to 10 cleared one time in two, so that brief index words the
    /// 68000 reads as the 68020 does are common.
    fn ext(&mut self) -> u16 {
        let v = self.u32() as u16;
        if v & 0x8000 != 0 { v & !0x0700 } else { v }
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
    ccr: u8,
    pc: u32,
    /// The exception raised, if any (then `pc` is not compared).
    trap: Option<TrapKind>,
    /// Every byte written, at its address.
    mem: BTreeMap<u32, u8>,
}

// ---- the CPU side ----

/// r68k's memory: the IR interpreter's memory (same background for the same seed), with every
/// write logged.
struct Bus {
    mem: RefCell<Memory>,
    written: BTreeSet<u32>,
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
            self.written.insert(at);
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

/// Records the first exception and stops the core there.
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

/// What a case ended with on the CPU, when it can be compared.
enum CpuEnd {
    Done(State),
    AddressError,
    Other(String),
}

// ---- the harness ----

struct Case {
    insn: Insn,
    bytes: Vec<u8>,
    regs: [u32; 16],
    ccr: u8,
    seed: u64,
}

struct V1 {
    model: Model,
    /// The case being lifted is an instruction of the family the model lacks.
    reserved: bool,
    graph: FuncGraph,
    builder: FuncGraphBuilder,
    func: Function,
    scratch: LiftScratch,
    page: Vec<u8>,
    interp: Interp,
    trace: Trace,
    memory: Memory,
    core: ConfiguredCore<AutoInterruptController, Bus>,
    /// Number of cases r68k ran: the page of the next case alternates with it.
    cpu_runs: u32,
}

/// The code page: `illegal` everywhere, the instruction at `PAGE_BASE + PC_OFFSET` (or one page
/// further, see `V1::base`).
const PAGE_BASE: u32 = 0x0004_0000;
const PAGE_LEN: u32 = 0x1_0000;
const PC_OFFSET: u32 = 0x8000;

impl V1 {
    fn new(model: Model) -> V1 {
        let bus = Bus { mem: RefCell::new(Memory::new(0)), written: BTreeSet::new() };
        let mut page = vec![0u8; PAGE_LEN as usize];
        for pair in page.chunks_mut(2) {
            pair.copy_from_slice(&[0x4a, 0xfc]);
        }
        V1 {
            model,
            reserved: false,
            graph: FuncGraph::new(),
            builder: FuncGraphBuilder::new(),
            func: Function::new(&ISA),
            scratch: LiftScratch::new(),
            page,
            interp: Interp::new(),
            trace: Trace::new(),
            memory: Memory::new(0),
            core: ConfiguredCore::new_with(PAGE_BASE, AutoInterruptController::new(), bus),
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

    /// The one-block graph of an instruction the model lacks: discovery ends the block there as a
    /// trap, and the lifter turns the stop into the trap of kind `illegal` (`line_f` for line F).
    fn build_reserved_graph(&mut self, insn: &Insn) -> Result<(), String> {
        let va = |a: u32| Va(u64::from(a));
        self.builder.begin(va(insn.pc));
        self.builder.block(va(insn.pc), va(insn.pc + u32::from(insn.len)), BlockEnd::Trap);
        self.builder.finish(&mut self.graph).map_err(|e| format!("graph: {e:?}"))
    }

    /// Lifts `case`; `Ok(false)`: the lift is not exact (an `Unknown` effect).
    fn lift(&mut self, case: &Case, base: u32) -> Result<bool, String> {
        let at = (case.insn.pc - base) as usize;
        self.page[at..at + case.bytes.len()].copy_from_slice(&case.bytes);
        let built = if self.reserved {
            self.build_reserved_graph(&case.insn)
        } else {
            self.build_graph(&case.insn, base)
        };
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
        if self.reserved {
            // The one diagnostic of an instruction the model lacks.
            if self.scratch.diagnostics.len() != 1 {
                return Err(format!("diagnostics: {:?}", self.scratch.diagnostics));
            }
        } else if !self.scratch.diagnostics.is_empty() {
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
        regs
    }

    /// Runs the lifted function with undefined values `ones` or zeros.
    fn run_ir(&mut self, case: &Case, ones: bool) -> Result<State, String> {
        let regs = Self::entry_regs(case);
        self.memory.reset(case.seed);
        self.memory.write(u64::from(case.insn.pc), &case.bytes);
        self.memory.record_accesses(true);
        self.interp.run(&self.func, &regs, &mut self.memory, &mut Fill(ones), 1000, &mut self.trace);
        // The interpreter's memory is 64-bit: an access across 4 GiB does not wrap to 0 there.
        if self.memory.accesses().iter().any(|a| a.addr + u64::from(a.len) > 1 << 32) {
            return Err(WRAPS.into());
        }
        self.memory.record_accesses(false);
        let out = self.interp.regs();
        let mut state = State { regs: [0; 16], usp: 0, ccr: 0, pc: 0, trap: None, mem: BTreeMap::new() };
        state.usp = out[USP.index()].low_u64() as u32;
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

    /// The page of the next case. r68k caches the long it fetched last, by address: one case
    /// after another at the same address would run on the opcode of the earlier one.
    fn base(&self) -> u32 {
        PAGE_BASE + (self.cpu_runs % 2) * PAGE_LEN
    }

    fn run_cpu(&mut self, case: &Case) -> CpuEnd {
        self.cpu_runs += 1;
        let core = &mut self.core;
        core.mem.mem.get_mut().reset(case.seed);
        core.mem.written.clear();
        core.mem.mem.get_mut().write(u64::from(case.insn.pc), &case.bytes);
        core.processing_state = ProcessingState::Normal;
        core.sr_to_flags(SR_HIGH << 8 | u16::from(case.ccr));
        core.dar = case.regs;
        core.inactive_usp = USER_STACK;
        core.jump(case.insn.pc);
        let mut catch = Catch::default();
        core.execute_with_state(1, &mut catch);
        let mut state = State {
            regs: core.dar,
            usp: core.inactive_usp,
            ccr: core.condition_code_register() as u8,
            pc: core.pc,
            trap: None,
            mem: BTreeMap::new(),
        };
        if core.status_register() >> 8 != SR_HIGH {
            return CpuEnd::Other(format!("SR changed to {:04x}", core.status_register()));
        }
        match catch.0 {
            None => {}
            Some(Exception::AddressError { .. }) => return CpuEnd::AddressError,
            Some(Exception::IllegalInstruction(..) | Exception::UnimplementedInstruction(..)) => {
                state.trap = Some(TrapKind::InvalidOpcode)
            }
            Some(Exception::Trap(5, _)) => state.trap = Some(TrapKind::DivideError),
            Some(Exception::Trap(6, _)) => state.trap = Some(TrapKind::BoundRange),
            Some(Exception::Trap(7, _)) => state.trap = Some(TrapKind::Overflow),
            Some(other) => return CpuEnd::Other(format!("exception {other}")),
        }
        for &at in &self.core.mem.written {
            let mut byte = [0u8];
            self.core.mem.mem.borrow_mut().read(u64::from(at), &mut byte);
            state.mem.insert(at, byte[0]);
        }
        CpuEnd::Done(state)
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

/// A difference r68k is known to get wrong, by the PRM rule it breaks; `None` when the
/// difference is the lifter's.
fn r68k_defect(case: &Case, ir: &State, cpu: &State) -> Option<&'static str> {
    let insn = &case.insn;
    if matches!(insn.op, Op::Divu | Op::Divs) && insn.size == Size::Word {
        let Operand::Ea(Ea::D(r)) = insn.ops[1] else { return None };
        // PRM DIVS: $80000000 / -1 overflows (V set, Dn unchanged). Musashi stores 0 and clears
        // the flags.
        if insn.op == Op::Divs && case.regs[usize::from(r)] == 0x8000_0000 && cpu.regs[usize::from(r)] == 0 {
            return Some("divs.w $80000000 by -1 is an overflow (PRM DIVS, condition codes)");
        }
        // PRM DIVU/DIVS: C is always cleared; Musashi leaves it on overflow.
        let mut same = cpu.clone();
        same.ccr = (same.ccr & !1) | (ir.ccr & 1);
        if ir.ccr & 2 != 0 && same == *ir {
            return Some("C is cleared by a division overflow (PRM DIVU/DIVS, condition codes)");
        }
    }
    None
}

#[derive(Default)]
struct Tally {
    checked: u32,
    address_error: u32,
    not_68000: u32,
    not_exact: u32,
    /// Words the model lacks that lifted as an `illegal` or `line_f` trap where r68k took an exception.
    trapped: u32,
    wraps: u32,
    defects: BTreeMap<&'static str, u32>,
}

#[test]
fn every_68000_opword_against_r68k() {
    sweep(Model::M68020Plus);
}

#[test]
fn every_68000_opword_against_r68k_with_the_68000_model() {
    sweep(Model::M68000);
}

#[test]
fn every_68000_opword_against_r68k_with_the_68010_model() {
    sweep(Model::M68010);
}

/// What the 68010 has over the 68000, which r68k (a 68000) raises an exception on.
fn added_by_the_68010(insn: &Insn) -> Option<&'static str> {
    let added = matches!(insn.op, Op::Movec | Op::Moves | Op::Rtd | Op::Bkpt)
        || insn.op == Op::Move && matches!(insn.ops[0], Operand::Ccr);
    added.then_some("a 68010 instruction (r68k is a 68000)")
}

/// What the 68000 does with a branch to an odd address, which r68k does not model: the model gives
/// it the flow of an address error (a trap of kind `other` where the branch is taken), r68k takes
/// the branch and faults at the next fetch, after the instruction. `Bcc`, `BRA` and `BSR` with the
/// 8-bit displacement `$FF` are the main case: a branch by -1 for the model, and an illegal
/// instruction for r68k, a port of Musashi.
fn not_modelled_by_r68k(insn: &Insn, opword: u16) -> Option<&'static str> {
    let odd = matches!(insn.op, Op::Bra | Op::Bsr | Op::Bcc)
        && matches!(insn.ops[0], Operand::Target(t) if t & 1 != 0);
    (odd || matches!(insn.op, Op::Bra | Op::Bsr | Op::Bcc) && opword & 0xff == 0xff)
        .then_some("an odd branch target (r68k faults at the next fetch, or raises an illegal instruction)")
}

fn sweep(model: Model) {
    let variants: u32 = std::env::var("FD_V1_VARIANTS").ok().and_then(|v| v.parse().ok()).unwrap_or(3);
    let filter = std::env::var("FD_V1_FILTER").ok();
    let show: usize = std::env::var("FD_V1_SHOW").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut v1 = V1::new(model);
    let mut rng = Rng(0x68000);
    let mut tally: BTreeMap<&'static str, Tally> = BTreeMap::new();
    let mut errors: Vec<String> = Vec::new();
    let mut error_ops: BTreeMap<&'static str, u32> = BTreeMap::new();
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    for opword in 0..=0xffffu16 {
        for _ in 0..variants {
            let base = v1.base();
            let pc = base + PC_OFFSET;
            let mut bytes = opword.to_be_bytes().to_vec();
            for _ in 0..10 {
                bytes.extend(rng.ext().to_be_bytes());
            }
            let reserved = match decode_for(model, &bytes, pc) {
                Ok(_) => false,
                Err(_) if lacks(model, &bytes, pc) => true,
                Err(_) => continue,
            };
            let Ok(insn) = (if reserved { decode(&bytes, pc) } else { decode_for(model, &bytes, pc) }) else {
                continue;
            };
            bytes.truncate(usize::from(insn.len));
            let name = op_name(insn.op);
            if filter.as_deref().is_some_and(|f| f != name) {
                break;
            }
            let entry = tally.entry(name).or_default();
            let skipped = match model {
                Model::M68020Plus => not_68000(&insn, opword),
                Model::M68000 => not_modelled_by_r68k(&insn, opword),
                Model::M68010 => not_modelled_by_r68k(&insn, opword).or_else(|| added_by_the_68010(&insn)),
            };
            if !reserved && skipped.is_some() {
                entry.not_68000 += 1;
                continue;
            }
            let mut regs = [0u32; 16];
            for r in &mut regs {
                *r = rng.reg();
            }
            regs[15] &= !1;
            let case = Case { insn, bytes, regs, ccr: rng.u32() as u8 & 0x1f, seed: rng.next() };
            if reserved {
                // The model lacks the word: the lifted IR traps with `illegal` (`line_f` for line F) and
                // r68k takes an exception on it (illegal instruction or line F).
                v1.reserved = true;
                let lifted = v1.lift(&case, base);
                v1.reserved = false;
                let cpu = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| v1.run_cpu(&case)));
                let ir = v1.run_ir(&case, false);
                // A line F word is a trap of its own kind; the other words the model lacks are
                // illegal instructions.
                let kind = if opword >> 12 == 0xf { TrapKind::LineF } else { TrapKind::Illegal };
                let verdict = match (lifted, cpu, ir) {
                    (Ok(_), Ok(CpuEnd::Done(cpu)), Ok(ir)) => (cpu.trap == Some(TrapKind::InvalidOpcode)
                        && ir.trap == Some(kind))
                    .then_some(())
                    .ok_or(format!("cpu {:?}, ir {:?}, expected {kind}", cpu.trap, ir.trap)),
                    (Err(e), ..) | (_, _, Err(e)) => Err(e),
                    (_, other, _) => Err(format!("the oracle did not take an exception: {}", other.is_ok())),
                };
                match verdict {
                    Ok(()) => entry.trapped += 1,
                    Err(why) => {
                        *error_ops.entry(name).or_default() += 1;
                        if error_ops[name] <= 2 {
                            errors.push(format!("{opword:04x} {name} ({:02x?}): {why}", case.bytes));
                        }
                    }
                }
                continue;
            }
            let describe = |why: &str| {
                format!(
                    "{:04x} {} ({:02x?}) regs {:08x?} ccr {:05b}: {why}",
                    opword,
                    text(&case.insn),
                    case.bytes,
                    case.regs,
                    case.ccr
                )
            };
            match v1.lift(&case, base) {
                Ok(true) => {}
                Err(e) if e == PRIVILEGED => {
                    entry.not_exact += 1;
                    continue;
                }
                Ok(false) => {
                    entry.not_exact += 1;
                    continue;
                }
                Err(e) => {
                    *error_ops.entry(name).or_default() += 1;
                    if error_ops[name] <= 2 {
                        errors.push(describe(&e));
                    }
                    continue;
                }
            }
            // r68k unwraps the address error of some stack accesses (`pop_32` of `unlk` with an
            // odd An): that panic is an address error too.
            let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| v1.run_cpu(&case)));
            let cpu = match ran.unwrap_or(CpuEnd::AddressError) {
                CpuEnd::Done(state) => state,
                CpuEnd::AddressError => {
                    entry.address_error += 1;
                    continue;
                }
                CpuEnd::Other(e) => {
                    *error_ops.entry(name).or_default() += 1;
                    if error_ops[name] <= 2 {
                        errors.push(describe(&e));
                    }
                    continue;
                }
            };
            let runs = v1.run_ir(&case, false).and_then(|zeros| Ok((zeros, v1.run_ir(&case, true)?)));
            let (zeros, ones) = match runs {
                Ok(runs) => runs,
                Err(e) if e == WRAPS => {
                    entry.wraps += 1;
                    continue;
                }
                Err(e) => {
                    *error_ops.entry(name).or_default() += 1;
                    if error_ops[name] <= 2 {
                        errors.push(describe(&e));
                    }
                    continue;
                }
            };
            // The bits that depend on undefined values are not compared.
            let undefined_ccr = zeros.ccr ^ ones.ccr;
            let mut ir = zeros.clone();
            let mut cpu = cpu;
            ir.ccr &= !undefined_ccr;
            cpu.ccr &= !undefined_ccr;
            if ir.trap.is_some() {
                // At an exception the frame holds the CCR and PC; the IR stops before both.
                ir.ccr = 0;
                cpu.ccr = 0;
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
                    v1.core.mem.mem.borrow_mut().read(u64::from(at), &mut byte);
                    byte[0]
                });
            }
            if ir == cpu {
                entry.checked += 1;
            } else if let Some(defect) = r68k_defect(&case, &ir, &cpu) {
                *entry.defects.entry(defect).or_default() += 1;
            } else {
                *error_ops.entry(name).or_default() += 1;
                if error_ops[name] <= 2 {
                    let ir_text = if errors.len() < show { print_ir(&v1.func) } else { String::new() };
                    errors.push(describe(&format!("\n  ir  {ir:x?}\n  cpu {cpu:x?}\n  {wrote}\n{ir_text}")));
                }
            }
        }
    }
    std::panic::set_hook(hook);
    println!(
        "{:<10} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8}",
        "op", "checked", "addrerr", "wraps", "not68000", "unknown", "trapped", "errors"
    );
    for (name, t) in &tally {
        println!(
            "{name:<10} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8}",
            t.checked,
            t.address_error,
            t.wraps,
            t.not_68000,
            t.not_exact,
            t.trapped,
            error_ops.get(name).copied().unwrap_or(0)
        );
        for (defect, n) in &t.defects {
            println!("    r68k defect x{n}: {defect}");
        }
    }
    // An operation the lifter lifts exactly must have been checked, not only skipped.
    let unchecked: Vec<&str> = tally
        .iter()
        .filter(|(name, t)| {
            t.checked == 0
                && t.not_exact == 0
                && t.not_68000 == 0
                && t.trapped == 0
                && !error_ops.contains_key(*name)
        })
        .map(|(name, _)| *name)
        .collect();
    assert!(
        errors.is_empty(),
        "{} mismatches, first ones:\n{}",
        error_ops.values().sum::<u32>(),
        errors.join("\n")
    );
    assert!(unchecked.is_empty(), "exact operations never checked: {unchecked:?}");
}
