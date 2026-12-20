//! The lifter driver: decodes the blocks of a `FuncGraph`, lifts every instruction through the
//! semantics (`sem.rs`) and turns each block end into an IR terminator. Same contract as the
//! x86-64 lifter (docs/internals/X86.md, "Lifting conventions"); docs/internals/M68K.md lists what
//! differs.

use fd_core::{BlockEnd, CallSite, DiagCode, Diagnostic, EdgeKind, FgBlock, FuncGraph, Va};
use fd_ir::{
    AbiDesc, Block, Builder, CallResolver, CodeSource, Function, Inst, LiftStats, RegId, RegSet, SiteData,
    TrapKind, Ty, UndefReason,
};

use crate::decode::decode_for;
use crate::idiom::{ReturnCall, return_call};
use crate::insn::{Base, Ea, Flow, Index, Indexed, Insn, Op, Operand, Size};
use crate::model::{Fault, Model, fault};
use crate::regs::{self, CCR_SET, ISA};

/// Lifting options.
#[derive(Clone, Copy, Default)]
pub struct LiftOptions<'r> {
    /// Facts about call sites; without one, every call gets the convention's defaults.
    pub resolver: Option<&'r dyn CallResolver>,
    /// The bytes of the image the program rewrites while it runs, as sorted `(address, size)`:
    /// an operand that holds one is read from memory when its instruction runs (`fields.rs`).
    pub volatile: &'r [(u64, u64)],
    /// The CPU the code is for. It is the model the graph was discovered with: with
    /// [`Model::M68000`], a word the 68000 lacks but the family has (`unpk`, a bit field, an FPU
    /// word...) where the graph stops, or where it ends `Invalid`, is lifted as a trap of kind
    /// `illegal` at the address of its operation word; the default decodes the union of the family.
    pub model: Model,
}

/// The decoded instructions of one graph block: first index into `insts`, count, and where and
/// why decoding stopped short.
#[derive(Clone, Copy)]
struct DecodedBlock {
    first: u32,
    count: u32,
    stop: Option<(Va, DiagCode)>,
    /// Where the CPU model takes an exception at the operation word, and which: at the stop, or,
    /// for a block the graph ends `Invalid`, at its end.
    fault: Option<(Va, Fault)>,
}

/// The longest instruction: two operands with full-format index extensions (2 + 2 * (2 + 4 + 4)).
const MAX_INSN_LEN: usize = 22;

/// What `model` does at the operation word at `va` (`model::fault`).
fn fault_at<'c>(code: &impl CodeSource<'c>, va: Va, model: Model) -> Option<Fault> {
    if model == Model::M68020Plus {
        return None;
    }
    // The bytes available may end inside the longest instruction.
    (2..=MAX_INSN_LEN)
        .rev()
        .step_by(2)
        .find_map(|len| code.code(va, len))
        .and_then(|bytes| fault(model, bytes, va.0 as u32))
}

/// Reusable state of the lifter, one per thread.
#[derive(Default)]
pub struct LiftScratch {
    /// Diagnostics of the last [`lift`] call.
    pub diagnostics: Vec<Diagnostic>,
    /// Instructions that became `Unknown` since the last `clear_unlifted`, by operation name;
    /// sorted by name.
    unlifted: Vec<(&'static str, u32)>,
    insts: Vec<Insn>,
    /// Per graph block: its first instruction in `insts`, its count, and where decoding stopped
    /// early with why.
    blocks: Vec<DecodedBlock>,
    pub(crate) call_reads: Vec<RegId>,
    pub(crate) return_reads: Vec<RegId>,
    pub(crate) tail_reads: Vec<RegId>,
    call_writes: RegSet,
    call_clobbers: RegSet,
    site_reads: Vec<RegId>,
    pub(crate) unknown_reads: Vec<RegId>,
}

impl LiftScratch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Instructions that became `Unknown` since the last `clear_unlifted`, by operation name.
    pub fn unlifted(&self) -> &[(&'static str, u32)] {
        &self.unlifted
    }

    pub fn clear_unlifted(&mut self) {
        self.unlifted.clear();
    }

    pub(crate) fn count_unlifted(&mut self, name: &'static str) {
        match self.unlifted.binary_search_by_key(&name, |&(n, _)| n) {
            Ok(at) => self.unlifted[at].1 += 1,
            Err(at) => self.unlifted.insert(at, (name, 1)),
        }
    }
}

/// The registers an unresolved indirect jump's continuation may read: every integer register
/// and the condition codes, the stack pointer last.
pub(crate) const INDIRECT_JUMP_READS: [RegId; 21] = [
    regs::D0,
    regs::D1,
    regs::D2,
    regs::D3,
    regs::D4,
    regs::D5,
    regs::D6,
    regs::D7,
    regs::A0,
    regs::A1,
    regs::A2,
    regs::A3,
    regs::A4,
    regs::A5,
    regs::A6,
    regs::XF,
    regs::NF,
    regs::ZF,
    regs::VF,
    regs::CF,
    regs::SP,
];

fn ir_block(block: FgBlock) -> Block {
    Block::from_u32(block.as_u32())
}

/// Lifts `graph` to register-form IR in `out` (which is reset first). The graph is trusted for
/// control flow; where the bytes disagree with it or are missing, the block ends in an explicit
/// unresolved jump and a diagnostic is recorded. Nothing panics on the input.
pub fn lift<'c>(
    graph: &FuncGraph,
    code: &impl CodeSource<'c>,
    abi: &AbiDesc,
    options: &LiftOptions,
    out: &mut Function,
    scratch: &mut LiftScratch,
) -> LiftStats {
    out.reset(&ISA);
    out.va = graph.entry();
    scratch.diagnostics.clear();
    decode_blocks(graph, code, options.model, scratch);
    abi.call_reads(&mut scratch.call_reads);
    abi.return_reads(&mut scratch.return_reads);
    abi.tail_call_reads(&mut scratch.tail_reads);
    (scratch.call_writes, scratch.call_clobbers) = crate::abi::call_sets(abi);
    let mut stats = LiftStats::default();
    let mut lifter = Lifter {
        b: Builder::new(out),
        abi,
        scratch,
        resolver: options.resolver,
        volatile: options.volatile,
        insn: None,
        model: options.model,
        dynamic: [None, None],
        selector: None,
    };
    for _ in graph.blocks().ids() {
        lifter.b.new_block();
    }
    // The first block added is the entry; the graph's entry need not be its lowest block.
    if let Some(entry) = graph.entry_block() {
        lifter.b.func_mut().set_entry(ir_block(entry));
    }
    for id in graph.blocks().ids() {
        lift_block(&mut lifter, graph, id, &mut stats);
    }
    stats.ir_insts = lifter.b.func().num_live_insts() as u32;
    stats.ir_blocks = lifter.b.func().num_live_blocks() as u32;
    stats
}

fn decode_blocks<'c>(graph: &FuncGraph, code: &impl CodeSource<'c>, model: Model, scratch: &mut LiftScratch) {
    scratch.insts.clear();
    scratch.blocks.clear();
    for block in graph.blocks().iter() {
        let first = scratch.insts.len() as u32;
        let len = usize::try_from(block.end.0.saturating_sub(block.start.0)).unwrap_or(usize::MAX);
        let mut stop = None;
        let mut fault = None;
        match code.code(block.start, len) {
            None => stop = Some((block.start, DiagCode::Truncated)),
            Some(bytes) => {
                let mut at = 0usize;
                while at < bytes.len() {
                    let va = block.start.0.wrapping_add(at as u64);
                    match decode_for(model, &bytes[at..], va as u32) {
                        Ok(insn) => {
                            scratch.insts.push(insn);
                            at += usize::from(insn.len);
                        }
                        // An instruction that runs past the end of its block is not one the
                        // graph knows.
                        Err(_) => {
                            stop = Some((Va(va), DiagCode::InvalidInstruction));
                            fault = fault_at(code, Va(va), model).map(|f| (Va(va), f));
                            break;
                        }
                    }
                }
                if stop.is_none() && block.end_kind == BlockEnd::Invalid {
                    fault = fault_at(code, block.end, model).map(|f| (block.end, f));
                }
            }
        }
        scratch.blocks.push(DecodedBlock { first, count: scratch.insts.len() as u32 - first, stop, fault });
    }
}

/// The state of one lift.
pub(crate) struct Lifter<'f, 's, 'r> {
    pub(crate) b: Builder<'f>,
    pub(crate) abi: &'f AbiDesc,
    pub(crate) scratch: &'s mut LiftScratch,
    pub(crate) resolver: Option<&'r dyn CallResolver>,
    pub(crate) volatile: &'r [(u64, u64)],
    /// The instruction being lifted.
    pub(crate) insn: Option<Insn>,
    /// The CPU model the code is for (`LiftOptions::model`).
    pub(crate) model: Model,
    /// Its operands that are read from memory (`fields.rs`).
    pub(crate) dynamic: [Option<crate::fields::Field>; 2],
    /// The selector of the block's jump table, captured at the instruction that loads the entry.
    pub(crate) selector: Option<Inst>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    Continues,
    Terminated,
}

fn lift_block(lifter: &mut Lifter<'_, '_, '_>, graph: &FuncGraph, id: FgBlock, stats: &mut LiftStats) {
    let data = *graph.block(id);
    let DecodedBlock { first, count, stop, fault } = lifter.scratch.blocks[id.index()];
    lifter.b.switch_to(ir_block(id));
    lifter.selector = None;
    let table = match data.end_kind {
        BlockEnd::Switch { table } => Some(graph.table(table)),
        _ => None,
    };
    let mut calls = graph.calls(id).iter().peekable();
    for k in 0..count {
        if k + 3 == count && stop.is_none() && data.end_kind == BlockEnd::Jump {
            let at = (first + k) as usize;
            let [pea, push, rts] =
                [lifter.scratch.insts[at], lifter.scratch.insts[at + 1], lifter.scratch.insts[at + 2]];
            if let (Some(call), [edge]) = (return_call(&pea, &push, &rts), graph.succs(id)) {
                lifter.b.set_va(Va(u64::from(pea.pc)));
                lift_return_call(lifter, &push, &rts, call, ir_block(edge.target));
                stats.machine_insts += 3;
                stats.exact += 3;
                return;
            }
        }
        let insn = lifter.scratch.insts[(first + k) as usize];
        lifter.insn = Some(insn);
        lifter.dynamic = crate::fields::dynamic_fields(&insn, lifter.volatile).0;
        lifter.b.set_va(Va(u64::from(insn.pc)));
        if let Some(table) = table.filter(|t| t.load_va.0 == u64::from(insn.pc)) {
            lifter.capture_selector(insn, table.entry.size, table.selector_base);
        }
        stats.machine_insts += 1;
        while calls.next_if(|site| site.va.0 < u64::from(insn.pc)).is_some() {}
        let call = match insn.flow {
            Flow::Call(_) | Flow::CallIndirect => calls.next_if(|site| site.va.0 == u64::from(insn.pc)),
            _ => None,
        };
        let last = k + 1 == count && stop.is_none();
        let exact_before = lifter.scratch.unlifted.iter().map(|&(_, n)| n).sum::<u32>();
        let outcome =
            if last { lift_last(lifter, graph, id, data.end_kind, call) } else { lift_inner(lifter, call) };
        if lifter.scratch.unlifted.iter().map(|&(_, n)| n).sum::<u32>() > exact_before {
            stats.unknown += 1;
        } else {
            stats.exact += 1;
        }
        if outcome == Outcome::Terminated {
            if !last {
                lifter.diag(
                    Diagnostic::error(DiagCode::GraphMismatch, Some(Va(u64::from(insn.pc)))).with_message(
                        "the block continues after an instruction that leaves it; the rest is not lifted",
                    ),
                );
            }
            return;
        }
    }
    if let Some((at, fault)) = fault {
        lifter.fault_trap(at, fault);
        return;
    }
    if let Some((at, code)) = stop {
        if data.end_kind != BlockEnd::Invalid || code != DiagCode::InvalidInstruction {
            lifter.diag(Diagnostic::error(code, Some(at)));
        }
        lifter.b.set_va(at);
        lifter.unresolved_jump_to(at.0);
        return;
    }
    lifter.b.set_va(Va(data.end.0.wrapping_sub(1)));
    let succs = graph.succs(id);
    match (data.end_kind, succs.first()) {
        (BlockEnd::Fallthrough, Some(edge)) => {
            lifter.b.jump(ir_block(edge.target));
        }
        (BlockEnd::CondJump | BlockEnd::CondTailCall { .. }, Some(_)) => {
            match succs.iter().find(|e| e.kind == EdgeKind::CondNotTaken) {
                Some(edge) => {
                    lifter.b.jump(ir_block(edge.target));
                }
                None => lifter.unresolved_jump_to(data.end.0),
            }
        }
        (BlockEnd::Invalid, _) => {
            lifter.diag(Diagnostic::warning(DiagCode::InvalidInstruction, Some(data.end)));
            lifter.unresolved_jump_to(data.end.0);
        }
        (BlockEnd::Trap, _) => {
            lifter.b.trap(TrapKind::Other);
        }
        (BlockEnd::FallOut { target }, _) => {
            let callee = lifter.c32(target.0 as u32);
            lifter.tail_call(callee, Some(target));
        }
        _ => lifter.unresolved_jump_to(data.end.0),
    }
}

/// Lifts an instruction that is not the last of its block.
fn lift_inner(lifter: &mut Lifter<'_, '_, '_>, call: Option<&CallSite>) -> Outcome {
    let insn = lifter.cur();
    match insn.flow {
        Flow::Next => {
            lifter.lift_plain();
            Outcome::Continues
        }
        Flow::Call(_) | Flow::CallIndirect => lift_call(lifter, call, false),
        Flow::CondJump(target) => {
            lifter.diag(
                Diagnostic::error(DiagCode::GraphMismatch, Some(Va(u64::from(insn.pc))))
                    .with_message("conditional jump inside a block"),
            );
            let cond = lifter.branch_condition();
            let taken = lifter.b.new_block();
            let next = lifter.b.new_block();
            lifter.b.branch(cond, taken, next);
            lifter.b.switch_to(taken);
            lifter.unresolved_jump_to(u64::from(target));
            lifter.b.switch_to(next);
            Outcome::Continues
        }
        Flow::Return => lift_ret(lifter),
        Flow::Jump(_) | Flow::JumpIndirect => {
            lifter.diag(Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(Va(u64::from(insn.pc)))));
            let target = lifter.jump_target();
            lifter.b.indirect_jump(target, &INDIRECT_JUMP_READS, &[]);
            Outcome::Terminated
        }
        Flow::ExceptionReturn | Flow::Undefined => {
            lifter.lift_plain();
            if insn.flow == Flow::ExceptionReturn {
                lifter.unresolved_jump_undef();
                return Outcome::Terminated;
            }
            Outcome::Continues
        }
    }
}

/// Lifts the last instruction of a block according to how the graph says the block ends.
fn lift_last(
    lifter: &mut Lifter<'_, '_, '_>,
    graph: &FuncGraph,
    id: FgBlock,
    end: BlockEnd,
    call: Option<&CallSite>,
) -> Outcome {
    let insn = lifter.cur();
    let succs = graph.succs(id);
    let is_jump = matches!(insn.flow, Flow::Jump(_) | Flow::JumpIndirect);
    match end {
        BlockEnd::Jump if is_jump && succs.len() == 1 => {
            lifter.b.jump(ir_block(succs[0].target));
            Outcome::Terminated
        }
        BlockEnd::CondJump if matches!(insn.flow, Flow::CondJump(_)) && succs.len() == 2 => {
            let cond = lifter.branch_condition();
            lifter.b.branch(cond, ir_block(succs[0].target), ir_block(succs[1].target));
            Outcome::Terminated
        }
        BlockEnd::CondTailCall { target } if matches!(insn.flow, Flow::CondJump(_)) && succs.len() == 1 => {
            let cond = lifter.branch_condition();
            let taken = lifter.b.new_block();
            lifter.b.branch(cond, taken, ir_block(succs[0].target));
            lifter.b.switch_to(taken);
            let callee = lifter.c32(target.0 as u32);
            lifter.tail_call(callee, Some(target));
            Outcome::Terminated
        }
        BlockEnd::CondFallOut { target } if matches!(insn.flow, Flow::CondJump(_)) && succs.len() == 1 => {
            let cond = lifter.branch_condition();
            let not_taken = lifter.b.new_block();
            lifter.b.branch(cond, ir_block(succs[0].target), not_taken);
            lifter.b.switch_to(not_taken);
            let callee = lifter.c32(target.0 as u32);
            lifter.tail_call(callee, Some(target));
            Outcome::Terminated
        }
        BlockEnd::Return if insn.flow == Flow::Return => lift_ret(lifter),
        BlockEnd::TailCall { target } if is_jump => {
            let value = lifter.jump_target();
            let direct = target.or(match insn.flow {
                Flow::Jump(t) => Some(Va(u64::from(t))),
                _ => None,
            });
            lifter.tail_call(value, direct);
            Outcome::Terminated
        }
        BlockEnd::Switch { table } if insn.flow == Flow::JumpIndirect && !succs.is_empty() => {
            let Some(selector) = lifter.selector else {
                lifter.diag(
                    Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(Va(u64::from(insn.pc))))
                        .with_message("jump table without a selector in the block"),
                );
                lifter.unresolved_jump_undef();
                return Outcome::Terminated;
            };
            let cases: Vec<(u64, _)> =
                succs.iter().enumerate().map(|(i, edge)| (i as u64, ir_block(edge.target))).collect();
            let default = lifter.b.new_block();
            lifter.b.switch(selector, &cases, default);
            lifter.b.switch_to(default);
            if graph.table(table).bound_proven {
                lifter.b.unreachable();
            } else {
                lifter.unresolved_jump_undef();
            }
            Outcome::Terminated
        }
        BlockEnd::IndirectJump if is_jump => {
            lifter.diag(Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(Va(u64::from(insn.pc)))));
            let target = lifter.jump_target();
            lifter.b.indirect_jump(target, &INDIRECT_JUMP_READS, &[]);
            Outcome::Terminated
        }
        BlockEnd::Trap if insn.op == Op::Illegal => {
            lifter.b.trap(TrapKind::InvalidOpcode);
            Outcome::Terminated
        }
        // `bra` and `bsr` to an odd address (the 68000 model): the address error.
        BlockEnd::Trap if matches!(insn.op, Op::Bra | Op::Bsr) && insn.flow == Flow::Undefined => {
            lifter.b.trap(TrapKind::Address);
            Outcome::Terminated
        }
        BlockEnd::Trap if insn.op == Op::Bkpt => {
            lifter.b.trap(TrapKind::Breakpoint);
            Outcome::Terminated
        }
        BlockEnd::NoReturnCall if matches!(insn.flow, Flow::Call(_) | Flow::CallIndirect) => {
            lift_call(lifter, call, true)
        }
        BlockEnd::Fallthrough
        | BlockEnd::FallOut { .. }
        | BlockEnd::Invalid
        | BlockEnd::Unknown
        | BlockEnd::Trap
        | BlockEnd::NoReturnCall => lift_inner(lifter, call),
        _ => {
            lifter.diag(
                Diagnostic::error(DiagCode::GraphMismatch, Some(Va(u64::from(insn.pc))))
                    .with_message("the block's last instruction does not match how the graph says it ends"),
            );
            let outcome = lift_inner(lifter, call);
            if outcome == Outcome::Continues && matches!(end, BlockEnd::Jump) && succs.len() == 1 {
                lifter.b.jump(ir_block(succs[0].target));
                return Outcome::Terminated;
            }
            outcome
        }
    }
}

/// `bsr` / `jsr`: the transfer only (premise P4: the return address is not visible, the stack
/// pointer is unchanged after the call).
fn lift_call(lifter: &mut Lifter<'_, '_, '_>, site: Option<&CallSite>, last_noreturn: bool) -> Outcome {
    let insn = lifter.cur();
    let target = lifter.jump_target();
    let direct = site.and_then(|site| site.target).or(match insn.flow {
        Flow::Call(t) => Some(Va(u64::from(t))),
        _ => None,
    });
    let noreturn = site.is_some_and(|site| site.noreturn) || last_noreturn;
    emit_call(lifter, Va(u64::from(insn.pc)), target, direct, noreturn)
}

/// The call to `target` made by the instruction at `pc`.
fn emit_call(
    lifter: &mut Lifter<'_, '_, '_>,
    pc: Va,
    target: Inst,
    direct: Option<Va>,
    mut noreturn: bool,
) -> Outcome {
    let spec = lifter.resolver.and_then(|resolver| resolver.resolve(pc, direct, false));
    match spec {
        None => {
            let (writes, clobbers) = (lifter.scratch.call_writes, lifter.scratch.call_clobbers);
            let site = SiteData::call(direct, noreturn, writes).with_clobbers(clobbers);
            let reads = core::mem::take(&mut lifter.scratch.call_reads);
            lifter.b.call(target, site, &reads, &[]);
            lifter.scratch.call_reads = reads;
        }
        Some(spec) => {
            noreturn |= spec.noreturn;
            let flags = CCR_SET.difference(spec.writes);
            let site = SiteData::call(direct, noreturn, spec.writes)
                .with_clobbers(spec.clobbers.difference(spec.writes).union(flags));
            let reads = lifter.spec_reads(spec.reads, false);
            lifter.b.call(target, site, &reads, &[]);
            lifter.scratch.site_reads = reads;
        }
    }
    if noreturn {
        lifter.b.unreachable();
        Outcome::Terminated
    } else {
        Outcome::Continues
    }
}

/// `pea cont(pc) ; move.l callee,-(a7) ; rts`: a call of `callee` that returns to `cont`. The
/// two pushes and the `rts` leave the stack pointer where it was, as the call does (premise P4),
/// so none of them is lifted; the call is, and then the jump to `cont`.
fn lift_return_call(
    lifter: &mut Lifter<'_, '_, '_>,
    push: &Insn,
    rts: &Insn,
    call: ReturnCall,
    continuation: Block,
) {
    lifter.insn = Some(*push);
    lifter.dynamic = [None, None];
    lifter.b.set_va(Va(u64::from(rts.pc)));
    let loc = lifter.resolve(call.callee, Size::Long);
    let target = lifter.read(loc, Size::Long);
    let direct = match call.callee {
        Ea::Imm(imm) => Some(Va(u64::from(imm.value as u32))),
        _ => None,
    };
    if emit_call(lifter, Va(u64::from(rts.pc)), target, direct, false) == Outcome::Continues {
        lifter.b.jump(continuation);
    }
}

/// `rts`, `rtd #d`, `rtr`: the instruction's own stack adjustment (and for `rtr` the condition
/// codes it pops), then `Return`.
fn lift_ret(lifter: &mut Lifter<'_, '_, '_>) -> Outcome {
    let insn = lifter.cur();
    let sp = lifter.b.get_reg(regs::SP);
    let sp = match insn.op {
        Op::Rtr => {
            let ccr = lifter.b.load(Ty::I16, sp);
            lifter.set_ccr(ccr);
            let two = lifter.c32(2);
            lifter.b.add(sp, two)
        }
        _ => sp,
    };
    let extra = match insn.ops[0] {
        crate::insn::Operand::Quick(d) if insn.op == Op::Rtd => d,
        _ => 0,
    };
    let amount = lifter.c32(4u32.wrapping_add(extra as u32));
    let sp = lifter.b.add(sp, amount);
    lifter.b.set_reg(regs::SP, sp);
    let reads = core::mem::take(&mut lifter.scratch.return_reads);
    lifter.b.ret(&reads, &[]);
    lifter.scratch.return_reads = reads;
    Outcome::Terminated
}

impl Lifter<'_, '_, '_> {
    pub(crate) fn cur(&self) -> Insn {
        self.insn.expect("an instruction is being lifted")
    }

    pub(crate) fn diag(&mut self, diagnostic: Diagnostic) {
        self.scratch.diagnostics.push(diagnostic);
    }

    pub(crate) fn c32(&mut self, value: u32) -> Inst {
        self.b.iconst(Ty::I32, u64::from(value))
    }

    /// The trap the CPU model takes at the operation word at `at`, of the kind of its exception:
    /// `illegal` for an instruction the model lacks, `line_a` and `line_f` for the words of
    /// those lines.
    fn fault_trap(&mut self, at: Va, fault: Fault) {
        let (kind, what) = match fault {
            Fault::Illegal => (
                TrapKind::Illegal,
                format!("not a {} instruction: lifted as an illegal-instruction trap", self.model),
            ),
            Fault::LineA => (TrapKind::LineA, "a line A word: lifted as a line A trap".to_string()),
            Fault::LineF => (TrapKind::LineF, "a line F word: lifted as a line F trap".to_string()),
        };
        self.diag(Diagnostic::warning(DiagCode::InvalidInstruction, Some(at)).with_message(what));
        self.b.set_va(at);
        self.b.trap(kind);
    }

    fn unresolved_jump_to(&mut self, target: u64) {
        let target = self.c32(target as u32);
        self.b.indirect_jump(target, &INDIRECT_JUMP_READS, &[]);
    }

    /// Names the selector of the jump table the block ends in: the index register of the
    /// instruction that loads the entry (`move.w tbl(pc,d0.l),d0`), scaled to entries of `size`
    /// bytes, or its base register when the index holds the table's address. Taken before the
    /// instruction runs, which overwrites the register.
    fn capture_selector(&mut self, insn: Insn, size: u8, selector_base: bool) {
        if let Operand::Ea(Ea::Indexed(Indexed { base, index: Some(ix), .. })) = insn.ops[0] {
            let selector = match base {
                // A register holds the table's address: the selector is the base register.
                Base::A(reg) if selector_base => Index { reg, long: true, scale: 1 },
                _ => ix,
            };
            let offset = self.index_offset(selector);
            let shift = self.c32(u32::from(size.max(1)).trailing_zeros());
            self.selector = Some(self.b.lshr(offset, shift));
        }
    }

    fn unresolved_jump_undef(&mut self) {
        let target = self.b.undef(Ty::I32, UndefReason::Other);
        self.b.indirect_jump(target, &INDIRECT_JUMP_READS, &[]);
    }

    fn tail_call(&mut self, target: Inst, direct: Option<Va>) {
        let pc = self.insn.map_or(0, |i| u64::from(i.pc));
        let spec = self.resolver.and_then(|resolver| resolver.resolve(Va(pc), direct, true));
        match spec {
            None => {
                let reads = core::mem::take(&mut self.scratch.tail_reads);
                self.b.tail_call(target, direct, &reads, &[]);
                self.scratch.tail_reads = reads;
            }
            Some(spec) => {
                let reads = self.spec_reads(spec.reads, true);
                self.b.tail_call(target, direct, &reads, &[]);
                self.scratch.site_reads = reads;
            }
        }
    }

    /// The read list of a resolved site: its registers without repetitions (plus the
    /// callee-saved ones for a tail call), the stack pointer last.
    fn spec_reads(&mut self, reads: &[RegId], tail: bool) -> Vec<RegId> {
        let mut list = core::mem::take(&mut self.scratch.site_reads);
        list.clear();
        let mut seen = RegSet::EMPTY;
        let callee_saved = if tail { self.abi.callee_saved } else { RegSet::EMPTY };
        let sp = self.abi.sp;
        for reg in reads.iter().copied().chain(callee_saved.iter()) {
            if ISA.reg(reg).is_some() && reg != sp && seen.insert(reg) {
                list.push(reg);
            }
        }
        list.push(sp);
        list
    }
}
