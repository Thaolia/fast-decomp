//! Motorola 68000 family: instruction classification over `fd-m68k`'s decoder, padding, the
//! stack effect of an instruction, and the shapes discovery recognises.
//!
//! Jump tables are recovered for the one shape compilers for the Amiga emit (`move.w
//! tbl(pc,dn.l),dm` then `jmp tbl(pc,dm.w)`, see [`prove_table`]). Not done yet: the
//! library-call pattern `jsr -n(a6)`, which stays an indirect call until `.fd` files name it.

use fd_core::{EntryEncoding, Va};
use fd_image::{FuncHint, Image};
use fd_m68k::{Base, Cond, Ea, Flow as MFlow, Insn, Op, Operand, Size};

use crate::isa::{
    ChainBlock, ChainExit, Cursor, Flow, Isa, JumpProof, RegEffect, RegFact, StackOp, Step, TableProof,
    TargetCheck, Trap,
};
use crate::program::Thunk;

pub(crate) struct M68k;

/// The register number of `a5`, which compilers for the Amiga use as the frame pointer, and of
/// `a7`, the stack pointer, in the decoder's numbering (`An` is `8 + n`).
const A5: u8 = 13;
const SP: u8 = 15;

pub(crate) struct M68kCursor<'a> {
    bytes: &'a [u8],
    va: u64,
    pos: usize,
    insn: Option<Insn>,
}

impl Cursor for M68kCursor<'_> {
    fn seek(&mut self, offset: usize) {
        self.pos = offset;
    }

    fn step(&mut self) -> Step {
        let at = self.pos;
        let Some(rest) = self.bytes.get(at..) else { return self.invalid() };
        let pc = self.va.wrapping_add(at as u64) as u32;
        let Ok(insn) = fd_m68k::decode(rest, pc) else { return self.invalid() };
        self.pos = at + usize::from(insn.len);
        self.insn = Some(insn);
        let flow = match insn.flow {
            MFlow::Next => Flow::Next,
            MFlow::Jump(t) => Flow::Jump(u64::from(t)),
            MFlow::CondJump(t) => Flow::CondJump(u64::from(t)),
            MFlow::Call(t) => Flow::Call(u64::from(t)),
            MFlow::CallIndirect => Flow::CallIndirect,
            MFlow::JumpIndirect => Flow::JumpIndirect,
            MFlow::Return => Flow::Return,
            MFlow::ExceptionReturn => Flow::Stop,
            MFlow::Undefined => Flow::Trap(Trap::Undefined),
        };
        Step { len: u32::from(insn.len), flow }
    }

    fn constant_slot(&self) -> Option<u64> {
        None
    }

    fn register_slot(&self) -> Option<u64> {
        None
    }

    fn address_operand(&self, immediates: bool) -> Option<u64> {
        let insn = self.insn.as_ref()?;
        let first = match insn.ops[0] {
            Operand::Ea(ea) => ea,
            _ => return None,
        };
        match (insn.op, first) {
            (Op::Lea | Op::Pea, Ea::AbsL(a) | Ea::AbsW(a) | Ea::PcDisp(a)) => Some(u64::from(a)),
            (Op::Move | Op::Movea, Ea::Imm(imm)) if immediates && insn.size == Size::Long => {
                Some(imm.value as u64)
            }
            _ => None,
        }
    }

    fn suspicious(&self, _relaxed: bool) -> bool {
        let Some(insn) = self.insn.as_ref() else { return false };
        match insn.op {
            Op::Reset
            | Op::Stop
            | Op::Rte
            | Op::Movec
            | Op::Moves
            | Op::Bkpt
            | Op::Illegal
            | Op::Pmove(_)
            | Op::Pflusha
            | Op::Pflush => true,
            // `00 00 xx xx`, what zero bytes decode to: `ori.b #0,d0`.
            Op::Ori => matches!(
                (insn.ops[0], insn.ops[1]),
                (Operand::Ea(Ea::Imm(imm)), Operand::Ea(Ea::D(0))) if imm.value == 0
            ),
            _ => insn.flow == MFlow::Undefined,
        }
    }

    fn stack_op(&mut self) -> Option<StackOp> {
        stack_op(self.insn.as_ref()?)
    }
}

impl M68kCursor<'_> {
    fn invalid(&mut self) -> Step {
        self.insn = None;
        Step { len: 0, flow: Flow::Invalid }
    }
}

/// Bytes a push or pop of `size` moves the stack pointer by: a byte takes a whole word.
fn slot(size: Size) -> i32 {
    size.bytes().max(2) as i32
}

fn stack_op(insn: &Insn) -> Option<StackOp> {
    let ea = |i: usize| match insn.ops[i] {
        Operand::Ea(e) => Some(e),
        _ => None,
    };
    let quick = |i: usize| match insn.ops[i] {
        Operand::Quick(n) => Some(n),
        _ => None,
    };
    match insn.op {
        Op::Link => match (ea(0), quick(1)) {
            (Some(Ea::A(A5)), Some(disp)) if disp <= 0 => Some(StackOp::Link(-disp)),
            _ => Some(StackOp::Lost),
        },
        Op::Unlk => Some(if ea(0) == Some(Ea::A(A5)) { StackOp::Unlink } else { StackOp::Lost }),
        Op::Pea => Some(StackOp::Grow(4)),
        Op::Movem => {
            let mask = match (insn.ops[0], insn.ops[1]) {
                (Operand::RegList(m), _) | (_, Operand::RegList(m)) => m,
                _ => return None,
            };
            let bytes = mask.count_ones() as i32 * slot(insn.size);
            match (ea(0), ea(1)) {
                (_, Some(Ea::PreDec(SP))) => Some(StackOp::Grow(bytes)),
                (Some(Ea::PostInc(SP)), _) => Some(StackOp::Grow(-bytes)),
                _ => written_a5(insn),
            }
        }
        Op::Move | Op::Movea => {
            let (src, dst) = (ea(0)?, ea(1)?);
            let mut delta = 0;
            if dst == Ea::PreDec(SP) {
                delta += slot(insn.size);
            }
            if src == Ea::PostInc(SP) {
                delta -= slot(insn.size);
            }
            match dst {
                Ea::A(SP) => Some(if src == Ea::A(A5) { StackOp::FromFrame(0) } else { StackOp::Lost }),
                Ea::A(A5) => {
                    Some(if src == Ea::A(SP) { StackOp::SetFrame(0) } else { StackOp::ClobberFrame })
                }
                _ if delta != 0 => Some(StackOp::Grow(delta)),
                _ => written_a5(insn),
            }
        }
        Op::Addq | Op::Subq | Op::Adda | Op::Suba => {
            let (src, dst) = (insn.ops[0], ea(1)?);
            let n = match src {
                Operand::Quick(n) => Some(n),
                Operand::Ea(Ea::Imm(imm)) => Some(match insn.size {
                    Size::Word => i32::from(imm.value as u16 as i16),
                    _ => imm.value as u32 as i32,
                }),
                _ => None,
            };
            let sub = matches!(insn.op, Op::Subq | Op::Suba);
            match (dst, n) {
                (Ea::A(SP), Some(n)) => Some(StackOp::Grow(if sub { n } else { -n })),
                (Ea::A(SP), None) => Some(StackOp::Lost),
                (Ea::A(A5), _) => Some(StackOp::ClobberFrame),
                _ => None,
            }
        }
        Op::Lea => match (ea(0)?, ea(1)?) {
            (Ea::Disp(SP, d), Ea::A(SP)) => Some(StackOp::Grow(-i32::from(d))),
            (Ea::Disp(A5, d), Ea::A(SP)) => Some(StackOp::FromFrame(i32::from(d))),
            (_, Ea::A(SP)) => Some(StackOp::Lost),
            (Ea::Disp(SP, d), Ea::A(A5)) => Some(StackOp::SetFrame(i32::from(d))),
            (_, Ea::A(A5)) => Some(StackOp::ClobberFrame),
            _ => None,
        },
        Op::Exg => match (ea(0), ea(1)) {
            (Some(Ea::A(SP)), _) | (_, Some(Ea::A(SP))) => Some(StackOp::Lost),
            _ => written_a5(insn),
        },
        _ => written_a5(insn),
    }
}

/// The frame register is written by an addressing mode that updates it (`(a5)+`, `-(a5)`).
fn written_a5(insn: &Insn) -> Option<StackOp> {
    insn.operands()
        .any(|op| matches!(op, Operand::Ea(Ea::PostInc(A5) | Ea::PreDec(A5))))
        .then_some(StackOp::ClobberFrame)
}

impl Isa for M68k {
    type Cursor<'a> = M68kCursor<'a>;

    fn cursor<'a>(bytes: &'a [u8], va: u64) -> M68kCursor<'a> {
        M68kCursor { bytes, va, pos: 0, insn: None }
    }

    /// Words of `nop`, `$0000` and `$FFFF`: what assemblers and ROM builders pad with.
    fn padding_len(bytes: &[u8]) -> usize {
        let word = |at: usize| bytes.get(at..at + 2).map(|w| u16::from_be_bytes([w[0], w[1]]));
        let Some(first @ (0x4E71 | 0x0000 | 0xFFFF)) = word(0) else { return 0 };
        let mut len = 2;
        while word(len) == Some(first) {
            len += 2;
        }
        // A lone zero word is the start of `ori`, not padding.
        if first == 0 && len == 2 { 0 } else { len }
    }

    fn is_function_fill(_before: u8) -> bool {
        false
    }

    fn is_hotpatch_nop(_bytes: &[u8]) -> bool {
        false
    }

    fn scan_slot_jumps(_: &[u8], _: u64, _: usize, _: usize, _: &mut dyn FnMut(usize, u64)) {}

    fn resolve_jump<'a>(
        image: &Image,
        code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
        chain: &[ChainBlock],
        _facts: &dyn Fn(u8) -> RegFact,
        check: &mut dyn TargetCheck,
    ) -> JumpProof {
        match prove_table(image, code, chain, check) {
            Ok(table) => JumpProof::Table(table),
            // The shape of a table's jump, but the guard that bounds it may be in an earlier
            // block of the chain than the one tried first.
            Err(true) => JumpProof::Unresolved { table_like: true, needs: 0, settled: false, pointer: false },
            Err(false) => {
                JumpProof::Unresolved { table_like: false, needs: 0, settled: true, pointer: false }
            }
        }
    }

    fn block_effect(_bytes: &[u8], _va: u64, _reg: u8, _win64: bool) -> RegEffect {
        RegEffect::Set(RegFact::Unknown)
    }

    fn unwind_depth(_image: &Image, _hint: &FuncHint) -> Option<(u32, i32)> {
        None
    }

    /// A function of one `bra` or `jmp` forwards to its target.
    fn thunk_shape(bytes: &[u8], va: u64) -> Option<Thunk> {
        let insn = fd_m68k::decode(bytes, va as u32).ok()?;
        match insn.flow {
            MFlow::Jump(target) if usize::from(insn.len) == bytes.len() => {
                Some(Thunk::Jump { target: Va(u64::from(target)) })
            }
            _ => None,
        }
    }
}

/// The instructions of the straight-line `bytes`, loaded at `va`, up to the first that does not
/// decode.
fn decode_block(bytes: &[u8], va: u64) -> Vec<Insn> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(rest) = bytes.get(at..).filter(|r| !r.is_empty()) {
        let Ok(insn) = fd_m68k::decode(rest, va.wrapping_add(at as u64) as u32) else { break };
        at += usize::from(insn.len);
        out.push(insn);
    }
    out
}

/// The most entries a table is taken to have when the code does not bound them.
const MAX_UNPROVEN_ENTRIES: u64 = 512;

/// A switch compiled to a table of 16-bit offsets from the table's own address:
///
/// ```text
///   cmp.l  d0,d3 ; bcs default      the guard: d0 is at most the constant in d3
///   add.l  d0,d0                    the selector scaled to a byte offset
///   move.w tbl(pc,d0.l),d0          the entry
///   jmp    tbl(pc,d0.w)             the target is tbl + entry
/// ```
///
/// The bound is proven when the guard is a long unsigned comparison of the selector with a
/// constant, on the path the chain follows, and nothing between it and the load but a doubling
/// changes the selector. Otherwise the table ends at its first implausible entry (heuristic).
///
/// `Err(true)` says the jump has the shape but the table could not be proven from this chain.
fn prove_table<'a>(
    image: &Image,
    code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
    chain: &[ChainBlock],
    check: &mut dyn TargetCheck,
) -> Result<TableProof, bool> {
    let (last, earlier) = chain.split_last().ok_or(false)?;
    let (bytes, va) = code(last.start, last.end).ok_or(false)?;
    let tail = decode_block(bytes, va);
    let shape = table_shape(&tail).ok_or(false)?;
    prove_shaped(image, code, earlier, &tail, shape, check).ok_or(true)
}

/// What the last two instructions of a block say about a jump table.
struct Shape {
    table_va: u64,
    load: Insn,
    /// The index register of the load.
    lx: fd_m68k::Index,
}

/// The `move.w tbl(pc,dn.l),dm ; jmp tbl(pc,dm.w)` that ends `tail`.
fn table_shape(tail: &[Insn]) -> Option<Shape> {
    let jmp = *tail.last()?;
    let Operand::Ea(Ea::Indexed(j)) = jmp.ops[0] else { return None };
    let (Base::Pc(pc), Some(jx), None) = (j.base, j.index, j.mem) else { return None };
    if jmp.op != Op::Jmp || jx.long || jx.scale != 1 || jx.reg >= 8 {
        return None;
    }
    let table_va = u64::from(pc.wrapping_add(j.disp as u32));
    let load = *tail.get(tail.len().checked_sub(2)?)?;
    let (Operand::Ea(Ea::Indexed(l)), Operand::Ea(Ea::D(dst))) = (load.ops[0], load.ops[1]) else {
        return None;
    };
    let (Base::Pc(q), Some(lx), None) = (l.base, l.index, l.mem) else { return None };
    if load.op != Op::Move
        || load.size != Size::Word
        || dst != jx.reg
        || lx.reg >= 8
        || u64::from(q.wrapping_add(l.disp as u32)) != table_va
    {
        return None;
    }
    Some(Shape { table_va, load, lx })
}

fn prove_shaped<'a>(
    image: &Image,
    code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
    earlier: &[ChainBlock],
    tail: &[Insn],
    shape: Shape,
    check: &mut dyn TargetCheck,
) -> Option<TableProof> {
    let Shape { table_va, load, lx } = shape;
    // The instructions before the load, in order, each with the block it is in and how the chain
    // leaves that block.
    let mut before: Vec<(Insn, Option<ChainExit>)> = Vec::new();
    for block in earlier {
        let (bytes, va) = code(block.start, block.end)?;
        let insns = decode_block(bytes, va);
        let n = insns.len();
        before.extend(
            insns.into_iter().enumerate().map(|(i, insn)| (insn, (i + 1 == n).then_some(block.exit))),
        );
    }
    let tail_len = tail.len() - 2;
    before.extend(tail[..tail_len].iter().map(|&insn| (insn, None)));
    let entries = guard_entries(&before, lx.reg, lx.long, lx.scale);
    let entry = EntryEncoding::relative(2, Va(table_va));
    let at = |i: u64| image.read_u16(table_va + 2 * i).map(|raw| entry.decode(u64::from(raw)).0);
    let (targets, truncated) = match entries {
        Some(n) => {
            let targets: Option<Vec<u64>> = (0..n).map(at).collect();
            let targets = targets?;
            if !targets.iter().all(|&t| check.plausible_target(t, false)) {
                return None;
            }
            (targets, false)
        }
        None => {
            if !check.unproven_tables() {
                return None;
            }
            let end =
                check.next_table(table_va).map_or(MAX_UNPROVEN_ENTRIES, |n| (n.saturating_sub(table_va)) / 2);
            let mut targets = Vec::new();
            for i in 0..end.min(MAX_UNPROVEN_ENTRIES) {
                match at(i) {
                    Some(t) if check.plausible_target(t, true) => targets.push(t),
                    _ => break,
                }
            }
            if targets.is_empty() {
                return None;
            }
            (targets, true)
        }
    };
    let len = 2 * targets.len() as u64;
    Some(TableProof {
        table_va,
        entry,
        load_va: u64::from(load.pc),
        targets,
        truncated,
        extent: [(table_va, len), (0, 0)],
        needs: 0,
    })
}

/// The number of entries the guard on the path to the table leaves reachable, when the code proves
/// it: `before` is the straight path up to the table load, which indexes with `reg` (`long`: the
/// whole register) scaled by `scale`, and reads 2-byte entries.
fn guard_entries(before: &[(Insn, Option<ChainExit>)], reg: u8, long: bool, scale: u8) -> Option<u64> {
    if !long {
        return None;
    }
    let mut factor = u64::from(scale);
    let mut i = before.len();
    while i > 0 {
        i -= 1;
        let (insn, exit) = before[i];
        if let (Op::Bcc, Some(exit @ (ChainExit::Taken | ChainExit::NotTaken))) = (insn.op, exit)
            && i > 0
            && factor == 2
            && let Some(max) = guard_max(&before[..i], reg, insn.cond, exit == ChainExit::Taken)
        {
            return Some(u64::from(max) + 1);
        }
        match insn.op {
            Op::Add
                if insn.size == Size::Long
                    && insn.ops[0] == Operand::Ea(Ea::D(reg))
                    && insn.ops[1] == Operand::Ea(Ea::D(reg)) =>
            {
                factor = factor.checked_mul(2)?;
                continue;
            }
            Op::Cmp | Op::Cmpi | Op::Cmpa | Op::Bcc => continue,
            _ => {}
        }
        if clobbers(&insn, reg) {
            return None;
        }
    }
    None
}

/// Whether `insn` may write the data register `reg`.
fn clobbers(insn: &Insn, reg: u8) -> bool {
    if matches!(insn.flow, MFlow::Call(_) | MFlow::CallIndirect) && reg < 2 {
        return true;
    }
    insn.operands().any(|op| match *op {
        Operand::Ea(Ea::D(r)) => r == reg && !matches!(insn.op, Op::Tst | Op::Btst),
        Operand::RegList(mask) => mask & (1 << reg) != 0,
        _ => false,
    }) || matches!(insn.op, Op::Mulu | Op::Muls | Op::Divu | Op::Divs | Op::Exg | Op::Swap)
}

/// The largest value of `reg` (unsigned) the path allows, from the comparison that precedes the
/// branch `cond` (taken or not) at the end of `before`.
fn guard_max(before: &[(Insn, Option<ChainExit>)], reg: u8, cond: Cond, taken: bool) -> Option<u32> {
    let (cmp, _) = *before.last()?;
    if cmp.size != Size::Long {
        return None;
    }
    // Flags are those of `a - b`; (`a` is the destination, `b` the source).
    let (rs_is_a, n) = match (cmp.op, cmp.ops[0], cmp.ops[1]) {
        (Op::Cmpi | Op::Cmp, Operand::Ea(Ea::Imm(imm)), Operand::Ea(Ea::D(d))) if d == reg => {
            (true, imm.value as u32)
        }
        (Op::Cmp, Operand::Ea(Ea::D(s)), Operand::Ea(Ea::D(d))) if s == reg && d != reg => {
            (false, constant_in(&before[..before.len() - 1], d)?)
        }
        _ => return None,
    };
    let cond = if taken {
        cond
    } else {
        match cond {
            Cond::Hi => Cond::Ls,
            Cond::Ls => Cond::Hi,
            Cond::Cc => Cond::Cs,
            Cond::Cs => Cond::Cc,
            _ => return None,
        }
    };
    // `a > b`, `a >= b`, `a < b`, `a <= b` on unsigned values, as the path leaves them true.
    match (cond, rs_is_a) {
        (Cond::Ls, true) | (Cond::Cc, false) => Some(n),
        (Cond::Cs, true) | (Cond::Hi, false) => n.checked_sub(1),
        _ => None,
    }
}

/// The constant the data register `reg` holds after `before`: set by the nearest write, which
/// must be `moveq #n` or `move.l #n`.
fn constant_in(before: &[(Insn, Option<ChainExit>)], reg: u8) -> Option<u32> {
    for &(insn, _) in before.iter().rev() {
        match (insn.op, insn.ops[0], insn.ops[1]) {
            (Op::Moveq, Operand::Quick(v), Operand::Ea(Ea::D(d))) if d == reg => return Some(v as u32),
            (Op::Move, Operand::Ea(Ea::Imm(imm)), Operand::Ea(Ea::D(d)))
                if d == reg && insn.size == Size::Long =>
            {
                return Some(imm.value as u32);
            }
            _ if clobbers(&insn, reg) => return None,
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The flow of every instruction of `bytes`, loaded at `va`.
    fn flows(bytes: &[u8], va: u64) -> Vec<(u32, Flow)> {
        let mut cursor = M68k::cursor(bytes, va);
        let mut out = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let step = cursor.step();
            out.push((at as u32, step.flow));
            if step.len == 0 {
                break;
            }
            at += step.len as usize;
        }
        out
    }

    fn ops(bytes: &[u8]) -> Vec<Option<StackOp>> {
        let mut cursor = M68k::cursor(bytes, 0x1000);
        let mut out = Vec::new();
        while cursor.pos < bytes.len() {
            if cursor.step().len == 0 {
                break;
            }
            out.push(cursor.stack_op());
        }
        out
    }

    #[test]
    fn classifies_control_flow() {
        // bsr.s +4; bra.s +2; beq.s -2; jmp (a0); jsr (a0); rts; rte; illegal; nop
        let code = [
            0x61, 0x04, 0x60, 0x02, 0x67, 0xFE, 0x4E, 0xD0, 0x4E, 0x90, 0x4E, 0x75, 0x4E, 0x73, 0x4A, 0xFC,
            0x4E, 0x71,
        ];
        assert_eq!(
            flows(&code, 0x1000),
            [
                (0, Flow::Call(0x1006)),
                (2, Flow::Jump(0x1006)),
                (4, Flow::CondJump(0x1004)),
                (6, Flow::JumpIndirect),
                (8, Flow::CallIndirect),
                (10, Flow::Return),
                (12, Flow::Stop),
                (14, Flow::Trap(Trap::Undefined)),
                (16, Flow::Next),
            ]
        );
        assert_eq!(flows(&[0x4E], 0)[0].1, Flow::Invalid);
    }

    #[test]
    fn stack_effects_of_a_gcc_prologue_and_epilogue() {
        // link a5,#-8; movem.l d2-d3/a2,-(sp); move.l d0,-(sp); lea 4(sp),sp; movem.l (sp)+,d2-d3/a2;
        // unlk a5; rts; addq.l #4,sp; subq.w #2,sp; lea -6(a5),sp
        let code = [
            0x4E, 0x55, 0xFF, 0xF8, 0x48, 0xE7, 0x30, 0x20, 0x2F, 0x00, 0x4F, 0xEF, 0x00, 0x04, 0x4C, 0xDF,
            0x04, 0x0C, 0x4E, 0x5D, 0x4E, 0x75, 0x58, 0x8F, 0x55, 0x4F, 0x4F, 0xED, 0xFF, 0xFA,
        ];
        use StackOp::*;
        assert_eq!(
            ops(&code),
            [
                Some(Link(8)),
                Some(Grow(12)),
                Some(Grow(4)),
                Some(Grow(-4)),
                Some(Grow(-12)),
                Some(Unlink),
                None,
                Some(Grow(-4)),
                Some(Grow(2)),
                Some(FromFrame(-6)),
            ]
        );
    }

    #[test]
    fn padding_is_runs_of_nops_and_fill() {
        assert_eq!(M68k::padding_len(&[0x4E, 0x71, 0x4E, 0x71, 0x4E, 0x75]), 4);
        assert_eq!(M68k::padding_len(&[0xFF, 0xFF, 0xFF, 0xFF]), 4);
        assert_eq!(M68k::padding_len(&[0x00, 0x00, 0x00, 0x00, 0x4E, 0x75]), 4);
        assert_eq!(M68k::padding_len(&[0x00, 0x00, 0x4E, 0x75]), 0);
        assert_eq!(M68k::padding_len(&[0x4E, 0x75]), 0);
    }

    #[test]
    fn thunks_and_address_operands() {
        // bra.w +0x100 ; jmp (abs).l
        let bra = [0x60, 0x00, 0x01, 0x00];
        assert_eq!(M68k::thunk_shape(&bra, 0x2000), Some(Thunk::Jump { target: Va(0x2102) }));
        let jmp = [0x4E, 0xF9, 0x00, 0xF8, 0x12, 0x34];
        assert_eq!(M68k::thunk_shape(&jmp, 0x2000), Some(Thunk::Jump { target: Va(0xF81234) }));
        assert_eq!(M68k::thunk_shape(&[0x4E, 0x75], 0x2000), None);
        // lea (abs).l,a0 ; lea 8(pc),a1 ; move.l #$12345,d0
        let code =
            [0x41, 0xF9, 0x00, 0x20, 0x00, 0x10, 0x43, 0xFA, 0x00, 0x08, 0x20, 0x3C, 0x00, 0x01, 0x23, 0x45];
        let mut cursor = M68k::cursor(&code, 0x3000);
        let mut seen = Vec::new();
        for _ in 0..3 {
            cursor.step();
            seen.push((cursor.address_operand(false), cursor.address_operand(true)));
        }
        assert_eq!(
            seen,
            [(Some(0x20_0010), Some(0x20_0010)), (Some(0x3010), Some(0x3010)), (None, Some(0x12345))]
        );
    }

    #[test]
    fn zero_words_are_suspicious() {
        let mut cursor = M68k::cursor(&[0x00, 0x00, 0x00, 0x00, 0x4E, 0x75], 0);
        cursor.step();
        assert!(cursor.suspicious(false));
        cursor.step();
        assert!(!cursor.suspicious(false));
    }
}
