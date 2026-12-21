//! Motorola 68000 family: instruction classification over `fd-m68k`'s decoder, padding, the
//! stack effect of an instruction, and the shapes discovery recognises.
//!
//! Jump tables are recovered for the one shape compilers for the Amiga emit (`move.w
//! tbl(pc,dn.l),dm` then `jmp tbl(pc,dm.w)`, see [`prove_table`]). The library-call pattern
//! `jsr -n(a6)` is an indirect call here; the pipeline names it from the user's `.fd` files.

use fd_core::{EntryEncoding, Va};
use fd_image::{FuncHint, Image};
use fd_m68k::{Base, Cond, Ea, Flow as MFlow, Insn, Model, Op, Operand, Size, decode, decode_for};

use crate::isa::{
    ChainBlock, ChainExit, Cursor, Flow, Isa, JumpProof, RegEffect, RegFact, StackOp, Step, TableProof,
    TargetCheck, Trap,
};
use crate::program::Thunk;

/// The m68k for one CPU model, given as [`model_number`] of it. The model is a parameter of the
/// type because the instruction-set interface is made of functions with no state: every decode of
/// discovery follows it, and the lifter must follow the same one.
pub(crate) struct M68k<const CPU: u8>;

impl<const CPU: u8> M68k<CPU> {
    const MODEL: Model = model_of_number(CPU);
}

/// The number that stands for `model` as the parameter of [`M68k`] (a const parameter cannot be an
/// enum): the family union (the default) `0`, the 68000 `1`, the 68010 `2`.
pub(crate) const fn model_number(model: Model) -> u8 {
    match model {
        Model::M68020Plus => 0,
        Model::M68000 => 1,
        Model::M68010 => 2,
    }
}

const fn model_of_number(number: u8) -> Model {
    match number {
        1 => Model::M68000,
        2 => Model::M68010,
        _ => Model::M68020Plus,
    }
}

/// The register number of `a5`, which compilers for the Amiga use as the frame pointer, and of
/// `a7`, the stack pointer, in the decoder's numbering (`An` is `8 + n`).
const A5: u8 = 13;
const SP: u8 = 15;

pub(crate) struct M68kCursor<'a> {
    model: Model,
    bytes: &'a [u8],
    va: u64,
    pos: usize,
    insn: Option<Insn>,
    /// The two instructions decoded before it since the last `seek`.
    before: [Option<Insn>; 2],
    /// The `rts` just decoded ends a [`fd_m68k::ReturnCall`].
    return_call: bool,
    /// The word just stepped over is one the CPU model lacks, or takes an exception at (see
    /// [`M68kCursor::invalid`]).
    reserved: bool,
}

impl Cursor for M68kCursor<'_> {
    fn seek(&mut self, offset: usize) {
        self.pos = offset;
        self.before = [None, None];
    }

    fn step(&mut self) -> Step {
        let at = self.pos;
        self.reserved = false;
        let Some(rest) = self.bytes.get(at..) else { return self.invalid(&[], 0) };
        let pc = self.va.wrapping_add(at as u64) as u32;
        if let Some(len) = alignment_filler(rest, pc) {
            // What a compiler puts between a function that ends in a call that does not return
            // and the next one: control does not go on into it (a `Break`: it proves nothing about
            // the call).
            self.pos = at + len;
            self.insn = None;
            self.return_call = false;
            self.before = [None, None];
            return Step { len: len as u32, flow: Flow::Trap(Trap::Break) };
        }
        let Ok(insn) = decode_for(self.model, rest, pc) else { return self.invalid(rest, pc) };
        self.pos = at + usize::from(insn.len);
        // `pea cont(pc) ; move.l callee,-(a7) ; rts` calls the callee and goes on at `cont`: the
        // `rts` is a jump there.
        let continuation = match self.before {
            [Some(pea), Some(push)] if insn.op == Op::Rts => fd_m68k::return_call(&pea, &push, &insn),
            _ => None,
        };
        self.return_call = continuation.is_some();
        self.before = [self.before[1], Some(insn)];
        self.insn = Some(insn);
        if let Some(call) = continuation {
            return Step { len: u32::from(insn.len), flow: Flow::Jump(u64::from(call.continuation)) };
        }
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

    fn jump_operand(&self) -> Option<u64> {
        let insn = self.insn.as_ref()?;
        match (insn.op, insn.ops[0]) {
            (Op::Jmp, Operand::Ea(Ea::AbsL(a))) => Some(u64::from(a)),
            _ => None,
        }
    }

    fn suspicious(&self, _relaxed: bool, supervisor: bool) -> bool {
        if self.reserved {
            return true;
        }
        let Some(insn) = self.insn.as_ref() else { return false };
        if self.odd_branch() || self.data_word() {
            return true;
        }
        match insn.op {
            // `rte` is not here: a program installs handlers of its own (an interrupt, a trap), and
            // they end with it; the other privileged instructions are what data decodes to.
            Op::Reset | Op::Stop | Op::Movec | Op::Moves | Op::Pmove(_) | Op::Pflusha | Op::Pflush => {
                !supervisor
            }
            Op::Bkpt | Op::Illegal => true,
            // `00 00 xx xx`, what zero bytes decode to: `ori.b #0,d0`.
            Op::Ori => matches!(
                (insn.ops[0], insn.ops[1]),
                (Operand::Ea(Ea::Imm(imm)), Operand::Ea(Ea::D(0))) if imm.value == 0
            ),
            _ => insn.flow == MFlow::Undefined,
        }
    }

    fn odd_branch(&self) -> bool {
        self.model.before_68020() && self.insn.as_ref().is_some_and(odd_branch)
    }

    fn data_word(&self) -> bool {
        let Some(insn) = self.insn.as_ref() else { return false };
        if !self.model.before_68020() || !insn.operands().any(|op| matches!(op, Operand::Ea(Ea::Indexed(_))))
        {
            return false;
        }
        let at = u64::from(insn.pc).wrapping_sub(self.va) as usize;
        // The family reads the word another way, or refuses it: the model reads the brief format
        // whatever bit 8 and the scale say.
        self.bytes.get(at..).is_some_and(|rest| decode(rest, insn.pc).map_or(true, |family| family != *insn))
    }

    fn step_over_exception(&mut self) -> Option<u32> {
        let at = self.pos;
        let pc = self.va.wrapping_add(at as u64) as u32;
        let len = exception_len(self.model, self.bytes.get(at..)?, pc)?;
        self.pos = at + len;
        self.reserved = true;
        Some(len as u32)
    }

    fn stack_op(&mut self) -> Option<StackOp> {
        // The two pushes of the call are popped, the callee's return pops the address pushed first.
        if self.return_call {
            return Some(StackOp::Grow(-8));
        }
        stack_op(self.insn.as_ref()?)
    }
}

impl M68kCursor<'_> {
    /// What stands where the model's decoder refuses `rest`. An instruction of the family that the
    /// model lacks (a 68000 and `unpk`, a bit field, an FPU word...) is a trap: a 68000 takes its
    /// illegal-instruction exception at that word and nothing after it runs. Flow stops there and
    /// the instruction's extension words stay with it, but the code before it is still code: the
    /// function is found, and the lifter turns the stop into a trap of kind `illegal`. It is
    /// `Break` and not `Undefined` (premise: no noreturn evidence from a CPU the program may not
    /// have been written for), and a candidate that holds one is rejected (`suspicious`): data
    /// decodes to the family's words by chance. Any other refusal is invalid on every model (a line A
    /// word and a line F word the family refuses too are, for the explorer: [`Cursor::step_over_exception`]).
    fn invalid(&mut self, rest: &[u8], pc: u32) -> Step {
        self.insn = None;
        self.return_call = false;
        self.before = [None, None];
        if let Some(len) = reserved_len(self.model, rest, pc) {
            self.pos += len;
            self.reserved = true;
            return Step { len: len as u32, flow: Flow::Trap(Trap::Break) };
        }
        Step { len: 0, flow: Flow::Invalid }
    }
}

/// A `bra`, `bsr` or `bcc` whose target is an odd address. The 68000 model decodes it as what the
/// processor does (an address error where it is taken, so `bcc` goes on and no edge leads to the
/// target): with the edge gone, discovery no longer sees the jump to an odd address that rejects a
/// candidate, so the instruction itself says it is data (text decodes to many of them).
fn odd_branch(insn: &Insn) -> bool {
    matches!(insn.op, Op::Bra | Op::Bsr | Op::Bcc)
        && matches!(insn.ops[0], Operand::Target(target) if target & 1 != 0)
}

/// The length of the word at the start of `bytes` when `model` takes an exception at it that the
/// family's decoder has no instruction for: line A, and line F words the family refuses (a word
/// of the family that `model` lacks is [`reserved_len`], a trap that the cursor steps over as
/// any other instruction).
fn exception_len(model: Model, bytes: &[u8], pc: u32) -> Option<usize> {
    fd_m68k::fault(model, bytes, pc).map(|_| 2)
}

/// The length of the family's instruction at the start of `bytes` when `model` lacks it.
fn reserved_len(model: Model, bytes: &[u8], pc: u32) -> Option<usize> {
    if !fd_m68k::lacks(model, bytes, pc) {
        return None;
    }
    // The family's decoder on purpose: the word is one the model refuses.
    fd_m68k::decode(bytes, pc).ok().map(|insn| usize::from(insn.len))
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

impl<const CPU: u8> Isa for M68k<CPU> {
    type Cursor<'a> = M68kCursor<'a>;
    const OVERLAPPING_ENTRIES: bool = true;
    const DETACHED_CODE_IS_CODE: bool = true;
    const RELATIVE_POINTER_TAIL_CALLS: bool = true;
    const EXCEPTION_RETURN_ENDS_CODE: bool = true;
    const ODD_ADDRESSES: bool = false;
    const RETRY_BEHIND_ZERO_WORD: bool = Self::MODEL.before_68020();
    const JUMP_STUB_LEN: u32 = if Self::MODEL.before_68020() { 6 } else { 0 };

    fn starts_like_data(bytes: &[u8]) -> bool {
        bytes.first() == Some(&0)
    }
    const CALLED_FUNCTION_BEATS_GAP_CANDIDATE: bool = Self::MODEL.before_68020();
    const PADDING_BEFORE_ABSOLUTE_CANDIDATES: bool = false;

    /// Twelve printable characters in a row, mostly letters, with no `rts` or `unlk` among them (the
    /// end of the function that precedes, whose bytes are printable too): the register numbers
    /// and sizes that instruction words hold are small values, which no character of a string is.
    fn text_at(bytes: &[u8]) -> bool {
        let Some(text) = bytes.get(..12).filter(|t| t.iter().all(|b| (0x20..0x7f).contains(b))) else {
            return false;
        };
        let ends = text.as_chunks::<2>().0.iter().any(|w| matches!(w, [0x4e, 0x75 | 0x5d | 0x5e]));
        !ends && text.iter().filter(|b| b.is_ascii_alphabetic()).count() >= 6
    }

    fn cursor<'a>(bytes: &'a [u8], va: u64) -> M68kCursor<'a> {
        M68kCursor {
            model: Self::MODEL,
            bytes,
            va,
            pos: 0,
            insn: None,
            before: [None, None],
            return_call: false,
            reserved: false,
        }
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
        facts: &dyn Fn(u8) -> RegFact,
        check: &mut dyn TargetCheck,
    ) -> JumpProof {
        match prove_table(Self::MODEL, image, code, chain, facts, check) {
            Ok(table) => JumpProof::Table(table),
            // The shape of a table's jump, but the guard that bounds it may be in an earlier
            // block of the chain than the one tried first, or the register that holds the table's
            // address is set before the chain.
            Err(Miss::Unproven { needs }) => {
                JumpProof::Unresolved { table_like: true, needs, settled: false, pointer: false }
            }
            Err(Miss::NoShape) => JumpProof::Unresolved {
                table_like: false,
                needs: 0,
                settled: true,
                pointer: pointer_jump(Self::MODEL, code, chain),
            },
        }
    }

    fn block_effect(bytes: &[u8], va: u64, reg: u8, _win64: bool) -> RegEffect {
        let reg = usize::from(reg & 15);
        let insns = decode_block(Self::MODEL, bytes, va);
        let decoded: usize = insns.iter().map(|i| usize::from(i.len)).sum();
        if decoded != bytes.len() {
            return RegEffect::Set(RegFact::Unknown);
        }
        let mut effect = RegEffect::Keep;
        for insn in &insns {
            if let Some(value) = constant_written(insn, reg) {
                effect = RegEffect::Set(RegFact::Const(u64::from(value)));
            } else if writes(insn, reg) {
                effect = RegEffect::Set(RegFact::Unknown);
            }
        }
        effect
    }

    fn unwind_depth(_image: &Image, _hint: &FuncHint) -> Option<(u32, i32)> {
        None
    }

    /// A function of one `bra` or `jmp` forwards to its target.
    fn thunk_shape(bytes: &[u8], va: u64) -> Option<Thunk> {
        let insn = decode_for(Self::MODEL, bytes, va as u32).ok()?;
        match insn.flow {
            MFlow::Jump(target) if usize::from(insn.len) == bytes.len() => {
                Some(Thunk::Jump { target: Va(u64::from(target)) })
            }
            _ => None,
        }
    }
}

/// The length of the run of `nop` and zero words at the start of `bytes` (at address `pc`) that
/// fills up to a 4-byte boundary, when it has both a `nop` and a zero word: the alignment
/// filler between two functions (`nop` then a zero word). A run that ends off the boundary is
/// code. So is a run of `nop`s alone, on any boundary: hand-written code waits with them (a delay
/// routine is `nop ; nop ; rts`). A run of zero words alone is what data decodes to
/// (`ori.b #0,d0`: see `Cursor::suspicious`), not filler.
fn alignment_filler(bytes: &[u8], pc: u32) -> Option<usize> {
    let mut len = 0;
    let (mut nops, mut zeros) = (0, 0);
    while let Some(w) = bytes.get(len..len + 2) {
        match w {
            [0x4E, 0x71] => nops += 1,
            [0, 0] => zeros += 1,
            _ => break,
        }
        len += 2;
    }
    (nops > 0 && zeros > 0 && pc.wrapping_add(len as u32).is_multiple_of(4)).then_some(len)
}

/// The instructions of the straight-line `bytes`, loaded at `va`, up to the first that does not
/// decode.
fn decode_block(model: Model, bytes: &[u8], va: u64) -> Vec<Insn> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(rest) = bytes.get(at..).filter(|r| !r.is_empty()) {
        let Ok(insn) = decode_for(model, rest, va.wrapping_add(at as u64) as u32) else { break };
        at += usize::from(insn.len);
        out.push(insn);
    }
    out
}

/// Whether the jump that ends `chain` is a jump to the address a register holds (`jmp (an)`) or
/// `jmp -n(an)` with `n` a library vector offset (a multiple of 6, at least 6): neither is the jump
/// of a table. With the stack as the function found it, the routine runs another one in place of
/// its own return: a tail call, through the routine's address or through the library base held in
/// `an`.
fn pointer_jump<'a>(
    model: Model,
    code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
    chain: &[ChainBlock],
) -> bool {
    let Some(last) = chain.last() else { return false };
    let Some((bytes, va)) = code(last.start, last.end) else { return false };
    let Some(jmp) = decode_block(model, bytes, va).pop() else { return false };
    matches!(
        (jmp.op, jmp.ops[0]),
        (Op::Jmp, Operand::Ea(Ea::Disp(_, d))) if d <= -6 && d % 6 == 0
    ) || matches!((jmp.op, jmp.ops[0]), (Op::Jmp, Operand::Ea(Ea::Ind(r))) if r != SP)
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
/// Two variations are the same table. The entries may be offsets from the `jmp`'s own base rather
/// than from the table (FileComp: `jmp tbl+2(pc,d0.w)` with the table right after the jump). The load
/// may index with the low word of the register (`move.w tbl(pc,d0.w),d0`) when the doubling is an
/// `add.w` and the guard leaves the doubled value below `0x8000`, so that the word is the whole
/// register.
///
/// Why a jump is not proven to be a table.
#[derive(Clone, Copy)]
enum Miss {
    /// It has not the shape of a table's jump.
    NoShape,
    /// It has the shape but the table could not be proven from this chain; `needs` are the
    /// registers (a bit per register) whose value before the chain would complete the proof.
    Unproven { needs: u32 },
}

const UNPROVEN: Miss = Miss::Unproven { needs: 0 };

fn prove_table<'a>(
    model: Model,
    image: &Image,
    code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
    chain: &[ChainBlock],
    facts: &dyn Fn(u8) -> RegFact,
    check: &mut dyn TargetCheck,
) -> Result<TableProof, Miss> {
    let (last, earlier) = chain.split_last().ok_or(Miss::NoShape)?;
    let (bytes, va) = code(last.start, last.end).ok_or(Miss::NoShape)?;
    let tail = decode_block(model, bytes, va);
    let shape = table_shape(&tail).ok_or(Miss::NoShape)?;
    prove_shaped(model, image, code, earlier, &tail, shape, facts, check)
}

/// Where the table is, and what indexes it.
enum TableAt {
    /// `tbl(pc,dn.l)`: a constant address; the selector is `lx`.
    Pc { va: u64, lx: fd_m68k::Index },
    /// `disp(an,xn)`: one of the two registers holds the table's address (less `disp`) and the
    /// other is the selector. Each candidate is (the register that holds the address, the selector,
    /// whether the selector is the load's base register).
    Regs { disp: i32, candidates: [Option<(u8, fd_m68k::Index, bool)>; 2] },
}

/// What the last two instructions of a block say about a jump table.
struct Shape {
    table: TableAt,
    /// The address the entries are offsets from: the `jmp`'s base (the table's, usually).
    jump_base: u64,
    load: Insn,
}

/// The `move.w tbl(pc,dn.l),dm ; jmp tbl(pc,dm.w)` that ends `tail`; `dm` may be an address
/// register (`movea.w tbl(pc,dn.l),a1 ; jmp tbl(pc,a1.w)`). The load may also be `move.w
/// d(an,xn.l),dm` when a register holds the table's address.
fn table_shape(tail: &[Insn]) -> Option<Shape> {
    let jmp = *tail.last()?;
    let Operand::Ea(Ea::Indexed(j)) = jmp.ops[0] else { return None };
    let (Base::Pc(pc), Some(jx), None) = (j.base, j.index, j.mem) else { return None };
    if jmp.op != Op::Jmp || jx.long || jx.scale != 1 {
        return None;
    }
    let jump_base = u64::from(pc.wrapping_add(j.disp as u32));
    let load = *tail.get(tail.len().checked_sub(2)?)?;
    let (Operand::Ea(Ea::Indexed(l)), Operand::Ea(Ea::D(dst) | Ea::A(dst))) = (load.ops[0], load.ops[1])
    else {
        return None;
    };
    let into_data = matches!(load.ops[1], Operand::Ea(Ea::D(_)));
    if load.op != if into_data { Op::Move } else { Op::Movea } || load.size != Size::Word || dst != jx.reg {
        return None;
    }
    let table = match (l.base, l.index, l.mem) {
        (Base::Pc(q), Some(lx), None) => TableAt::Pc { va: u64::from(q.wrapping_add(l.disp as u32)), lx },
        (Base::A(base), Some(ix), None) => {
            let as_base = fd_m68k::Index { reg: base, long: true, scale: 1 };
            // The index register holds the address when it is a whole register.
            let address = (ix.long && ix.scale == 1).then_some((ix.reg, as_base, true));
            TableAt::Regs { disp: l.disp, candidates: [Some((base, ix, false)), address] }
        }
        _ => return None,
    };
    Some(Shape { table, jump_base, load })
}

fn prove_shaped<'a>(
    model: Model,
    image: &Image,
    code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
    earlier: &[ChainBlock],
    tail: &[Insn],
    shape: Shape,
    facts: &dyn Fn(u8) -> RegFact,
    check: &mut dyn TargetCheck,
) -> Result<TableProof, Miss> {
    let Shape { table, jump_base, load } = shape;
    // The instructions before the load, in order, each with the block it is in and how the chain
    // leaves that block.
    let mut before: Vec<(Insn, Option<ChainExit>)> = Vec::new();
    for block in earlier {
        let (bytes, va) = code(block.start, block.end).ok_or(UNPROVEN)?;
        let insns = decode_block(model, bytes, va);
        let n = insns.len();
        before.extend(
            insns.into_iter().enumerate().map(|(i, insn)| (insn, (i + 1 == n).then_some(block.exit))),
        );
    }
    let tail_len = tail.len() - 2;
    before.extend(tail[..tail_len].iter().map(|&insn| (insn, None)));
    let (table_va, lx, held_in_register, selector_base) = match table {
        TableAt::Pc { va, lx } => (va, lx, false, false),
        TableAt::Regs { disp, candidates } => {
            let mut needs = 0;
            let mut found = None;
            for (held, selector, base) in candidates.into_iter().flatten() {
                match constant_before(&before, usize::from(held), facts) {
                    Some(address) => {
                        found = Some((u64::from((address as u32).wrapping_add(disp as u32)), selector, base));
                        break;
                    }
                    None => needs |= 1 << held,
                }
            }
            let (va, selector, base) = found.ok_or(Miss::Unproven { needs })?;
            (va, selector, true, base)
        }
    };
    let entries = guard_entries(&before, lx.reg, lx.long, lx.scale);
    let entry = EntryEncoding::relative(2, Va(jump_base));
    let at = |i: u64| image.read_u16(table_va + 2 * i).map(|raw| entry.decode(u64::from(raw)).0);
    let (targets, truncated) = match entries {
        Some(n) => {
            let targets: Option<Vec<u64>> = (0..n).map(at).collect();
            let targets = targets.ok_or(UNPROVEN)?;
            if !targets.iter().all(|&t| check.plausible_target(t, false)) {
                return Err(UNPROVEN);
            }
            (targets, false)
        }
        None => {
            // A register that holds the table's address says nothing of the table's extent.
            if held_in_register || !check.unproven_tables() {
                return Err(UNPROVEN);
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
                return Err(UNPROVEN);
            }
            (targets, true)
        }
    };
    let len = 2 * targets.len() as u64;
    Ok(TableProof {
        table_va,
        entry,
        load_va: u64::from(load.pc),
        targets,
        truncated,
        extent: [(table_va, len), (0, 0)],
        needs: 0,
        selector_base,
    })
}

/// The number of entries the guard on the path to the table leaves reachable, when the code proves
/// it: `before` is the straight path up to the table load, which indexes with `reg` (`long`: the
/// whole register) scaled by `scale`, and reads 2-byte entries.
///
/// The guard is an unsigned comparison of a register with a constant (on its whole value, or on
/// its low byte or word) followed by the branch that leaves the table's path when it fails. From
/// there the value of every register that is a multiple of the guarded one is followed
/// (`move.l a0,d0 ; add.l a0,d0`: twice `a0`), up to the load: the table index must be exactly
/// twice the guarded value.
fn guard_entries(before: &[(Insn, Option<ChainExit>)], reg: u8, long: bool, scale: u8) -> Option<u64> {
    for i in (1..before.len()).rev() {
        let (insn, exit) = before[i];
        let (Op::Bcc, Some(exit @ (ChainExit::Taken | ChainExit::NotTaken))) = (insn.op, exit) else {
            continue;
        };
        let Some((guarded, size, max)) = guard_max(&before[..i], insn.cond, exit == ChainExit::Taken) else {
            continue;
        };
        // The selector may be rebased before it indexes: `subi.l #lo,dn` after a guard that holds
        // it between `lo` and `max` leaves it between zero and `max - lo`.
        let (mut start, mut max) = (i + 1, max);
        if let (Guarded::Reg(g), Size::Long) = (guarded, size)
            && let Some(j) = (i + 1..before.len()).find(|&j| writes(&before[j].0, g))
            && let Some(k) = subtracted_constant(&before[j].0, g)
            && max >= k
            && lower_bound(&before[..j], g).is_some_and(|(lo, _)| lo >= k)
        {
            (start, max) = (j + 1, max - k);
        }
        let factor =
            multiple_after_within(&before[start..], guarded, size, usize::from(reg), u64::from(max))?;
        // A word index is the whole register only while the doubled value is a positive word.
        if factor.checked_mul(u64::from(scale)) == Some(2) && (long || 2 * u64::from(max) < 0x8000) {
            return Some(u64::from(max) + 1);
        }
    }
    None
}

/// The register number (`d0..a7` as `0..16`) of a register operand.
fn reg_of(op: Operand) -> Option<usize> {
    match op {
        Operand::Ea(Ea::D(r) | Ea::A(r)) => Some(usize::from(r)),
        _ => None,
    }
}

/// What a guard bounds: a register, or a memory cell (`cmpi.b #3,7(sp)`).
#[derive(Clone, Copy)]
enum Guarded {
    Reg(usize),
    Mem(Ea),
}

/// Whether `ea` names a memory cell whose address does not change by being read.
fn is_cell(ea: Ea) -> bool {
    match ea {
        Ea::Ind(_) | Ea::Disp(..) | Ea::AbsW(_) | Ea::AbsL(_) => true,
        Ea::Indexed(ix) => ix.mem.is_none() && !matches!(ix.base, Base::Pc(_)),
        _ => false,
    }
}

/// What is known of a register while following a guarded value.
#[derive(Clone, Copy, Default)]
struct Track {
    /// The whole register is this many times the guarded value.
    times: Option<u64>,
    /// Its low bits (the width of the guard) are this many times the guarded value, the rest unknown.
    low: Option<u64>,
    /// The whole register is zero.
    zero: bool,
}

/// How many times the value the register `from` held holds the register `to` after `insns`, when
/// the instructions only copy, add and shift registers (`None` when it is not a whole multiple).
/// `size` is the width of the guarded value: a narrower one bounds the low bits of `from` only, and
/// reaches a whole register through a `move` of that size into a register known to be zero.
#[cfg(test)]
fn multiple_after(insns: &[(Insn, Option<ChainExit>)], from: Guarded, size: Size, to: usize) -> Option<u64> {
    multiple_after_within(insns, from, size, to, u64::MAX)
}

/// [`multiple_after`] for a guarded value of at most `max`: a word-sized doubling (`add.w d0,d0`)
/// leaves the register a multiple of it only while the result still fits in a positive word (the
/// register's upper half is zero, the whole register being that multiple).
fn multiple_after_within(
    insns: &[(Insn, Option<ChainExit>)],
    from: Guarded,
    size: Size,
    to: usize,
    max: u64,
) -> Option<u64> {
    let mut regs = [Track::default(); 16];
    match from {
        Guarded::Reg(r) if size == Size::Long => regs[r].times = Some(1),
        Guarded::Reg(r) => regs[r].low = Some(1),
        Guarded::Mem(_) => {}
    }
    // The memory cell of a guard in memory still holds the guarded value.
    let mut cell_intact = matches!(from, Guarded::Mem(_));
    // Long cells of the stack frame (register, displacement) the path has built, with their value.
    let mut cells: Vec<(u8, i16, Track)> = Vec::new();
    for &(insn, _) in insns {
        let long = insn.size == Size::Long;
        if let (Guarded::Mem(cell), true) = (from, cell_intact) {
            let load = match (insn.op, insn.ops[0], reg_of(insn.ops[1])) {
                (Op::Move, Operand::Ea(src), Some(d)) if src == cell => Some(d),
                _ => None,
            };
            if let Some(d) = load
                && ((size == Size::Long && long) || (insn.size == size && regs[d].zero))
            {
                regs[d] = Track { times: Some(1), ..Track::default() };
                continue;
            }
            cell_intact = !may_write_memory(&insn) && !ea_registers(cell).any(|r| clobbers(&insn, r));
        }
        if !multiple_cells(&mut cells, &mut regs, &insn, size) {
            multiple_step(&mut regs, &insn, size, long, max);
        }
    }
    regs[to].times
}

/// The long memory cells `clr.l d(an)`, `move.b dn,d+3(an)` and `move.l d(an),dm` pass a value
/// through (a byte zero-extended in the stack frame): applies `insn` to them. Returns whether the
/// instruction was one of these, and so needs no other handling.
fn multiple_cells(
    cells: &mut Vec<(u8, i16, Track)>,
    regs: &mut [Track; 16],
    insn: &Insn,
    size: Size,
) -> bool {
    let cell_of = |r: u8, d: i16| cells.iter().position(|c| (c.0, c.1) == (r, d));
    match (insn.op, insn.ops[0], insn.ops[1]) {
        (Op::Clr, Operand::Ea(Ea::Disp(r, d)), Operand::None) if insn.size == Size::Long => {
            match cell_of(r, d) {
                Some(i) => cells[i].2 = Track { zero: true, ..Track::default() },
                None => cells.push((r, d, Track { zero: true, ..Track::default() })),
            }
            true
        }
        (Op::Move, Operand::Ea(Ea::D(s)), Operand::Ea(Ea::Disp(r, d)))
            if insn.size == size && size != Size::Long =>
        {
            let base = d - 4 + size.bytes() as i16;
            let zeroed = cell_of(r, base).filter(|&i| cells[i].2.zero);
            match (zeroed, regs[usize::from(s)].low) {
                (Some(i), Some(k)) => cells[i].2 = Track { times: Some(k), ..Track::default() },
                _ => cells.retain(|c| c.0 != r || c.1 + 4 <= d || d + size.bytes() as i16 <= c.1),
            }
            true
        }
        (Op::Move, Operand::Ea(Ea::Disp(r, d)), Operand::Ea(Ea::D(dst)))
            if insn.size == Size::Long && cell_of(r, d).is_some() =>
        {
            let known = cells[cell_of(r, d).unwrap_or(0)].2;
            regs[usize::from(dst)] = Track { times: known.times, ..Track::default() };
            true
        }
        _ => {
            if may_write_memory(insn) {
                cells.clear();
            } else {
                cells.retain(|c| !clobbers(insn, usize::from(c.0)));
            }
            false
        }
    }
}

/// Whether `insn` is `andi #mask,dn` with the mask of exactly the width of a guard of `size`
/// (`$ff` for a byte, `$ffff` for a word): it keeps what the guard bounds and clears the rest.
fn is_mask_of(insn: &Insn, size: Size) -> bool {
    let mask = match size {
        Size::Byte => 0xff,
        Size::Word => 0xffff,
        _ => return false,
    };
    matches!(insn.ops[0], Operand::Ea(Ea::Imm(imm)) if imm.value as u32 == mask)
}

/// How one instruction changes what is known of the registers (see [`multiple_after`]).
fn multiple_step(regs: &mut [Track; 16], insn: &Insn, size: Size, long: bool, max: u64) {
    let insn = *insn;
    match (insn.op, reg_of(insn.ops[0]), reg_of(insn.ops[1])) {
        (Op::Cmp | Op::Cmpi | Op::Cmpa | Op::Bcc | Op::Tst, ..) => {}
        (Op::Move | Op::Movea, Some(s), Some(d)) if long => {
            regs[d] = Track { zero: false, ..regs[s] };
        }
        (Op::Move, Some(s), Some(d)) if size != Size::Long && insn.size == size => {
            let (low, zero) = (regs[s].low, regs[d].zero);
            regs[d] = Track { times: low.filter(|_| zero), low, zero: false };
        }
        (Op::Moveq, None, Some(d)) if matches!(insn.ops[0], Operand::Quick(0)) => {
            regs[d] = Track { zero: true, ..Track::default() };
        }
        (Op::Add | Op::Adda, Some(s), Some(d)) if long => {
            let times = regs[d].times.zip(regs[s].times).and_then(|(a, b)| a.checked_add(b));
            regs[d] = Track { times, ..Track::default() };
        }
        // `andi.l #$ff,dn` after a guard on the low byte (`#$ffff` for a word): the register is
        // that byte, zero-extended, as `moveq #0,dn ; move.b` makes it.
        (Op::Andi, None, Some(d)) if long && is_mask_of(&insn, size) => {
            regs[d] = Track { times: regs[d].low, low: regs[d].low, zero: false };
        }
        (Op::Add, Some(s), Some(d)) if insn.size == Size::Word && s == d => {
            let times =
                regs[d].times.and_then(|k| k.checked_mul(2)).filter(|k| max.saturating_mul(*k) < 0x8000);
            regs[d] = Track { times, ..Track::default() };
        }
        (Op::Lsl | Op::Asl, None, Some(d)) if long => {
            let times = match (regs[d].times, insn.ops[0]) {
                (Some(k), Operand::Quick(n)) if (0..32).contains(&n) => k.checked_shl(n as u32),
                _ => None,
            };
            regs[d] = Track { times, ..Track::default() };
        }
        _ => {
            for (r, slot) in regs.iter_mut().enumerate() {
                if clobbers(&insn, r) {
                    *slot = Track::default();
                }
            }
        }
    }
}

/// The registers an effective address reads (`d0..a7` as `0..16`).
fn ea_registers(ea: Ea) -> impl Iterator<Item = usize> {
    let (first, second) = match ea {
        Ea::Ind(r) | Ea::PostInc(r) | Ea::PreDec(r) | Ea::Disp(r, _) => (Some(usize::from(r)), None),
        Ea::Indexed(ix) => (
            match ix.base {
                Base::A(r) => Some(usize::from(r)),
                _ => None,
            },
            ix.index.map(|i| usize::from(i.reg)),
        ),
        _ => (None, None),
    };
    first.into_iter().chain(second)
}

/// Whether `insn` may write memory: it does not, for a comparison, a branch or an instruction whose
/// result goes to a register.
fn may_write_memory(insn: &Insn) -> bool {
    if matches!(insn.flow, MFlow::Call(_) | MFlow::CallIndirect) {
        return true;
    }
    if matches!(insn.op, Op::Cmp | Op::Cmpi | Op::Cmpa | Op::Tst | Op::Bcc | Op::Btst | Op::Lea | Op::Moveq) {
        return false;
    }
    !matches!(insn.ops[1], Operand::Ea(Ea::D(_) | Ea::A(_)))
        && !matches!(
            (insn.ops[0], insn.ops[1]),
            (Operand::Ea(Ea::D(_) | Ea::A(_)) | Operand::Quick(_), Operand::None)
        )
}

/// Whether `insn` may write the register `reg` (`d0..a7` as `0..16`).
fn clobbers(insn: &Insn, reg: usize) -> bool {
    if matches!(insn.flow, MFlow::Call(_) | MFlow::CallIndirect) && matches!(reg, 0 | 1 | 8 | 9) {
        return true;
    }
    insn.operands().any(|op| match *op {
        Operand::Ea(Ea::D(r) | Ea::A(r)) => usize::from(r) == reg && !matches!(insn.op, Op::Tst | Op::Btst),
        Operand::Ea(Ea::PostInc(r) | Ea::PreDec(r)) => usize::from(r) == reg,
        Operand::RegList(mask) => mask & (1 << reg) != 0,
        _ => false,
    }) || matches!(insn.op, Op::Mulu | Op::Muls | Op::Divu | Op::Divs | Op::Exg | Op::Swap)
}

/// Whether a signed comparison of the register `guarded` with `n` bounds it as an unsigned one:
/// the comparison is long, `n` is a positive 32-bit value, and the path has shown the register
/// non-negative (see [`non_negative`]).
fn signed_bound_applies(before: &[(Insn, Option<ChainExit>)], guarded: Guarded, size: Size, n: u32) -> bool {
    let (Guarded::Reg(reg), Size::Long, true) = (guarded, size, n < 0x8000_0000) else { return false };
    let path = &before[..before.len().saturating_sub(1)];
    non_negative(path, reg) || matches!(lower_bound(path, reg), Some((lo, true)) if lo < 0x8000_0000)
}

/// The constant the path that ends with `before` shows the long register `reg` to be at least, and
/// whether that bound is a signed one: `cmpi.l #lo,reg` and the branch that leaves the path when
/// the register is smaller (`blt` or `bcs` not taken, `bge` or `bcc` taken), with nothing after
/// the branch that writes the register.
fn lower_bound(before: &[(Insn, Option<ChainExit>)], reg: usize) -> Option<(u32, bool)> {
    for i in (1..before.len()).rev() {
        let (insn, exit) = before[i];
        let (Op::Bcc, Some(exit @ (ChainExit::Taken | ChainExit::NotTaken))) = (insn.op, exit) else {
            if writes(&insn, reg) {
                return None;
            }
            continue;
        };
        let held = match (insn.cond, exit) {
            (Cond::Lt, ChainExit::NotTaken) | (Cond::Ge, ChainExit::Taken) => Some(true),
            (Cond::Cs, ChainExit::NotTaken) | (Cond::Cc, ChainExit::Taken) => Some(false),
            _ => None,
        };
        let (cmp, _) = before[i - 1];
        if let (Some(signed), Op::Cmpi, Size::Long, Operand::Ea(Ea::Imm(imm)), Operand::Ea(Ea::D(r))) =
            (held, cmp.op, cmp.size, cmp.ops[0], cmp.ops[1])
            && usize::from(r) == reg
        {
            return Some((imm.value as u32, signed));
        }
    }
    None
}

/// The constant `insn` subtracts from the long register `reg` (`subi.l #n,reg`, `subq.l #n,reg`).
fn subtracted_constant(insn: &Insn, reg: usize) -> Option<u32> {
    if insn.size != Size::Long
        || reg_of(insn.ops[1]) != Some(reg)
        || !matches!(insn.ops[1], Operand::Ea(Ea::D(_)))
    {
        return None;
    }
    match (insn.op, insn.ops[0]) {
        (Op::Subi, Operand::Ea(Ea::Imm(imm))) => Some(imm.value as u32),
        (Op::Subq, Operand::Quick(n)) => u32::try_from(n).ok(),
        _ => None,
    }
}

/// Whether the path that ends with `before` leaves the long register `reg` non-negative: the last
/// instruction to write it set the flags from its result (`sub.l d1,d0`, `move.l`, `tst.l`) and a
/// branch on `N` that the path passes (`bmi` not taken, `bpl` taken) follows it, with nothing
/// between the branch and the end that writes the register.
fn non_negative(before: &[(Insn, Option<ChainExit>)], reg: usize) -> bool {
    for i in (0..before.len()).rev() {
        let (insn, exit) = before[i];
        let on_n = matches!(
            (insn.op, insn.cond, exit),
            (Op::Bcc, Cond::Mi, Some(ChainExit::NotTaken)) | (Op::Bcc, Cond::Pl, Some(ChainExit::Taken))
        );
        // `blt` / `bge` read `N` xor `V`: the same as `N` after an instruction that clears `V`.
        let on_signed = matches!(
            (insn.op, insn.cond, exit),
            (Op::Bcc, Cond::Lt, Some(ChainExit::NotTaken)) | (Op::Bcc, Cond::Ge, Some(ChainExit::Taken))
        );
        if on_n || on_signed {
            let Some(&(setter, _)) = i.checked_sub(1).and_then(|j| before.get(j)) else { return false };
            let sets_n = setter.size == Size::Long
                && match setter.op {
                    Op::Move => reg_of(setter.ops[1]) == Some(reg),
                    Op::Tst => reg_of(setter.ops[0]) == Some(reg),
                    // These may set `V`: only `N` alone says the result is negative.
                    Op::Sub | Op::Subi | Op::Subq | Op::Add | Op::Addi | Op::Addq if !on_signed => {
                        reg_of(setter.ops[1]) == Some(reg)
                    }
                    _ => false,
                };
            return sets_n;
        }
        if clobbers(&insn, reg) {
            return false;
        }
    }
    false
}

/// The register an unsigned comparison guards, the width it compares (the whole register for a
/// long comparison, else its low byte or word) and the largest value the path allows it, from the
/// comparison that ends `before` and the branch `cond` (taken or not) after it.
fn guard_max(before: &[(Insn, Option<ChainExit>)], cond: Cond, taken: bool) -> Option<(Guarded, Size, u32)> {
    let (cmp, _) = *before.last()?;
    let mask = match cmp.size {
        Size::Long => u32::MAX,
        Size::Word if cmp.op != Op::Cmpa => 0xffff,
        Size::Byte => 0xff,
        _ => return None,
    };
    // Flags are those of `a - b` (`a` the destination, `b` the source): the guarded register is
    // `a` or `b`, the other is a constant.
    let (guarded, rs_is_a, n) = match (cmp.op, cmp.ops[0], cmp.ops[1]) {
        (Op::Cmpi | Op::Cmp, Operand::Ea(Ea::Imm(imm)), dst) => {
            let guarded = match (reg_of(dst), dst) {
                (Some(r), _) => Guarded::Reg(r),
                (None, Operand::Ea(cell)) if is_cell(cell) => Guarded::Mem(cell),
                _ => return None,
            };
            (guarded, true, imm.value as u32 & mask)
        }
        // `cmp.l (a0),d0` with `d0` a constant: the cell is the guarded value.
        (Op::Cmp, Operand::Ea(cell), dst) if reg_of(Operand::Ea(cell)).is_none() && is_cell(cell) => {
            let n = constant_in(&before[..before.len() - 1], reg_of(dst)?)?;
            (Guarded::Mem(cell), false, n & mask)
        }
        (Op::Cmp | Op::Cmpa, src, dst) => {
            let (s, d) = (reg_of(src)?, reg_of(dst)?);
            let rest = &before[..before.len() - 1];
            match (constant_in(rest, d), constant_in(rest, s)) {
                (Some(n), _) => (Guarded::Reg(s), false, n & mask),
                (None, Some(n)) => (Guarded::Reg(d), true, n & mask),
                _ => return None,
            }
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
            Cond::Ge => Cond::Lt,
            Cond::Lt => Cond::Ge,
            Cond::Gt => Cond::Le,
            Cond::Le => Cond::Gt,
            _ => return None,
        }
    };
    // `a > b`, `a >= b`, `a < b`, `a <= b` on unsigned values, as the path leaves them true.
    let max = match (cond, rs_is_a) {
        (Cond::Ls, true) | (Cond::Cc, false) => Some(n),
        (Cond::Cs, true) | (Cond::Hi, false) => n.checked_sub(1),
        // The same four on signed values: an upper bound on a value the path has shown to be
        // non-negative (a lower bound of zero) is an unsigned bound.
        (Cond::Le, true) | (Cond::Ge, false) if signed_bound_applies(before, guarded, cmp.size, n) => Some(n),
        (Cond::Lt, true) | (Cond::Gt, false) if signed_bound_applies(before, guarded, cmp.size, n) => {
            n.checked_sub(1)
        }
        _ => None,
    }?;
    Some((guarded, cmp.size, max))
}

/// The constant that `insn` puts in the register `reg` (`d0..a7` as `0..16`): `moveq`, `move.l #n`,
/// or `lea` of a fixed address.
fn constant_written(insn: &Insn, reg: usize) -> Option<u32> {
    let dest = reg_of(insn.ops[1])?;
    if dest != reg {
        return None;
    }
    match (insn.op, insn.ops[0]) {
        (Op::Moveq, Operand::Quick(v)) => Some(v as u32),
        (Op::Move | Op::Movea, Operand::Ea(Ea::Imm(imm))) if insn.size == Size::Long => {
            Some(imm.value as u32)
        }
        (Op::Lea, Operand::Ea(Ea::AbsL(a) | Ea::AbsW(a) | Ea::PcDisp(a))) => Some(a),
        _ => None,
    }
}

/// Whether `insn` may write the register `reg` (`d0..a7` as `0..16`): its destination operand, an
/// address register it steps, what a call clobbers. A register that is only read stays as it was.
fn writes(insn: &Insn, reg: usize) -> bool {
    if matches!(insn.flow, MFlow::Call(_) | MFlow::CallIndirect) && matches!(reg, 0 | 1 | 8 | 9) {
        return true;
    }
    if insn
        .operands()
        .any(|o| matches!(o, Operand::Ea(Ea::PostInc(r) | Ea::PreDec(r)) if usize::from(*r) == reg))
    {
        return true;
    }
    match insn.op {
        Op::Cmp
        | Op::Cmpa
        | Op::Cmpi
        | Op::Tst
        | Op::Btst
        | Op::Pea
        | Op::Jmp
        | Op::Jsr
        | Op::Bcc
        | Op::Bra
        | Op::Bsr
        | Op::Rts
        | Op::Nop => false,
        Op::Move
        | Op::Movea
        | Op::Moveq
        | Op::Lea
        | Op::Add
        | Op::Adda
        | Op::Addi
        | Op::Addq
        | Op::Sub
        | Op::Suba
        | Op::Subi
        | Op::Subq
        | Op::And
        | Op::Andi
        | Op::Or
        | Op::Ori
        | Op::Eor
        | Op::Eori
        | Op::Clr
        | Op::Neg
        | Op::Not
        | Op::Ext
        | Op::Extb
        | Op::Asl
        | Op::Asr
        | Op::Lsl
        | Op::Lsr
        | Op::Rol
        | Op::Ror
        | Op::Roxl
        | Op::Roxr
        | Op::Bset
        | Op::Bclr
        | Op::Bchg
        | Op::Scc => {
            matches!(insn.operands().last(), Some(Operand::Ea(Ea::D(r) | Ea::A(r))) if usize::from(*r) == reg)
        }
        _ => clobbers(insn, reg),
    }
}

/// The constant the register `reg` holds after `before`: the nearest write sets it, or nothing in
/// the path writes it and the forward analysis knows what it held when the path began.
fn constant_before(
    before: &[(Insn, Option<ChainExit>)],
    reg: usize,
    facts: &dyn Fn(u8) -> RegFact,
) -> Option<u64> {
    for (insn, _) in before.iter().rev() {
        if let Some(value) = constant_written(insn, reg) {
            return Some(u64::from(value));
        }
        if writes(insn, reg) {
            return None;
        }
    }
    match facts(reg as u8) {
        RegFact::Const(c) => Some(c),
        _ => None,
    }
}

/// The constant the register `reg` holds after `before`: set by the nearest write, which must be
/// `moveq #n` or `move.l #n`.
fn constant_in(before: &[(Insn, Option<ChainExit>)], reg: usize) -> Option<u32> {
    for &(insn, _) in before.iter().rev() {
        match (insn.op, insn.ops[0], reg_of(insn.ops[1])) {
            (Op::Moveq, Operand::Quick(v), Some(d)) if d == reg => return Some(v as u32),
            (Op::Move | Op::Movea, Operand::Ea(Ea::Imm(imm)), Some(d))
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

    type M68k = super::M68k<0>;
    type M68000 = super::M68k<1>;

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

    fn path(bytes: &[u8]) -> Vec<(Insn, Option<ChainExit>)> {
        decode_block(Model::M68020Plus, bytes, 0x1000).into_iter().map(|i| (i, None)).collect()
    }

    #[test]
    fn a_guard_on_a_memory_cell_holds_until_something_may_write_it() {
        let cell = Guarded::Mem(Ea::Disp(15, 7));
        // moveq #0,d0 ; move.b 7(a7),d0 ; add.l d0,d0
        let clean = path(&[0x70, 0x00, 0x10, 0x2f, 0x00, 0x07, 0xd0, 0x80]);
        assert_eq!(multiple_after(&clean, cell, Size::Byte, 0), Some(2));
        // The same after `clr.l (a1)`, which may be the cell.
        let stored = path(&[0x70, 0x00, 0x42, 0x91, 0x10, 0x2f, 0x00, 0x07, 0xd0, 0x80]);
        assert_eq!(multiple_after(&stored, cell, Size::Byte, 0), None);
        // And after a change of the stack pointer the cell is another one.
        let moved = path(&[0x70, 0x00, 0x59, 0x8f, 0x10, 0x2f, 0x00, 0x07, 0xd0, 0x80]);
        assert_eq!(multiple_after(&moved, cell, Size::Byte, 0), None);
    }

    #[test]
    fn a_byte_zero_extended_through_the_stack_stays_the_guarded_value() {
        let r0 = Guarded::Reg(0);
        // clr.l 4(a7) ; move.b d0,7(a7) ; move.l 4(a7),d0 ; add.l d0,d0
        let through =
            path(&[0x42, 0xaf, 0x00, 0x04, 0x1f, 0x40, 0x00, 0x07, 0x20, 0x2f, 0x00, 0x04, 0xd0, 0x80]);
        assert_eq!(multiple_after(&through, r0, Size::Byte, 0), Some(2));
        // Another byte of the cell is written in between: it is no longer the guarded byte alone.
        let spoiled = path(&[
            0x42, 0xaf, 0x00, 0x04, 0x1f, 0x42, 0x00, 0x05, 0x1f, 0x40, 0x00, 0x07, 0x20, 0x2f, 0x00, 0x04,
            0xd0, 0x80,
        ]);
        assert_eq!(multiple_after(&spoiled, r0, Size::Byte, 0), None);
        // Without the `clr.l` the upper bytes of the cell are not known.
        let dirty = path(&[0x1f, 0x40, 0x00, 0x07, 0x20, 0x2f, 0x00, 0x04, 0xd0, 0x80]);
        assert_eq!(multiple_after(&dirty, r0, Size::Byte, 0), None);
    }

    #[test]
    fn a_byte_guard_bounds_a_register_only_through_a_zeroed_one() {
        // moveq #0,d0 ; move.b d1,d0 ; add.l d0,d0: d0 = d1.b, doubled.
        let zeroed = path(&[0x70, 0x00, 0x10, 0x01, 0xd0, 0x80]);
        assert_eq!(multiple_after(&zeroed, Guarded::Reg(1), Size::Byte, 0), Some(2));
        // The same without the `moveq`: the upper bits of d0 are unknown.
        let dirty = path(&[0x10, 0x01, 0xd0, 0x80]);
        assert_eq!(multiple_after(&dirty, Guarded::Reg(1), Size::Byte, 0), None);
        // A word copy takes more than the guarded byte.
        let wide = path(&[0x70, 0x00, 0x30, 0x01, 0xd0, 0x80]);
        assert_eq!(multiple_after(&wide, Guarded::Reg(1), Size::Byte, 0), None);
        // A long guard follows whole registers, as before.
        let long = path(&[0x20, 0x01, 0xd0, 0x80]);
        assert_eq!(multiple_after(&long, Guarded::Reg(1), Size::Long, 0), Some(2));
    }

    #[test]
    fn a_nop_and_a_zero_word_up_to_the_boundary_are_filler_not_code() {
        let mut cursor = M68k::cursor(&[0x4E, 0x71, 0x00, 0x00, 0x48, 0xE7], 0);
        let step = cursor.step();
        assert_eq!((step.len, step.flow), (4, Flow::Trap(Trap::Break)));
        // A run that ends off the boundary is code.
        let mut cursor = M68k::cursor(&[0x4E, 0x71, 0x4E, 0x71, 0x4E, 0x71], 0);
        assert_eq!(cursor.step().flow, Flow::Next);
    }

    /// Hand-written code waits with `nop`s: a delay routine is `nop ; nop ; rts`, and a loader
    /// puts four of them after a write to a drive's control lines. A run of `nop`s alone is
    /// code whatever boundary it ends on; the filler has a zero word.
    #[test]
    fn nops_alone_are_code_even_up_to_the_boundary() {
        let mut cursor = M68k::cursor(&[0x4E, 0x71, 0x4E, 0x71, 0x4E, 0x75], 0);
        for expected in [Flow::Next, Flow::Next, Flow::Return] {
            let step = cursor.step();
            assert_eq!((step.len, step.flow), (2, expected));
        }
        let mut cursor = M68k::cursor(&[0x4E, 0x71, 0x4E, 0x71, 0x4E, 0x71, 0x4E, 0x71, 0x4E, 0x75], 0);
        assert_eq!(cursor.step().flow, Flow::Next);
    }

    #[test]
    fn zero_words_are_suspicious() {
        let mut cursor = M68k::cursor(&[0x00, 0x00, 0x00, 0x00, 0x4E, 0x75], 0);
        cursor.step();
        assert!(cursor.suspicious(false, false));
        cursor.step();
        assert!(!cursor.suspicious(false, false));
    }

    /// `sub.l d1,d0 ; bmi.s .out ; <extra> ; cmpi.l #4,d0`, the path leaving `bmi` by `exit`.
    fn signed_guard_path(extra: &[u8], exit: ChainExit) -> Vec<(Insn, Option<ChainExit>)> {
        let mut bytes = vec![0x90, 0x81, 0x6B, 0x10];
        bytes.extend_from_slice(extra);
        bytes.extend_from_slice(&[0x0C, 0x80, 0x00, 0x00, 0x00, 0x04]);
        let mut path = path(&bytes);
        path[1].1 = Some(exit);
        path
    }

    #[test]
    fn a_signed_upper_bound_bounds_a_register_the_path_shows_non_negative() {
        // sub.l d1,d0 ; bmi.s (not taken) ; cmpi.l #4,d0 ; then `bge` leaves the table's path
        let path = signed_guard_path(&[], ChainExit::NotTaken);
        assert_eq!(guard_max(&path, Cond::Ge, false).map(|g| g.2), Some(3));
        // the same bound with `bgt`: `d0 <= 4`
        assert_eq!(guard_max(&path, Cond::Gt, false).map(|g| g.2), Some(4));
        // `bmi` taken on the path: the register is negative, nothing is proven
        let negative = signed_guard_path(&[], ChainExit::Taken);
        assert!(guard_max(&negative, Cond::Ge, false).is_none());
        // an instruction between the branch and the comparison that writes the register
        let changed = signed_guard_path(&[0x52, 0x80], ChainExit::NotTaken); // addq.l #1,d0
        assert!(guard_max(&changed, Cond::Ge, false).is_none());
    }

    #[test]
    fn a_signed_upper_bound_alone_bounds_nothing() {
        // moveq #0,d1 ; cmpi.l #4,d0: no branch on the sign of d0
        let alone = path(&[0x72, 0x00, 0x0C, 0x80, 0x00, 0x00, 0x00, 0x04]);
        assert!(guard_max(&alone, Cond::Ge, false).is_none());
    }

    #[test]
    fn a_word_doubling_keeps_the_multiple_only_while_it_fits_a_positive_word() {
        // add.w d0,d0 after a guard: at most 16 doubled is 32, but at most 0x4000 doubled is not a word index
        let add = path(&[0xD0, 0x40]);
        assert_eq!(multiple_after_within(&add, Guarded::Reg(0), Size::Long, 0, 16), Some(2));
        assert_eq!(multiple_after_within(&add, Guarded::Reg(0), Size::Long, 0, 0x4000), None);
        assert_eq!(multiple_after(&add, Guarded::Reg(0), Size::Long, 0), None);
    }

    #[test]
    fn a_mask_of_the_guard_width_zero_extends_the_guarded_value() {
        // andi.l #$ff,d0 ; add.l d0,d0
        let byte = path(&[0x02, 0x80, 0x00, 0x00, 0x00, 0xff, 0xd0, 0x80]);
        assert_eq!(multiple_after(&byte, Guarded::Reg(0), Size::Byte, 0), Some(2));
        // the same mask after a guard on a word keeps bits the guard does not bound
        assert_eq!(multiple_after(&byte, Guarded::Reg(0), Size::Word, 0), None);
        // andi.l #$ffff,d0 ; add.l d0,d0 after a byte guard keeps bits 8..16
        let wide = path(&[0x02, 0x80, 0x00, 0x00, 0xff, 0xff, 0xd0, 0x80]);
        assert_eq!(multiple_after(&wide, Guarded::Reg(0), Size::Byte, 0), None);
        assert_eq!(multiple_after(&wide, Guarded::Reg(0), Size::Word, 0), Some(2));
        // andi.w #$ff,d0 leaves the upper word alone
        let word = path(&[0x02, 0x40, 0x00, 0xff, 0xd0, 0x80]);
        assert_eq!(multiple_after(&word, Guarded::Reg(0), Size::Byte, 0), None);
    }

    #[test]
    fn a_block_sets_a_register_to_a_constant_or_leaves_it() {
        let effect = |bytes: &[u8], reg: u8| M68k::block_effect(bytes, 0x1000, reg, false);
        // move.l #$208b28,d7 ; moveq #7,d1
        let set = [0x2e, 0x3c, 0x00, 0x20, 0x8b, 0x28, 0x72, 0x07];
        assert_eq!(effect(&set, 7), RegEffect::Set(RegFact::Const(0x208b28)));
        assert_eq!(effect(&set, 1), RegEffect::Set(RegFact::Const(7)));
        assert_eq!(effect(&set, 6), RegEffect::Keep);
        // move.l d7,d1 ; cmp.l d7,d1 ; tst.l d7: d7 is only read
        let read = [0x22, 0x07, 0xb2, 0x87, 0x4a, 0x87];
        assert_eq!(effect(&read, 7), RegEffect::Keep);
        // jsr $2000(pc): d7 survives, d0 and a0 do not
        let call = [0x4e, 0xba, 0x0f, 0xfe];
        assert_eq!(effect(&call, 7), RegEffect::Keep);
        assert_eq!(effect(&call, 0), RegEffect::Set(RegFact::Unknown));
        assert_eq!(effect(&call, 8), RegEffect::Set(RegFact::Unknown));
        // add.l d1,d7: written, not a constant
        assert_eq!(effect(&[0xde, 0x81], 7), RegEffect::Set(RegFact::Unknown));
        // bytes that do not decode to the end of the block say nothing
        assert_eq!(effect(&[0x2e, 0x3c, 0x00], 6), RegEffect::Set(RegFact::Unknown));
    }

    /// A word the 68000 lacks is a trap that keeps the length of the family's instruction (its
    /// extension words stay with it) and is suspicious, so that data is not taken for code; the
    /// family decodes it as the instruction it is, and a word nothing decodes stays invalid.
    #[test]
    fn a_word_the_68000_lacks_is_a_trap() {
        // unpk d0,d1,#$3030 ; rts ; line A
        let code = [0x83, 0x80, 0x30, 0x30, 0x4E, 0x75, 0xA0, 0x00];
        let mut cursor = M68000::cursor(&code, 0x1000);
        let step = cursor.step();
        assert_eq!((step.len, step.flow), (4, Flow::Trap(Trap::Break)));
        assert!(cursor.suspicious(false, false));
        let step = cursor.step();
        assert_eq!((step.len, step.flow), (2, Flow::Return));
        assert!(!cursor.suspicious(false, false), "the flag does not outlive the word");
        // A line A word is invalid for the scans (a probe stops there as ever), and the explorer, at
        // the start of a path or of a function, steps over it as a trap of two bytes (the exception of
        // the 68000, vector 10): suspicious like the words it lacks. A line F word the family
        // refuses too, the same.
        let step = cursor.step();
        assert_eq!((step.len, step.flow), (0, Flow::Invalid));
        assert_eq!(cursor.step_over_exception(), Some(2));
        assert!(cursor.suspicious(false, false));
        assert_eq!(cursor.step().flow, Flow::Invalid, "the end of the bytes");
        for word in [[0xFF, 0xFF], [0xF0, 0x00]] {
            let mut cursor = M68000::cursor(&word, 0x1000);
            assert_eq!(cursor.step().flow, Flow::Invalid, "{word:x?}");
            assert_eq!(cursor.step_over_exception(), Some(2), "{word:x?}");
            assert!(cursor.suspicious(false, false), "{word:x?}");
        }
        // Another word nothing decodes stays invalid, as on every model.
        let mut cursor = M68000::cursor(&[0x4E, 0x7F], 0x1000);
        assert_eq!(cursor.step().flow, Flow::Invalid);
        assert_eq!(cursor.step_over_exception(), None);
        assert!(!cursor.suspicious(false, false));

        let mut cursor = M68k::cursor(&code, 0x1000);
        let step = cursor.step();
        assert_eq!((step.len, step.flow), (4, Flow::Next));
        assert_eq!(cursor.step().flow, Flow::Return);
        // In the default model, line A and line F words nothing decodes are invalid as ever.
        assert_eq!(cursor.step().flow, Flow::Invalid);
        let mut cursor = M68k::cursor(&[0xFF, 0xFF], 0x1000);
        assert_eq!(cursor.step().flow, Flow::Invalid);
        assert_eq!(cursor.step_over_exception(), None);

        // A table's `jmp` and the instructions around it are the same in both models.
        let mut cursor = M68000::cursor(&[0x4E, 0xF9, 0x00, 0x00, 0x20, 0x00], 0);
        assert_eq!(cursor.step().flow, Flow::Jump(0x2000));
    }

    /// A branch whose target is odd is, for the 68000 model, an address error where it is taken: it
    /// is decoded as one that goes on (`bcc`) or that never does (`bra`, `bsr`), and it is
    /// suspicious, as data decodes to many of them. The family keeps its jump to the odd address
    /// (which `direct_jump` rejects for a candidate), and an even target is nothing of it.
    #[test]
    fn a_branch_to_an_odd_address_is_suspicious_for_a_68000() {
        // bne.s +3 (odd) ; bne.s +4 (even) ; bra.s +3 (odd) ; bsr.s +1 (odd) ; bne.s -1 (the $FF byte)
        let code = [0x66, 0x03, 0x66, 0x04, 0x60, 0x03, 0x61, 0x01, 0x66, 0xFF];
        let expected = [
            (true, Flow::Next),
            (false, Flow::CondJump(0x1008)),
            (true, Flow::Trap(Trap::Undefined)),
            (true, Flow::Trap(Trap::Undefined)),
            (true, Flow::Next),
        ];
        let mut cursor = M68000::cursor(&code, 0x1000);
        for (n, (odd, flow)) in expected.into_iter().enumerate() {
            let step = cursor.step();
            assert_eq!((step.len, step.flow), (2, flow), "branch {n}");
            assert_eq!(cursor.suspicious(false, false), odd, "branch {n}");
            assert_eq!(cursor.odd_branch(), odd, "branch {n}");
        }
        // The family: the same bytes are jumps to odd addresses, or a long branch, nothing flagged.
        let mut cursor = M68k::cursor(&code, 0x1000);
        for _ in 0..3 {
            cursor.step();
            assert!(!cursor.suspicious(false, false) && !cursor.odd_branch());
        }
    }

    /// An index extension word with bit 8 or a scale set has a meaning only for the 68020: the 68000
    /// and the 68010 read the brief format and ignore it, the family refuses it or reads it as the
    /// full format. For a model before the 68020 the instruction is valid (the processor runs it),
    /// but data decodes to such words, and no program for the model contains one: `data_word`, and
    /// suspicious for a candidate. The brief format with nothing set is the model's own.
    #[test]
    fn an_index_word_only_the_family_reads_is_a_data_word_for_the_models_before_the_68020() {
        type M68010 = super::M68k<2>;
        // lea (bd,a0,a2.w),a0 with the reserved base displacement size 0 (the family refuses it)
        let refused = [0x41, 0xF0, 0xA1, 0x4E];
        // move.l (a0,d0.l*4),d1 with the scale (the family reads it, the 68000 does not)
        let scaled = [0x22, 0x30, 0x0C, 0x00];
        // move.l 0(a0,d0.l),d1: the brief format of the 68000
        let brief = [0x22, 0x30, 0x08, 0x00];
        for model in [M68000::cursor(&refused, 0x1000), M68010::cursor(&refused, 0x1000)] {
            let mut cursor = model;
            cursor.step();
            assert!(cursor.data_word() && cursor.suspicious(false, false), "refused");
        }
        let mut cursor = M68000::cursor(&scaled, 0x1000);
        assert_eq!(cursor.step().flow, Flow::Next);
        assert!(cursor.data_word() && cursor.suspicious(false, false), "scaled");
        let mut cursor = M68000::cursor(&brief, 0x1000);
        assert_eq!(cursor.step().flow, Flow::Next);
        assert!(!cursor.data_word() && !cursor.suspicious(false, false), "brief");
        // The family: the scaled word is its instruction, the refused word is no instruction.
        let mut cursor = M68k::cursor(&scaled, 0x1000);
        cursor.step();
        assert!(!cursor.data_word() && !cursor.suspicious(false, false), "family, scaled");
        let mut cursor = M68k::cursor(&refused, 0x1000);
        assert_eq!(cursor.step().flow, Flow::Invalid);
        assert!(!cursor.data_word(), "family, refused");
    }
}
