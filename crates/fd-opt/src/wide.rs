//! A wide field tested against zero through its two halves: `(load32 a | load32 a+4) == 0` is
//! `load64 a == 0`.
//!
//! Compilers test a 64-bit field against zero as `move.l 8(a0),d0 ; or.l 12(a0),d0 ; beq`. Whatever
//! the byte order, the halves are the two words of one 64-bit value, and the or is zero exactly when
//! both are: the test needs no order of the halves.
//!
//! Only the test is rewritten, not the or as a value (`lo | hi` is no 64-bit load), and only when
//! one load can stand where the two stood: both in one block, nothing but pure operations and other
//! loads between them (a store, call or unknown effect between could change the second half after
//! the first was read, and a wide load placed after it would see the change), and nothing else uses
//! the loads or the or (they would stay as extra loads). The new load takes the place of the later
//! of the two. The addresses must be the same base plus constants four bytes apart.
//!
//! This is not a simplifier rule: it runs after the stack stage, and leaves alone addresses derived
//! from the stack pointer (`avoid_base`), so that two adjacent 32-bit stack slots are never merged
//! into one 64-bit access before the stack analysis has seen them.

use fd_ir::{Function, Inst, InstData, IntCC, Op, RegId, Sub, Ty, Uses};

/// How far from the earlier load the later one is looked for.
const SCAN: usize = 32;

/// How many levels of operands a removal follows.
const DEAD_DEPTH: usize = 3;

/// How far an address is followed back to see whether it is derived from the stack pointer.
const DEPTH: usize = 8;

/// Reusable buffers of [`fuse_zero_tests`].
#[derive(Default)]
pub struct WideScratch {
    uses: Uses,
    candidates: Vec<Inst>,
}

impl WideScratch {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Rewrites every `eq`/`ne` of an `or` of two adjacent 32-bit loads with zero as a 64-bit load
/// compared with zero. `avoid_base`: a register whose entry value (the stack pointer) no address
/// may derive from. Returns the number of tests rewritten; the removed instructions are tombstones.
pub fn fuse_zero_tests(func: &mut Function, avoid_base: Option<RegId>, scratch: &mut WideScratch) -> u32 {
    scratch.candidates.clear();
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            if looks_like_zero_test(func, inst) {
                scratch.candidates.push(inst);
            }
        }
    }
    if scratch.candidates.is_empty() {
        return 0;
    }
    scratch.uses.compute(func);
    let mut fused = 0;
    for k in 0..scratch.candidates.len() {
        let test = scratch.candidates[k];
        if func.inst_block(test).is_some() && fuse(func, &mut scratch.uses, test, avoid_base) {
            fused += 1;
        }
    }
    fused
}

/// `icmp eq/ne (or x y), 0` of 32-bit scalars with both `x` and `y` loads: what the full check
/// is worth running on.
fn looks_like_zero_test(func: &Function, inst: Inst) -> bool {
    let data = func.inst(inst);
    if data.op != Op::ICmp || !data.lane().is_scalar() || !matches!(data.int_cc(), IntCC::Eq | IntCC::Ne) {
        return false;
    }
    let &[or, zero] = func.args(inst) else { return false };
    func.const_u64(zero) == Some(0) && is_or_of_loads(func, or).is_some()
}

fn is_or_of_loads(func: &Function, or: Inst) -> Option<(Inst, Inst)> {
    let data = func.inst(or);
    if data.op != Op::Or || !data.lane().is_scalar() || data.ty != Ty::I32 {
        return None;
    }
    let &[a, b] = func.args(or) else { return None };
    let is_load =
        |v: Inst| func.op(v) == Op::Load && func.ty(v) == Ty::I32 && func.inst(v).lane().is_scalar();
    (a != b && is_load(a) && is_load(b)).then_some((a, b))
}

fn fuse(func: &mut Function, uses: &mut Uses, test: Inst, avoid_base: Option<RegId>) -> bool {
    let &[or, zero] = func.args(test) else { return false };
    let Some((x, y)) = is_or_of_loads(func, or) else { return false };
    if [or, x, y].iter().any(|&v| uses.count(v) != 1) {
        return false;
    }
    let (ax, ay) = (func.args(x)[0], func.args(y)[0]);
    let (low_address, low, high) = match adjacent(func, ax, ay) {
        Some(true) => (ax, x, y),
        Some(false) => (ay, y, x),
        None => return false,
    };
    if avoid_base.is_some_and(|reg| derives_from_entry(func, low_address, reg, DEPTH)) {
        return false;
    }
    let Some((first, second)) = in_order(func, low, high) else { return false };
    let va = func.inst_va(second);
    let wide = func.create_inst(InstData::unary(Op::Load, Sub::NONE, Ty::I64, low_address, 0), va);
    func.insert_before(wide, second);
    uses.add_uses_of(func, wide);
    let wide_zero = func.create_inst(InstData::konst(Ty::I64, 0), func.inst_va(test));
    func.insert_before(wide_zero, test);
    uses.add_uses_of(func, wide_zero);
    let cc = func.inst(test).int_cc();
    uses.replace_inst(
        func,
        test,
        InstData::binary(Op::ICmp, Sub::kind_only(cc as u8), Ty::I1, wide, wide_zero, 0),
    );
    for dead in [or, first, second, zero] {
        remove_if_dead(func, uses, dead, 0);
    }
    true
}

/// Removes `value` when nothing uses it and it is pure, then the operands that only it used
/// (the address arithmetic of a removed load), as far as `DEAD_DEPTH` levels.
fn remove_if_dead(func: &mut Function, uses: &mut Uses, value: Inst, depth: usize) {
    if uses.count(value) != 0 || func.inst_block(value).is_none() {
        return;
    }
    if func.op(value) != Op::Load && !func.is_removable_when_unused(value) {
        return;
    }
    let mut operands = [None; 3];
    for (slot, &operand) in operands.iter_mut().zip(func.args(value)) {
        *slot = Some(operand);
    }
    uses.remove_inst(func, value);
    if depth < DEAD_DEPTH {
        for operand in operands.into_iter().flatten() {
            remove_if_dead(func, uses, operand, depth + 1);
        }
    }
}

/// A load address as a base value and a signed constant offset (no base: a constant address).
fn base_and_offset(func: &Function, address: Inst) -> (Option<Inst>, i64) {
    if let Some(constant) = func.const_u64(address) {
        return (None, constant as i64);
    }
    if func.op(address) == Op::Add && func.inst(address).lane().is_scalar() {
        let &[a, b] = func.args(address) else { return (Some(address), 0) };
        let bits = func.ty(address).bits();
        let signed = |constant: u64| ((constant << (64 - bits)) as i64) >> (64 - bits);
        if let Some(constant) = func.const_u64(b) {
            return (Some(a), signed(constant));
        }
        if let Some(constant) = func.const_u64(a) {
            return (Some(b), signed(constant));
        }
    }
    (Some(address), 0)
}

/// `Some(true)` when `b` is four bytes above `a`, `Some(false)` when four below.
fn adjacent(func: &Function, a: Inst, b: Inst) -> Option<bool> {
    let ((base_a, off_a), (base_b, off_b)) = (base_and_offset(func, a), base_and_offset(func, b));
    if base_a != base_b {
        return None;
    }
    match off_b.checked_sub(off_a)? {
        4 => Some(true),
        -4 => Some(false),
        _ => None,
    }
}

/// Whether `value` is computed from `EntryReg reg` by additions and subtractions.
fn derives_from_entry(func: &Function, value: Inst, reg: RegId, depth: usize) -> bool {
    match func.op(value) {
        Op::EntryReg => func.inst(value).reg() == reg,
        Op::Add | Op::Sub if depth > 0 => {
            func.args(value).iter().any(|&operand| derives_from_entry(func, operand, reg, depth - 1))
        }
        _ => false,
    }
}

/// The two loads in block order, when they share a block and only pure operations and loads lie
/// between them.
fn in_order(func: &Function, a: Inst, b: Inst) -> Option<(Inst, Inst)> {
    if func.inst_block(a)? != func.inst_block(b)? {
        return None;
    }
    for (first, second) in [(a, b), (b, a)] {
        let mut cursor = func.next_inst(first);
        for _ in 0..SCAN {
            let Some(inst) = cursor else { break };
            if inst == second {
                return Some((first, second));
            }
            let op = func.op(inst);
            if op != Op::Load && !(op.is_pure() && !op.may_trap()) {
                break;
            }
            cursor = func.next_inst(inst);
        }
    }
    None
}
