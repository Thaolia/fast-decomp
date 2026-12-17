//! The bytes of its own code that a program writes (self-modifying code).

use fd_image::{Arch, Bytes};
use fd_m68k::{Ea, Flow, Insn, Op, Operand, Size};

use crate::session::Session;

/// The bytes of the program's instructions that an instruction of the program stores to at an
/// address it names, as sorted, merged `(address, size)` ranges. An address is named by the
/// instruction (`move.w d1,$3f7a0.l`) or by an address register that holds a constant in the same
/// block (`lea $3f7a0,a0` then `move.b d0,(a0)`, `move.b d0,(a0)+`, `move.b d0,2(a0)`). A store
/// through any other register, or through an index, is not found. Empty on an image that is not
/// an Amiga one.
pub fn patched_code(session: &Session) -> Vec<(u64, u32)> {
    let image = session.image();
    if image.arch() != Arch::M68k {
        return Vec::new();
    }
    let program = session.program();
    let mut blocks: Vec<(u64, u64)> = Vec::new();
    for f in session.functions() {
        blocks.extend(program.function(f.id).block_ranges().map(|(start, end)| (start.0, end.0)));
    }
    blocks.sort_unstable();
    blocks.dedup();
    let mut code: Vec<(u64, u64)> = Vec::new();
    for &(start, end) in &blocks {
        match code.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => code.push((start, end)),
        }
    }
    let mut hits: Vec<(u64, u64)> = Vec::new();
    for &(start, end) in &blocks {
        let Bytes::Mapped(bytes) = image.bytes_at(start, end - start) else { continue };
        let mut known = [None::<u32>; 16];
        let mut at = 0;
        while let Some(rest) = bytes.get(at..).filter(|r| !r.is_empty()) {
            let Ok(insn) = fd_m68k::decode(rest, (start + at as u64) as u32) else { break };
            at += usize::from(insn.len);
            if let Some((address, size)) = store_target(&insn, &mut known) {
                let (low, high) = (u64::from(address), u64::from(address) + u64::from(size));
                for &(from, to) in &code {
                    let (a, b) = (low.max(from), high.min(to));
                    if a < b {
                        hits.push((a, b));
                    }
                }
            }
            track(&insn, &mut known);
        }
    }
    hits.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (a, b) in hits {
        match merged.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    merged.into_iter().map(|(a, b)| (a, (b - a) as u32)).collect()
}

/// The operand `insn` stores to when it is a memory operand, and how many bytes it writes.
fn written(insn: &Insn) -> Option<(usize, u32)> {
    let bytes = insn.size.bytes();
    let (index, size) = match insn.op {
        Op::Move
        | Op::Add
        | Op::Sub
        | Op::And
        | Op::Or
        | Op::Eor
        | Op::Addi
        | Op::Subi
        | Op::Andi
        | Op::Ori
        | Op::Eori
        | Op::Addq
        | Op::Subq
        | Op::Addx
        | Op::Subx => (1, bytes),
        // Bit operations on memory are on a byte; so are `scc` and `tas`.
        Op::Bset | Op::Bclr | Op::Bchg => (1, 1),
        Op::Scc | Op::Tas => (0, 1),
        Op::Clr | Op::Neg | Op::Negx | Op::Not | Op::Nbcd => (0, bytes),
        // A shift or rotate of memory is on a word, by one.
        Op::Asl | Op::Asr | Op::Lsl | Op::Lsr | Op::Roxl | Op::Roxr | Op::Rol | Op::Ror
            if matches!(insn.ops[1], Operand::None) =>
        {
            (0, 2)
        }
        _ => return None,
    };
    (size > 0).then_some((index, size))
}

/// The address `insn` stores to, with `known` the address registers that hold a constant; the
/// register of a `(an)+` or `-(an)` is stepped.
fn store_target(insn: &Insn, known: &mut [Option<u32>; 16]) -> Option<(u32, u32)> {
    let (index, size) = written(insn)?;
    let Operand::Ea(ea) = insn.ops[index] else { return None };
    match ea {
        Ea::AbsL(a) | Ea::AbsW(a) => Some((a, size)),
        Ea::Ind(r) => known[usize::from(r)].map(|a| (a, size)),
        Ea::Disp(r, d) => known[usize::from(r)].map(|a| (a.wrapping_add(d as i32 as u32), size)),
        Ea::PostInc(r) => {
            let a = known[usize::from(r)]?;
            known[usize::from(r)] = Some(a.wrapping_add(size));
            Some((a, size))
        }
        Ea::PreDec(r) => {
            let a = known[usize::from(r)]?.wrapping_sub(size);
            known[usize::from(r)] = Some(a);
            Some((a, size))
        }
        _ => None,
    }
}

/// What `insn` does to the constants the address registers hold: `lea` of an address and
/// `movea.l #imm` set one, anything else that can change a register forgets it.
fn track(insn: &Insn, known: &mut [Option<u32>; 16]) {
    match (insn.op, insn.ops[0], insn.ops[1]) {
        (Op::Lea, Operand::Ea(Ea::AbsL(a) | Ea::AbsW(a) | Ea::PcDisp(a)), Operand::Ea(Ea::A(r))) => {
            known[usize::from(r)] = Some(a);
            return;
        }
        (Op::Move | Op::Movea, Operand::Ea(Ea::Imm(imm)), Operand::Ea(Ea::A(r)))
            if insn.size == Size::Long =>
        {
            known[usize::from(r)] = Some(imm.value as u32);
            return;
        }
        _ => {}
    }
    // A call may change any register; a load of registers (`movem`) or an exchange names none.
    if matches!(insn.flow, Flow::Call(_) | Flow::CallIndirect)
        || matches!(insn.op, Op::Movem | Op::Exg | Op::Link | Op::Unlk)
    {
        *known = [None; 16];
        return;
    }
    for op in insn.operands() {
        if let Operand::Ea(Ea::A(r) | Ea::PostInc(r) | Ea::PreDec(r)) = *op {
            // A `(an)+` or `-(an)` of a store was stepped by `store_target`; every other write
            // to the register, or a step by an instruction that is no store, drops the value.
            if written(insn).is_none() || !matches!(op, Operand::Ea(Ea::PostInc(_) | Ea::PreDec(_))) {
                known[usize::from(r)] = None;
            }
        }
    }
}
