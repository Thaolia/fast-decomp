//! The memory an Amiga program's instructions access at an address the instruction or one of the
//! address registers names, found without running the program: the scan behind `patched_code` and
//! `hardware_registers`.

use fd_image::{Arch, Bytes};
use fd_m68k::{Ea, Flow, Insn, Op, Operand, Size};

use crate::session::Session;

/// A memory access at an address known from the instruction alone.
#[derive(Clone, Copy)]
pub(crate) struct Access {
    pub address: u32,
    pub size: u32,
    pub read: bool,
    pub write: bool,
}

/// Calls `visit` with the entry address of a function, each instruction of each of its blocks (in
/// address order) and the accesses it makes at a known address. A block shared by several
/// functions is visited for each. Nothing is visited on an image that is not an Amiga one.
///
/// An address is named by the instruction (`move.w d1,$3f7a0.l`) or by an address register that
/// holds a constant in the same block (`lea $3f7a0,a0` then `move.b d0,(a0)`, `move.b d0,(a0)+`,
/// `move.b d0,2(a0)`). An access through any other register, or through an index, is not found.
pub(crate) fn scan(session: &Session, mut visit: impl FnMut(u64, &Insn, &[Access])) {
    let image = session.image();
    if image.arch() != Arch::M68k {
        return;
    }
    let program = session.program();
    for f in session.functions() {
        let mut blocks: Vec<(u64, u64)> =
            program.function(f.id).block_ranges().map(|(start, end)| (start.0, end.0)).collect();
        blocks.sort_unstable();
        for (start, end) in blocks {
            let Bytes::Mapped(bytes) = image.bytes_at(start, end - start) else { continue };
            let mut known = [None::<u32>; 16];
            let mut at = 0;
            while let Some(rest) = bytes.get(at..).filter(|r| !r.is_empty()) {
                let Ok(insn) = fd_m68k::decode(rest, (start + at as u64) as u32) else { break };
                at += usize::from(insn.len);
                let accesses = accesses(&insn, &mut known);
                visit(f.entry.0, &insn, &accesses);
                track(&insn, &mut known);
            }
        }
    }
}

/// The operand `insn` writes when it is a memory operand, and how many bytes it writes.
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

/// Whether the operand written is read first: everything but a plain store.
fn reads_what_it_writes(op: Op) -> bool {
    !matches!(op, Op::Move | Op::Clr | Op::Scc)
}

/// The accesses of `insn`, in operand order, with `known` the address registers that hold a
/// constant; the register of a `(an)+` or `-(an)` is stepped, whichever operand it is in.
fn accesses(insn: &Insn, known: &mut [Option<u32>; 16]) -> Vec<Access> {
    // These name an address without reading it, or transfer control or registers.
    if matches!(insn.op, Op::Lea | Op::Pea | Op::Jmp | Op::Jsr | Op::Movem) {
        return Vec::new();
    }
    let written = written(insn);
    let mut found = Vec::new();
    for k in 0..2 {
        let Operand::Ea(ea) = insn.ops[k] else { continue };
        let is_write = written.is_some_and(|(index, _)| index == k);
        let size = match written {
            Some((index, size)) if index == k => size,
            _ if insn.op == Op::Btst => 1,
            _ => insn.size.bytes().max(1),
        };
        let address = match ea {
            Ea::AbsL(a) | Ea::AbsW(a) | Ea::PcDisp(a) => Some(a),
            Ea::Ind(r) => known[usize::from(r)],
            Ea::Disp(r, d) => known[usize::from(r)].map(|a| a.wrapping_add(d as i32 as u32)),
            Ea::PostInc(r) => {
                let a = known[usize::from(r)];
                known[usize::from(r)] = a.map(|a| a.wrapping_add(size));
                a
            }
            Ea::PreDec(r) => {
                let a = known[usize::from(r)].map(|a| a.wrapping_sub(size));
                known[usize::from(r)] = a;
                a
            }
            _ => None,
        };
        if let Some(address) = address {
            let read = !is_write || reads_what_it_writes(insn.op);
            found.push(Access { address, size, read, write: is_write });
        }
    }
    found
}

/// What `insn` does to the constants the address registers hold: `lea` of an address, `movea.l
/// #imm` and a copy of a register set one; anything else that can change a register forgets it.
/// The steps of `(an)+` and `-(an)` were made by `accesses`.
fn track(insn: &Insn, known: &mut [Option<u32>; 16]) {
    match (insn.op, insn.ops[0], insn.ops[1]) {
        (Op::Lea, Operand::Ea(Ea::AbsL(a) | Ea::AbsW(a) | Ea::PcDisp(a)), Operand::Ea(Ea::A(r))) => {
            known[usize::from(r)] = Some(a);
            return;
        }
        (Op::Lea, Operand::Ea(Ea::Disp(base, d)), Operand::Ea(Ea::A(r))) => {
            known[usize::from(r)] = known[usize::from(base)].map(|a| a.wrapping_add(d as i32 as u32));
            return;
        }
        (Op::Move | Op::Movea, Operand::Ea(Ea::Imm(imm)), Operand::Ea(Ea::A(r)))
            if insn.size == Size::Long =>
        {
            known[usize::from(r)] = Some(imm.value as u32);
            return;
        }
        (Op::Move | Op::Movea, Operand::Ea(Ea::A(from)), Operand::Ea(Ea::A(r)))
            if insn.size == Size::Long =>
        {
            known[usize::from(r)] = known[usize::from(from)];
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
        if let Operand::Ea(Ea::A(r)) = *op {
            known[usize::from(r)] = None;
        }
    }
}
