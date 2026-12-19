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

/// The address registers' constants: `Some` where every path to the point holds the same one.
type Known = [Option<u32>; 16];

/// One basic block of a function, decoded.
struct Block {
    start: u64,
    end: u64,
    insns: Vec<Insn>,
}

/// Calls `visit` with the entry address of a function, each instruction of each of its blocks (in
/// address order) and the accesses it makes at a known address. A block shared by several
/// functions is visited for each. Nothing is visited on an image that is not an Amiga one.
///
/// An address is named by the instruction (`move.w d1,$3f7a0.l`) or by an address register that
/// holds a constant where the instruction runs: loaded by `lea $3f7a0,a0`, `movea.l #$3f7a0,a0`,
/// `lea d(an),am` or a copy of a register that holds one, then used by `move.b d0,(a0)`,
/// `move.b d0,(a0)+`, `move.b d0,2(a0)`. The constant follows the function's blocks: at a join, a
/// register keeps it only when every path brings the same one. A call, `movem`, `exg`, `link` and
/// any other write forget it; so does the entry of the function and of a block that the scan does
/// not reach by a direct jump, and every block of a function that jumps through a register (its
/// targets are not known). An access through any other register, or through an index, is not found.
pub(crate) fn scan(session: &Session, mut visit: impl FnMut(u64, &Insn, &[Access])) {
    let image = session.image();
    if image.arch() != Arch::M68k {
        return;
    }
    let program = session.program();
    let model = session.cpu_model();
    for f in session.functions() {
        let mut ranges: Vec<(u64, u64)> =
            program.function(f.id).block_ranges().map(|(start, end)| (start.0, end.0)).collect();
        ranges.sort_unstable();
        let blocks: Vec<Block> = ranges
            .into_iter()
            .filter_map(|(start, end)| {
                let Bytes::Mapped(bytes) = image.bytes_at(start, end - start) else { return None };
                let mut insns = Vec::new();
                let mut at = 0;
                while let Some(rest) = bytes.get(at..).filter(|r| !r.is_empty()) {
                    let Ok(insn) = fd_m68k::decode_for(model, rest, (start + at as u64) as u32) else {
                        break;
                    };
                    at += usize::from(insn.len);
                    insns.push(insn);
                }
                Some(Block { start, end, insns })
            })
            .collect();
        let entering = entry_states(&blocks, f.entry.0);
        for (block, mut known) in blocks.iter().zip(entering) {
            for insn in &block.insns {
                let accesses = accesses(insn, &mut known);
                visit(f.entry.0, insn, &accesses);
                track(insn, &mut known);
            }
        }
    }
}

/// What `block` does to the constants: the state after its last instruction.
fn through(block: &Block, mut known: Known) -> Known {
    for insn in &block.insns {
        accesses(insn, &mut known);
        track(insn, &mut known);
    }
    known
}

/// The constants at the start of each block, by the order of `blocks`: the meet over the direct
/// jumps and fall-throughs that enter it. The entry of the function, a block no such edge enters and
/// every block of a function that jumps through a register start with none.
fn entry_states(blocks: &[Block], entry: u64) -> Vec<Known> {
    let none = [None; 16];
    let mut states: Vec<Option<Known>> = vec![None; blocks.len()];
    let index_of = |va: u64| blocks.binary_search_by_key(&va, |b| b.start).ok();
    let jumps_through_a_register =
        blocks.iter().any(|b| b.insns.last().is_some_and(|i| i.flow == Flow::JumpIndirect));
    if jumps_through_a_register {
        return vec![none; blocks.len()];
    }
    let successors = |b: &Block| -> Vec<usize> {
        let Some(last) = b.insns.last() else { return Vec::new() };
        let next = index_of(b.end);
        let target = |t: u32| index_of(u64::from(t));
        match last.flow {
            Flow::Next | Flow::Call(_) | Flow::CallIndirect => next.into_iter().collect(),
            Flow::Jump(t) => target(t).into_iter().collect(),
            Flow::CondJump(t) => target(t).into_iter().chain(next).collect(),
            Flow::JumpIndirect | Flow::Return | Flow::ExceptionReturn | Flow::Undefined => Vec::new(),
        }
    };
    let mut work = Vec::new();
    if let Some(first) = index_of(entry) {
        states[first] = Some(none);
        work.push(first);
    }
    while let Some(i) = work.pop() {
        let Some(state) = states[i] else { continue };
        let out = through(&blocks[i], state);
        for j in successors(&blocks[i]) {
            let merged = match states[j] {
                None => out,
                Some(old) => {
                    let mut meet = old;
                    for (m, o) in meet.iter_mut().zip(out) {
                        if *m != o {
                            *m = None;
                        }
                    }
                    meet
                }
            };
            if states[j] != Some(merged) {
                states[j] = Some(merged);
                work.push(j);
            }
        }
    }
    // A block that no edge reached starts with none: it is entered some way the scan does not see.
    states.into_iter().map(|s| s.unwrap_or(none)).collect()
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
fn accesses(insn: &Insn, known: &mut Known) -> Vec<Access> {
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
fn track(insn: &Insn, known: &mut Known) {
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
