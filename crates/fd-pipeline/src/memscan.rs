//! The memory an Amiga program's instructions access at an address the instruction or one of the
//! address registers names, found without running the program: the scan behind `patched_code` and
//! `hardware_registers`.

use std::collections::HashMap;

use fd_image::{Arch, Bytes};
use fd_m68k::{Base, Ea, Flow, Insn, Op, Operand, Size};

use crate::session::Session;

/// A memory access at an address known from the instruction alone.
#[derive(Clone, Copy)]
pub(crate) struct Access {
    pub address: u32,
    pub size: u32,
    pub read: bool,
    pub write: bool,
    /// Through an index (`8(a1,d1.w)`) whose value is not known: `address` is where the index 0 goes,
    /// the first of the places the access can reach. Only [`scan_indexed`] gives these.
    pub indexed: bool,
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
/// register keeps it only when every path brings the same one. A call of a function that changes the
/// register, `movem`, `exg`, `link` and any other write forget it; so does the entry of the function
/// and of a block that the scan does not reach by a direct jump, and every block of a function that
/// jumps through a register (its targets are not known). An access through any other register is not
/// found, nor one through an index (unless the caller asks, [`scan_indexed`]).
///
/// A call keeps the constant of the registers that the function it calls does not change (`Clobbers`):
/// `lea $dff000,a2`, `bsr` of a function that leaves a2 alone, `move.w d0,$40(a2)`. A call through a
/// register forgets them all; a call of a library (`jsr -552(a6)`) keeps all but a0 and a1.
pub(crate) fn scan(session: &Session, visit: impl FnMut(u64, &Insn, &[Access])) {
    scan_with(session, false, visit);
}

/// [`scan`], with the accesses through an index too (`move.w d0,8(a1,d1.w)` with a constant in a1):
/// the index is not known, so the access is given at the address of index 0, and flagged `indexed`.
pub(crate) fn scan_indexed(session: &Session, visit: impl FnMut(u64, &Insn, &[Access])) {
    scan_with(session, true, visit);
}

fn scan_with(session: &Session, indexed: bool, mut visit: impl FnMut(u64, &Insn, &[Access])) {
    let image = session.image();
    if image.arch() != Arch::M68k {
        return;
    }
    let program = session.program();
    let model = session.cpu_model();
    let mut decoded: Vec<(u64, Vec<Block>)> = Vec::new();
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
        decoded.push((f.entry.0, blocks));
    }
    let clobbers = Clobbers::of(&decoded);
    for (entry, blocks) in &decoded {
        let entering = entry_states(blocks, *entry, &clobbers);
        for (block, mut known) in blocks.iter().zip(entering) {
            for insn in &block.insns {
                let accesses = accesses(insn, &mut known, indexed);
                visit(*entry, insn, &accesses);
                track(insn, &mut known, &clobbers);
            }
        }
    }
}

/// The address registers that a call changes when it is of a library: the scratch ones of the
/// AmigaOS convention (a0, a1) and the stack pointer. Bit `n` of a mask is register `an`.
const LIBRARY_CALL: u8 = 0x83;
/// The stack pointer, which every call moves.
const STACK_POINTER: u8 = 0x80;

/// The address registers each function may change, by entry address: what it writes, and what the
/// functions it calls or jumps to write, but not what it saves (`movem`, `move.l an,-(a7)`, `link`)
/// and puts back (`movem`, `move.l (a7)+,an`, `unlk`). The registers a function that is not known
/// changes, the target of a call through a register, are all of them.
struct Clobbers(HashMap<u64, u8>);

/// What one function does to the address registers by itself.
struct Effect {
    changed: u8,
    calls: Vec<u64>,
    unknown: bool,
}

impl Clobbers {
    fn of(functions: &[(u64, Vec<Block>)]) -> Clobbers {
        let effects: Vec<Effect> = functions.iter().map(|(_, blocks)| effect(blocks)).collect();
        let index: HashMap<u64, usize> = functions.iter().enumerate().map(|(i, f)| (f.0, i)).collect();
        let mut masks: Vec<u8> = effects.iter().map(|e| if e.unknown { 0xff } else { e.changed }).collect();
        // The masks only grow: the loop ends when a round changes none.
        let mut grew = true;
        while grew {
            grew = false;
            for (i, e) in effects.iter().enumerate() {
                let mut mask = masks[i];
                for call in &e.calls {
                    mask |= index.get(call).map_or(0xff, |&j| masks[j]);
                }
                if mask != masks[i] {
                    masks[i] = mask;
                    grew = true;
                }
            }
        }
        Clobbers(functions.iter().zip(masks).map(|(f, m)| (f.0, m)).collect())
    }

    /// The registers the call `insn` changes, `None` when `insn` is no call.
    fn call(&self, insn: &Insn) -> Option<u8> {
        match insn.flow {
            Flow::Call(target) => Some(self.0.get(&u64::from(target)).map_or(0xff, |m| m | STACK_POINTER)),
            Flow::CallIndirect => Some(if library_vector(insn) { LIBRARY_CALL } else { 0xff }),
            _ => None,
        }
    }
}

/// Whether `insn` goes through a library vector: `jsr -552(a6)`, a negative offset from a base.
fn library_vector(insn: &Insn) -> bool {
    matches!(insn.ops[0], Operand::Ea(Ea::Disp(_, d)) if d < 0)
}

/// The register `an` as a mask bit (none for another register).
fn bit(register: u8) -> u8 {
    if register >= 8 { 1 << (register & 7) } else { 0 }
}

/// What the blocks of one function do to the address registers, apart from the calls.
fn effect(blocks: &[Block]) -> Effect {
    let inside = |t: u32| blocks.iter().any(|b| (b.start..b.end).contains(&u64::from(t)));
    let (mut changed, mut pushed, mut restored) = (0u8, 0u8, 0u8);
    let (mut calls, mut unknown) = (Vec::new(), false);
    for insn in blocks.iter().flat_map(|b| &b.insns) {
        match (insn.op, insn.ops[0], insn.ops[1]) {
            (Op::Movem, Operand::RegList(list), Operand::Ea(Ea::PreDec(15))) => pushed |= (list >> 8) as u8,
            (Op::Movem, Operand::Ea(source), Operand::RegList(list)) => {
                changed |= (list >> 8) as u8;
                if source == Ea::PostInc(15) {
                    restored |= (list >> 8) as u8;
                }
            }
            (Op::Link, Operand::Ea(Ea::A(r)), _) => {
                pushed |= bit(r);
                changed |= bit(r);
            }
            (Op::Unlk, Operand::Ea(Ea::A(r)), _) => {
                restored |= bit(r);
                changed |= bit(r);
            }
            (Op::Move | Op::Movea, Operand::Ea(Ea::A(r)), Operand::Ea(Ea::PreDec(15))) => pushed |= bit(r),
            (Op::Move | Op::Movea, Operand::Ea(Ea::PostInc(15)), Operand::Ea(Ea::A(r))) => {
                restored |= bit(r);
                changed |= bit(r);
            }
            // Read, not written, whatever its operands are.
            (Op::Cmp | Op::Cmpa | Op::Btst | Op::Tst, ..) => {}
            (Op::Exg, ..) => {
                for op in insn.operands() {
                    if let Operand::Ea(Ea::A(r)) = *op {
                        changed |= bit(r);
                    }
                }
            }
            // The destination of every other instruction is its last operand.
            _ => {
                let last = if matches!(insn.ops[1], Operand::None) { insn.ops[0] } else { insn.ops[1] };
                if let Operand::Ea(Ea::A(r)) = last {
                    changed |= bit(r);
                }
            }
        }
        // A register stepped by a postincrement or a predecrement is changed.
        for op in insn.operands() {
            if let Operand::Ea(Ea::PostInc(r) | Ea::PreDec(r)) = *op {
                changed |= bit(r);
            }
        }
        match insn.flow {
            Flow::Call(target) => calls.push(u64::from(target)),
            Flow::Jump(target) if !inside(target) => calls.push(u64::from(target)),
            Flow::CallIndirect | Flow::JumpIndirect if library_vector(insn) => changed |= LIBRARY_CALL,
            Flow::CallIndirect | Flow::JumpIndirect => unknown = true,
            _ => {}
        }
    }
    Effect { changed: changed & !(pushed & restored), calls, unknown }
}

/// What `block` does to the constants: the state after its last instruction.
fn through(block: &Block, mut known: Known, clobbers: &Clobbers) -> Known {
    for insn in &block.insns {
        accesses(insn, &mut known, false);
        track(insn, &mut known, clobbers);
    }
    known
}

/// The constants at the start of each block, by the order of `blocks`: the meet over the direct
/// jumps and fall-throughs that enter it. The entry of the function, a block no such edge enters and
/// every block of a function that jumps through a register start with none.
fn entry_states(blocks: &[Block], entry: u64, clobbers: &Clobbers) -> Vec<Known> {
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
        let out = through(&blocks[i], state, clobbers);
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
fn accesses(insn: &Insn, known: &mut Known, indexed: bool) -> Vec<Access> {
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
        let mut by_index = false;
        let address = match ea {
            Ea::AbsL(a) | Ea::AbsW(a) | Ea::PcDisp(a) => Some(a),
            Ea::Indexed(x) if indexed && x.index.is_some() && x.mem.is_none() => match x.base {
                Base::A(r) => {
                    by_index = true;
                    known[usize::from(r)].map(|a| a.wrapping_add(x.disp as u32))
                }
                _ => None,
            },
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
            found.push(Access { address, size, read, write: is_write, indexed: by_index });
        }
    }
    found
}

/// What `insn` does to the constants the address registers hold: `lea` of an address, `movea.l
/// #imm` and a copy of a register set one; a call forgets what the function it calls changes, anything
/// else that can change a register forgets it.
/// The steps of `(an)+` and `-(an)` were made by `accesses`.
fn track(insn: &Insn, known: &mut Known, clobbers: &Clobbers) {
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
    // A call changes the registers of the function it calls; a load of registers (`movem`) or an
    // exchange names none.
    if let Some(changed) = clobbers.call(insn) {
        for n in 0..8 {
            if changed & (1 << n) != 0 {
                known[8 + n] = None;
            }
        }
        return;
    }
    if matches!(insn.op, Op::Movem | Op::Exg | Op::Link | Op::Unlk) {
        *known = [None; 16];
        return;
    }
    for op in insn.operands() {
        if let Operand::Ea(Ea::A(r)) = *op {
            known[usize::from(r)] = None;
        }
    }
}
