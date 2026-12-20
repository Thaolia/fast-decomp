//! Instruction semantics: effective addresses, condition codes and every lifted operation, from
//! the M68000 Family Programmer's Reference Manual. Operations without semantics become one
//! `Unknown` effect bounded by what the instruction can touch (`unknown`).

use fd_ir::{Inst, IntCC, MemEffect, RegId, SiteData, TrapKind, Ty, UndefReason, UnknownReason};

use crate::insn::{Base, BfValue, Cond, Ea, Flow, Index, Indexed, Insn, Op, Operand, Size};
use crate::lift::Lifter;
use crate::model::Model;
use crate::regs::{self, CCR_SET, FPU_SET, GPR_SET, SYSTEM_SET, gpr};

/// Where an operand lives once its effective address is resolved (and its postincrement or
/// predecrement done).
#[derive(Clone, Copy)]
pub(crate) enum Loc {
    /// A register, `0..16`.
    Reg(u8),
    /// Memory at the address.
    Mem(Inst),
    /// A constant of the operand's size.
    Imm(Inst),
}

pub(crate) fn ty_of(size: Size) -> Ty {
    match size {
        Size::Byte => Ty::I8,
        Size::Word => Ty::I16,
        _ => Ty::I32,
    }
}

const fn bits(size: Size) -> u32 {
    match size {
        Size::Byte => 8,
        Size::Word => 16,
        _ => 32,
    }
}

impl Lifter<'_, '_, '_> {
    // ---- registers and flags ----

    pub(crate) fn get(&mut self, reg: RegId) -> Inst {
        self.b.get_reg(reg)
    }

    pub(crate) fn set(&mut self, reg: RegId, value: Inst) {
        self.b.set_reg(reg, value);
    }

    pub(crate) fn c(&mut self, ty: Ty, value: u64) -> Inst {
        self.b.iconst(ty, value)
    }

    pub(crate) fn bool_const(&mut self, value: bool) -> Inst {
        self.b.iconst(Ty::I1, u64::from(value))
    }

    /// Register `reg` (`0..16`) read at `size`: the low byte, word or the whole register.
    pub(crate) fn reg_read(&mut self, reg: u8, size: Size) -> Inst {
        let whole = self.get(gpr(reg));
        match size {
            Size::Byte | Size::Word => self.b.trunc(ty_of(size), whole),
            _ => whole,
        }
    }

    /// Writes `value` (of `size`) to data register `reg`: a byte or word write keeps the rest.
    pub(crate) fn d_write(&mut self, reg: u8, size: Size, value: Inst) {
        let value = match size {
            Size::Byte | Size::Word => {
                let old = self.get(gpr(reg));
                self.b.insert(old, value, 0)
            }
            _ => value,
        };
        self.set(gpr(reg), value);
    }

    fn set_flag(&mut self, reg: RegId, value: Inst) {
        self.set(reg, value);
    }

    fn set_flag_const(&mut self, reg: RegId, value: bool) {
        let v = self.bool_const(value);
        self.set(reg, v);
    }

    fn sign(&mut self, value: Inst) -> Inst {
        let zero = self.zero_like(value);
        self.b.icmp(IntCC::Slt, value, zero)
    }

    fn is_zero(&mut self, value: Inst) -> Inst {
        let zero = self.zero_like(value);
        self.b.icmp(IntCC::Eq, value, zero)
    }

    fn zero_like(&mut self, value: Inst) -> Inst {
        let ty = self.b.ty(value);
        self.c(ty, 0)
    }

    /// N and Z from `value`.
    fn set_nz(&mut self, value: Inst) {
        let n = self.sign(value);
        let z = self.is_zero(value);
        self.set_flag(regs::NF, n);
        self.set_flag(regs::ZF, z);
    }

    /// N and Z from `value`, V and C cleared (moves and logic operations).
    fn set_logic_flags(&mut self, value: Inst) {
        self.set_nz(value);
        self.set_flag_const(regs::VF, false);
        self.set_flag_const(regs::CF, false);
    }

    fn undef_flag(&mut self) -> Inst {
        self.b.undef(Ty::I1, UndefReason::Flag)
    }

    /// The condition code register as a word: `X N Z V C` in bits 4 to 0.
    pub(crate) fn get_ccr(&mut self) -> Inst {
        let mut word = self.c(Ty::I16, 0);
        for (bit, reg) in [(4u32, regs::XF), (3, regs::NF), (2, regs::ZF), (1, regs::VF), (0, regs::CF)] {
            let flag = self.get(reg);
            let wide = self.b.zext(Ty::I16, flag);
            let at = self.c(Ty::I16, u64::from(bit));
            let shifted = self.b.shl(wide, at);
            word = self.b.or(word, shifted);
        }
        word
    }

    /// Sets the condition codes from bits 4 to 0 of `value` (a byte or word).
    pub(crate) fn set_ccr(&mut self, value: Inst) {
        for (bit, reg) in [(4u32, regs::XF), (3, regs::NF), (2, regs::ZF), (1, regs::VF), (0, regs::CF)] {
            let flag = self.b.extract(Ty::I1, value, bit);
            self.set(reg, flag);
        }
    }

    /// The value of condition `cond`.
    pub(crate) fn cond(&mut self, cond: Cond) -> Inst {
        let flag = |s: &mut Self, reg| s.get(reg);
        match cond {
            Cond::T => self.bool_const(true),
            Cond::F => self.bool_const(false),
            Cond::Hi | Cond::Ls => {
                let c = flag(self, regs::CF);
                let z = flag(self, regs::ZF);
                let ls = self.b.or(c, z);
                if cond == Cond::Ls { ls } else { self.b.not(ls) }
            }
            Cond::Cc | Cond::Cs => {
                let c = flag(self, regs::CF);
                if cond == Cond::Cs { c } else { self.b.not(c) }
            }
            Cond::Ne | Cond::Eq => {
                let z = flag(self, regs::ZF);
                if cond == Cond::Eq { z } else { self.b.not(z) }
            }
            Cond::Vc | Cond::Vs => {
                let v = flag(self, regs::VF);
                if cond == Cond::Vs { v } else { self.b.not(v) }
            }
            Cond::Pl | Cond::Mi => {
                let n = flag(self, regs::NF);
                if cond == Cond::Mi { n } else { self.b.not(n) }
            }
            Cond::Ge | Cond::Lt => {
                let n = flag(self, regs::NF);
                let v = flag(self, regs::VF);
                let lt = self.b.xor(n, v);
                if cond == Cond::Lt { lt } else { self.b.not(lt) }
            }
            Cond::Gt | Cond::Le => {
                let n = flag(self, regs::NF);
                let v = flag(self, regs::VF);
                let z = flag(self, regs::ZF);
                let lt = self.b.xor(n, v);
                let le = self.b.or(z, lt);
                if cond == Cond::Le { le } else { self.b.not(le) }
            }
        }
    }

    // ---- effective addresses ----

    /// How far `(An)+` / `-(An)` move for an operand of `size`: a byte on the stack pointer
    /// moves it by two, to keep it even.
    fn step(reg: u8, size: Size) -> u32 {
        match size {
            Size::Byte if reg == 15 => 2,
            s => s.bytes(),
        }
    }

    /// The byte offset an index register contributes to an indexed mode: the register (its low word
    /// sign-extended unless `.l`) times the scale.
    pub(crate) fn index_offset(&mut self, ix: Index) -> Inst {
        let reg = self.get(gpr(ix.reg));
        let value = if ix.long {
            reg
        } else {
            let low = self.b.trunc(Ty::I16, reg);
            self.b.sext(Ty::I32, low)
        };
        match ix.scale {
            1 => value,
            s => {
                let shift = self.c32(s.trailing_zeros());
                self.b.shl(value, shift)
            }
        }
    }

    /// The address an indexed mode designates.
    fn indexed_addr(&mut self, x: Indexed) -> Inst {
        let base = match x.base {
            Base::A(r) => Some(self.get(gpr(r))),
            Base::Pc(at) => Some(self.c32(at)),
            Base::None | Base::ZPc => None,
        };
        let index = x.index.map(|ix| self.index_offset(ix));
        let disp = self.c32(x.disp as u32);
        let mut addr = match base {
            Some(base) => self.b.add(base, disp),
            None => disp,
        };
        match x.mem {
            None => {
                if let Some(index) = index {
                    addr = self.b.add(addr, index);
                }
                addr
            }
            Some(mem) => {
                if !mem.post_index
                    && let Some(index) = index
                {
                    addr = self.b.add(addr, index);
                }
                let mut pointer = self.b.load(Ty::I32, addr);
                if mem.post_index
                    && let Some(index) = index
                {
                    pointer = self.b.add(pointer, index);
                }
                let outer = self.c32(mem.outer as u32);
                self.b.add(pointer, outer)
            }
        }
    }

    /// Resolves `ea` for an operand of `size`: computes its address and does its postincrement
    /// or predecrement.
    pub(crate) fn resolve(&mut self, ea: Ea, size: Size) -> Loc {
        if let Some(loc) = self.resolve_dynamic(ea, size) {
            return loc;
        }
        match ea {
            Ea::D(r) | Ea::A(r) => Loc::Reg(r),
            Ea::Ind(r) => Loc::Mem(self.get(gpr(r))),
            Ea::PostInc(r) => {
                let addr = self.get(gpr(r));
                let step = self.c32(Self::step(r, size));
                let next = self.b.add(addr, step);
                self.set(gpr(r), next);
                Loc::Mem(addr)
            }
            Ea::PreDec(r) => {
                let old = self.get(gpr(r));
                let step = self.c32(Self::step(r, size));
                let addr = self.b.sub(old, step);
                self.set(gpr(r), addr);
                Loc::Mem(addr)
            }
            Ea::Disp(r, d) => {
                let base = self.get(gpr(r));
                let disp = self.c32(d as i32 as u32);
                Loc::Mem(self.b.add(base, disp))
            }
            Ea::Indexed(x) => Loc::Mem(self.indexed_addr(x)),
            Ea::AbsW(a) | Ea::AbsL(a) | Ea::PcDisp(a) => Loc::Mem(self.c32(a)),
            Ea::Imm(imm) => {
                let ty = ty_of(size);
                let mask = if bits(size) >= 64 { u64::MAX } else { (1u64 << bits(size)) - 1 };
                Loc::Imm(self.c(ty, imm.value as u64 & mask))
            }
        }
    }

    /// `ea` when its extension words are bytes the program rewrites: the operand is what those
    /// words hold when the instruction runs, so they are loaded, not taken from the image.
    fn resolve_dynamic(&mut self, ea: Ea, size: Size) -> Option<Loc> {
        let insn = self.insn?;
        let field = (0..2).find_map(|k| match insn.ops[k] {
            Operand::Ea(operand) if operand == ea => self.dynamic[k],
            _ => None,
        })?;
        let at = insn.pc.wrapping_add(u32::from(field.offset));
        let word = |this: &mut Self| {
            let address = this.c32(at);
            let low = this.b.load(Ty::I16, address);
            this.b.sext(Ty::I32, low)
        };
        Some(match ea {
            Ea::Imm(_) => {
                // A byte immediate is the low byte of its word.
                let address = self.c32(if size == Size::Byte { at.wrapping_add(1) } else { at });
                Loc::Imm(self.b.load(ty_of(size), address))
            }
            Ea::AbsL(_) => {
                let address = self.c32(at);
                Loc::Mem(self.b.load(Ty::I32, address))
            }
            Ea::AbsW(_) => Loc::Mem(word(self)),
            Ea::Disp(r, _) => {
                let base = self.get(gpr(r));
                let disp = word(self);
                Loc::Mem(self.b.add(base, disp))
            }
            // The displacement counts from the address of its own word.
            Ea::PcDisp(_) => {
                let base = self.c32(at);
                let disp = word(self);
                Loc::Mem(self.b.add(base, disp))
            }
            _ => return None,
        })
    }

    /// The address of a control-mode operand (`lea`, `pea`, `jmp`, `jsr`): no side effect.
    pub(crate) fn address_of(&mut self, ea: Ea) -> Inst {
        match self.resolve(ea, Size::Long) {
            Loc::Mem(addr) => addr,
            // Control modes are memory modes; the decoder allows nothing else here.
            Loc::Reg(_) | Loc::Imm(_) => self.b.undef(Ty::I32, UndefReason::Other),
        }
    }

    pub(crate) fn read(&mut self, loc: Loc, size: Size) -> Inst {
        match loc {
            Loc::Reg(r) => self.reg_read(r, size),
            Loc::Mem(addr) => self.b.load(ty_of(size), addr),
            Loc::Imm(v) => v,
        }
    }

    /// Writes an operand of `size`. An address register takes the whole long (its writers
    /// extend first).
    pub(crate) fn write(&mut self, loc: Loc, size: Size, value: Inst) {
        match loc {
            Loc::Reg(r) if r < 8 => self.d_write(r, size, value),
            Loc::Reg(r) => self.set(gpr(r), value),
            Loc::Mem(addr) => {
                self.b.store(addr, value);
            }
            Loc::Imm(_) => {}
        }
    }

    fn ea_of(op: Operand) -> Option<Ea> {
        match op {
            Operand::Ea(ea) => Some(ea),
            _ => None,
        }
    }

    // ---- control flow ----

    /// The destination of `jmp`/`jsr`/`bra`/`bsr`: a constant or the computed address.
    pub(crate) fn jump_target(&mut self) -> Inst {
        let insn = self.cur();
        match insn.ops[0] {
            Operand::Target(t) => self.c32(t),
            Operand::Ea(ea) => self.address_of(ea),
            _ => self.b.undef(Ty::I32, UndefReason::Other),
        }
    }

    /// The condition under which a conditional jump is taken; for `dbcc` also its counter
    /// update.
    pub(crate) fn branch_condition(&mut self) -> Inst {
        let insn = self.cur();
        match insn.op {
            Op::Bcc => self.cond(insn.cond),
            Op::Dbcc => {
                let holds = self.cond(insn.cond);
                self.counted_branch(insn, holds)
            }
            Op::Fbcc => self.fpu_condition(insn.fcond),
            Op::Fdbcc => self.fdbcc_condition(insn),
            _ => {
                self.unknown(insn);
                self.b.undef(Ty::I1, UndefReason::Other)
            }
        }
    }

    /// The jump condition of `dbcc` and `fdbcc` given whether their predicate `holds`: not taken
    /// when it does; otherwise the low word of Dn counts down and the jump is taken unless it
    /// reached -1.
    pub(crate) fn counted_branch(&mut self, insn: Insn, holds: Inst) -> Inst {
        let Operand::Ea(Ea::D(r)) = insn.ops[0] else { return self.bool_const(false) };
        let old = self.get(gpr(r));
        let count = self.b.trunc(Ty::I16, old);
        let one = self.c(Ty::I16, 1);
        let next = self.b.sub(count, one);
        let updated = self.b.insert(old, next, 0);
        let value = self.b.select(holds, old, updated);
        self.set(gpr(r), value);
        let minus_one = self.c(Ty::I16, 0xffff);
        let more = self.b.icmp(IntCC::Ne, next, minus_one);
        let fails = self.b.not(holds);
        self.b.and(fails, more)
    }

    // ---- the lifted operations ----

    /// Lifts the current instruction as an ordinary effect: exact semantics, or a bounded
    /// `Unknown`.
    pub(crate) fn lift_plain(&mut self) {
        let insn = self.cur();
        if !self.exact(insn) {
            self.unknown(insn);
        }
    }

    /// The exact semantics of `insn`; false (before emitting anything) when it has none.
    fn exact(&mut self, i: Insn) -> bool {
        let [a, b, _, _] = i.ops;
        let size = i.size;
        match i.op {
            Op::Nop => {}
            // The 68000 model's branch to an odd address, which the decoder leaves with the flow
            // of an instruction that goes on: the address error when the condition holds is a trap
            // of kind `address`.
            Op::Bcc if i.flow == Flow::Next => {
                let holds = self.cond(i.cond);
                self.b.trap_if(holds, TrapKind::Address);
            }
            // One FPU control register, from or to an effective address; the moves of several
            // (`fmovem`) stay unknown.
            Op::FmoveCtl => match (a, b) {
                (Operand::Ea(src), Operand::FpCtl(mask)) => {
                    let Some(reg) = fpu_ctl_reg(mask) else { return false };
                    let loc = self.resolve(src, Size::Long);
                    let v = self.read(loc, Size::Long);
                    let v = self.fpu_ctl_loaded(reg, v);
                    self.set(reg, v);
                }
                (Operand::FpCtl(mask), Operand::Ea(dst)) => {
                    let Some(reg) = fpu_ctl_reg(mask) else { return false };
                    let v = self.get(reg);
                    let loc = self.resolve(dst, Size::Long);
                    self.write(loc, Size::Long, v);
                }
                _ => return false,
            },
            Op::Move | Op::Movea | Op::Moveq => match (a, b) {
                (Operand::Ccr, Operand::Ea(dst)) => {
                    let ccr = self.get_ccr();
                    let loc = self.resolve(dst, Size::Word);
                    self.write(loc, Size::Word, ccr);
                }
                (Operand::Ea(src), Operand::Ccr) => {
                    let loc = self.resolve(src, Size::Word);
                    let v = self.read(loc, Size::Word);
                    self.set_ccr(v);
                }
                (Operand::Sr, Operand::Ea(dst)) => {
                    // move from SR is not privileged on the 68000.
                    let sys = self.get(regs::SR_SYS);
                    let high = self.b.zext(Ty::I16, sys);
                    let eight = self.c(Ty::I16, 8);
                    let high = self.b.shl(high, eight);
                    let ccr = self.get_ccr();
                    let sr = self.b.or(high, ccr);
                    let loc = self.resolve(dst, Size::Word);
                    self.write(loc, Size::Word, sr);
                }
                // The user stack pointer is a register of its own (privileged: the program is in
                // supervisor mode when this runs).
                (Operand::Ea(Ea::A(r)), Operand::Usp) => {
                    let v = self.get(gpr(r));
                    self.set(regs::USP, v);
                }
                (Operand::Usp, Operand::Ea(Ea::A(r))) => {
                    let v = self.get(regs::USP);
                    self.set(gpr(r), v);
                }
                (Operand::Quick(q), Operand::Ea(Ea::D(r))) => {
                    let v = match self.dynamic[0] {
                        // The data byte, which the program rewrites: read where the instruction is.
                        Some(field) if i.op == Op::Moveq => {
                            let address = self.c32(i.pc.wrapping_add(u32::from(field.offset)));
                            let byte = self.b.load(Ty::I8, address);
                            self.b.sext(Ty::I32, byte)
                        }
                        _ => self.c32(q as u32),
                    };
                    self.set(gpr(r), v);
                    self.set_logic_flags(v);
                }
                (Operand::Ea(src), Operand::Ea(dst)) => {
                    let sloc = self.resolve(src, size);
                    let v = self.read(sloc, size);
                    if i.op == Op::Movea {
                        let wide = self.widen(v);
                        let dloc = self.resolve(dst, Size::Long);
                        self.write(dloc, Size::Long, wide);
                    } else {
                        let dloc = self.resolve(dst, size);
                        self.write(dloc, size, v);
                        self.set_logic_flags(v);
                    }
                }
                _ => return false,
            },
            Op::Lea => {
                let (Some(src), Operand::Ea(Ea::A(r))) = (Self::ea_of(a), b) else { return false };
                let addr = self.address_of(src);
                self.set(gpr(r), addr);
            }
            Op::Pea => {
                let Some(src) = Self::ea_of(a) else { return false };
                let addr = self.address_of(src);
                self.push(addr);
            }
            Op::Clr => {
                let Some(dst) = Self::ea_of(a) else { return false };
                let loc = self.resolve(dst, size);
                let zero = self.c(ty_of(size), 0);
                self.write(loc, size, zero);
                self.set_logic_flags(zero);
            }
            Op::Tst => {
                let Some(src) = Self::ea_of(a) else { return false };
                let loc = self.resolve(src, size);
                let v = self.read(loc, size);
                self.set_logic_flags(v);
            }
            Op::Tas => {
                let Some(dst) = Self::ea_of(a) else { return false };
                let loc = self.resolve(dst, Size::Byte);
                let v = self.read(loc, Size::Byte);
                self.set_logic_flags(v);
                let high = self.c(Ty::I8, 0x80);
                let set = self.b.or(v, high);
                self.write(loc, Size::Byte, set);
            }
            Op::Not => {
                let Some(dst) = Self::ea_of(a) else { return false };
                let loc = self.resolve(dst, size);
                let v = self.read(loc, size);
                let r = self.b.not(v);
                self.write(loc, size, r);
                self.set_logic_flags(r);
            }
            Op::Neg | Op::Negx => {
                let Some(dst) = Self::ea_of(a) else { return false };
                let loc = self.resolve(dst, size);
                let v = self.read(loc, size);
                let zero = self.c(ty_of(size), 0);
                let x = if i.op == Op::Negx { self.get(regs::XF) } else { self.bool_const(false) };
                self.sub_with(loc, size, zero, v, x, i.op == Op::Negx, true);
            }
            Op::Ext | Op::Extb => {
                let Operand::Ea(Ea::D(r)) = a else { return false };
                let reg = self.get(gpr(r));
                let (from, to) = match (i.op, size) {
                    (Op::Extb, _) => (Ty::I8, Size::Long),
                    (_, Size::Word) => (Ty::I8, Size::Word),
                    _ => (Ty::I16, Size::Long),
                };
                let low = self.b.trunc(from, reg);
                let r_value = self.b.sext(ty_of(to), low);
                self.d_write(r, to, r_value);
                self.set_logic_flags(r_value);
            }
            Op::Swap => {
                let Operand::Ea(Ea::D(r)) = a else { return false };
                let v = self.get(gpr(r));
                let sixteen = self.c32(16);
                let r_value = self.b.rol(v, sixteen);
                self.set(gpr(r), r_value);
                self.set_logic_flags(r_value);
            }
            Op::Exg => {
                let (Operand::Ea(x), Operand::Ea(y)) = (a, b) else { return false };
                let (rx, ry) = (reg_of(x), reg_of(y));
                let vx = self.get(gpr(rx));
                let vy = self.get(gpr(ry));
                self.set(gpr(rx), vy);
                self.set(gpr(ry), vx);
            }
            Op::Link => {
                let (Operand::Ea(Ea::A(r)), Operand::Quick(d)) = (a, b) else { return false };
                // SP - 4 -> SP, then An -> (SP): `link a7` stores the decremented SP.
                let sp = self.get(regs::SP);
                let four = self.c32(4);
                let sp = self.b.sub(sp, four);
                self.set(regs::SP, sp);
                let value = self.get(gpr(r));
                self.b.store(sp, value);
                self.set(gpr(r), sp);
                let disp = self.c32(d as u32);
                let sp = self.b.add(sp, disp);
                self.set(regs::SP, sp);
            }
            Op::Unlk => {
                let Operand::Ea(Ea::A(r)) = a else { return false };
                let frame = self.get(gpr(r));
                let saved = self.b.load(Ty::I32, frame);
                let four = self.c32(4);
                let sp = self.b.add(frame, four);
                self.set(regs::SP, sp);
                self.set(gpr(r), saved);
            }
            Op::Add | Op::Addi | Op::Addq | Op::Addx => {
                let Some(dst) = Self::ea_of(b) else { return false };
                let Some(src) = self.source(a, size) else { return false };
                if let Ea::A(r) = dst {
                    // addq to an address register: the whole register, no flags.
                    let reg = self.get(gpr(r));
                    let wide = self.widen(src);
                    let sum = self.b.add(reg, wide);
                    self.set(gpr(r), sum);
                } else {
                    let loc = self.resolve(dst, size);
                    let d = self.read(loc, size);
                    let x = if i.op == Op::Addx { self.get(regs::XF) } else { self.bool_const(false) };
                    self.add_with(loc, size, d, src, x, i.op == Op::Addx);
                }
            }
            Op::Sub | Op::Subi | Op::Subq | Op::Subx => {
                let Some(dst) = Self::ea_of(b) else { return false };
                let Some(src) = self.source(a, size) else { return false };
                if let Ea::A(r) = dst {
                    let reg = self.get(gpr(r));
                    let wide = self.widen(src);
                    let diff = self.b.sub(reg, wide);
                    self.set(gpr(r), diff);
                } else {
                    let loc = self.resolve(dst, size);
                    let d = self.read(loc, size);
                    let x = if i.op == Op::Subx { self.get(regs::XF) } else { self.bool_const(false) };
                    self.sub_with(loc, size, d, src, x, i.op == Op::Subx, true);
                }
            }
            Op::Adda | Op::Suba | Op::Cmpa => {
                let (Some(src), Operand::Ea(Ea::A(r))) = (Self::ea_of(a), b) else { return false };
                let loc = self.resolve(src, size);
                let v = self.read(loc, size);
                let wide = self.widen(v);
                let reg = self.get(gpr(r));
                match i.op {
                    Op::Adda => {
                        let r_value = self.b.add(reg, wide);
                        self.set(gpr(r), r_value);
                    }
                    Op::Suba => {
                        let r_value = self.b.sub(reg, wide);
                        self.set(gpr(r), r_value);
                    }
                    _ => self.compare(reg, wide),
                }
            }
            Op::Cmp | Op::Cmpi | Op::Cmpm => {
                let (Some(src), Some(dst)) = (Self::ea_of(a), Self::ea_of(b)) else { return false };
                let sloc = self.resolve(src, size);
                let s = self.read(sloc, size);
                let dloc = self.resolve(dst, size);
                let d = self.read(dloc, size);
                self.compare(d, s);
            }
            Op::And | Op::Andi | Op::Or | Op::Ori | Op::Eor | Op::Eori => {
                let combine = |l: &mut Self, x: Inst, y: Inst| match i.op {
                    Op::And | Op::Andi => l.b.and(x, y),
                    Op::Or | Op::Ori => l.b.or(x, y),
                    _ => l.b.xor(x, y),
                };
                match b {
                    Operand::Ccr => {
                        let Some(src) = Self::ea_of(a) else { return false };
                        let loc = self.resolve(src, Size::Byte);
                        let v = self.read(loc, Size::Byte);
                        let ccr = self.get_ccr();
                        let ccr = self.b.trunc(Ty::I8, ccr);
                        let r_value = combine(self, ccr, v);
                        self.set_ccr(r_value);
                    }
                    Operand::Sr => return false,
                    Operand::Ea(dst) => {
                        let Some(src) = Self::ea_of(a) else { return false };
                        let sloc = self.resolve(src, size);
                        let s = self.read(sloc, size);
                        let dloc = self.resolve(dst, size);
                        let d = self.read(dloc, size);
                        let r_value = combine(self, d, s);
                        self.write(dloc, size, r_value);
                        self.set_logic_flags(r_value);
                    }
                    _ => return false,
                }
            }
            Op::Mulu | Op::Muls if size == Size::Long => return self.multiply_long(i),
            Op::Mulu | Op::Muls if size == Size::Word => {
                let (Some(src), Operand::Ea(Ea::D(r))) = (Self::ea_of(a), b) else { return false };
                let loc = self.resolve(src, Size::Word);
                let s = self.read(loc, Size::Word);
                let reg = self.get(gpr(r));
                let d = self.b.trunc(Ty::I16, reg);
                let (s, d) = if i.op == Op::Muls {
                    (self.b.sext(Ty::I32, s), self.b.sext(Ty::I32, d))
                } else {
                    (self.b.zext(Ty::I32, s), self.b.zext(Ty::I32, d))
                };
                let p = self.b.mul(s, d);
                self.set(gpr(r), p);
                self.set_logic_flags(p);
            }
            Op::Divu | Op::Divs | Op::Divul | Op::Divsl if size == Size::Long => return self.divide_long(i),
            Op::Move16 => return self.move16(i),
            // The control registers whose value does not depend on the processor: the user stack
            // pointer, the vector base and, for the 68010 model, the function codes (three bits).
            // The cache and MMU registers keep only the bits their processor has, so a write to
            // them stays unknown.
            Op::Movec => match (a, b) {
                (Operand::Ctrl(code), Operand::Ea(Ea::D(r) | Ea::A(r))) => {
                    let Some(control) = movec_register(code, self.model) else { return false };
                    let v = self.get(control);
                    self.set(gpr(r), v);
                }
                (Operand::Ea(Ea::D(r) | Ea::A(r)), Operand::Ctrl(code)) => {
                    let Some(control) = movec_register(code, self.model) else { return false };
                    let v = self.get(gpr(r));
                    let v = if matches!(control, regs::SFC | regs::DFC) {
                        let mask = self.c32(7);
                        self.b.and(v, mask)
                    } else {
                        v
                    };
                    self.set(control, v);
                }
                _ => return false,
            },
            // `moves` moves a general register to or from memory at the function code of SFC or
            // DFC, which the IR does not have: the access is a `move` without condition codes. An
            // address register as the destination takes the operand sign-extended, entire. For the
            // 68010 model only: the family keeps it an unknown effect, as it always was.
            Op::Moves if self.model == Model::M68010 => match (a, b) {
                (Operand::Ea(reg @ (Ea::D(_) | Ea::A(_))), Operand::Ea(dst))
                    if !matches!(dst, Ea::D(_) | Ea::A(_)) =>
                {
                    // `moves a2,(a2)+` and `moves a2,-(a2)`: which value is stored, the initial one
                    // or the updated one, depends on the processor and the size (the emulator's
                    // model, from measurements, and the PRM do not agree): left unknown.
                    if let (Ea::A(r), Ea::PostInc(p) | Ea::PreDec(p)) = (reg, dst)
                        && r == p
                    {
                        return false;
                    }
                    let sloc = self.resolve(reg, size);
                    let v = self.read(sloc, size);
                    let dloc = self.resolve(dst, size);
                    self.write(dloc, size, v);
                }
                (Operand::Ea(src), Operand::Ea(reg @ (Ea::D(_) | Ea::A(_))))
                    if !matches!(src, Ea::D(_) | Ea::A(_)) =>
                {
                    let sloc = self.resolve(src, size);
                    let v = self.read(sloc, size);
                    if matches!(reg, Ea::A(_)) {
                        let wide = self.widen(v);
                        let dloc = self.resolve(reg, Size::Long);
                        self.write(dloc, Size::Long, wide);
                    } else {
                        let dloc = self.resolve(reg, size);
                        self.write(dloc, size, v);
                    }
                }
                _ => return false,
            },
            Op::Bftst
            | Op::Bfextu
            | Op::Bfexts
            | Op::Bfffo
            | Op::Bfchg
            | Op::Bfclr
            | Op::Bfset
            | Op::Bfins => return self.bit_field(i),
            Op::Divu | Op::Divs if size == Size::Word => {
                let (Some(src), Operand::Ea(Ea::D(r))) = (Self::ea_of(a), b) else { return false };
                self.divide_word(src, r, i.op == Op::Divs);
            }
            Op::Asl | Op::Asr | Op::Lsl | Op::Lsr | Op::Rol | Op::Ror | Op::Roxl | Op::Roxr => {
                return self.shift(i);
            }
            Op::Btst | Op::Bchg | Op::Bclr | Op::Bset => {
                let Some(dst) = Self::ea_of(b) else { return false };
                let number = match a {
                    Operand::Quick(n) => self.c32(n as u32),
                    Operand::Ea(Ea::D(r)) => self.get(gpr(r)),
                    _ => return false,
                };
                let (size, ty) =
                    if matches!(dst, Ea::D(_)) { (Size::Long, Ty::I32) } else { (Size::Byte, Ty::I8) };
                let modulo = self.c32(bits(size) - 1);
                let n = self.b.and(number, modulo);
                let n = self.b.zext_or_trunc(ty, n);
                let loc = self.resolve(dst, size);
                let v = self.read(loc, size);
                let one = self.c(ty, 1);
                let mask = self.b.shl(one, n);
                let tested = self.b.and(v, mask);
                let z = self.is_zero(tested);
                self.set_flag(regs::ZF, z);
                let r_value = match i.op {
                    Op::Bchg => Some(self.b.xor(v, mask)),
                    Op::Bclr => {
                        let inv = self.b.not(mask);
                        Some(self.b.and(v, inv))
                    }
                    Op::Bset => Some(self.b.or(v, mask)),
                    _ => None,
                };
                if let Some(r_value) = r_value {
                    self.write(loc, size, r_value);
                }
            }
            Op::Scc => {
                let Some(dst) = Self::ea_of(a) else { return false };
                let holds = self.cond(i.cond);
                let ones = self.c(Ty::I8, 0xff);
                let zero = self.c(Ty::I8, 0);
                let v = self.b.select(holds, ones, zero);
                let loc = self.resolve(dst, Size::Byte);
                self.write(loc, Size::Byte, v);
            }
            Op::Movem => return self.movem(i),
            Op::Fmovem => return self.fmovem(i),
            Op::Fop(_) | Op::Fnop | Op::Fbcc | Op::Fscc | Op::Ftrapcc => return self.fpu_exact(i),
            Op::Movep => return self.movep(i),
            Op::Chk => {
                let (Some(src), Operand::Ea(Ea::D(r))) = (Self::ea_of(a), b) else { return false };
                let loc = self.resolve(src, size);
                let bound = self.read(loc, size);
                let d = self.reg_read(r, size);
                let zero = self.c(ty_of(size), 0);
                let below = self.b.icmp(IntCC::Slt, d, zero);
                let above = self.b.icmp(IntCC::Sgt, d, bound);
                let out = self.b.or(below, above);
                // N tells which bound failed (undefined when none did); Z, V and C are undefined.
                let undef_n = self.undef_flag();
                let n = self.b.select(out, below, undef_n);
                self.set_flag(regs::NF, n);
                for reg in [regs::ZF, regs::VF, regs::CF] {
                    let u = self.undef_flag();
                    self.set_flag(reg, u);
                }
                self.b.trap_if(out, TrapKind::BoundRange);
            }
            Op::Trapv => {
                let v = self.get(regs::VF);
                self.b.trap_if(v, TrapKind::Overflow);
            }
            // The operand words of `trapcc.w`/`trapcc.l` are skipped, not read.
            Op::Trapcc => {
                let holds = self.cond(i.cond);
                self.b.trap_if(holds, TrapKind::Overflow);
            }
            Op::Cmp2 | Op::Chk2 => return self.bounds_check(i),
            Op::Cas => return self.compare_and_swap(i),
            Op::Cas2 => return self.compare_and_swap_pair(i),
            Op::Pack | Op::Unpk => return self.pack(i),
            _ => return false,
        }
        true
    }

    /// The source of an arithmetic operation: an effective address read at `size`, or quick data
    /// (as a constant of `size`).
    fn source(&mut self, op: Operand, size: Size) -> Option<Inst> {
        match op {
            Operand::Quick(q) => Some(self.c(ty_of(size), q as u32 as u64 & mask_of(size))),
            Operand::Ea(ea) => {
                let loc = self.resolve(ea, size);
                Some(self.read(loc, size))
            }
            _ => None,
        }
    }

    /// A word sign-extended to a long, the way address registers take word operands; a long as
    /// it is.
    fn widen(&mut self, value: Inst) -> Inst {
        if self.b.ty(value) == Ty::I32 { value } else { self.b.sext(Ty::I32, value) }
    }

    fn push(&mut self, value: Inst) {
        let sp = self.get(regs::SP);
        let four = self.c32(4);
        let sp = self.b.sub(sp, four);
        self.set(regs::SP, sp);
        self.b.store(sp, value);
    }

    /// `d + s + x` into `loc`, with the flags of `add`/`addx` (`extended`: Z is only cleared).
    fn add_with(&mut self, loc: Loc, size: Size, d: Inst, s: Inst, x: Inst, extended: bool) {
        let ty = ty_of(size);
        let xs = self.b.zext(ty, x);
        let sum = self.b.add(d, s);
        let r_value = self.b.add(sum, xs);
        let carry = self.b.add_carry(d, s, x);
        let overflow = self.b.add_overflow(d, s, x);
        self.write(loc, size, r_value);
        self.arith_flags(r_value, carry, overflow, extended, true);
    }

    /// `d - s - x` into `loc` (when `store`), with the flags of `sub`/`subx`/`neg`/`negx`.
    #[allow(clippy::too_many_arguments)]
    fn sub_with(&mut self, loc: Loc, size: Size, d: Inst, s: Inst, x: Inst, extended: bool, store: bool) {
        let ty = ty_of(size);
        let xs = self.b.zext(ty, x);
        let diff = self.b.sub(d, s);
        let r_value = self.b.sub(diff, xs);
        let borrow = self.b.sub_borrow(d, s, x);
        let overflow = self.b.sub_overflow(d, s, x);
        if store {
            self.write(loc, size, r_value);
        }
        self.arith_flags(r_value, borrow, overflow, extended, true);
    }

    /// N, Z, V, C (and X when `set_x`) of an addition or subtraction. With `extended`, Z is
    /// cleared by a nonzero result and otherwise unchanged.
    fn arith_flags(&mut self, r_value: Inst, carry: Inst, overflow: Inst, extended: bool, set_x: bool) {
        let n = self.sign(r_value);
        self.set_flag(regs::NF, n);
        let zero = self.is_zero(r_value);
        let z = if extended {
            let old = self.get(regs::ZF);
            self.b.and(old, zero)
        } else {
            zero
        };
        self.set_flag(regs::ZF, z);
        self.set_flag(regs::VF, overflow);
        self.set_flag(regs::CF, carry);
        if set_x {
            self.set_flag(regs::XF, carry);
        }
    }

    /// The flags of `cmp d, s` (`d - s`); X is not changed.
    fn compare(&mut self, d: Inst, s: Inst) {
        let [n, z, v, c] = self.compare_flags(d, s);
        self.set_flag(regs::NF, n);
        self.set_flag(regs::ZF, z);
        self.set_flag(regs::VF, v);
        self.set_flag(regs::CF, c);
    }

    /// N, Z, V and C of `d - s`, without setting them.
    fn compare_flags(&mut self, d: Inst, s: Inst) -> [Inst; 4] {
        let no = self.bool_const(false);
        let r_value = self.b.sub(d, s);
        let borrow = self.b.sub_borrow(d, s, no);
        let overflow = self.b.sub_overflow(d, s, no);
        let n = self.sign(r_value);
        let z = self.is_zero(r_value);
        [n, z, overflow, borrow]
    }

    /// `cmp2`/`chk2 <ea>,Rn`: the bounds are the two values at the address, lower first. Z is set when
    /// `Rn` equals a bound, C when it is outside them, N and V are undefined, X is not changed.
    /// A data register is compared at the size of the operation (its low byte or word); an address
    /// register whole, against the bounds sign-extended to 32 bits. The test is the one the chip
    /// makes for both signed and unsigned bounds: `Rn` is outside when `Rn - lower` is above
    /// `upper - lower` as an unsigned number, so a lower bound above the upper one wraps the range
    /// around and only the values strictly between them are outside. `chk2` then takes the `chk`
    /// exception when C is set, after the flags are set (the frame holds them).
    fn bounds_check(&mut self, i: Insn) -> bool {
        let (Some(ea), Operand::Ea(Ea::D(r) | Ea::A(r))) = (Self::ea_of(i.ops[0]), i.ops[1]) else {
            return false;
        };
        let size = i.size;
        let base = self.address_of(ea);
        let step = self.c32(size.bytes());
        let upper_at = self.b.add(base, step);
        let lower = self.b.load(ty_of(size), base);
        let upper = self.b.load(ty_of(size), upper_at);
        let (value, lower, upper) = if r >= 8 {
            let value = self.get(gpr(r));
            (value, self.widen(lower), self.widen(upper))
        } else {
            (self.reg_read(r, size), lower, upper)
        };
        let below = self.b.sub(value, lower);
        let span = self.b.sub(upper, lower);
        let out = self.b.icmp(IntCC::Ugt, below, span);
        let at_lower = self.b.icmp(IntCC::Eq, value, lower);
        let at_upper = self.b.icmp(IntCC::Eq, value, upper);
        let on_bound = self.b.or(at_lower, at_upper);
        self.set_flag(regs::ZF, on_bound);
        self.set_flag(regs::CF, out);
        for reg in [regs::NF, regs::VF] {
            let u = self.undef_flag();
            self.set_flag(reg, u);
        }
        if i.op == Op::Chk2 {
            self.b.trap_if(out, TrapKind::BoundRange);
        }
        true
    }

    /// `cas Dc,Du,<ea>`: the flags are those of `cmp Dc,<ea>`; when the operand equals `Dc`, `Du` is
    /// stored in it, else the operand is loaded into `Dc`. The IR has no atomic read-modify-write
    /// and no conditional store: the operand is read, then stored back with `Du` or with its own
    /// value (the emulator's 68040 writes it back too), in the single-threaded model of the IR.
    fn compare_and_swap(&mut self, i: Insn) -> bool {
        let (Operand::Ea(Ea::D(dc)), Operand::Ea(Ea::D(du)), Operand::Ea(ea)) =
            (i.ops[0], i.ops[1], i.ops[2])
        else {
            return false;
        };
        let size = i.size;
        let loc = self.resolve(ea, size);
        let operand = self.read(loc, size);
        let compare = self.reg_read(dc, size);
        let update = self.reg_read(du, size);
        self.compare(operand, compare);
        let equal = self.b.icmp(IntCC::Eq, operand, compare);
        let stored = self.b.select(equal, update, operand);
        self.write(loc, size, stored);
        let loaded = self.b.select(equal, compare, operand);
        self.d_write(dc, size, loaded);
        true
    }

    /// `cas2 Dc1:Dc2,Du1:Du2,(Rn1):(Rn2)`: both operands are read and compared with their `Dc`, the
    /// second only when the first is equal. When both are equal `Du1` and `Du2` are stored, else both
    /// operands are loaded into `Dc1` and `Dc2`. The flags are those of the last compare made. Atomicity
    /// is not modelled, as for `cas`. With the same register as `Dc1` and `Dc2` the value the register
    /// keeps depends on the order of the two loads, which the manual does not give and the emulator
    /// takes the other way round on the 68040: that form stays unknown.
    fn compare_and_swap_pair(&mut self, i: Insn) -> bool {
        let (Operand::Pair(dc1, dc2), Operand::Pair(du1, du2), Operand::IndPair(rn1, rn2)) =
            (i.ops[0], i.ops[1], i.ops[2])
        else {
            return false;
        };
        if dc1 == dc2 {
            return false;
        }
        let size = i.size;
        let ty = ty_of(size);
        let first = self.get(gpr(rn1));
        let second = self.get(gpr(rn2));
        let operand1 = self.b.load(ty, first);
        let operand2 = self.b.load(ty, second);
        let compare1 = self.reg_read(dc1, size);
        let compare2 = self.reg_read(dc2, size);
        let update1 = self.reg_read(du1, size);
        let update2 = self.reg_read(du2, size);
        let flags1 = self.compare_flags(operand1, compare1);
        let flags2 = self.compare_flags(operand2, compare2);
        let equal1 = self.b.icmp(IntCC::Eq, operand1, compare1);
        let equal2 = self.b.icmp(IntCC::Eq, operand2, compare2);
        let both = self.b.and(equal1, equal2);
        for (reg, (when_equal, otherwise)) in
            [regs::NF, regs::ZF, regs::VF, regs::CF].into_iter().zip(flags2.into_iter().zip(flags1))
        {
            let flag = self.b.select(equal1, when_equal, otherwise);
            self.set_flag(reg, flag);
        }
        let stored1 = self.b.select(both, update1, operand1);
        let stored2 = self.b.select(both, update2, operand2);
        self.b.store(first, stored1);
        self.b.store(second, stored2);
        let loaded1 = self.b.select(both, compare1, operand1);
        let loaded2 = self.b.select(both, compare2, operand2);
        self.d_write(dc1, size, loaded1);
        self.d_write(dc2, size, loaded2);
        true
    }

    /// `pack` and `unpk`, between data registers or between predecremented memory operands; the
    /// condition codes are not touched. `pack` adds the adjustment to the source word (the low word of
    /// the register, or a word of memory) and keeps bits 11 to 8 and 3 to 0 of the sum as the two digits
    /// of a byte (the low byte of the destination register, or a byte of memory). `unpk` spreads the
    /// digits of a source byte into bits 11 to 8 and 3 to 0 of a word, adds the adjustment, and stores
    /// the 16-bit sum (the low word of the destination register, or a word of memory). The source
    /// register steps first, then the destination register.
    fn pack(&mut self, i: Insn) -> bool {
        let (Operand::Ea(src), Operand::Ea(dst), Operand::Quick(adjustment)) = (i.ops[0], i.ops[1], i.ops[2])
        else {
            return false;
        };
        if !matches!((src, dst), (Ea::D(_), Ea::D(_)) | (Ea::PreDec(_), Ea::PreDec(_))) {
            return false;
        }
        let pack = i.op == Op::Pack;
        let (from, to) = if pack { (Size::Word, Size::Byte) } else { (Size::Byte, Size::Word) };
        let sloc = self.resolve(src, from);
        let source = self.read(sloc, from);
        let adjustment = self.c(Ty::I16, adjustment as u64 & 0xffff);
        let result = if pack {
            let sum = self.b.add(source, adjustment);
            let four = self.c(Ty::I16, 4);
            let shifted = self.b.lshr(sum, four);
            let high_mask = self.c(Ty::I16, 0xf0);
            let high = self.b.and(shifted, high_mask);
            let low_mask = self.c(Ty::I16, 0x0f);
            let low = self.b.and(sum, low_mask);
            let digits = self.b.or(high, low);
            self.b.trunc(Ty::I8, digits)
        } else {
            let wide = self.b.zext(Ty::I16, source);
            let four = self.c(Ty::I16, 4);
            let shifted = self.b.shl(wide, four);
            let high_mask = self.c(Ty::I16, 0x0f00);
            let high = self.b.and(shifted, high_mask);
            let low_mask = self.c(Ty::I16, 0x0f);
            let low = self.b.and(wide, low_mask);
            let digits = self.b.or(high, low);
            self.b.add(digits, adjustment)
        };
        let dloc = self.resolve(dst, to);
        self.write(dloc, to, result);
        true
    }

    /// `mulu.l`/`muls.l <ea>, Dl` (the low 32 bits of the product; V says the product does not fit
    /// the type, N and Z are those of the 32 bits) and `<ea>, Dh:Dl` (the whole 64-bit product, `Dh`
    /// the high half; N and Z are those of the 64 bits, V is cleared). C is cleared. With `Dh` and
    /// `Dl` the same register the manual leaves the result open: that form stays unknown.
    fn multiply_long(&mut self, i: Insn) -> bool {
        let (Some(src), dst) = (Self::ea_of(i.ops[0]), i.ops[1]) else { return false };
        let signed = i.op == Op::Muls;
        let (high, low) = match dst {
            Operand::Ea(Ea::D(low)) => (None, low),
            Operand::Pair(high, low) if high != low => (Some(high), low),
            _ => return false,
        };
        let loc = self.resolve(src, Size::Long);
        let s = self.read(loc, Size::Long);
        let d = self.get(gpr(low));
        let (s, d) = if signed {
            (self.b.sext(Ty::I64, s), self.b.sext(Ty::I64, d))
        } else {
            (self.b.zext(Ty::I64, s), self.b.zext(Ty::I64, d))
        };
        // 32 by 32 bits always fits 64, signed or not.
        let wide = self.b.mul(s, d);
        let low_half = self.b.trunc(Ty::I32, wide);
        match high {
            None => {
                let back =
                    if signed { self.b.sext(Ty::I64, low_half) } else { self.b.zext(Ty::I64, low_half) };
                let overflow = self.b.icmp(IntCC::Ne, back, wide);
                self.set(gpr(low), low_half);
                self.set_nz(low_half);
                self.set_flag(regs::VF, overflow);
            }
            Some(high) => {
                let high_half = self.b.extract(Ty::I32, wide, 32);
                self.set(gpr(high), high_half);
                self.set(gpr(low), low_half);
                self.set_nz(wide);
                self.set_flag_const(regs::VF, false);
            }
        }
        self.set_flag_const(regs::CF, false);
        true
    }

    /// `divu.w`/`divs.w <ea>, Dn`: 32 by 16 bits; traps on a zero divisor; on overflow sets V
    /// and leaves Dn alone (N and Z undefined).
    fn divide_word(&mut self, src: Ea, r: u8, signed: bool) {
        let loc = self.resolve(src, Size::Word);
        let s = self.read(loc, Size::Word);
        let zero16 = self.c(Ty::I16, 0);
        let by_zero = self.b.icmp(IntCC::Eq, s, zero16);
        // The condition codes on a zero divisor: C cleared, the rest undefined.
        self.set_flag_const(regs::CF, false);
        for reg in [regs::NF, regs::ZF, regs::VF] {
            let u = self.undef_flag();
            self.set_flag(reg, u);
        }
        self.b.trap_if(by_zero, TrapKind::DivideError);
        let old = self.get(gpr(r));
        // In 64 bits, so that the signed division of -2^31 by -1 does not trap in the IR.
        let (dividend, divisor) = if signed {
            (self.b.sext(Ty::I64, old), self.b.sext(Ty::I64, s))
        } else {
            (self.b.zext(Ty::I64, old), self.b.zext(Ty::I64, s))
        };
        let (q, rem) = if signed {
            (self.b.sdiv(dividend, divisor), self.b.srem(dividend, divisor))
        } else {
            (self.b.udiv(dividend, divisor), self.b.urem(dividend, divisor))
        };
        let q16 = self.b.trunc(Ty::I16, q);
        let back = if signed { self.b.sext(Ty::I64, q16) } else { self.b.zext(Ty::I64, q16) };
        let overflow = self.b.icmp(IntCC::Ne, back, q);
        let r16 = self.b.trunc(Ty::I16, rem);
        let packed = self.b.concat(r16, q16);
        let value = self.b.select(overflow, old, packed);
        self.set(gpr(r), value);
        let n = self.sign(q16);
        let z = self.is_zero(q16);
        let un = self.undef_flag();
        let uz = self.undef_flag();
        let n = self.b.select(overflow, un, n);
        let z = self.b.select(overflow, uz, z);
        self.set_flag(regs::NF, n);
        self.set_flag(regs::ZF, z);
        self.set_flag(regs::VF, overflow);
        self.set_flag_const(regs::CF, false);
    }

    /// `move16`: one 16-byte line from the source to the destination, both addresses cut down to a
    /// multiple of 16; a postincremented register moves on by 16. With the same register at both
    /// ends of `(ax)+,(ay)+` the manual leaves the result open: that form stays unknown.
    fn move16(&mut self, i: Insn) -> bool {
        let (Operand::Ea(src), Operand::Ea(dst)) = (i.ops[0], i.ops[1]) else { return false };
        if matches!((src, dst), (Ea::PostInc(a), Ea::PostInc(b)) if a == b) {
            return false;
        }
        let mut addresses = [None, None];
        for (k, ea) in [src, dst].into_iter().enumerate() {
            let address = match ea {
                Ea::PostInc(r) | Ea::Ind(r) => self.get(gpr(r)),
                Ea::AbsL(a) => self.c32(a),
                _ => return false,
            };
            let line = self.c32(!15);
            addresses[k] = Some(self.b.and(address, line));
        }
        let [Some(from), Some(to)] = addresses else { return false };
        let mut words = [from; 4];
        for (k, word) in words.iter_mut().enumerate() {
            let step = self.c32(4 * k as u32);
            let at = self.b.add(from, step);
            *word = self.b.load(Ty::I32, at);
        }
        for (k, word) in words.into_iter().enumerate() {
            let step = self.c32(4 * k as u32);
            let at = self.b.add(to, step);
            self.b.store(at, word);
        }
        for ea in [src, dst] {
            if let Ea::PostInc(r) = ea {
                let old = self.get(gpr(r));
                let sixteen = self.c32(16);
                let next = self.b.add(old, sixteen);
                self.set(gpr(r), next);
            }
        }
        true
    }

    /// The eight bit field instructions. The field is `width` bits (1 to 32, a register's value
    /// modulo 32 with 0 meaning 32) from bit `offset`, counted from the most significant bit.
    /// In a data register the offset is taken modulo 32 and the field wraps around the register. In
    /// memory the offset is a signed bit count from the address: the field starts in the byte
    /// `offset >> 3` and, at 32 bits, spans up to five bytes. All five are read, and the five are
    /// written back by an instruction that changes the field (the bytes outside it keep their
    /// value). N and Z are those of the field (`bfins`: of the inserted value), V and C are cleared.
    /// `bfffo` of a register with a register offset stays unknown (the PRM does not say whether the
    /// result adds the offset or its value modulo 32).
    fn bit_field(&mut self, i: Insn) -> bool {
        let (target, field, source) =
            if i.op == Op::Bfins { (i.ops[1], i.ops[2], i.ops[0]) } else { (i.ops[0], i.ops[1], i.ops[2]) };
        let (Some(ea), Operand::BitField { offset, width }) = (Self::ea_of(target), field) else {
            return false;
        };
        let dn = match source {
            Operand::Ea(Ea::D(r)) => Some(r),
            _ => None,
        };
        let register = match ea {
            Ea::D(t) => Some(t),
            _ => None,
        };
        if i.op == Op::Bfffo && register.is_some() && matches!(offset, BfValue::D(_)) {
            return false;
        }
        let off = match offset {
            BfValue::Imm(n) => self.c32(u32::from(n)),
            BfValue::D(r) => self.get(gpr(r)),
        };
        let wid = match width {
            BfValue::Imm(n) => self.c32(u32::from(n)),
            BfValue::D(r) => {
                let d = self.get(gpr(r));
                let low = self.c32(31);
                let m = self.b.and(d, low);
                let is_zero = self.is_zero(m);
                let full = self.c32(32);
                self.b.select(is_zero, full, m)
            }
        };
        let thirty_two = self.c32(32);
        let unused = self.b.sub(thirty_two, wid);
        let ones = self.c32(u32::MAX);
        let mask = self.b.lshr(ones, unused);
        // Where the field is, and its value (`width` bits, zero-extended).
        enum Home {
            Reg { t: u8, o: Inst, rot: Inst },
            Mem { addr: Inst, window: Inst, shift: Inst },
        }
        let (home, value, offset_used) = if let Some(t) = register {
            let d = self.get(gpr(t));
            let low = self.c32(31);
            let o = self.b.and(off, low);
            let rot = self.b.rol(d, o);
            let value = self.b.lshr(rot, unused);
            (Home::Reg { t, o, rot }, value, o)
        } else {
            let base = self.address_of(ea);
            let three = self.c32(3);
            let bytes = self.b.ashr(off, three);
            let addr = self.b.add(base, bytes);
            let seven = self.c32(7);
            let bit = self.b.and(off, seven);
            let high = self.b.load(Ty::I32, addr);
            let four = self.c32(4);
            let last_at = self.b.add(addr, four);
            let last = self.b.load(Ty::I8, last_at);
            let high = self.b.zext(Ty::I64, high);
            let last = self.b.zext(Ty::I64, last);
            let eight = self.c(Ty::I64, 8);
            let high = self.b.shl(high, eight);
            let window = self.b.or(high, last);
            let forty = self.c(Ty::I64, 40);
            let bit64 = self.b.zext(Ty::I64, bit);
            let wid64 = self.b.zext(Ty::I64, wid);
            let skipped = self.b.add(bit64, wid64);
            let shift = self.b.sub(forty, skipped);
            let moved = self.b.lshr(window, shift);
            let mask64 = self.b.zext(Ty::I64, mask);
            let field64 = self.b.and(moved, mask64);
            let value = self.b.trunc(Ty::I32, field64);
            (Home::Mem { addr, window, shift }, value, off)
        };
        let new_value = match i.op {
            Op::Bfchg => Some(self.b.xor(value, mask)),
            Op::Bfclr => Some(self.c32(0)),
            Op::Bfset => Some(mask),
            Op::Bfins => {
                let Some(r) = dn else { return false };
                let d = self.get(gpr(r));
                Some(self.b.and(d, mask))
            }
            _ => None,
        };
        // Flags: of the inserted value for `bfins`, of the field otherwise.
        let tested = if i.op == Op::Bfins { new_value.unwrap_or(value) } else { value };
        let one = self.c32(1);
        let top = self.b.sub(wid, one);
        let top_bit = self.b.lshr(tested, top);
        let top_bit = self.b.and(top_bit, one);
        let zero = self.c32(0);
        let n = self.b.icmp(IntCC::Ne, top_bit, zero);
        let z = self.is_zero(tested);
        self.set_flag(regs::NF, n);
        self.set_flag(regs::ZF, z);
        self.set_flag_const(regs::VF, false);
        self.set_flag_const(regs::CF, false);
        // What goes to the data register.
        match (i.op, dn) {
            (Op::Bfextu, Some(r)) => self.set(gpr(r), value),
            (Op::Bfexts, Some(r)) => {
                let up = self.b.shl(value, unused);
                let signed = self.b.ashr(up, unused);
                self.set(gpr(r), signed);
            }
            (Op::Bfffo, Some(r)) => {
                let leading = self.b.clz(value);
                let zeros = self.b.sub(leading, unused);
                let result = self.b.add(offset_used, zeros);
                self.set(gpr(r), result);
            }
            _ => {}
        }
        // The field written back.
        if let Some(new_value) = new_value {
            let new_value = self.b.and(new_value, mask);
            match home {
                Home::Reg { t, o, rot } => {
                    let place = self.b.shl(mask, unused);
                    let keep = self.b.not(place);
                    let kept = self.b.and(rot, keep);
                    let put = self.b.shl(new_value, unused);
                    let rotated = self.b.or(kept, put);
                    let back = self.b.ror(rotated, o);
                    self.set(gpr(t), back);
                }
                Home::Mem { addr, window, shift } => {
                    let mask64 = self.b.zext(Ty::I64, mask);
                    let place = self.b.shl(mask64, shift);
                    let keep = self.b.not(place);
                    let kept = self.b.and(window, keep);
                    let value64 = self.b.zext(Ty::I64, new_value);
                    let put = self.b.shl(value64, shift);
                    let merged = self.b.or(kept, put);
                    let eight = self.c(Ty::I64, 8);
                    let high = self.b.lshr(merged, eight);
                    let high = self.b.trunc(Ty::I32, high);
                    let last = self.b.trunc(Ty::I8, merged);
                    self.b.store(addr, high);
                    let four = self.c32(4);
                    let last_at = self.b.add(addr, four);
                    self.b.store(last_at, last);
                }
            }
        }
        true
    }

    /// `divu.l`/`divs.l`/`divul.l`/`divsl.l`. The forms: `<ea>,Dq` (32 by 32 bits, the quotient in
    /// `Dq`), `<ea>,Dr:Dq` with a 32-bit dividend in `Dq` (`divul`/`divsl`: the quotient in `Dq`,
    /// the remainder in `Dr`) and `<ea>,Dr:Dq` with the 64-bit dividend `Dr:Dq` (`divu`/`divs`: the
    /// same results). A zero divisor traps; a quotient that does not fit 32 bits sets V and leaves
    /// the registers alone (N and Z undefined); C is cleared. With `Dr` and `Dq` the same register
    /// the manual leaves the result open: that form stays unknown.
    fn divide_long(&mut self, i: Insn) -> bool {
        let Some(src) = Self::ea_of(i.ops[0]) else { return false };
        let signed = matches!(i.op, Op::Divs | Op::Divsl);
        let (quotient, remainder, wide) = match (i.op, i.ops[1]) {
            (Op::Divu | Op::Divs, Operand::Ea(Ea::D(q))) => (q, None, false),
            (Op::Divu | Op::Divs, Operand::Pair(r, q)) if r != q => (q, Some(r), true),
            (Op::Divul | Op::Divsl, Operand::Pair(r, q)) if r != q => (q, Some(r), false),
            _ => return false,
        };
        let loc = self.resolve(src, Size::Long);
        let divisor = self.read(loc, Size::Long);
        let zero = self.c(Ty::I32, 0);
        let by_zero = self.b.icmp(IntCC::Eq, divisor, zero);
        // The condition codes on a zero divisor: C cleared, the rest undefined.
        self.set_flag_const(regs::CF, false);
        for reg in [regs::NF, regs::ZF, regs::VF] {
            let u = self.undef_flag();
            self.set_flag(reg, u);
        }
        self.b.trap_if(by_zero, TrapKind::DivideError);
        let old_q = self.get(gpr(quotient));
        let old_r = remainder.map(|r| self.get(gpr(r)));
        let extend = |this: &mut Self, v: Inst| {
            if signed { this.b.sext(Ty::I64, v) } else { this.b.zext(Ty::I64, v) }
        };
        let dividend = match old_r {
            Some(high) if wide => self.b.concat(high, old_q),
            _ => extend(self, old_q),
        };
        let divisor = extend(self, divisor);
        let (q64, r64, overflow) = if signed {
            // -2^63 / -1 traps in the IR: it is an overflow of the instruction, divided by one.
            let min = self.c(Ty::I64, 1 << 63);
            let minus_one = self.c(Ty::I64, u64::MAX);
            let is_min = self.b.icmp(IntCC::Eq, dividend, min);
            let is_neg = self.b.icmp(IntCC::Eq, divisor, minus_one);
            let special = self.b.and(is_min, is_neg);
            let one = self.c(Ty::I64, 1);
            let safe = self.b.select(special, one, divisor);
            let q = self.b.sdiv(dividend, safe);
            let r = self.b.srem(dividend, safe);
            let q32 = self.b.trunc(Ty::I32, q);
            let back = self.b.sext(Ty::I64, q32);
            let lost = self.b.icmp(IntCC::Ne, back, q);
            (q, r, self.b.or(special, lost))
        } else {
            let q = self.b.udiv(dividend, divisor);
            let r = self.b.urem(dividend, divisor);
            let q32 = self.b.trunc(Ty::I32, q);
            let back = self.b.zext(Ty::I64, q32);
            (q, r, self.b.icmp(IntCC::Ne, back, q))
        };
        let q32 = self.b.trunc(Ty::I32, q64);
        let new_q = self.b.select(overflow, old_q, q32);
        self.set(gpr(quotient), new_q);
        if let (Some(r), Some(old_r)) = (remainder, old_r) {
            let r32 = self.b.trunc(Ty::I32, r64);
            let new_r = self.b.select(overflow, old_r, r32);
            self.set(gpr(r), new_r);
        }
        let n = self.sign(q32);
        let z = self.is_zero(q32);
        let un = self.undef_flag();
        let uz = self.undef_flag();
        let n = self.b.select(overflow, un, n);
        let z = self.b.select(overflow, uz, z);
        self.set_flag(regs::NF, n);
        self.set_flag(regs::ZF, z);
        self.set_flag(regs::VF, overflow);
        self.set_flag_const(regs::CF, false);
        true
    }

    /// Shifts and rotates of a data register (by a constant or by a register modulo 64) and of a
    /// memory word (by one).
    fn shift(&mut self, i: Insn) -> bool {
        let (count, loc, size) = match (i.ops[0], i.ops[1]) {
            (Operand::Quick(n), Operand::Ea(Ea::D(r))) => (self.c(Ty::I64, n as u64), Loc::Reg(r), i.size),
            (Operand::Ea(Ea::D(c)), Operand::Ea(Ea::D(r))) => {
                let v = self.get(gpr(c));
                let sixty_three = self.c32(63);
                let n = self.b.and(v, sixty_three);
                (self.b.zext(Ty::I64, n), Loc::Reg(r), i.size)
            }
            (Operand::Ea(ea), Operand::None) => {
                let loc = self.resolve(ea, Size::Word);
                (self.c(Ty::I64, 1), loc, Size::Word)
            }
            _ => return false,
        };
        let w = u64::from(bits(size));
        let v = self.read(loc, size);
        let v64 = self.b.zext(Ty::I64, v);
        let x_old = self.get(regs::XF);
        let zero64 = self.c(Ty::I64, 0);
        let count_zero = self.b.icmp(IntCC::Eq, count, zero64);
        let one64 = self.c(Ty::I64, 1);
        let wc = self.c(Ty::I64, w);
        let bit = |l: &mut Self, value: Inst, at: Inst| {
            let shifted = l.b.lshr(value, at);
            l.b.trunc(Ty::I1, shifted)
        };
        let (result, carry, overflow) = match i.op {
            Op::Lsl | Op::Asl => {
                let shifted = self.b.shl(v64, count);
                let result = self.b.trunc(ty_of(size), shifted);
                // The last bit out: bit w - count of the operand, none beyond w.
                let pos = self.b.sub(wc, count);
                let in_range = self.b.icmp(IntCC::Ule, count, wc);
                let out_bit = bit(self, v64, pos);
                let f = self.bool_const(false);
                let carry = self.b.select(in_range, out_bit, f);
                let overflow = if i.op == Op::Asl {
                    // V: the sign changed at some point, that is the top count + 1 bits of the
                    // operand are not all equal: shifting the result back does not give the
                    // operand. Beyond w bits every operand but zero changes sign.
                    let back = self.b.ashr(result, count);
                    let changed = self.b.icmp(IntCC::Ne, back, v);
                    let big = self.b.icmp(IntCC::Uge, count, wc);
                    let nonzero = self.b.icmp(IntCC::Ne, v64, zero64);
                    self.b.select(big, nonzero, changed)
                } else {
                    self.bool_const(false)
                };
                (result, carry, overflow)
            }
            Op::Lsr | Op::Asr => {
                let arith = i.op == Op::Asr;
                let base = if arith { self.b.sext(Ty::I64, v) } else { v64 };
                // Counts are below 64, so the sign-extended operand shifts like the w-bit one.
                let shifted = if arith { self.b.ashr(base, count) } else { self.b.lshr(base, count) };
                let result = self.b.trunc(ty_of(size), shifted);
                // The last bit out: bit count - 1 (of the sign-extended operand for asr).
                let pos = self.b.sub(count, one64);
                let out_bit = bit(self, base, pos);
                let carry = if arith {
                    out_bit
                } else {
                    let in_range = self.b.icmp(IntCC::Ule, count, wc);
                    let f = self.bool_const(false);
                    self.b.select(in_range, out_bit, f)
                };
                let f = self.bool_const(false);
                (result, carry, f)
            }
            Op::Rol | Op::Ror => {
                let ty = ty_of(size);
                let wm = self.c(Ty::I64, w - 1);
                let k = self.b.and(count, wm);
                let k = self.b.trunc(ty, k);
                let result = if i.op == Op::Rol { self.b.rol(v, k) } else { self.b.ror(v, k) };
                // C: the last bit rotated, bit 0 of the result for rol, the sign for ror.
                let carry = if i.op == Op::Rol { self.b.trunc(Ty::I1, result) } else { self.sign(result) };
                let f = self.bool_const(false);
                (result, carry, f)
            }
            _ => {
                // roxl/roxr: rotate the w+1 bits X:operand by count modulo w+1.
                let ext = self.b.zext(Ty::I64, x_old);
                let xw = self.b.shl(ext, wc);
                let wide = self.b.or(xw, v64);
                let w1 = self.c(Ty::I64, w + 1);
                let k = self.b.urem(count, w1);
                let rest = self.b.sub(w1, k);
                let (a, b) = if i.op == Op::Roxl {
                    (self.b.shl(wide, k), self.b.lshr(wide, rest))
                } else {
                    (self.b.lshr(wide, k), self.b.shl(wide, rest))
                };
                let rotated = self.b.or(a, b);
                let result = self.b.trunc(ty_of(size), rotated);
                let x_new = bit(self, rotated, wc);
                let k_zero = self.b.icmp(IntCC::Eq, k, zero64);
                // A count that is a multiple of w+1 leaves the operand and X as they are.
                let result = self.b.select(k_zero, v, result);
                let x_new = self.b.select(k_zero, x_old, x_new);
                let f = self.bool_const(false);
                (result, x_new, f)
            }
        };
        self.write(loc, size, result);
        self.set_nz(result);
        self.set_flag(regs::VF, overflow);
        match i.op {
            Op::Rol | Op::Ror => {
                let f = self.bool_const(false);
                let c = self.b.select(count_zero, f, carry);
                self.set_flag(regs::CF, c);
            }
            Op::Roxl | Op::Roxr => {
                // C is the new X; X is unchanged by a zero count.
                let c = self.b.select(count_zero, x_old, carry);
                self.set_flag(regs::CF, c);
                self.set_flag(regs::XF, c);
            }
            _ => {
                let f = self.bool_const(false);
                let c = self.b.select(count_zero, f, carry);
                self.set_flag(regs::CF, c);
                let x = self.b.select(count_zero, x_old, carry);
                self.set_flag(regs::XF, x);
            }
        }
        true
    }

    /// `movem`: registers to memory (predecrement: from the last register down) and memory to
    /// registers (a word sign-extended into the whole register).
    fn movem(&mut self, i: Insn) -> bool {
        let size = i.size;
        let step = size.bytes();
        let ty = ty_of(size);
        match (i.ops[0], i.ops[1]) {
            (Operand::RegList(list), Operand::Ea(Ea::PreDec(an))) => {
                let start = self.get(gpr(an));
                let mut addr = start;
                for reg in (0..16u8).rev().filter(|r| list & (1 << r) != 0) {
                    let s = self.c32(step);
                    addr = self.b.sub(addr, s);
                    // The 68000 stores the address register of the mode with its initial value.
                    let v = if reg == an { start } else { self.get(gpr(reg)) };
                    let v = if size == Size::Word { self.b.trunc(Ty::I16, v) } else { v };
                    self.b.store(addr, v);
                }
                self.set(gpr(an), addr);
            }
            (Operand::RegList(list), Operand::Ea(dst)) => {
                let mut addr = self.address_of(dst);
                for reg in (0..16u8).filter(|r| list & (1 << r) != 0) {
                    let v = self.get(gpr(reg));
                    let v = if size == Size::Word { self.b.trunc(Ty::I16, v) } else { v };
                    self.b.store(addr, v);
                    let s = self.c32(step);
                    addr = self.b.add(addr, s);
                }
            }
            (Operand::Ea(src), Operand::RegList(list)) => {
                let post = match src {
                    Ea::PostInc(an) => Some(an),
                    _ => None,
                };
                let mut addr = match post {
                    Some(an) => self.get(gpr(an)),
                    None => self.address_of(src),
                };
                let mut loaded = Vec::new();
                for reg in (0..16u8).filter(|r| list & (1 << r) != 0) {
                    let v = self.b.load(ty, addr);
                    let v = if size == Size::Word { self.b.sext(Ty::I32, v) } else { v };
                    loaded.push((reg, v));
                    let s = self.c32(step);
                    addr = self.b.add(addr, s);
                }
                for (reg, v) in loaded {
                    self.set(gpr(reg), v);
                }
                // The address register of (An)+ ends past the last value, even when it is in
                // the list.
                if let Some(an) = post {
                    self.set(gpr(an), addr);
                }
            }
            _ => return false,
        }
        true
    }

    /// `fmovem`: floating-point registers, or several FPU control registers, to or from memory,
    /// without conversion. A register is 12 bytes in memory: the sign and exponent word, a zero
    /// word (ignored on a load), the 64-bit mantissa; the control registers are longs in the order
    /// fpcr, fpsr, fpiar. A register list held in a data register stays unknown.
    fn fmovem(&mut self, i: Insn) -> bool {
        /// The registers of an `fmovem` list, in the order of memory: `fp0` first, or fpcr first.
        enum List {
            Data(u8),
            Control(u8),
        }
        let (list, ea, to_memory) = match (i.ops[0], i.ops[1]) {
            (Operand::FpList(mask), Operand::Ea(ea)) => (List::Data(mask), ea, true),
            (Operand::Ea(ea), Operand::FpList(mask)) => (List::Data(mask), ea, false),
            (Operand::FpCtl(mask), Operand::Ea(ea)) => (List::Control(mask), ea, true),
            (Operand::Ea(ea), Operand::FpCtl(mask)) => (List::Control(mask), ea, false),
            _ => return false,
        };
        let registers: Vec<(RegId, u32)> = match list {
            List::Data(mask) => (0..8u8)
                .filter(|r| mask & (1 << r) != 0)
                .map(|r| (RegId(regs::FP0.0 + u16::from(r)), 12))
                .collect(),
            List::Control(mask) => [
                (crate::insn::fpctl::FPCR, regs::FPCR),
                (crate::insn::fpctl::FPSR, regs::FPSR),
                (crate::insn::fpctl::FPIAR, regs::FPIAR),
            ]
            .into_iter()
            .filter(|(bit, _)| mask & bit != 0)
            .map(|(_, reg)| (reg, 4))
            .collect(),
        };
        let total: u32 = registers.iter().map(|&(_, size)| size).sum();
        // The address register of `-(an)` and `(an)+` ends past the whole transfer.
        let (mut addr, step_register) = match ea {
            Ea::PreDec(an) => {
                let start = self.get(gpr(an));
                let t = self.c32(total);
                (self.b.sub(start, t), Some(an))
            }
            Ea::PostInc(an) => (self.get(gpr(an)), Some(an)),
            other => (self.address_of(other), None),
        };
        let first = addr;
        let mut loaded = Vec::new();
        for (reg, size) in registers {
            if to_memory {
                let v = self.get(reg);
                if size == 12 {
                    let exponent = self.b.extract(Ty::I16, v, 64);
                    let mantissa = self.b.extract(Ty::I64, v, 0);
                    let zero = self.c(Ty::I16, 0);
                    let four = self.c32(4);
                    let at_mantissa = self.b.add(addr, four);
                    let two = self.c32(2);
                    let at_pad = self.b.add(addr, two);
                    self.b.store(addr, exponent);
                    self.b.store(at_pad, zero);
                    self.b.store(at_mantissa, mantissa);
                } else {
                    self.b.store(addr, v);
                }
            } else if size == 12 {
                let exponent = self.b.load(Ty::I16, addr);
                let four = self.c32(4);
                let at_mantissa = self.b.add(addr, four);
                let mantissa = self.b.load(Ty::I64, at_mantissa);
                loaded.push((reg, self.b.concat(exponent, mantissa)));
            } else {
                let v = self.b.load(Ty::I32, addr);
                loaded.push((reg, self.fpu_ctl_loaded(reg, v)));
            }
            let s = self.c32(size);
            addr = self.b.add(addr, s);
        }
        for (reg, v) in loaded {
            self.set(reg, v);
        }
        match (ea, step_register) {
            (Ea::PreDec(an), Some(_)) => self.set(gpr(an), first),
            (Ea::PostInc(an), Some(_)) => self.set(gpr(an), addr),
            _ => {}
        }
        true
    }

    /// What a floating-point control register holds after `value` is loaded into it: FPCR has bits 15
    /// to 4 and FPSR bits 27 to 3 (MC68881/MC68882 UM 1.5.1 and 1.5.2, MC68040 UM 9.2), the other
    /// bits read back as zero; FPIAR keeps all 32.
    fn fpu_ctl_loaded(&mut self, reg: RegId, value: Inst) -> Inst {
        let mask = match reg {
            regs::FPCR => 0x0000_fff0,
            regs::FPSR => 0x0fff_fff8,
            _ => return value,
        };
        let mask = self.c32(mask);
        self.b.and(value, mask)
    }

    /// `movep`: the bytes of a data register to or from every other byte of memory, high byte
    /// first.
    fn movep(&mut self, i: Insn) -> bool {
        let count = if i.size == Size::Long { 4u32 } else { 2 };
        match (i.ops[0], i.ops[1]) {
            (Operand::Ea(Ea::Disp(an, d)), Operand::Ea(Ea::D(r))) => {
                let base = self.get(gpr(an));
                let disp = self.c32(d as i32 as u32);
                let start = self.b.add(base, disp);
                let mut value = self.c(if count == 4 { Ty::I32 } else { Ty::I16 }, 0);
                for k in 0..count {
                    let off = self.c32(2 * k);
                    let addr = self.b.add(start, off);
                    let byte = self.b.load(Ty::I8, addr);
                    value = self.b.insert(value, byte, 8 * (count - 1 - k));
                }
                let size = if count == 4 { Size::Long } else { Size::Word };
                self.d_write(r, size, value);
            }
            (Operand::Ea(Ea::D(r)), Operand::Ea(Ea::Disp(an, d))) => {
                let base = self.get(gpr(an));
                let disp = self.c32(d as i32 as u32);
                let start = self.b.add(base, disp);
                let value = self.get(gpr(r));
                for k in 0..count {
                    let off = self.c32(2 * k);
                    let addr = self.b.add(start, off);
                    let byte = self.b.extract(Ty::I8, value, 8 * (count - 1 - k));
                    self.b.store(addr, byte);
                }
            }
            _ => return false,
        }
        true
    }

    // ---- unknown effects ----

    /// One `Unknown` effect for `insn`, bounded by what it can touch: every register it names,
    /// the condition codes, the stack pointer for the operations that use the stack, the
    /// system state for supervisor operations, the FPU state for FPU operations.
    pub(crate) fn unknown(&mut self, insn: Insn) {
        let name = crate::fmt::op_name(insn.op);
        self.scratch.count_unlifted(name);
        let mut writes = CCR_SET;
        let mut memory = false;
        for op in insn.ops {
            match op {
                Operand::Ea(ea) => match ea {
                    Ea::D(r) | Ea::A(r) => {
                        writes.insert(gpr(r));
                    }
                    Ea::PostInc(r) | Ea::PreDec(r) => {
                        writes.insert(gpr(r));
                        memory = true;
                    }
                    Ea::Imm(_) => {}
                    _ => memory = true,
                },
                Operand::Pair(x, y) => {
                    writes.insert(gpr(x));
                    writes.insert(gpr(y));
                }
                Operand::IndPair(_, _) => memory = true,
                Operand::RegList(list) => {
                    for r in 0..16u8 {
                        if list & (1 << r) != 0 {
                            writes.insert(gpr(r));
                        }
                    }
                }
                _ => {}
            }
        }
        let fpu = matches!(
            insn.op,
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
        );
        if fpu {
            writes = writes.union(FPU_SET);
        }
        let system = matches!(
            insn.op,
            Op::Movec
                | Op::Moves
                | Op::Reset
                | Op::Stop
                | Op::Rte
                | Op::Pmove(_)
                | Op::Pflusha
                | Op::Pflush
                | Op::Pload(_)
                | Op::Ptest(_)
                | Op::Cinv
                | Op::Cpush
                | Op::Pflush040(_)
                | Op::Ptest040(_)
                | Op::Fsave
                | Op::Frestore
        ) || matches!(insn.ops[1], Operand::Sr)
            || matches!(insn.ops[0], Operand::Usp)
            || matches!(insn.ops[1], Operand::Usp);
        if system {
            writes = writes.union(SYSTEM_SET);
        }
        // Exceptions (trap, chk, trapv, division by zero) run a handler that returns here with
        // the stack as it was; rte, rtr and the stack operations move it.
        if matches!(insn.op, Op::Rte | Op::Rtr | Op::Rtd | Op::Link | Op::Unlk | Op::Pea | Op::Trap) {
            writes.insert(regs::SP);
            memory = true;
        }
        if matches!(insn.op, Op::Cas | Op::Cas2 | Op::Tas | Op::Move16) {
            memory = true;
        }
        let reason = if system { UnknownReason::Privileged } else { UnknownReason::Unlifted };
        let mem = if memory { MemEffect::ReadWrite } else { MemEffect::None };
        let mut reads = core::mem::take(&mut self.scratch.unknown_reads);
        reads.clear();
        let read_set = GPR_SET.union(CCR_SET).union(writes);
        reads.extend(read_set.iter().filter(|&r| r != regs::SP));
        reads.push(regs::SP);
        self.b.unknown(SiteData::unknown(reason, mem, writes), &reads, &[]);
        self.scratch.unknown_reads = reads;
    }
}

fn mask_of(size: Size) -> u64 {
    match size {
        Size::Byte => 0xff,
        Size::Word => 0xffff,
        _ => 0xffff_ffff,
    }
}

fn reg_of(ea: Ea) -> u8 {
    match ea {
        Ea::D(r) | Ea::A(r) => r,
        _ => 0,
    }
}

/// The register of a single FPU control register mask ([`crate::insn::fpctl`]).
fn fpu_ctl_reg(mask: u8) -> Option<fd_ir::RegId> {
    use crate::insn::fpctl;
    match mask {
        fpctl::FPCR => Some(regs::FPCR),
        fpctl::FPSR => Some(regs::FPSR),
        fpctl::FPIAR => Some(regs::FPIAR),
        _ => None,
    }
}

/// The root register of a `movec` control register code whose value is the same on every
/// processor that has it: `$800` the user stack pointer, `$801` the vector base, and for the 68010
/// model `$000` and `$001`, the function codes (three bits).
fn movec_register(code: u16, model: Model) -> Option<RegId> {
    match code {
        0x000 if model == Model::M68010 => Some(regs::SFC),
        0x001 if model == Model::M68010 => Some(regs::DFC),
        0x800 => Some(regs::USP),
        0x801 => Some(regs::VBR),
        _ => None,
    }
}
