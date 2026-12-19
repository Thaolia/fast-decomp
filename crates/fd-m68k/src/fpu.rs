//! The 68881/68882 floating-point instructions (and the 68040's rounding forms) on the IR's
//! extended-precision op `fx` (IR.md, "Extended-precision float ops"): `fmove` in every format,
//! the arithmetic that has exact semantics, `fcmp`, `ftst`, `fnop` and the four conditional
//! instructions. What stays `Unknown` (`fmovecr`, the transcendentals, `.p`, `frem`, `fmod`,
//! `fscale`, `fgetexp`, `fgetman`, `fsincos`, `fsave`, `frestore`) is in M68K.md.
//!
//! FPSR after an instruction (MC68881/MC68882 UM 1.5.2): the condition code byte (bits 27-24,
//! `N Z I NaN`) comes from the result, or is left alone (`fmove` out, which has no result in a
//! register); the exception status byte (bits 15-8) is replaced by the exceptions of this one
//! instruction; the accrued byte (bits 7-3) is ORed with them (`IOP = BSUN|SNAN|OPERR`, `OVFL`,
//! `UNFL = UNFL & INEX2`, `DZ`, `INEX = OVFL|INEX2|INEX1`); the quotient byte is not touched.
//! FPIAR is loaded with the address of the instruction by the arithmetic and `fmove` forms, not
//! by the conditional ones.
//!
//! An exception enabled in FPCR (bits 15-8) is modelled as a trap (`TrapKind::Other`) at the
//! instruction that raises it, after FPSR has been updated. The 68881 reports it at the next
//! FPU instruction instead; the state the trap leaves is the one the emulator holds, no frame
//! is modelled. For SNAN, OPERR and DZ the destination register is not written (the trap comes
//! first); for the others it is.

use fd_ir::{FxFn, Inst, IntCC, TrapKind, Ty, UndefReason};

use crate::insn::{Ea, Flow, Insn, Op, Operand, Size};
use crate::lift::Lifter;
use crate::regs;
use crate::sem::Loc;

/// Rounding precision field values of FPCR bits 7-6.
const SINGLE: u32 = 1;
const DOUBLE: u32 = 2;

/// Exception byte bits (FPSR bits 15-8 shifted down).
const E_SNAN: u32 = 0x40;
const E_OPERR: u32 = 0x20;
const E_OVFL: u32 = 0x10;
const E_DZ: u32 = 0x04;

/// What an arithmetic opmode computes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Move,
    Int,
    IntRz,
    Sqrt,
    Abs,
    Neg,
    Div,
    Add,
    Mul,
    Sub,
    SglDiv,
    SglMul,
    Cmp,
    Tst,
}

/// The operation of an opmode and the rounding precision the opmode forces (the 68040's `fs`
/// and `fd` forms); `None` for an opmode without exact semantics here.
fn classify(opmode: u8) -> Option<(Kind, Option<u32>)> {
    Some(match opmode {
        0x00 => (Kind::Move, None),
        0x40 => (Kind::Move, Some(SINGLE)),
        0x44 => (Kind::Move, Some(DOUBLE)),
        0x01 => (Kind::Int, None),
        0x03 => (Kind::IntRz, None),
        0x04 => (Kind::Sqrt, None),
        0x41 => (Kind::Sqrt, Some(SINGLE)),
        0x45 => (Kind::Sqrt, Some(DOUBLE)),
        0x18 => (Kind::Abs, None),
        0x58 => (Kind::Abs, Some(SINGLE)),
        0x5c => (Kind::Abs, Some(DOUBLE)),
        0x1a => (Kind::Neg, None),
        0x5a => (Kind::Neg, Some(SINGLE)),
        0x5e => (Kind::Neg, Some(DOUBLE)),
        0x20 => (Kind::Div, None),
        0x60 => (Kind::Div, Some(SINGLE)),
        0x64 => (Kind::Div, Some(DOUBLE)),
        0x22 => (Kind::Add, None),
        0x62 => (Kind::Add, Some(SINGLE)),
        0x66 => (Kind::Add, Some(DOUBLE)),
        0x23 => (Kind::Mul, None),
        0x63 => (Kind::Mul, Some(SINGLE)),
        0x67 => (Kind::Mul, Some(DOUBLE)),
        0x28 => (Kind::Sub, None),
        0x68 => (Kind::Sub, Some(SINGLE)),
        0x6c => (Kind::Sub, Some(DOUBLE)),
        0x24 => (Kind::SglDiv, None),
        0x27 => (Kind::SglMul, None),
        0x38 => (Kind::Cmp, None),
        0x3a => (Kind::Tst, None),
        _ => return None,
    })
}

/// Whether the source operand `op` of format `size` can be read here.
fn source_ok(op: Operand, size: Size) -> bool {
    match op {
        Operand::Fp(_) => true,
        Operand::Ea(ea) => {
            let any = matches!(
                size,
                Size::Byte | Size::Word | Size::Long | Size::Single | Size::Double | Size::Extended
            );
            let in_register = matches!(size, Size::Byte | Size::Word | Size::Long | Size::Single);
            any && !matches!(ea, Ea::A(_)) && (in_register || !matches!(ea, Ea::D(_)))
        }
        _ => false,
    }
}

fn fp_reg(n: u8) -> fd_ir::RegId {
    fd_ir::RegId(regs::FP0.0 + u16::from(n & 7))
}

impl Lifter<'_, '_, '_> {
    /// The exact semantics of an FPU instruction that continues with the next one; false (before
    /// emitting anything) when it has none.
    pub(crate) fn fpu_exact(&mut self, i: Insn) -> bool {
        match i.op {
            Op::Fnop => true,
            // The predicate F: never taken, no BSUN (predicates 16 to 31 are conditional jumps,
            // lifted by `branch_condition`).
            Op::Fbcc => i.flow == Flow::Next,
            Op::Fscc => self.fscc(i),
            Op::Ftrapcc => {
                let holds = self.fpu_condition(i.fcond);
                self.b.trap_if(holds, TrapKind::Overflow);
                true
            }
            Op::Fop(opmode) => self.fop(i, opmode),
            _ => false,
        }
    }

    // ---- the building blocks ----

    /// `fx.<f>` and its two parts: the value (`f.value_bits()` wide) and the exception byte.
    fn fx(&mut self, f: FxFn, a: Inst, b: Inst, fpcr: Inst) -> (Inst, Inst) {
        let r = self.b.fx(f, a, b, fpcr);
        let w = f.value_bits();
        let value = self.b.extract(Ty::bits_of(w), r, 0);
        let exc = self.b.extract(Ty::I8, r, w);
        (value, exc)
    }

    /// `fpcr` with the rounding precision field set to `precision`.
    fn with_precision(&mut self, fpcr: Inst, precision: u32) -> Inst {
        let keep = self.c32(!0xc0);
        let cleared = self.b.and(fpcr, keep);
        let field = self.c32(precision << 6);
        self.b.or(cleared, field)
    }

    /// Replaces FPSR: the condition codes `cc` (`N Z I NaN` already at bits 27-24; `None`: kept),
    /// the exception byte `exc` and its accrual into the accrued byte.
    fn fpsr_commit(&mut self, cc: Option<Inst>, exc: Inst) {
        let old = self.get(regs::FPSR);
        let kept = if cc.is_some() { 0x00ff_00f8 } else { 0x0fff_00f8 };
        let kept = self.c32(kept);
        let mut fpsr = self.b.and(old, kept);
        let e = self.b.zext(Ty::I32, exc);
        let eight = self.c32(8);
        let status = self.b.shl(e, eight);
        fpsr = self.b.or(fpsr, status);
        let zero = self.c32(0);
        // IOP: any of BSUN, SNAN, OPERR.
        let iop_mask = self.c32(0xe0);
        let iop = self.b.and(e, iop_mask);
        let iop = self.b.icmp(IntCC::Ne, iop, zero);
        let iop = self.b.zext(Ty::I32, iop);
        let seven = self.c32(7);
        let iop = self.b.shl(iop, seven);
        // OVFL (bit 4 to 6) and DZ (bit 2 to 4).
        let two = self.c32(2);
        let moved = self.b.shl(e, two);
        let od_mask = self.c32(0x50);
        let od = self.b.and(moved, od_mask);
        // UNFL accrues only with INEX2 (bit 3 and bit 1, to bit 5).
        let down = self.b.lshr(e, two);
        let both = self.b.and(down, e);
        let bit1 = self.c32(2);
        let both = self.b.and(both, bit1);
        let four = self.c32(4);
        let unfl = self.b.shl(both, four);
        // INEX: OVFL, INEX2 or INEX1 (bit 3).
        let inex_mask = self.c32(0x13);
        let inex = self.b.and(e, inex_mask);
        let inex = self.b.icmp(IntCC::Ne, inex, zero);
        let inex = self.b.zext(Ty::I32, inex);
        let three = self.c32(3);
        let inex = self.b.shl(inex, three);
        for part in [iop, od, unfl, inex] {
            fpsr = self.b.or(fpsr, part);
        }
        if let Some(cc) = cc {
            fpsr = self.b.or(fpsr, cc);
        }
        self.set(regs::FPSR, fpsr);
    }

    /// Traps when an exception of `exc` that `mask` selects is enabled in FPCR. With
    /// `ovfl_is_inex2` an overflow also counts as the inexact exception (UM 6.1.7: an overflow
    /// whose own exception is disabled takes INEX when that is enabled).
    fn fpu_trap(&mut self, exc: Inst, mask: u32, ovfl_is_inex2: bool) {
        let mut e = self.b.zext(Ty::I32, exc);
        if ovfl_is_inex2 {
            let ovfl = self.c32(E_OVFL);
            let o = self.b.and(e, ovfl);
            let three = self.c32(3);
            let o = self.b.lshr(o, three);
            e = self.b.or(e, o);
        }
        let fpcr = self.get(regs::FPCR);
        let eight = self.c32(8);
        let enabled = self.b.lshr(fpcr, eight);
        let raised = self.b.and(e, enabled);
        let mask = self.c32(mask);
        let hit = self.b.and(raised, mask);
        let zero = self.c32(0);
        let hit = self.b.icmp(IntCC::Ne, hit, zero);
        self.b.trap_if(hit, TrapKind::Other);
    }

    /// The condition codes `N Z I NaN` of an 80-bit value, at FPSR bits 27-24, and whether it is a
    /// signalling NaN.
    fn value_cc(&mut self, v: Inst) -> (Inst, Inst) {
        let sign = self.b.extract(Ty::I1, v, 79);
        let exp = self.b.extract(Ty::I16, v, 64);
        let mant = self.b.extract(Ty::I64, v, 0);
        let max = self.c(Ty::I16, 0x7fff);
        let exp = self.b.and(exp, max);
        let special = self.b.icmp(IntCC::Eq, exp, max);
        // The integer bit is ignored on an infinity and a NaN.
        let one = self.c(Ty::I64, 1);
        let fraction = self.b.shl(mant, one);
        let zero64 = self.c(Ty::I64, 0);
        let fraction_zero = self.b.icmp(IntCC::Eq, fraction, zero64);
        let not_fraction_zero = self.b.not(fraction_zero);
        let nan = self.b.and(special, not_fraction_zero);
        let inf = self.b.and(special, fraction_zero);
        let mant_zero = self.b.icmp(IntCC::Eq, mant, zero64);
        let finite = self.b.not(special);
        let zero = self.b.and(finite, mant_zero);
        let quiet = self.b.extract(Ty::I1, v, 62);
        let not_quiet = self.b.not(quiet);
        let snan = self.b.and(nan, not_quiet);
        let mut cc = self.c32(0);
        for (flag, bit) in [(sign, 27), (zero, 26), (inf, 25), (nan, 24)] {
            let wide = self.b.zext(Ty::I32, flag);
            let at = self.c32(bit);
            let placed = self.b.shl(wide, at);
            cc = self.b.or(cc, placed);
        }
        (cc, snan)
    }

    // ---- operands ----

    /// The value of a source operand as an 80-bit extended number, with the exception byte of its
    /// conversion (a signalling NaN of `.s` and `.d` raises SNAN).
    fn fpu_source(&mut self, op: Operand, size: Size, fpcr: Inst) -> (Inst, Inst) {
        let no_exception = self.c(Ty::I8, 0);
        let ea = match op {
            Operand::Fp(n) => return (self.get(fp_reg(n)), no_exception),
            Operand::Ea(ea) => ea,
            _ => return (self.b.undef(Ty::I80, UndefReason::Other), no_exception),
        };
        let raw = self.fpu_raw(ea, size);
        match size {
            Size::Byte | Size::Word | Size::Long => {
                let wide = self.b.sext(Ty::I80, raw);
                let (value, _) = self.fx(FxFn::FromI, wide, wide, fpcr);
                (value, no_exception)
            }
            Size::Single => {
                let wide = self.b.zext(Ty::I80, raw);
                self.fx(FxFn::FromF32, wide, wide, fpcr)
            }
            Size::Double => {
                let wide = self.b.zext(Ty::I80, raw);
                self.fx(FxFn::FromF64, wide, wide, fpcr)
            }
            _ => (raw, no_exception),
        }
    }

    /// The bits of an operand in its format: an integer or float of 8 to 64 bits, or the 80
    /// meaningful bits of an extended number (the exponent word, then the mantissa; the word
    /// between them in memory is ignored).
    fn fpu_raw(&mut self, ea: Ea, size: Size) -> Inst {
        let ty = match size {
            Size::Byte => Ty::I8,
            Size::Word => Ty::I16,
            Size::Double => Ty::I64,
            _ => Ty::I32,
        };
        match ea {
            Ea::Imm(imm) => match size {
                Size::Extended => {
                    let exp = self.c(Ty::I16, (imm.value >> 80) as u64 & 0xffff);
                    let mant = self.c(Ty::I64, imm.value as u64);
                    self.b.concat(exp, mant)
                }
                _ => {
                    let mask = if ty.bits() == 64 { u64::MAX } else { (1u64 << ty.bits()) - 1 };
                    self.c(ty, imm.value as u64 & mask)
                }
            },
            Ea::D(r) => self.reg_read(r, size),
            _ => {
                let addr = match self.resolve(ea, size) {
                    Loc::Mem(addr) => addr,
                    Loc::Reg(_) | Loc::Imm(_) => self.b.undef(Ty::I32, UndefReason::Other),
                };
                if size == Size::Extended {
                    let exp = self.b.load(Ty::I16, addr);
                    let four = self.c32(4);
                    let at = self.b.add(addr, four);
                    let mant = self.b.load(Ty::I64, at);
                    self.b.concat(exp, mant)
                } else {
                    self.b.load(ty, addr)
                }
            }
        }
    }

    // ---- the instructions ----

    /// `fmove FPn,<ea>`, `fmove <ea>,FPn` and the arithmetic of the general instruction word.
    fn fop(&mut self, i: Insn, opmode: u8) -> bool {
        let [a, b, _, _] = i.ops;
        if let Operand::Ea(dst) = b {
            let Operand::Fp(n) = a else { return false };
            return opmode == 0 && self.fmove_out(i, n, dst);
        }
        let Some((kind, forced)) = classify(opmode) else { return false };
        if !source_ok(a, i.size) {
            return false;
        }
        let dst = match (kind, b) {
            (Kind::Tst, Operand::None) => None,
            (_, Operand::Fp(n)) if kind != Kind::Tst => Some(n),
            _ => return false,
        };

        let pc = self.c32(i.pc);
        self.set(regs::FPIAR, pc);
        let fpcr = self.get(regs::FPCR);
        let rounded = match forced {
            Some(precision) => self.with_precision(fpcr, precision),
            None => fpcr,
        };
        let (src, conv_exc) = self.fpu_source(a, i.size, fpcr);
        let dest = dst.map(|n| self.get(fp_reg(n)));

        let (value, exc, cc) = match kind {
            Kind::Move => {
                let (v, e) = self.fx(FxFn::Round, src, src, rounded);
                let (cc, _) = self.value_cc(v);
                (v, e, cc)
            }
            Kind::Int | Kind::IntRz => {
                let f = if kind == Kind::Int { FxFn::Int } else { FxFn::IntRz };
                let (v, e) = self.fx(f, src, src, fpcr);
                let (cc, _) = self.value_cc(v);
                (v, e, cc)
            }
            Kind::Sqrt => {
                let (v, e) = self.fx(FxFn::Sqrt, src, src, rounded);
                let (cc, _) = self.value_cc(v);
                (v, e, cc)
            }
            Kind::Abs | Kind::Neg => {
                let f = if kind == Kind::Abs { FxFn::Abs } else { FxFn::Neg };
                let (mut v, mut e) = self.fx(f, src, src, rounded);
                // The 68040's `fs` and `fd` forms round their result to the precision.
                if forced.is_some() {
                    let (r, re) = self.fx(FxFn::Round, v, v, rounded);
                    v = r;
                    e = self.b.or(e, re);
                }
                let (cc, _) = self.value_cc(v);
                (v, e, cc)
            }
            Kind::Div | Kind::Add | Kind::Mul | Kind::Sub | Kind::SglDiv | Kind::SglMul => {
                let f = match kind {
                    Kind::Div => FxFn::Div,
                    Kind::Add => FxFn::Add,
                    Kind::Mul => FxFn::Mul,
                    Kind::Sub => FxFn::Sub,
                    Kind::SglDiv => FxFn::SglDiv,
                    _ => FxFn::SglMul,
                };
                let control = if matches!(kind, Kind::SglDiv | Kind::SglMul) { fpcr } else { rounded };
                let d = dest.unwrap_or(src);
                let (v, e) = self.fx(f, d, src, control);
                let (cc, _) = self.value_cc(v);
                (v, e, cc)
            }
            Kind::Cmp => {
                let d = dest.unwrap_or(src);
                let (codes, e) = self.fx(FxFn::Cmp, src, d, fpcr);
                let wide = self.b.zext(Ty::I32, codes);
                let at = self.c32(24);
                let cc = self.b.shl(wide, at);
                (src, e, cc)
            }
            Kind::Tst => {
                let (cc, snan) = self.value_cc(src);
                let flag = self.c(Ty::I8, u64::from(E_SNAN));
                let none = self.c(Ty::I8, 0);
                let e = self.b.select(snan, flag, none);
                (src, e, cc)
            }
        };
        let exc = self.b.or(exc, conv_exc);
        self.fpsr_commit(Some(cc), exc);
        self.fpu_trap(exc, E_SNAN | E_OPERR | E_DZ, false);
        if let Some(n) = dst
            && !matches!(kind, Kind::Cmp)
        {
            self.set(fp_reg(n), value);
        }
        self.fpu_trap(exc, 0x1b, true);
        true
    }

    /// `fmove FPn,<ea>`: the register converted to the destination's format by the rounding mode
    /// of FPCR (the precision field does not apply). The condition codes are not touched.
    fn fmove_out(&mut self, i: Insn, n: u8, dst: Ea) -> bool {
        let size = i.size;
        let ok = match dst {
            Ea::A(_) => false,
            Ea::D(_) => matches!(size, Size::Byte | Size::Word | Size::Long | Size::Single),
            _ => matches!(
                size,
                Size::Byte | Size::Word | Size::Long | Size::Single | Size::Double | Size::Extended
            ),
        };
        if !ok {
            return false;
        }
        let pc = self.c32(i.pc);
        self.set(regs::FPIAR, pc);
        let value = self.get(fp_reg(n));
        let fpcr = self.get(regs::FPCR);
        let (stored, exc) = match size {
            Size::Byte => self.fx(FxFn::ToI8, value, value, fpcr),
            Size::Word => self.fx(FxFn::ToI16, value, value, fpcr),
            Size::Long => self.fx(FxFn::ToI32, value, value, fpcr),
            Size::Single => self.fx(FxFn::ToF32, value, value, fpcr),
            Size::Double => self.fx(FxFn::ToF64, value, value, fpcr),
            // Not rounded: the register is stored as it is, normalized, a signalling NaN quieted.
            _ => {
                let keep = self.c32(0xffff_ff0f);
                let exact = self.b.and(fpcr, keep);
                self.fx(FxFn::Round, value, value, exact)
            }
        };
        match dst {
            Ea::D(r) => {
                let size = if size == Size::Single { Size::Long } else { size };
                self.d_write(r, size, stored);
            }
            _ => {
                let addr = match self.resolve(dst, size) {
                    Loc::Mem(addr) => addr,
                    Loc::Reg(_) | Loc::Imm(_) => self.b.undef(Ty::I32, UndefReason::Other),
                };
                if size == Size::Extended {
                    let exp = self.b.extract(Ty::I16, stored, 64);
                    let mant = self.b.extract(Ty::I64, stored, 0);
                    let zero = self.c(Ty::I16, 0);
                    let two = self.c32(2);
                    let four = self.c32(4);
                    let at_pad = self.b.add(addr, two);
                    let at_mant = self.b.add(addr, four);
                    self.b.store(addr, exp);
                    self.b.store(at_pad, zero);
                    self.b.store(at_mant, mant);
                } else {
                    self.b.store(addr, stored);
                }
            }
        }
        self.fpsr_commit(None, exc);
        self.fpu_trap(exc, 0x7f, true);
        true
    }

    /// `fscc <ea>`: the byte of the destination is $FF when the predicate holds, else 0.
    fn fscc(&mut self, i: Insn) -> bool {
        let Operand::Ea(dst) = i.ops[0] else { return false };
        let holds = self.fpu_condition(i.fcond);
        let ones = self.c(Ty::I8, 0xff);
        let zero = self.c(Ty::I8, 0);
        let v = self.b.select(holds, ones, zero);
        let loc = self.resolve(dst, Size::Byte);
        self.write(loc, Size::Byte, v);
        true
    }

    /// The value of the FPU predicate `pred` (0 to 31) on the condition codes of FPSR. A predicate
    /// of 16 and above is not IEEE-aware: with NaN set it raises BSUN (FPSR EXC bit 15 and the
    /// accrued IOP bit), which traps before the instruction does anything when FPCR enables it.
    pub(crate) fn fpu_condition(&mut self, pred: u8) -> Inst {
        let fpsr = self.get(regs::FPSR);
        let n = self.b.extract(Ty::I1, fpsr, 27);
        let z = self.b.extract(Ty::I1, fpsr, 26);
        let nan = self.b.extract(Ty::I1, fpsr, 24);
        if pred & 0x10 != 0 {
            let bits = self.c32(0x8080);
            let none = self.c32(0);
            let add = self.b.select(nan, bits, none);
            let raised = self.b.or(fpsr, add);
            self.set(regs::FPSR, raised);
            let fpcr = self.get(regs::FPCR);
            let enabled = self.b.extract(Ty::I1, fpcr, 15);
            let trap = self.b.and(nan, enabled);
            self.b.trap_if(trap, TrapKind::Other);
        }
        let not = |s: &mut Self, x| s.b.not(x);
        match pred & 15 {
            0x0 => self.bool_const(false),
            0x1 => z,
            0x2 => {
                let any = self.b.or(nan, z);
                let any = self.b.or(any, n);
                not(self, any)
            }
            0x3 => {
                let low = self.b.or(nan, n);
                let low = not(self, low);
                self.b.or(z, low)
            }
            0x4 => {
                let other = self.b.or(nan, z);
                let other = not(self, other);
                self.b.and(n, other)
            }
            0x5 => {
                let ordered = not(self, nan);
                let neg = self.b.and(n, ordered);
                self.b.or(z, neg)
            }
            0x6 => {
                let any = self.b.or(nan, z);
                not(self, any)
            }
            0x7 => not(self, nan),
            0x8 => nan,
            0x9 => self.b.or(nan, z),
            0xa => {
                let low = self.b.or(n, z);
                let low = not(self, low);
                self.b.or(nan, low)
            }
            0xb => {
                let positive = not(self, n);
                let some = self.b.or(nan, z);
                self.b.or(some, positive)
            }
            0xc => {
                let nonzero = not(self, z);
                let neg = self.b.and(n, nonzero);
                self.b.or(nan, neg)
            }
            0xd => {
                let some = self.b.or(nan, n);
                self.b.or(some, z)
            }
            0xe => not(self, z),
            _ => self.bool_const(true),
        }
    }

    /// `fdbcc`: the predicate holds, or the low word of the counter counts down and the branch is
    /// taken unless it reached -1 (as `dbcc`).
    pub(crate) fn fdbcc_condition(&mut self, insn: Insn) -> Inst {
        let holds = self.fpu_condition(insn.fcond);
        self.counted_branch(insn, holds)
    }
}
