//! Soft-float arithmetic of the 68881/68882 floating-point coprocessor in its 80-bit extended
//! format: the definition of what the IR op `fx` ([`Op::FExt`](crate::Op::FExt)) computes.
//!
//! Written from the MC68881/MC68882 User's Manual (sections 2.2.2, 3.2, 3.6, 4.5, 6.1 and the
//! instruction pages) and IEEE 754. Nothing here is taken from another implementation: the
//! lifter's results are checked against an independent emulator, and the two must not share
//! their mistakes.
//!
//! # Format
//!
//! An extended value is 80 bits: sign (bit 79), 15-bit biased exponent `e` (bits 78-64), 64-bit
//! mantissa with an explicit integer bit (bits 63-0). For `e < $7FFF` the value is
//! `(-1)^s * mantissa * 2^(e - 16383 - 63)`, with **no special case for `e = 0`** (manual table
//! 3-3: a denormalized number is `2^-16383 * 0.f`, and "an extended precision number with an
//! exponent of zero may have an explicit integer bit equal to one, which results in a
//! normalized number"). So the smallest normalized number is `2^-16383` (`e = 0`, integer bit
//! 1), one binade below the x87's `2^-16382`, and the smallest denormalized number is
//! `2^-16446`. This is a real difference from the x87 for `e = 0` encodings and is why the
//! cross-check against `long double` leaves denormals out. `e = $7FFF` is an infinity when the
//! 63 fraction bits are zero (the integer bit is ignored) and a NaN otherwise; a NaN is quiet
//! when the first fraction bit (bit 62) is set. Unnormalized operands (integer bit clear,
//! `e > 0`) and denormals are normalized before use; results are canonical (integer bit set
//! except for a denormalized result, zero mantissa for an infinity). The bits above 80 of an
//! operand are ignored.
//!
//! # Control word and exceptions
//!
//! `fpcr` bits 5-4 select the rounding mode (0 nearest even, 1 toward zero, 2 down, 3 up) and
//! bits 7-6 the rounding precision (0 extended, 1 single, 2 double; the reserved value 3 is
//! treated as extended); every other bit is ignored. The exception byte returned beside the
//! value is the `EXC` byte of `FPSR` shifted down: bit 7 BSUN (never set here), 6 SNAN, 5 OPERR,
//! 4 OVFL, 3 UNFL, 2 DZ, 1 INEX2, 0 INEX1 (never set: packed decimal only). It holds the
//! exceptions of this one operation, not accrued ones.
//!
//! # Rounding, overflow and underflow (manual 4.5.5.2, 6.1.4, 6.1.5, 6.1.7 and figure 6-3)
//!
//! An arithmetic result is computed exactly, then checked for underflow, rounded and checked
//! for overflow, in that order:
//!
//! * **Tiny** (the intermediate result, before rounding, is below the smallest normalized number
//!   of the selected precision): `2^-16383` for extended, `2^-126` for single, `2^-1022` for
//!   double. Then UNFL is set, whether or not the result is exact (6.1.5: the `EXC` byte
//!   implements the trap-enabled IEEE definition; only the accrued byte requires inexactness),
//!   and the result is denormalized: rounded to a multiple of `2^-16446`, `2^-149`, `2^-1074`,
//!   by the rounding mode. A result that rounds to zero is a signed zero or, by the mode, the
//!   smallest denormalized number.
//! * Otherwise the mantissa is rounded to 64, 24 or 53 bits with the mode (ties to even for
//!   nearest). INEX2 is set when the rounding discarded a non-zero part: it describes the
//!   rounding of the mantissa and nothing else (figure 6-3 sets it before the overflow test, and
//!   the note under 6.1.7 says OVFL can come without INEX2).
//! * **Overflow**: after rounding, the exponent exceeds the largest of the precision (`2^16383`
//!   `2^127`, `2^1023`). OVFL is set and the result is, by mode, infinity (nearest; away from
//!   zero in the directed mode that points that way) or the largest finite number of the
//!   precision (toward zero; the directed mode that points the other way). The largest finite
//!   single is `(2 - 2^-23) * 2^127`, as an extended number with a 24-bit mantissa: single and
//!   double results stay normalized extended numbers in the register, however small.
//!
//! `fsglmul`/`fsgldiv` ignore the precision field: each operand's mantissa is **truncated**
//! (not rounded) to 24 bits, the exact product or quotient is computed, underflow and overflow
//! are detected with the *extended* thresholds, and a result that does not underflow is rounded
//! to a 24-bit mantissa (4.5.5.2). An underflowed or overflowed result is the ordinary extended
//! one (the largest finite number of an overflow has an all-ones 64-bit mantissa).
//!
//! # NaNs and invalid operations (4.5.4, 6.1.2, 6.1.3)
//!
//! A NaN operand wins over everything else, including a zero times an infinity. With two NaN
//! operands the destination register's (`a` for add, sub, mul, div, sglmul, sgldiv; `b` for
//! `cmp`) is returned; a signalling NaN only adds SNAN and is quieted by setting bit 62; every
//! other bit, the sign included, is kept. An invalid operation without NaN operand (inf - inf,
//! 0 * inf, 0 / 0, inf / inf, the square root of a negative number) sets OPERR and returns the
//! default NaN, positive with an all-ones mantissa. `b` of a unary function is never looked at.
//!
//! # Per function
//!
//! * `round`: rounds with the full range control above (the exponent range of single and double
//!   applies), so a value above `2^128` rounded to single overflows.
//! * `neg`, `abs`: no rounding (the manual clears INEX2 and OVFL for FNEG/FABS): the operand
//!   with the sign changed, UNFL only for a denormalized source.
//! * `int`, `intrz`: the integer part by the mode of the control word, or toward zero;
//!   INEX2 when the value changed, never UNFL/OVFL; the precision field does not apply.
//! * `cmp`: the condition codes `N Z I NaN` (bits 3-0) of `b - a`, `a` being the source and `b`
//!   the destination of `fcmp`. N is the sign of the difference, Z set for zero (for two zeros
//!   N is the sign of `b`, as in the manual's table), I is always clear. With a NaN operand the
//!   NaN bit is set and N is the sign of the NaN returned. The exception byte holds SNAN only.
//! * `fromi`: the low 64 bits of `a` as a signed integer, exactly (a lifter sign-extends an
//!   8, 16 or 32-bit integer).
//! * `toi8/16/32`: round to an integer by the mode; out of range gives the largest (or most
//!   negative) value of the sign and OPERR; INEX2 when the rounding changed the value (also
//!   with OPERR); an infinity gives the clamp and OPERR; a quiet NaN gives the top 8/16/32 bits
//!   of its mantissa and OPERR; a signalling NaN gives the same bits of the quieted NaN and
//!   SNAN only. A tiny value converts to 0 or 1 without UNFL.
//! * `fromf32`, `fromf64`: exact; a denormal is normalized; a NaN keeps its payload in the top
//!   fraction bits and gets the integer bit; SNAN for a signalling NaN.
//! * `tof32`, `tof64`: the mode applies and the precision field does not; OVFL, UNFL, INEX2 as
//!   above with the exponent range and denormalization of the destination format; a NaN's
//!   fraction is truncated, SNAN for a signalling one.
//!
//! Intermediate arithmetic is in `u128`: the sum is aligned with 63 guard bits and a sticky bit
//! (enough, since massive cancellation only happens when the exponents differ by at most 1,
//! where nothing is lost), the product is exact, the quotient is two 64-bit long-division steps
//! with the remainder as sticky bit, and the square root is a digit recurrence.

use crate::ops::FxFn;
use crate::{Sub, Ty, Value};

/// Bits of the exception byte.
pub mod exc {
    pub const BSUN: u8 = 0x80;
    pub const SNAN: u8 = 0x40;
    pub const OPERR: u8 = 0x20;
    pub const OVFL: u8 = 0x10;
    pub const UNFL: u8 = 0x08;
    pub const DZ: u8 = 0x04;
    pub const INEX2: u8 = 0x02;
    pub const INEX1: u8 = 0x01;
}
use exc::{DZ, INEX2, OPERR, OVFL, SNAN, UNFL};

/// Condition code bits of `cmp`.
const CC_N: u128 = 8;
const CC_Z: u128 = 4;
const CC_NAN: u128 = 1;

/// The result of one `fx` function: the value (as many bits as [`FxFn::value_bits`]) and the
/// exception byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fx {
    pub value: u128,
    pub exc: u8,
}

const MASK80: u128 = (1 << 80) - 1;
const SIGN: u128 = 1 << 79;
const INT_BIT: u64 = 1 << 63;
const QUIET: u64 = 1 << 62;
/// Exponent of the smallest normalized extended number, unbiased.
const EXT_EMIN: i32 = -16383;
const BIAS: i32 = 16383;
/// Positive, all-ones mantissa: what an invalid operation returns.
const DEFAULT_NAN: u128 = 0x7FFF << 64 | u64::MAX as u128;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Nearest,
    Zero,
    Down,
    Up,
}

/// A rounding precision: `p` mantissa bits, finite exponents `emin..=emax`; a result below
/// `2^emin` is denormalized to multiples of `2^(emin - q + 1)`; the largest finite number has
/// `max_bits` ones.
struct Prec {
    p: u32,
    emin: i32,
    emax: i32,
    q: u32,
    max_bits: u32,
}

const EXT: Prec = Prec { p: 64, emin: EXT_EMIN, emax: 16383, q: 64, max_bits: 64 };
const SINGLE: Prec = Prec { p: 24, emin: -126, emax: 127, q: 24, max_bits: 24 };
const DOUBLE: Prec = Prec { p: 53, emin: -1022, emax: 1023, q: 53, max_bits: 53 };
/// `fsglmul`/`fsgldiv`: a 24-bit mantissa in the extended exponent range.
const SINGLE_MANTISSA: Prec = Prec { p: 24, emin: EXT_EMIN, emax: 16383, q: 64, max_bits: 64 };

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Zero,
    Inf,
    Nan,
    Finite,
}

/// An unpacked operand. A finite one is `(m / 2^63) * 2^exp` with `m` normalized (bit 63 set).
#[derive(Clone, Copy)]
struct Unp {
    sign: bool,
    class: Class,
    m: u64,
    exp: i32,
    /// The 80 bits as given (for a NaN).
    raw: u128,
}

fn unpack(v: u128) -> Unp {
    let raw = v & MASK80;
    let sign = raw & SIGN != 0;
    let e = (raw >> 64) as u32 & 0x7FFF;
    let mant = raw as u64;
    let mut u = Unp { sign, class: Class::Finite, m: 0, exp: 0, raw };
    if e == 0x7FFF {
        u.class = if mant & !INT_BIT == 0 { Class::Inf } else { Class::Nan };
    } else if mant == 0 {
        u.class = Class::Zero;
    } else {
        let lz = mant.leading_zeros();
        u.m = mant << lz;
        u.exp = e as i32 - BIAS - lz as i32;
    }
    u
}

impl Unp {
    fn is_snan(&self) -> bool {
        self.class == Class::Nan && self.raw as u64 & QUIET == 0
    }
}

fn pack_sign(sign: bool) -> u128 {
    if sign { SIGN } else { 0 }
}

fn pack_zero(sign: bool) -> u128 {
    pack_sign(sign)
}

fn pack_inf(sign: bool) -> u128 {
    pack_sign(sign) | 0x7FFF << 64
}

/// `kept * 2^qexp` (`kept` of at most 64 bits, not zero) as an extended number.
fn pack_value(sign: bool, kept: u128, qexp: i32) -> u128 {
    let bits = 128 - kept.leading_zeros() as i32;
    let top = qexp + bits - 1;
    if top >= EXT_EMIN {
        pack_sign(sign) | ((top + BIAS) as u128) << 64 | (kept << (64 - bits)) as u64 as u128
    } else {
        // Denormalized: biased exponent 0, the mantissa counts multiples of 2^-16446.
        pack_sign(sign) | (kept << (qexp - (EXT_EMIN - 63))) as u64 as u128
    }
}

/// An unpacked finite number back to its canonical bits (exact).
fn pack_exact(sign: bool, m: u64, exp: i32) -> u128 {
    if exp >= EXT_EMIN {
        pack_sign(sign) | ((exp + BIAS) as u128) << 64 | m as u128
    } else {
        pack_sign(sign) | (m >> (EXT_EMIN - exp)) as u128
    }
}

/// Splits `sig` into `sig >> drop`, the first dropped bit and whether any later one is set.
fn split(sig: u128, drop: u32) -> (u128, bool, bool) {
    match drop {
        0 => (sig, false, false),
        1..=127 => (sig >> drop, sig >> (drop - 1) & 1 == 1, sig & ((1u128 << (drop - 1)) - 1) != 0),
        128 => (0, sig >> 127 == 1, sig & (u128::MAX >> 1) != 0),
        _ => (0, false, sig != 0),
    }
}

/// Whether rounding the truncated value `kept` away from zero is what `mode` asks for.
fn round_up(mode: Mode, sign: bool, kept: u128, guard: bool, sticky: bool) -> bool {
    match mode {
        Mode::Nearest => guard && (sticky || kept & 1 == 1),
        Mode::Zero => false,
        Mode::Down => sign && (guard || sticky),
        Mode::Up => !sign && (guard || sticky),
    }
}

/// What rounding produced, before it is packed in a format.
enum Rounded {
    Zero,
    Inf,
    /// The largest finite number of the precision.
    Max,
    /// `kept * 2^qexp`.
    Value(u128, i32),
}

/// Rounds the magnitude `(sig / 2^127) * 2^exp` (bit 127 of `sig` set; `sticky`: more non-zero
/// bits below its last) to `prec` in `mode`, for a number of sign `sign`.
fn round_core(sign: bool, sig: u128, sticky: bool, exp: i32, mode: Mode, prec: &Prec) -> (Rounded, u8) {
    let tiny = exp < prec.emin;
    let (nbits, mut qexp) = if tiny {
        (exp - prec.emin + prec.q as i32, prec.emin - (prec.q as i32 - 1))
    } else {
        (prec.p as i32, exp - (prec.p as i32 - 1))
    };
    let drop = if nbits < -100 { 1000 } else { (128 - nbits) as u32 };
    let (mut kept, guard, low) = split(sig, drop);
    let sticky = low || sticky;
    let mut flags = 0;
    if guard || sticky {
        flags |= INEX2;
    }
    if tiny {
        flags |= UNFL;
    }
    if round_up(mode, sign, kept, guard, sticky) {
        kept += 1;
    }
    if !tiny && kept == 1 << prec.p {
        kept >>= 1;
        qexp += 1;
    }
    if kept == 0 {
        return (Rounded::Zero, flags);
    }
    let top = qexp + (128 - kept.leading_zeros() as i32) - 1;
    if top > prec.emax {
        let to_infinity = match mode {
            Mode::Nearest => true,
            Mode::Zero => false,
            Mode::Down => sign,
            Mode::Up => !sign,
        };
        return (if to_infinity { Rounded::Inf } else { Rounded::Max }, flags | OVFL);
    }
    (Rounded::Value(kept, qexp), flags)
}

/// [`round_core`] packed as an extended number.
fn round_ext(sign: bool, sig: u128, sticky: bool, exp: i32, mode: Mode, prec: &Prec) -> Fx {
    let (r, exc) = round_core(sign, sig, sticky, exp, mode, prec);
    let value = match r {
        Rounded::Zero => pack_zero(sign),
        Rounded::Inf => pack_inf(sign),
        Rounded::Max => {
            pack_value(sign, (1u128 << prec.max_bits) - 1, prec.emax - (prec.max_bits as i32 - 1))
        }
        Rounded::Value(kept, qexp) => pack_value(sign, kept, qexp),
    };
    Fx { value, exc }
}

/// An unpacked finite number rounded to `prec`.
fn round_unp(u: &Unp, mode: Mode, prec: &Prec) -> Fx {
    round_ext(u.sign, (u.m as u128) << 64, false, u.exp, mode, prec)
}

fn invalid() -> Fx {
    Fx { value: DEFAULT_NAN, exc: OPERR }
}

fn quieted(u: &Unp) -> u128 {
    u.raw | QUIET as u128
}

/// The NaN result of a dyadic operation when an operand is a NaN: the destination's (`dest`)
/// if both are, quieted.
fn dyadic_nan(dest: &Unp, src: &Unp) -> Option<Fx> {
    if dest.class != Class::Nan && src.class != Class::Nan {
        return None;
    }
    let chosen = if dest.class == Class::Nan { dest } else { src };
    let snan = if dest.is_snan() || src.is_snan() { SNAN } else { 0 };
    Some(Fx { value: quieted(chosen), exc: snan })
}

/// The NaN result of a monadic operation on a NaN `a`.
fn monadic_nan(a: &Unp) -> Fx {
    Fx { value: quieted(a), exc: if a.is_snan() { SNAN } else { 0 } }
}

fn add(a: &Unp, b: &Unp, subtract: bool, mode: Mode, prec: &Prec) -> Fx {
    if let Some(nan) = dyadic_nan(a, b) {
        return nan;
    }
    let b_sign = b.sign ^ subtract;
    let ok = |value| Fx { value, exc: 0 };
    match (a.class, b.class) {
        (Class::Inf, Class::Inf) => {
            if a.sign == b_sign {
                ok(pack_inf(a.sign))
            } else {
                invalid()
            }
        }
        (Class::Inf, _) => ok(pack_inf(a.sign)),
        (_, Class::Inf) => ok(pack_inf(b_sign)),
        (Class::Zero, Class::Zero) => {
            ok(pack_zero(if a.sign == b_sign { a.sign } else { mode == Mode::Down }))
        }
        (Class::Zero, _) => round_unp(&Unp { sign: b_sign, ..*b }, mode, prec),
        (_, Class::Zero) => round_unp(a, mode, prec),
        _ => {
            let b = Unp { sign: b_sign, ..*b };
            // `x` is the operand of larger magnitude.
            let (x, y) = if (a.exp, a.m) >= (b.exp, b.m) { (a, &b) } else { (&b, a) };
            let d = (x.exp - y.exp) as u32;
            let big = (x.m as u128) << 63;
            let small = (y.m as u128) << 63;
            let (small, sticky) = match d {
                0..=63 => (small >> d, false),
                64..=127 => (small >> d, small & ((1u128 << d) - 1) != 0),
                _ => (0, true),
            };
            let r = if x.sign == y.sign {
                big + small
            } else if sticky {
                // The discarded part is a fraction of the last place that is subtracted: take
                // one whole place off and leave the complement to the sticky bit.
                big - small - 1
            } else {
                big - small
            };
            if r == 0 {
                return ok(pack_zero(mode == Mode::Down));
            }
            let lz = r.leading_zeros();
            round_ext(x.sign, r << lz, sticky, x.exp + 1 - lz as i32, mode, prec)
        }
    }
}

/// `u` with all but the top 24 bits of the mantissa cleared: the single-precision truncation of
/// `fsglmul` and `fsgldiv`.
fn truncate24(u: &Unp) -> Unp {
    Unp { m: u.m & 0xFFFF_FF00_0000_0000, ..*u }
}

fn mul(a: &Unp, b: &Unp, mode: Mode, prec: &Prec) -> Fx {
    if let Some(nan) = dyadic_nan(a, b) {
        return nan;
    }
    let sign = a.sign ^ b.sign;
    let ok = |value| Fx { value, exc: 0 };
    match (a.class, b.class) {
        (Class::Inf, Class::Zero) | (Class::Zero, Class::Inf) => invalid(),
        (Class::Inf, _) | (_, Class::Inf) => ok(pack_inf(sign)),
        (Class::Zero, _) | (_, Class::Zero) => ok(pack_zero(sign)),
        _ => {
            let p = a.m as u128 * b.m as u128;
            let (sig, exp) = if p >> 127 != 0 { (p, a.exp + b.exp + 1) } else { (p << 1, a.exp + b.exp) };
            round_ext(sign, sig, false, exp, mode, prec)
        }
    }
}

fn div(a: &Unp, b: &Unp, mode: Mode, prec: &Prec) -> Fx {
    if let Some(nan) = dyadic_nan(a, b) {
        return nan;
    }
    let sign = a.sign ^ b.sign;
    let ok = |value| Fx { value, exc: 0 };
    match (a.class, b.class) {
        (Class::Zero, Class::Zero) | (Class::Inf, Class::Inf) => invalid(),
        (Class::Inf, _) => ok(pack_inf(sign)),
        (Class::Zero, _) | (_, Class::Inf) => ok(pack_zero(sign)),
        (_, Class::Zero) => Fx { value: pack_inf(sign), exc: DZ },
        _ => {
            let (ma, mb) = (a.m as u128, b.m as u128);
            // Two long-division steps give 128 quotient bits; the final remainder is the sticky bit.
            let (num, adjust) = if ma >= mb { (ma << 63, 0) } else { (ma << 64, -1) };
            let (q1, r1) = (num / mb, num % mb);
            let (q2, r2) = ((r1 << 64) / mb, (r1 << 64) % mb);
            round_ext(sign, q1 << 64 | q2, r2 != 0, a.exp - b.exp + adjust, mode, prec)
        }
    }
}

fn sqrt(a: &Unp, mode: Mode, prec: &Prec) -> Fx {
    match a.class {
        Class::Nan => monadic_nan(a),
        Class::Zero => Fx { value: pack_zero(a.sign), exc: 0 },
        _ if a.sign => invalid(),
        Class::Inf => Fx { value: pack_inf(false), exc: 0 },
        _ => {
            // The radicand is m / 2^63 * 2^exp: with an odd exponent take one binary digit more
            // into the integer part, then extract the root two radicand bits at a time.
            let odd = a.exp & 1 != 0;
            let m = a.m;
            let bit = |k: u32| -> u128 {
                if odd {
                    if k < 64 { (m >> (63 - k) & 1) as u128 } else { 0 }
                } else if (1..=64).contains(&k) {
                    (m >> (64 - k) & 1) as u128
                } else {
                    0
                }
            };
            const DIGITS: u32 = 70;
            let (mut rem, mut root) = (0u128, 0u128);
            for i in 0..DIGITS {
                rem = rem << 2 | bit(2 * i) << 1 | bit(2 * i + 1);
                let trial = root << 2 | 1;
                if rem >= trial {
                    rem -= trial;
                    root = root << 1 | 1;
                } else {
                    root <<= 1;
                }
            }
            round_ext(false, root << (128 - DIGITS), rem != 0, a.exp.div_euclid(2), mode, prec)
        }
    }
}

/// The magnitude of the integer `a` rounds to by `mode`, and whether that changed it, for a
/// finite non-zero `a` below 2^64 in magnitude; `None` from there up.
fn integer_magnitude(a: &Unp, mode: Mode) -> Option<(u128, bool)> {
    if a.exp >= 64 {
        return None;
    }
    let drop = if a.exp >= 63 { 0 } else { (63 - a.exp) as u32 };
    let (kept, guard, sticky) = split(a.m as u128, drop);
    let k = kept + u128::from(round_up(mode, a.sign, kept, guard, sticky));
    Some((k, guard || sticky))
}

fn int_part(a: &Unp, mode: Mode) -> Fx {
    match a.class {
        Class::Nan => monadic_nan(a),
        Class::Zero => Fx { value: pack_zero(a.sign), exc: 0 },
        Class::Inf => Fx { value: pack_inf(a.sign), exc: 0 },
        Class::Finite => match integer_magnitude(a, mode) {
            // 2^64 and more: every bit of the mantissa is already an integer bit.
            None => Fx { value: pack_exact(a.sign, a.m, a.exp), exc: 0 },
            Some((0, inexact)) => Fx { value: pack_zero(a.sign), exc: if inexact { INEX2 } else { 0 } },
            Some((k, inexact)) => {
                Fx { value: pack_value(a.sign, k, 0), exc: if inexact { INEX2 } else { 0 } }
            }
        },
    }
}

/// `fmove.b/.w/.l` of `a`.
fn to_integer(a: &Unp, bits: u32, mode: Mode) -> Fx {
    let max = (1u128 << (bits - 1)) - 1;
    let clamp = |sign: bool| if sign { max + 1 } else { max };
    match a.class {
        Class::Nan => {
            let mant = a.raw as u64 | QUIET;
            Fx { value: (mant >> (64 - bits)) as u128, exc: if a.is_snan() { SNAN } else { OPERR } }
        }
        Class::Zero => Fx { value: 0, exc: 0 },
        Class::Inf => Fx { value: clamp(a.sign), exc: OPERR },
        Class::Finite => {
            let Some((k, inexact)) = integer_magnitude(a, mode) else {
                return Fx { value: clamp(a.sign), exc: OPERR };
            };
            let mut exc = if inexact { INEX2 } else { 0 };
            let value = if k <= clamp(a.sign) {
                if a.sign { k.wrapping_neg() & ((1u128 << bits) - 1) } else { k }
            } else {
                exc |= OPERR;
                clamp(a.sign)
            };
            Fx { value, exc }
        }
    }
}

/// The condition codes of `dest - src` (`fcmp src, dest`).
fn cmp(src: &Unp, dest: &Unp) -> Fx {
    if src.class == Class::Nan || dest.class == Class::Nan {
        let chosen = if dest.class == Class::Nan { dest } else { src };
        let n = if chosen.sign { CC_N } else { 0 };
        let snan = if src.is_snan() || dest.is_snan() { SNAN } else { 0 };
        return Fx { value: CC_NAN | n, exc: snan };
    }
    let n_if = |cond: bool| if cond { CC_N } else { 0 };
    let value = match (dest.class, src.class) {
        (Class::Inf, Class::Inf) => {
            if dest.sign == src.sign {
                CC_Z | n_if(dest.sign)
            } else {
                n_if(dest.sign)
            }
        }
        (Class::Inf, _) => n_if(dest.sign),
        (_, Class::Inf) => n_if(!src.sign),
        (Class::Zero, Class::Zero) => CC_Z | n_if(dest.sign),
        (Class::Zero, _) => n_if(!src.sign),
        (_, Class::Zero) => n_if(dest.sign),
        _ => {
            if dest.sign != src.sign {
                n_if(dest.sign)
            } else {
                match (dest.exp, dest.m).cmp(&(src.exp, src.m)) {
                    core::cmp::Ordering::Equal => CC_Z,
                    core::cmp::Ordering::Greater => n_if(dest.sign),
                    core::cmp::Ordering::Less => n_if(!dest.sign),
                }
            }
        }
    };
    Fx { value, exc: 0 }
}

fn from_i64(v: i64) -> Fx {
    let value = if v == 0 {
        0
    } else {
        let mag = v.unsigned_abs();
        let lz = mag.leading_zeros();
        pack_exact(v < 0, mag << lz, 63 - lz as i32)
    };
    Fx { value, exc: 0 }
}

/// An IEEE binary32 (`frac_bits = 23`, `exp_bits = 8`) or binary64 (52, 11) number as an
/// extended one.
fn from_ieee(v: u64, frac_bits: u32, exp_bits: u32) -> Fx {
    let sign = v >> (frac_bits + exp_bits) & 1 == 1;
    let e = (v >> frac_bits) as i32 & ((1 << exp_bits) - 1);
    let f = v & ((1 << frac_bits) - 1);
    let e_max = (1 << exp_bits) - 1;
    let bias = e_max >> 1;
    let (value, exc) = if e == e_max {
        if f == 0 {
            (pack_inf(sign), 0)
        } else {
            let mant = INT_BIT | f << (63 - frac_bits) | QUIET;
            let snan = if f >> (frac_bits - 1) & 1 == 0 { SNAN } else { 0 };
            (pack_sign(sign) | 0x7FFF << 64 | mant as u128, snan)
        }
    } else if e == 0 {
        if f == 0 {
            (pack_zero(sign), 0)
        } else {
            // f * 2^(1 - bias - frac_bits)
            let lz = f.leading_zeros();
            (pack_exact(sign, f << lz, 63 - lz as i32 + 1 - bias - frac_bits as i32), 0)
        }
    } else {
        (pack_exact(sign, INT_BIT | f << (63 - frac_bits), e - bias), 0)
    };
    Fx { value, exc }
}

/// `a` as an IEEE binary32/binary64 number by `mode`, with the overflow and underflow of the
/// destination format.
fn to_ieee(a: &Unp, mode: Mode, frac_bits: u32, exp_bits: u32) -> Fx {
    let sign_bit = |sign: bool| u128::from(sign) << (frac_bits + exp_bits);
    let e_max = (1u128 << exp_bits) - 1;
    match a.class {
        Class::Nan => {
            let mant = a.raw as u64 | QUIET;
            let fraction = (mant >> (63 - frac_bits)) as u128 & ((1u128 << frac_bits) - 1);
            Fx {
                value: sign_bit(a.sign) | e_max << frac_bits | fraction,
                exc: if a.is_snan() { SNAN } else { 0 },
            }
        }
        Class::Zero => Fx { value: sign_bit(a.sign), exc: 0 },
        Class::Inf => Fx { value: sign_bit(a.sign) | e_max << frac_bits, exc: 0 },
        Class::Finite => {
            let p = frac_bits + 1;
            let emax = (1i32 << (exp_bits - 1)) - 1;
            let prec = Prec { p, emin: 1 - emax, emax, q: p, max_bits: p };
            let (r, exc) = round_core(a.sign, (a.m as u128) << 64, false, a.exp, mode, &prec);
            let bits = match r {
                Rounded::Zero => 0,
                Rounded::Inf => e_max << frac_bits,
                Rounded::Max => (e_max - 1) << frac_bits | ((1u128 << frac_bits) - 1),
                Rounded::Value(kept, qexp) => {
                    // A denormal is `kept` multiples of 2^(emin - frac_bits); a normal number
                    // adds its biased exponent above the fraction.
                    kept + (((qexp - (prec.emin - frac_bits as i32)) as u128) << frac_bits)
                }
            };
            Fx { value: sign_bit(a.sign) | bits, exc }
        }
    }
}

/// `neg` and `abs`: the operand with sign `sign`, no rounding.
fn sign_changed(a: &Unp, sign: bool) -> Fx {
    match a.class {
        Class::Nan => monadic_nan(a),
        Class::Zero => Fx { value: pack_zero(sign), exc: 0 },
        Class::Inf => Fx { value: pack_inf(sign), exc: 0 },
        Class::Finite => {
            Fx { value: pack_exact(sign, a.m, a.exp), exc: if a.exp < EXT_EMIN { UNFL } else { 0 } }
        }
    }
}

/// Computes the `fx` function `f` of the extended values `a` and `b` (the low 80 bits are used;
/// `b` is ignored by the unary functions) under the control word `fpcr`.
pub fn compute(f: FxFn, a: u128, b: u128, fpcr: u32) -> Fx {
    let mode = match fpcr >> 4 & 3 {
        0 => Mode::Nearest,
        1 => Mode::Zero,
        2 => Mode::Down,
        _ => Mode::Up,
    };
    let prec = match fpcr >> 6 & 3 {
        1 => &SINGLE,
        2 => &DOUBLE,
        _ => &EXT,
    };
    let ua = unpack(a);
    let ub = || unpack(b);
    let mut r = match f {
        FxFn::Round => match ua.class {
            Class::Nan => monadic_nan(&ua),
            Class::Zero => Fx { value: pack_zero(ua.sign), exc: 0 },
            Class::Inf => Fx { value: pack_inf(ua.sign), exc: 0 },
            Class::Finite => round_unp(&ua, mode, prec),
        },
        FxFn::Add => add(&ua, &ub(), false, mode, prec),
        FxFn::Sub => add(&ua, &ub(), true, mode, prec),
        FxFn::Mul => mul(&ua, &ub(), mode, prec),
        FxFn::Div => div(&ua, &ub(), mode, prec),
        FxFn::SglMul => mul(&truncate24(&ua), &truncate24(&ub()), mode, &SINGLE_MANTISSA),
        FxFn::SglDiv => div(&truncate24(&ua), &truncate24(&ub()), mode, &SINGLE_MANTISSA),
        FxFn::Sqrt => sqrt(&ua, mode, prec),
        FxFn::Neg => sign_changed(&ua, !ua.sign),
        FxFn::Abs => sign_changed(&ua, false),
        FxFn::Int => int_part(&ua, mode),
        FxFn::IntRz => int_part(&ua, Mode::Zero),
        FxFn::Cmp => cmp(&ua, &ub()),
        FxFn::FromI => from_i64(a as u64 as i64),
        FxFn::ToI8 => to_integer(&ua, 8, mode),
        FxFn::ToI16 => to_integer(&ua, 16, mode),
        FxFn::ToI32 => to_integer(&ua, 32, mode),
        FxFn::FromF32 => from_ieee(a as u32 as u64, 23, 8),
        FxFn::FromF64 => from_ieee(a as u64, 52, 11),
        FxFn::ToF32 => to_ieee(&ua, mode, 23, 8),
        FxFn::ToF64 => to_ieee(&ua, mode, 52, 11),
    };
    r.value &= (1u128 << f.value_bits()) - 1;
    r
}

/// The evaluator's entry point: the `fx` instruction of sub-kind `sub` and type `ty` (`8 + w`
/// bits) on three operand values. Exception byte above the value.
pub fn eval(sub: Sub, ty: Ty, a: &Value, b: &Value, c: &Value) -> Value {
    let f = FxFn::from_raw(sub.kind()).unwrap_or(FxFn::Round);
    let r = compute(f, a.low_u128(), b.low_u128(), c.low_u64() as u32);
    Value::from_u128(ty, r.value | (r.exc as u128) << f.value_bits())
}
