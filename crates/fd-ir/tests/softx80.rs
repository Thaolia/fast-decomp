//! Hand-computed vectors for the 68881 extended-precision arithmetic of `fd_ir::softx80`.
//!
//! Every expected value below was worked out on paper from the MC68881/MC68882 User's Manual
//! (sections 3.2, 4.5, 6.1) and IEEE 754, not produced by running the implementation. Values are
//! written as `x(sign, biased exponent, 64-bit mantissa)`.

use fd_ir::FxFn::{self, *};
use fd_ir::softx80::compute;

const RN: u32 = 0x00;
const RZ: u32 = 0x10;
const RM: u32 = 0x20;
const RP: u32 = 0x30;
const SGL: u32 = 0x40;
const DBL: u32 = 0x80;

const INEX2: u8 = 0x02;
const DZ: u8 = 0x04;
const UNFL: u8 = 0x08;
const OVFL: u8 = 0x10;
const OPERR: u8 = 0x20;
const SNAN: u8 = 0x40;

const fn x(sign: u8, exp: u16, mant: u64) -> u128 {
    (sign as u128) << 79 | (exp as u128) << 64 | mant as u128
}

const J: u64 = 1 << 63;
const ZERO: u128 = x(0, 0, 0);
const NZERO: u128 = x(1, 0, 0);
const ONE: u128 = x(0, 0x3FFF, J);
const NEG_ONE: u128 = x(1, 0x3FFF, J);
const HALF: u128 = x(0, 0x3FFE, J);
const TWO: u128 = x(0, 0x4000, J);
const THREE: u128 = x(0, 0x4000, 0xC000_0000_0000_0000);
const FOUR: u128 = x(0, 0x4001, J);
const INF: u128 = x(0, 0x7FFF, 0);
const NINF: u128 = x(1, 0x7FFF, 0);
/// The NaN the chip makes: all ones in the mantissa.
const DEFAULT_NAN: u128 = x(0, 0x7FFF, u64::MAX);
const QNAN1: u128 = x(0, 0x7FFF, 0xC000_0000_0000_0001);
const QNAN2: u128 = x(1, 0x7FFF, 0xC000_0000_0000_0002);
/// Signalling: bit 62 of the mantissa (the first fraction bit) is clear.
const SNAN1: u128 = x(0, 0x7FFF, 0x8000_0000_0000_0001);
const SNAN2: u128 = x(1, 0x7FFF, 0xA000_0000_0000_0000);
/// 2^-16383: biased exponent 0 with the integer bit set is the smallest normalized number.
const MIN_NORM: u128 = x(0, 0, J);
/// 2^-16446: the smallest denormalized number.
const SMALLEST: u128 = x(0, 0, 1);
/// 1/3 rounded to nearest at 64 bits.
const THIRD: u128 = x(0, 0x3FFD, 0xAAAA_AAAA_AAAA_AAAB);

fn run(f: FxFn, a: u128, b: u128, fpcr: u32) -> (u128, u8) {
    let r = compute(f, a, b, fpcr);
    (r.value, r.exc)
}

#[track_caller]
fn check(f: FxFn, a: u128, b: u128, fpcr: u32, value: u128, exc: u8) {
    let (v, e) = run(f, a, b, fpcr);
    assert!(
        v == value && e == exc,
        "fx.{} a={a:#022x} b={b:#022x} fpcr={fpcr:#04x}: got value {v:#x} exc {e:#04x}, expected value {value:#x} exc {exc:#04x}",
        f.name()
    );
}

fn neg(v: u128) -> u128 {
    v ^ (1 << 79)
}

#[test]
fn exactly_representable_results() {
    // 1.5 + 2.25 = 3.75, 3 * 0.5, 6 / 3, sqrt(2.25), sqrt(4), 5 - 3.
    let one_and_half = x(0, 0x3FFF, 0xC000_0000_0000_0000);
    let two_and_quarter = x(0, 0x4000, 0x9000_0000_0000_0000);
    let three_75 = x(0, 0x4000, 0xF000_0000_0000_0000);
    let five = x(0, 0x4001, 0xA000_0000_0000_0000);
    let six = x(0, 0x4001, 0xC000_0000_0000_0000);
    for mode in [RN, RZ, RM, RP] {
        for prec in [0, SGL, DBL] {
            let c = mode | prec;
            check(Add, one_and_half, two_and_quarter, c, three_75, 0);
            check(Mul, THREE, HALF, c, one_and_half, 0);
            check(Div, six, THREE, c, TWO, 0);
            check(Sqrt, two_and_quarter, ZERO, c, one_and_half, 0);
            check(Sqrt, FOUR, ZERO, c, TWO, 0);
            check(Sub, five, THREE, c, TWO, 0);
            check(Round, ONE, ZERO, c, ONE, 0);
        }
    }
}

#[test]
fn ties_at_extended_precision() {
    // 1 + 2^-64 is half way between 1 and 1 + 2^-63.
    let b = x(0, 0x3FBF, J);
    check(Add, ONE, b, RN, ONE, INEX2);
    check(Add, ONE, b, RZ, ONE, INEX2);
    check(Add, ONE, b, RM, ONE, INEX2);
    check(Add, ONE, b, RP, x(0, 0x3FFF, J | 1), INEX2);
    // 1 + 3 * 2^-64 is half way between 1 + 2^-63 (odd) and 1 + 2^-62 (even).
    let b = x(0, 0x3FC0, 0xC000_0000_0000_0000);
    check(Add, ONE, b, RN, x(0, 0x3FFF, J | 2), INEX2);
    check(Add, ONE, b, RZ, x(0, 0x3FFF, J | 1), INEX2);
    check(Add, ONE, b, RM, x(0, 0x3FFF, J | 1), INEX2);
    check(Add, ONE, b, RP, x(0, 0x3FFF, J | 2), INEX2);
    // 1 - 2^-65: half way between 1 - 2^-64 (odd mantissa) and 1 (even).
    let b = x(0, 0x3FBE, J);
    let below = x(0, 0x3FFE, u64::MAX);
    check(Sub, ONE, b, RN, ONE, INEX2);
    check(Sub, ONE, b, RZ, below, INEX2);
    check(Sub, ONE, b, RM, below, INEX2);
    check(Sub, ONE, b, RP, ONE, INEX2);
    // 1 - 2^-64 is exact.
    check(Sub, ONE, x(0, 0x3FBF, J), RN, below, 0);
    // (1 + 2^-63)^2 = 1 + 2^-62 + 2^-126.
    let q = x(0, 0x3FFF, J | 1);
    check(Mul, q, q, RN, x(0, 0x3FFF, J | 2), INEX2);
    check(Mul, q, q, RZ, x(0, 0x3FFF, J | 2), INEX2);
    check(Mul, q, q, RM, x(0, 0x3FFF, J | 2), INEX2);
    check(Mul, q, q, RP, x(0, 0x3FFF, J | 3), INEX2);
}

#[test]
fn one_third_in_every_mode_and_precision() {
    let third = |m: u64| x(0, 0x3FFD, m);
    // Extended: 4/3 * 2^63 = 0xAAAA...AAAA.AAA..., the fraction 2/3 rounds up.
    check(Div, ONE, THREE, RN, third(0xAAAA_AAAA_AAAA_AAAB), INEX2);
    check(Div, ONE, THREE, RZ, third(0xAAAA_AAAA_AAAA_AAAA), INEX2);
    check(Div, ONE, THREE, RM, third(0xAAAA_AAAA_AAAA_AAAA), INEX2);
    check(Div, ONE, THREE, RP, third(0xAAAA_AAAA_AAAA_AAAB), INEX2);
    // Single: 24 bits 0xAAAAAA, then 1 0101...: the guard bit is set.
    check(Div, ONE, THREE, SGL | RN, third(0xAAAA_AB00_0000_0000), INEX2);
    check(Div, ONE, THREE, SGL | RZ, third(0xAAAA_AA00_0000_0000), INEX2);
    check(Div, ONE, THREE, SGL | RM, third(0xAAAA_AA00_0000_0000), INEX2);
    check(Div, ONE, THREE, SGL | RP, third(0xAAAA_AB00_0000_0000), INEX2);
    // Double: 53 bits, the next bit is 0.
    check(Div, ONE, THREE, DBL | RN, third(0xAAAA_AAAA_AAAA_A800), INEX2);
    check(Div, ONE, THREE, DBL | RZ, third(0xAAAA_AAAA_AAAA_A800), INEX2);
    check(Div, ONE, THREE, DBL | RM, third(0xAAAA_AAAA_AAAA_A800), INEX2);
    check(Div, ONE, THREE, DBL | RP, third(0xAAAA_AAAA_AAAA_B000), INEX2);
    // Negative: the directed modes swap.
    check(Div, NEG_ONE, THREE, RM, neg(third(0xAAAA_AAAA_AAAA_AAAB)), INEX2);
    check(Div, NEG_ONE, THREE, RP, neg(third(0xAAAA_AAAA_AAAA_AAAA)), INEX2);
    // Round of the extended 1/3 down to single and double.
    check(Round, THIRD, ZERO, SGL | RN, third(0xAAAA_AB00_0000_0000), INEX2);
    check(Round, THIRD, ZERO, DBL | RN, third(0xAAAA_AAAA_AAAA_A800), INEX2);
    // The reserved precision 3 behaves as extended; bits outside the two fields are ignored.
    check(Round, THIRD, ZERO, 0xC0, THIRD, 0);
    check(Round, THIRD, ZERO, 0xFFFF_FF0F, THIRD, 0);
}

#[test]
fn single_and_double_rounding_of_integers() {
    // fromi is exact; round then rounds to the precision.
    let int = |v: i64| run(FromI, v as u64 as u128 | if v < 0 { 0xFFFF << 64 } else { 0 }, 0, 0);
    let (p24_1, e) = int((1 << 24) + 1);
    assert_eq!(e, 0);
    // 2^24 + 1 is a tie between 2^24 and 2^24 + 2: even is 2^24.
    let p24 = x(0, 0x3FFF + 24, J);
    let p24_2 = x(0, 0x3FFF + 24, J | 1 << 40);
    check(Round, p24_1, 0, SGL | RN, p24, INEX2);
    check(Round, p24_1, 0, SGL | RZ, p24, INEX2);
    check(Round, p24_1, 0, SGL | RM, p24, INEX2);
    check(Round, p24_1, 0, SGL | RP, p24_2, INEX2);
    // At double and extended precision it is exact.
    check(Round, p24_1, 0, DBL | RN, p24_1, 0);
    check(Round, p24_1, 0, RN, p24_1, 0);
    // 2^24 + 3 is a tie between 2^24 + 2 (odd mantissa) and 2^24 + 4 (even).
    let (p24_3, _) = int((1 << 24) + 3);
    check(Round, p24_3, 0, SGL | RN, x(0, 0x3FFF + 24, J | 2 << 40), INEX2);
    // 2^53 + 1 and 2^53 + 3 in double.
    let (p53_1, _) = int((1 << 53) + 1);
    let p53 = x(0, 0x3FFF + 53, J);
    check(Round, p53_1, 0, DBL | RN, p53, INEX2);
    check(Round, p53_1, 0, DBL | RZ, p53, INEX2);
    check(Round, p53_1, 0, DBL | RP, x(0, 0x3FFF + 53, J | 1 << 11), INEX2);
    let (p53_3, _) = int((1 << 53) + 3);
    check(Round, p53_3, 0, DBL | RN, x(0, 0x3FFF + 53, J | 2 << 11), INEX2);
    // In single precision 2^53 + 1 is just 2^53.
    check(Round, p53_1, 0, SGL | RN, p53, INEX2);
    // Single precision add: 2^24 + 1 computed by the adder.
    check(Add, p24, ONE, SGL | RN, p24, INEX2);
    check(Add, p24, ONE, SGL | RP, p24_2, INEX2);
    check(Add, p24, ONE, RN, p24_1, 0);
}

#[test]
fn overflow_depends_on_mode_and_precision() {
    // Single: the largest finite value is (2 - 2^-23) * 2^127.
    let max_s = x(0, 0x407E, 0xFFFF_FF00_0000_0000);
    // max * 2 reaches the exponent 128: overflow, the mantissa is exact so INEX2 stays clear.
    check(Mul, max_s, TWO, SGL | RN, INF, OVFL);
    check(Mul, max_s, TWO, SGL | RZ, max_s, OVFL);
    check(Mul, max_s, TWO, SGL | RM, max_s, OVFL);
    check(Mul, max_s, TWO, SGL | RP, INF, OVFL);
    let nmax_s = neg(max_s);
    check(Mul, nmax_s, TWO, SGL | RN, NINF, OVFL);
    check(Mul, nmax_s, TWO, SGL | RZ, nmax_s, OVFL);
    check(Mul, nmax_s, TWO, SGL | RM, NINF, OVFL);
    check(Mul, nmax_s, TWO, SGL | RP, nmax_s, OVFL);
    // The same product is fine in extended precision.
    check(Mul, max_s, TWO, RN, x(0, 0x407F, 0xFFFF_FF00_0000_0000), 0);
    // The rounding itself carries into the exponent: all ones rounds up to 2^128 (OVFL, INEX2),
    // while truncation stays below it (INEX2 only).
    let ones = x(0, 0x407E, u64::MAX);
    check(Round, ones, 0, SGL | RN, INF, OVFL | INEX2);
    check(Round, ones, 0, SGL | RP, INF, OVFL | INEX2);
    check(Round, ones, 0, SGL | RZ, max_s, INEX2);
    check(Round, ones, 0, SGL | RM, max_s, INEX2);
    // Double.
    let max_d = x(0, 0x43FE, 0xFFFF_FFFF_FFFF_F800);
    check(Mul, max_d, TWO, DBL | RN, INF, OVFL);
    check(Mul, max_d, TWO, DBL | RZ, max_d, OVFL);
    check(Mul, max_d, TWO, DBL | RP, INF, OVFL);
    check(Mul, max_d, TWO, DBL | RM, max_d, OVFL);
    // Extended: the largest finite is exponent $7FFE with an all ones mantissa.
    let max_x = x(0, 0x7FFE, u64::MAX);
    check(Add, max_x, max_x, RN, INF, OVFL);
    check(Add, max_x, max_x, RZ, max_x, OVFL);
    check(Add, max_x, max_x, RM, max_x, OVFL);
    check(Add, max_x, max_x, RP, INF, OVFL);
    check(Mul, max_x, TWO, RN, INF, OVFL);
    check(Div, max_x, HALF, RP, INF, OVFL);
    check(Div, neg(max_x), HALF, RP, neg(max_x), OVFL);
    check(Div, neg(max_x), HALF, RM, NINF, OVFL);
    // sglmul and sgldiv keep the extended exponent range, and return the extended largest
    // number (mantissa of an extended number) when they do overflow.
    check(SglMul, x(0, 0x5000, J), x(0, 0x5000, J), RN, x(0, 0x6001, J), 0);
    check(SglMul, x(0, 0x7FFE, J), TWO, RN, INF, OVFL);
    check(SglMul, x(0, 0x7FFE, J), TWO, RZ, max_x, OVFL);
}

#[test]
fn underflow_to_denormal_and_to_zero() {
    // 2^-16384: tiny but exact: UNFL alone.
    check(Mul, MIN_NORM, HALF, RN, x(0, 0, 0x4000_0000_0000_0000), UNFL);
    check(Mul, MIN_NORM, x(0, 0x3FFE, 0xC000_0000_0000_0000), RN, x(0, 0, 0x6000_0000_0000_0000), UNFL);
    // 2^-16383 is the smallest *normalized* number: no exception even when reached from below.
    check(Mul, MIN_NORM, ONE, RN, MIN_NORM, 0);
    check(Add, x(0, 0, 0x4000_0000_0000_0000), x(0, 0, 0x4000_0000_0000_0000), RN, MIN_NORM, 0);
    check(Mul, MIN_NORM, TWO, RN, x(0, 1, J), 0);
    // 2^-16383 - 2^-16446 is the largest denormal.
    check(Sub, MIN_NORM, SMALLEST, RN, x(0, 0, i64::MAX as u64), UNFL);
    // Half the smallest denormal: a tie that goes to zero (even), or away by the mode.
    check(Mul, SMALLEST, HALF, RN, ZERO, UNFL | INEX2);
    check(Mul, SMALLEST, HALF, RZ, ZERO, UNFL | INEX2);
    check(Mul, SMALLEST, HALF, RM, ZERO, UNFL | INEX2);
    check(Mul, SMALLEST, HALF, RP, SMALLEST, UNFL | INEX2);
    let nsmall = x(1, 0, 1);
    check(Mul, nsmall, HALF, RN, NZERO, UNFL | INEX2);
    check(Mul, nsmall, HALF, RM, nsmall, UNFL | INEX2);
    check(Mul, nsmall, HALF, RP, NZERO, UNFL | INEX2);
    // Single precision: results below 2^-126 are denormalized to multiples of 2^-149 and stay
    // normalized extended numbers in the register.
    let p126 = x(0, 0x3F81, J);
    check(Mul, p126, ONE, SGL | RN, p126, 0);
    check(Mul, p126, HALF, SGL | RN, x(0, 0x3F80, J), UNFL);
    // 2^-126 * (1/3): 1.3333 * 2^-128 in units of 2^-149 is 2796202.67.
    check(Mul, p126, THIRD, SGL | RN, x(0, 0x3F7F, 0xAAAA_AC00_0000_0000), UNFL | INEX2);
    check(Mul, p126, THIRD, SGL | RZ, x(0, 0x3F7F, 0xAAAA_A800_0000_0000), UNFL | INEX2);
    // The same product at extended precision is not tiny.
    check(Mul, p126, THIRD, RN, x(0, 0x3F7F, 0xAAAA_AAAA_AAAA_AAAB), 0);
    // 2^-156 in single: below half the smallest denormal 2^-149.
    let p30 = x(0, 0x3FFF - 30, J);
    check(Mul, p126, p30, SGL | RN, ZERO, UNFL | INEX2);
    check(Mul, p126, p30, SGL | RZ, ZERO, UNFL | INEX2);
    check(Mul, p126, p30, SGL | RP, x(0, 0x3F6A, J), UNFL | INEX2);
    // Double: 2^-1023.
    let d1022 = x(0, 0x3C01, J);
    check(Mul, d1022, HALF, DBL | RN, x(0, 0x3C00, J), UNFL);
    check(Mul, d1022, ONE, DBL | RN, d1022, 0);
    // Moving an extended denormal reports UNFL (it is tiny), even though it is exact.
    check(Round, x(0, 0, 0x1234), 0, RN, x(0, 0, 0x1234), UNFL);
    // sglmul uses the extended threshold: 2^-100 * 2^-100 does not underflow.
    check(SglMul, x(0, 0x3FFF - 100, J), x(0, 0x3FFF - 100, J), RN, x(0, 0x3FFF - 200, J), 0);
    check(SglMul, MIN_NORM, HALF, RN, x(0, 0, 0x4000_0000_0000_0000), UNFL);
}

#[test]
fn divide_by_zero_and_invalid_operations() {
    check(Div, ONE, ZERO, RN, INF, DZ);
    check(Div, NEG_ONE, ZERO, RN, NINF, DZ);
    check(Div, ONE, NZERO, RN, NINF, DZ);
    check(Div, SMALLEST, ZERO, RN, INF, DZ);
    check(Div, INF, ZERO, RN, INF, 0);
    check(Div, ZERO, ZERO, RN, DEFAULT_NAN, OPERR);
    check(Div, INF, INF, RN, DEFAULT_NAN, OPERR);
    check(Div, NINF, INF, RZ, DEFAULT_NAN, OPERR);
    check(Div, ONE, INF, RN, ZERO, 0);
    check(Div, NEG_ONE, INF, RN, NZERO, 0);
    check(Div, ZERO, ONE, RN, ZERO, 0);
    check(Div, INF, ONE, RN, INF, 0);
    check(SglDiv, ONE, ZERO, RN, INF, DZ);
    check(SglDiv, ZERO, ZERO, RN, DEFAULT_NAN, OPERR);
    check(SglDiv, INF, INF, RN, DEFAULT_NAN, OPERR);
    check(Mul, ZERO, INF, RN, DEFAULT_NAN, OPERR);
    check(Mul, NINF, NZERO, RN, DEFAULT_NAN, OPERR);
    check(Mul, INF, TWO, RN, INF, 0);
    check(Mul, NINF, TWO, RN, NINF, 0);
    check(Mul, NINF, NEG_ONE, RN, INF, 0);
    check(SglMul, ZERO, INF, RN, DEFAULT_NAN, OPERR);
    check(Add, INF, NINF, RN, DEFAULT_NAN, OPERR);
    check(Add, NINF, INF, RP, DEFAULT_NAN, OPERR);
    check(Sub, INF, INF, RN, DEFAULT_NAN, OPERR);
    check(Sub, NINF, NINF, RN, DEFAULT_NAN, OPERR);
    check(Add, INF, INF, RN, INF, 0);
    check(Sub, INF, NINF, RN, INF, 0);
    check(Sub, NINF, INF, RN, NINF, 0);
    check(Add, INF, ONE, RN, INF, 0);
    check(Add, ONE, NINF, RN, NINF, 0);
    check(Sqrt, NEG_ONE, ZERO, RN, DEFAULT_NAN, OPERR);
    check(Sqrt, NINF, ZERO, RN, DEFAULT_NAN, OPERR);
    check(Sqrt, INF, ZERO, RN, INF, 0);
    check(Sqrt, ZERO, ZERO, RN, ZERO, 0);
    check(Sqrt, NZERO, ZERO, RN, NZERO, 0);
}

#[test]
fn square_roots() {
    // sqrt(2) = 1.0110101000001001111001100110011111110011101111001100...
    let sqrt2 = |m: u64| x(0, 0x3FFF, m);
    check(Sqrt, TWO, ZERO, RN, sqrt2(0xB504_F333_F9DE_6484), INEX2);
    check(Sqrt, TWO, ZERO, RZ, sqrt2(0xB504_F333_F9DE_6484), INEX2);
    check(Sqrt, TWO, ZERO, RM, sqrt2(0xB504_F333_F9DE_6484), INEX2);
    check(Sqrt, TWO, ZERO, RP, sqrt2(0xB504_F333_F9DE_6485), INEX2);
    // Odd and even exponents, and a denormal operand.
    check(Sqrt, x(0, 0x3FFF + 40, J), ZERO, RN, x(0, 0x3FFF + 20, J), 0);
    check(Sqrt, x(0, 0x3FFF - 41, J), ZERO, RN, x(0, 0x3FFF - 21, 0xB504_F333_F9DE_6484), INEX2);
    // sqrt(2^-16446) = 2^-8223 exactly.
    check(Sqrt, SMALLEST, ZERO, RN, x(0, 0x3FFF - 8223, J), 0);
    // The operand is a denormal (UNFL does not apply to the root: it is not tiny).
    // The second operand is never looked at.
    check(Sqrt, FOUR, SNAN1, RN, TWO, 0);
    check(Sqrt, FOUR, QNAN1, RN, TWO, 0);
}

#[test]
fn nan_propagation() {
    for mode in [RN, RZ, RM, RP] {
        // A quiet NaN is returned as it is, whichever side it is on.
        check(Add, QNAN1, ONE, mode, QNAN1, 0);
        check(Add, ONE, QNAN1, mode, QNAN1, 0);
        check(Mul, QNAN2, INF, mode, QNAN2, 0);
        check(Div, ZERO, QNAN1, mode, QNAN1, 0);
        check(Sub, INF, QNAN1, mode, QNAN1, 0);
        // A signalling NaN is quieted (bit 62 set), and SNAN is reported.
        check(Add, SNAN1, ONE, mode, QNAN1, SNAN);
        check(Add, ONE, SNAN2, mode, x(1, 0x7FFF, 0xE000_0000_0000_0000), SNAN);
        check(Sqrt, SNAN1, ZERO, mode, QNAN1, SNAN);
        check(Round, SNAN2, ZERO, mode, x(1, 0x7FFF, 0xE000_0000_0000_0000), SNAN);
        check(Int, SNAN1, ZERO, mode, QNAN1, SNAN);
        check(IntRz, SNAN1, ZERO, mode, QNAN1, SNAN);
        check(Neg, SNAN1, ZERO, mode, QNAN1, SNAN);
        check(Abs, SNAN2, ZERO, mode, x(1, 0x7FFF, 0xE000_0000_0000_0000), SNAN);
        // Two NaNs: the destination operand (a) wins, a signalling operand only adds SNAN.
        check(Add, QNAN1, QNAN2, mode, QNAN1, 0);
        check(Add, QNAN2, QNAN1, mode, QNAN2, 0);
        check(Add, QNAN2, SNAN1, mode, QNAN2, SNAN);
        check(Mul, SNAN1, QNAN2, mode, QNAN1, SNAN);
        check(Div, SNAN2, SNAN1, mode, x(1, 0x7FFF, 0xE000_0000_0000_0000), SNAN);
        // A NaN beats an invalid operation: no OPERR.
        check(Mul, QNAN1, ZERO, mode, QNAN1, 0);
        check(Add, INF, QNAN2, mode, QNAN2, 0);
        // The sign of a NaN is kept by neg and abs: only finite operands change sign.
        check(Neg, QNAN1, ZERO, mode, QNAN1, 0);
        check(Abs, QNAN2, ZERO, mode, QNAN2, 0);
        check(SglMul, SNAN1, ONE, mode, QNAN1, SNAN);
        check(SglDiv, ONE, QNAN2, mode, QNAN2, 0);
    }
}

#[test]
fn signed_zeros() {
    // x + -x is +0, except in round-down mode.
    for (mode, zero) in [(RN, ZERO), (RZ, ZERO), (RM, NZERO), (RP, ZERO)] {
        check(Add, ONE, NEG_ONE, mode, zero, 0);
        check(Add, NEG_ONE, ONE, mode, zero, 0);
        check(Sub, ONE, ONE, mode, zero, 0);
        check(Sub, NEG_ONE, NEG_ONE, mode, zero, 0);
        check(Add, ZERO, NZERO, mode, zero, 0);
        check(Add, NZERO, ZERO, mode, zero, 0);
        check(Sub, ZERO, ZERO, mode, zero, 0);
        check(Sub, NZERO, NZERO, mode, zero, 0);
        check(Add, ZERO, ZERO, mode, ZERO, 0);
        check(Add, NZERO, NZERO, mode, NZERO, 0);
        check(Sub, ZERO, NZERO, mode, ZERO, 0);
        check(Sub, NZERO, ZERO, mode, NZERO, 0);
        check(Mul, ZERO, NEG_ONE, mode, NZERO, 0);
        check(Mul, NZERO, NEG_ONE, mode, ZERO, 0);
        check(Div, NZERO, TWO, mode, NZERO, 0);
        check(Div, ZERO, NEG_ONE, mode, NZERO, 0);
        check(Neg, ZERO, ZERO, mode, NZERO, 0);
        check(Neg, NZERO, ZERO, mode, ZERO, 0);
        check(Abs, NZERO, ZERO, mode, ZERO, 0);
        check(Abs, ZERO, ZERO, mode, ZERO, 0);
        check(Round, NZERO, ZERO, mode, NZERO, 0);
        check(Sub, ZERO, ONE, mode, NEG_ONE, 0);
        check(Add, NZERO, ONE, mode, ONE, 0);
    }
    // A zero plus a value is the value, rounded to the precision.
    check(Add, ZERO, THIRD, SGL | RN, x(0, 0x3FFD, 0xAAAA_AB00_0000_0000), INEX2);
    // Tiny results that round to zero keep their sign.
    check(Mul, nsmall(), HALF, RN, NZERO, UNFL | INEX2);
}

fn nsmall() -> u128 {
    x(1, 0, 1)
}

#[test]
fn neg_and_abs_do_not_round() {
    // The manual clears INEX2 and OVFL for these; the value is the operand with another sign.
    let ext = x(0, 0x3FFF, 0xAAAA_AAAA_AAAA_AAAB);
    for prec in [0, SGL, DBL] {
        check(Neg, ext, ZERO, prec, neg(ext), 0);
        check(Abs, neg(ext), ZERO, prec, ext, 0);
        check(Neg, INF, ZERO, prec, NINF, 0);
        check(Abs, NINF, ZERO, prec, INF, 0);
    }
    // A denormalized source reports UNFL (the manual's FNEG and FABS rows).
    check(Neg, SMALLEST, ZERO, RN, nsmall(), UNFL);
    check(Abs, nsmall(), ZERO, RN, SMALLEST, UNFL);
    check(Neg, MIN_NORM, ZERO, RN, neg(MIN_NORM), 0);
}

#[test]
fn integer_part() {
    let two_half = x(0, 0x4000, 0xA000_0000_0000_0000);
    let three_half = x(0, 0x4000, 0xE000_0000_0000_0000);
    let (two, three, four) = (TWO, THREE, FOUR);
    check(Int, two_half, ZERO, RN, two, INEX2);
    check(Int, two_half, ZERO, RZ, two, INEX2);
    check(Int, two_half, ZERO, RM, two, INEX2);
    check(Int, two_half, ZERO, RP, three, INEX2);
    check(Int, three_half, ZERO, RN, four, INEX2);
    check(Int, three_half, ZERO, RZ, three, INEX2);
    check(Int, neg(two_half), ZERO, RN, neg(two), INEX2);
    check(Int, neg(two_half), ZERO, RM, neg(three), INEX2);
    check(Int, neg(two_half), ZERO, RP, neg(two), INEX2);
    for mode in [RN, RZ, RM, RP] {
        check(IntRz, neg(x(0, 0x4000, 0xB333_3333_3333_3333)), ZERO, mode, neg(two), INEX2);
        check(IntRz, three_half, ZERO, mode, three, INEX2);
        check(IntRz, three, ZERO, mode, three, 0);
        check(Int, three, ZERO, mode, three, 0);
        // 2^63 and above: all integers already; infinities and zeros pass through.
        check(Int, x(0, 0x3FFF + 63, J | 1), ZERO, mode, x(0, 0x3FFF + 63, J | 1), 0);
        check(
            Int,
            x(0, 0x6000, 0x1234_5678_9ABC_DEF0 | J),
            ZERO,
            mode,
            x(0, 0x6000, 0x1234_5678_9ABC_DEF0 | J),
            0,
        );
        check(Int, INF, ZERO, mode, INF, 0);
        check(Int, NINF, ZERO, mode, NINF, 0);
        check(Int, NZERO, ZERO, mode, NZERO, 0);
        // The rounding precision does not apply: integers keep all their bits.
        check(Int, x(0, 0x3FFF + 40, J | 1 << 43), ZERO, mode | SGL, x(0, 0x3FFF + 40, J | 1 << 43), 0);
    }
    // Zero results keep the sign of the operand; round-down of a small negative is -1.
    let q = x(1, 0x3FFD, J);
    check(Int, q, ZERO, RN, NZERO, INEX2);
    check(Int, q, ZERO, RZ, NZERO, INEX2);
    check(Int, q, ZERO, RM, NEG_ONE, INEX2);
    check(Int, q, ZERO, RP, NZERO, INEX2);
    check(Int, neg(q), ZERO, RM, ZERO, INEX2);
    check(Int, neg(q), ZERO, RP, ONE, INEX2);
    // A tie at 0.5 goes to even (0), 1.5 to 2; a bit above 0.5 goes up.
    check(Int, HALF, ZERO, RN, ZERO, INEX2);
    check(Int, x(0, 0x3FFF, 0xC000_0000_0000_0000), ZERO, RN, TWO, INEX2);
    check(Int, x(0, 0x3FFE, J | 1), ZERO, RN, ONE, INEX2);
    // A denormal: no UNFL for int (the manual clears it).
    check(Int, SMALLEST, ZERO, RN, ZERO, INEX2);
    check(Int, SMALLEST, ZERO, RP, ONE, INEX2);
}

#[test]
fn conversion_to_integers() {
    let v = |m: u64, e: u16| x(0, e, m);
    let two_half = v(0xA000_0000_0000_0000, 0x4000);
    let three_half = v(0xE000_0000_0000_0000, 0x4000);
    // 2.5, -2.5, 3.5 in each mode.
    for (mode, p, n, p3) in [(RN, 2, -2, 4), (RZ, 2, -2, 3), (RM, 2, -3, 3), (RP, 3, -2, 4)] {
        check(ToI32, two_half, 0, mode, p, INEX2);
        check(ToI32, neg(two_half), 0, mode, n as u32 as u128, INEX2);
        check(ToI32, three_half, 0, mode, p3, INEX2);
        check(ToI16, two_half, 0, mode, p, INEX2);
        check(ToI16, neg(two_half), 0, mode, n as u16 as u128, INEX2);
        check(ToI8, two_half, 0, mode, p, INEX2);
        check(ToI8, neg(two_half), 0, mode, n as u8 as u128, INEX2);
        // Exact integers and zeros.
        check(ToI32, THREE, 0, mode, 3, 0);
        check(ToI32, ZERO, 0, mode, 0, 0);
        check(ToI32, NZERO, 0, mode, 0, 0);
        // 1e20 and the infinities: the largest magnitude of the sign, OPERR; no INEX2.
        let big = x(0, 0x3FFF + 66, 0xAD78_EBC5_AC62_0000);
        check(ToI32, big, 0, mode, 0x7FFF_FFFF, OPERR);
        check(ToI32, neg(big), 0, mode, 0x8000_0000, OPERR);
        check(ToI16, big, 0, mode, 0x7FFF, OPERR);
        check(ToI8, neg(big), 0, mode, 0x80, OPERR);
        check(ToI32, INF, 0, mode, 0x7FFF_FFFF, OPERR);
        check(ToI32, NINF, 0, mode, 0x8000_0000, OPERR);
        check(ToI8, INF, 0, mode, 0x7F, OPERR);
        check(ToI16, NINF, 0, mode, 0x8000, OPERR);
        // NaNs: the top bits of the mantissa (quiet bit set) and OPERR for a quiet NaN; a
        // signalling NaN only reports SNAN.
        check(ToI32, DEFAULT_NAN, 0, mode, 0xFFFF_FFFF, OPERR);
        check(ToI16, DEFAULT_NAN, 0, mode, 0xFFFF, OPERR);
        check(ToI8, DEFAULT_NAN, 0, mode, 0xFF, OPERR);
        check(ToI32, QNAN1, 0, mode, 0xC000_0000, OPERR);
        check(ToI32, QNAN2, 0, mode, 0xC000_0000, OPERR);
        check(ToI32, SNAN1, 0, mode, 0xC000_0000, SNAN);
        check(ToI8, SNAN2, 0, mode, 0xE0, SNAN);
        // 2^31 does not fit, -2^31 does.
        check(ToI32, v(J, 0x3FFF + 31), 0, mode, 0x7FFF_FFFF, OPERR);
        check(ToI32, neg(v(J, 0x3FFF + 31)), 0, mode, 0x8000_0000, 0);
        check(ToI32, v(0xFFFF_FFFE_0000_0000, 0x3FFF + 30), 0, mode, 0x7FFF_FFFF, 0);
        // The 64-bit exponent range edge: 2^63 and 2^64.
        check(ToI32, v(J, 0x3FFF + 63), 0, mode, 0x7FFF_FFFF, OPERR);
        check(ToI32, v(J, 0x3FFF + 64), 0, mode, 0x7FFF_FFFF, OPERR);
        check(ToI32, v(J, 0x7FFE), 0, mode, 0x7FFF_FFFF, OPERR);
    }
    // 127.5 rounds to 128 in nearest mode: out of range, OPERR with INEX2.
    let p127_5 = v(0xFF00_0000_0000_0000, 0x4005);
    check(ToI8, p127_5, 0, RN, 0x7F, OPERR | INEX2);
    check(ToI8, p127_5, 0, RZ, 0x7F, INEX2);
    check(ToI8, p127_5, 0, RM, 0x7F, INEX2);
    check(ToI8, p127_5, 0, RP, 0x7F, OPERR | INEX2);
    check(ToI8, neg(v(0xFE00_0000_0000_0000, 0x4005)), 0, RN, 0x81, 0);
    check(ToI8, neg(v(J, 0x4006)), 0, RN, 0x80, 0);
    let m128_5 = neg(v(J | 1 << 55, 0x4006));
    check(ToI8, m128_5, 0, RN, 0x80, INEX2);
    check(ToI8, m128_5, 0, RM, 0x80, OPERR | INEX2);
    check(ToI8, m128_5, 0, RP, 0x80, INEX2);
    // -32768.5 rounds to -32768 (even) to nearest, and out of range downwards.
    let m32768_5 = neg(v(0x8000_8000_0000_0000, 0x400E));
    check(ToI16, m32768_5, 0, RN, 0x8000, INEX2);
    check(ToI16, m32768_5, 0, RP, 0x8000, INEX2);
    check(ToI16, m32768_5, 0, RM, 0x8000, OPERR | INEX2);
    // A denormal and a tiny number round to 0 or 1 without UNFL.
    check(ToI32, SMALLEST, 0, RN, 0, INEX2);
    check(ToI32, SMALLEST, 0, RP, 1, INEX2);
    check(ToI32, neg(SMALLEST), 0, RM, 0xFFFF_FFFF, INEX2);
    // The control word fields other than the mode are ignored: toi never uses the precision.
    check(ToI32, two_half, 0, SGL | RN, 2, INEX2);
}

#[test]
fn conversion_from_integers() {
    // The low 64 bits are a signed integer, exact whatever the precision field says.
    let all_ones = (1u128 << 80) - 1;
    for c in [RN, RM, SGL | RP, DBL | RZ] {
        check(FromI, all_ones, 0, c, NEG_ONE, 0);
        check(FromI, 0x7FFF_FFFF, 0, c, x(0, 0x401D, 0xFFFF_FFFE_0000_0000), 0);
        check(FromI, 0, 0, c, ZERO, 0);
        check(FromI, 0xFFFF_8000_0000_0000_0000, 0, c, x(1, 0x403E, J), 0);
        check(FromI, 0x7FFF_FFFF_FFFF_FFFF, 0, c, x(0, 0x403D, u64::MAX - 1), 0);
        check(FromI, 0xABCD_0000_0000_0000_0005, 0, c, x(0, 0x4001, 0xA000_0000_0000_0000), 0);
        check(FromI, 0xFFFF_FFFF_FFFF_FFFB, 0, c, neg(x(0, 0x4001, 0xA000_0000_0000_0000)), 0);
    }
}

#[test]
fn comparison_condition_codes() {
    // N=8, Z=4, I=2, NaN=1 of (b - a): `a` is the source, `b` the destination register.
    const N: u128 = 8;
    const Z: u128 = 4;
    let (neg_two, one) = (neg(TWO), ONE);
    for mode in [RN, RP] {
        // destination 1, source 2: 1 - 2 is negative.
        check(Cmp, TWO, one, mode, N, 0);
        check(Cmp, one, TWO, mode, 0, 0);
        check(Cmp, one, one, mode, Z, 0);
        check(Cmp, one, neg(one), mode, N, 0);
        check(Cmp, neg(one), one, mode, 0, 0);
        check(Cmp, neg_two, neg(one), mode, 0, 0);
        check(Cmp, neg(one), neg_two, mode, N, 0);
        check(Cmp, neg(one), neg(one), mode, Z, 0);
        // Zeros: Z, with N from the destination's sign.
        check(Cmp, ZERO, ZERO, mode, Z, 0);
        check(Cmp, NZERO, ZERO, mode, Z, 0);
        check(Cmp, ZERO, NZERO, mode, N | Z, 0);
        check(Cmp, NZERO, NZERO, mode, N | Z, 0);
        check(Cmp, ZERO, one, mode, 0, 0);
        check(Cmp, ONE, ZERO, mode, N, 0);
        check(Cmp, ONE, NZERO, mode, N, 0);
        check(Cmp, neg(ONE), ZERO, mode, 0, 0);
        check(Cmp, SMALLEST, ZERO, mode, N, 0);
        check(Cmp, SMALLEST, SMALLEST, mode, Z, 0);
        // Infinities: I is never set by a comparison.
        check(Cmp, INF, INF, mode, Z, 0);
        check(Cmp, NINF, NINF, mode, N | Z, 0);
        check(Cmp, INF, NINF, mode, N, 0);
        check(Cmp, NINF, INF, mode, 0, 0);
        check(Cmp, INF, one, mode, N, 0);
        check(Cmp, NINF, one, mode, 0, 0);
        check(Cmp, one, INF, mode, 0, 0);
        check(Cmp, one, NINF, mode, N, 0);
        check(Cmp, INF, ZERO, mode, N, 0);
        check(Cmp, ZERO, NINF, mode, N, 0);
        // NaNs: the NaN bit alone, whatever the sign of the NaN (the operands are unordered: the
        // emulator of V1 does so, and no predicate reads N when NaN is set).
        check(Cmp, ONE, QNAN1, mode, 1, 0);
        check(Cmp, ONE, QNAN2, mode, 1, 0);
        check(Cmp, QNAN2, ONE, mode, 1, 0);
        check(Cmp, QNAN1, QNAN2, mode, 1, 0);
        check(Cmp, SNAN1, ONE, mode, 1, SNAN);
        check(Cmp, ONE, SNAN2, mode, 1, SNAN);
        check(Cmp, INF, QNAN1, mode, 1, 0);
    }
    // No exception but SNAN: the comparison does not round, overflow or underflow.
    check(Cmp, SMALLEST, MIN_NORM, SGL | RM, 0, 0);
    // ftst is `cmp` of zero with the value (here: negative, positive).
    check(Cmp, ZERO, neg(THREE), RN, N, 0);
    check(Cmp, ZERO, THREE, RN, 0, 0);
}

#[test]
fn conversions_from_ieee_formats() {
    let any32 = 0xFFFF_FFFF_FFFFu128 << 32; // garbage above the operand must be ignored
    let any64 = 0xFFFFu128 << 64;
    for c in [RN, SGL | RZ] {
        check(FromF32, 0x3F80_0000 | any32, 0, c, ONE, 0);
        check(FromF32, 0xBF80_0000, 0, c, NEG_ONE, 0);
        check(FromF32, 0x4040_0000, 0, c, THREE, 0);
        check(FromF32, 0, 0, c, ZERO, 0);
        check(FromF32, 0x8000_0000, 0, c, NZERO, 0);
        check(FromF32, 0x7F80_0000, 0, c, INF, 0);
        check(FromF32, 0xFF80_0000, 0, c, NINF, 0);
        // Single denormal 2^-149 and the largest one are exact normalized extended numbers.
        check(FromF32, 1, 0, c, x(0, 0x3FFF - 149, J), 0);
        check(FromF32, 0x007F_FFFF, 0, c, x(0, 0x3FFF - 127, 0xFFFF_FE00_0000_0000), 0);
        check(FromF32, 0x7F7F_FFFF, 0, c, x(0, 0x407E, 0xFFFF_FF00_0000_0000), 0);
        // NaNs: mantissa 1.fraction; a signalling one is quieted and reported.
        check(FromF32, 0x7FC0_0000, 0, c, x(0, 0x7FFF, 0xC000_0000_0000_0000), 0);
        check(FromF32, 0xFFC0_0001, 0, c, x(1, 0x7FFF, 0xC000_0100_0000_0000), 0);
        check(FromF32, 0x7FA0_0000, 0, c, x(0, 0x7FFF, 0xE000_0000_0000_0000), SNAN);
        check(FromF64, 0x3FF0_0000_0000_0000 | any64, 0, c, ONE, 0);
        check(FromF64, 0xC008_0000_0000_0000, 0, c, neg(THREE), 0);
        check(FromF64, 0x7FF0_0000_0000_0000, 0, c, INF, 0);
        check(FromF64, 0x8000_0000_0000_0000, 0, c, NZERO, 0);
        check(FromF64, 1, 0, c, x(0, 0x3FFF - 1074, J), 0);
        check(FromF64, 0x000F_FFFF_FFFF_FFFF, 0, c, x(0, 0x3FFF - 1023, 0xFFFF_FFFF_FFFF_F000), 0);
        check(FromF64, 0x7FF8_0000_0000_0000, 0, c, x(0, 0x7FFF, 0xC000_0000_0000_0000), 0);
        check(FromF64, 0x7FF4_0000_0000_0000, 0, c, x(0, 0x7FFF, 0xE000_0000_0000_0000), SNAN);
    }
}

#[test]
fn conversions_to_ieee_formats() {
    // 1/3 to single and double: 0x3EAAAAAB and 0x3FD5555555555555 (nearest).
    check(ToF32, THIRD, 0, RN, 0x3EAA_AAAB, INEX2);
    check(ToF32, THIRD, 0, RZ, 0x3EAA_AAAA, INEX2);
    check(ToF32, THIRD, 0, RM, 0x3EAA_AAAA, INEX2);
    check(ToF32, THIRD, 0, RP, 0x3EAA_AAAB, INEX2);
    check(ToF64, THIRD, 0, RN, 0x3FD5_5555_5555_5555, INEX2);
    check(ToF64, THIRD, 0, RP, 0x3FD5_5555_5555_5556, INEX2);
    check(ToF64, THIRD, 0, RZ, 0x3FD5_5555_5555_5555, INEX2);
    check(ToF32, neg(THIRD), 0, RM, 0xBEAA_AAAB, INEX2);
    // The rounding precision field plays no part in a store.
    check(ToF32, THIRD, 0, DBL | RN, 0x3EAA_AAAB, INEX2);
    check(ToF64, THIRD, 0, SGL | RN, 0x3FD5_5555_5555_5555, INEX2);
    // Exact values, zeros, infinities.
    check(ToF32, ONE, 0, RN, 0x3F80_0000, 0);
    check(ToF32, NEG_ONE, 0, RN, 0xBF80_0000, 0);
    check(ToF64, THREE, 0, RN, 0x4008_0000_0000_0000, 0);
    check(ToF32, ZERO, 0, RN, 0, 0);
    check(ToF32, NZERO, 0, RN, 0x8000_0000, 0);
    check(ToF64, NZERO, 0, RN, 0x8000_0000_0000_0000, 0);
    check(ToF32, INF, 0, RN, 0x7F80_0000, 0);
    check(ToF64, NINF, 0, RN, 0xFFF0_0000_0000_0000, 0);
    // Overflow: 2^128 is not a single; 2^1024 is not a double.
    let p128 = x(0, 0x3FFF + 128, J);
    check(ToF32, p128, 0, RN, 0x7F80_0000, OVFL);
    check(ToF32, p128, 0, RZ, 0x7F7F_FFFF, OVFL);
    check(ToF32, p128, 0, RM, 0x7F7F_FFFF, OVFL);
    check(ToF32, p128, 0, RP, 0x7F80_0000, OVFL);
    check(ToF32, neg(p128), 0, RM, 0xFF80_0000, OVFL);
    check(ToF32, neg(p128), 0, RP, 0xFF7F_FFFF, OVFL);
    check(ToF32, x(0, 0x407E, 0xFFFF_FF00_0000_0000), 0, RN, 0x7F7F_FFFF, 0);
    check(ToF32, x(0, 0x407E, u64::MAX), 0, RN, 0x7F80_0000, OVFL | INEX2);
    let p1024 = x(0, 0x3FFF + 1024, J);
    check(ToF64, p1024, 0, RN, 0x7FF0_0000_0000_0000, OVFL);
    check(ToF64, p1024, 0, RZ, 0x7FEF_FFFF_FFFF_FFFF, OVFL);
    check(ToF64, x(0, 0x7FFE, J), 0, RZ, 0x7FEF_FFFF_FFFF_FFFF, OVFL);
    // Underflow: 2^-140 is a single denormal (exact: UNFL alone), 2^-150 half the smallest.
    check(ToF32, x(0, 0x3FFF - 140, J), 0, RN, 0x0000_0200, UNFL);
    check(ToF32, x(0, 0x3FFF - 126, J), 0, RN, 0x0080_0000, 0);
    check(ToF32, x(0, 0x3FFF - 149, J), 0, RN, 1, UNFL);
    check(ToF32, x(0, 0x3FFF - 150, J), 0, RN, 0, UNFL | INEX2);
    check(ToF32, x(0, 0x3FFF - 150, J), 0, RP, 1, UNFL | INEX2);
    check(ToF32, x(1, 0x3FFF - 150, J), 0, RM, 0x8000_0001, UNFL | INEX2);
    check(ToF32, x(1, 0x3FFF - 150, J), 0, RN, 0x8000_0000, UNFL | INEX2);
    check(ToF32, x(0, 0x3FFF - 127, 0xC000_0000_0000_0001), 0, RN, 0x0060_0000, UNFL | INEX2);
    check(ToF64, x(0, 0x3FFF - 1074, J), 0, RN, 1, UNFL);
    check(ToF64, x(0, 0x3FFF - 1075, J), 0, RN, 0, UNFL | INEX2);
    check(ToF64, x(0, 0x3FFF - 1022, J), 0, RN, 0x0010_0000_0000_0000, 0);
    // An extended denormal is far below both.
    check(ToF64, SMALLEST, 0, RN, 0, UNFL | INEX2);
    check(ToF64, SMALLEST, 0, RP, 1, UNFL | INEX2);
    // NaNs: the top of the fraction, quiet bit set; SNAN reported for a signalling one.
    check(ToF32, DEFAULT_NAN, 0, RN, 0x7FFF_FFFF, 0);
    check(ToF64, DEFAULT_NAN, 0, RN, 0x7FFF_FFFF_FFFF_FFFF, 0);
    check(ToF32, QNAN2, 0, RN, 0xFFC0_0000, 0);
    check(ToF32, SNAN1, 0, RN, 0x7FC0_0000, SNAN);
    check(ToF64, SNAN2, 0, RN, 0xFFFC_0000_0000_0000, SNAN);
}

#[test]
fn single_precision_multiply_and_divide() {
    // fsglmul truncates its operands (not rounds) to 24 bits, fsgldiv uses them whole; the result is
    // rounded to 24 bits, and the control word's precision field is ignored.
    let a = x(0, 0x3FFD, 0xAAAA_AAAA_AAAA_AAAB); // 1/3 with 64 bits
    for prec in [0, SGL, DBL] {
        // trunc(1/3) * 3 = 0xAAAAAA * 3 / 2^25 = (2^25 - 2) / 2^25: exactly 24 ones.
        check(SglMul, a, THREE, prec | RN, x(0, 0x3FFE, 0xFFFF_FF00_0000_0000), 0);
        // 1 / 3 rounded to 24 bits.
        check(SglDiv, ONE, THREE, prec | RN, x(0, 0x3FFD, 0xAAAA_AB00_0000_0000), INEX2);
        check(SglDiv, ONE, THREE, prec | RZ, x(0, 0x3FFD, 0xAAAA_AA00_0000_0000), INEX2);
        check(SglDiv, ONE, THREE, prec | RP, x(0, 0x3FFD, 0xAAAA_AB00_0000_0000), INEX2);
        check(SglDiv, ONE, THREE, prec | RM, x(0, 0x3FFD, 0xAAAA_AA00_0000_0000), INEX2);
        // Bits below the 24th of an operand are dropped without INEX2.
        check(SglMul, x(0, 0x3FFF, J | 1 << 33), ONE, prec | RN, ONE, 0);
        check(SglMul, x(1, 0x3FFF, J | 1 << 33), ONE, prec | RN, NEG_ONE, 0);
        // fsgldiv reduces nothing: its operands are used whole (the quotient is rounded to 24
        // bits), so a bit below the 24th of the dividend makes the quotient inexact.
        check(SglDiv, x(0, 0x3FFF, J | 1 << 33), ONE, prec | RN, ONE, INEX2);
        check(SglDiv, x(0, 0x3FFF, J | 1 << 33), ONE, prec | RP, x(0, 0x3FFF, J | 1 << 40), INEX2);
        check(SglDiv, ONE, x(0, 0x3FFF, J | 1 << 33), prec | RZ, x(0, 0x3FFE, 0xFFFF_FF00_0000_0000), INEX2);
        check(SglMul, TWO, THREE, prec | RN, x(0, 0x4001, 0xC000_0000_0000_0000), 0);
        // The exponent may exceed single range.
        check(SglMul, x(0, 0x4100, J), x(0, 0x4100, J), prec | RN, x(0, 0x4201, J), 0);
        check(SglDiv, x(0, 0x3F00, J), x(0, 0x4100, J), prec | RN, x(0, 0x3DFF, J), 0);
    }
    // 24 bits times 24 bits needs 48 bits: rounded back to 24.
    let m = x(0, 0x3FFF, 0xFFFF_FF00_0000_0000);
    check(SglMul, m, m, RN, x(0, 0x4000, 0xFFFF_FE00_0000_0000), INEX2);
    check(SglMul, m, m, RZ, x(0, 0x4000, 0xFFFF_FE00_0000_0000), INEX2);
    check(SglMul, m, m, RM, x(0, 0x4000, 0xFFFF_FE00_0000_0000), INEX2);
    check(SglMul, m, m, RP, x(0, 0x4000, 0xFFFF_FF00_0000_0000), INEX2);
}

#[test]
fn control_word_other_bits_are_ignored() {
    for junk in [0u32, 0xFFFF_FF0F, 0x0000_FF0F, 0xFFFF_0000, 0x0000_0F0F] {
        check(Div, ONE, THREE, junk, x(0, 0x3FFD, 0xAAAA_AAAA_AAAA_AAAB), INEX2);
        check(Div, ONE, THREE, junk | RM, x(0, 0x3FFD, 0xAAAA_AAAA_AAAA_AAAA), INEX2);
        check(Div, ONE, THREE, junk | SGL | RZ, x(0, 0x3FFD, 0xAAAA_AA00_0000_0000), INEX2);
    }
}
