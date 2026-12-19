//! Operands for the extended-precision float op `fx` (the 68881's 80-bit format), shared by the
//! tests that compare the C helpers and the C the emitter writes with the Rust evaluator
//! (`fd_ir::softx80`): every class of operand, the values around the rounding ties and the
//! range limits of each precision, and for each function the pairs that make its corner cases.
//!
//! Everything is drawn from a seeded `Rng`, so a run is the same on every machine.

use fd_ir::FxFn;
use fd_testkit::Rng;

const BIAS: i64 = 16383;
const INT_BIT: u64 = 1 << 63;

/// `sign`, biased exponent and 64-bit mantissa as the 80 bits.
pub fn ext(sign: bool, e: u64, m: u64) -> u128 {
    u128::from(sign) << 79 | u128::from(e & 0x7fff) << 64 | u128::from(m)
}

/// A mantissa of `n` significant bits (1 to 64): bit 63 set, the lowest set bit at position
/// `64 - n`, random bits between.
fn sparse(rng: &mut Rng, n: u32) -> u64 {
    let mut m = INT_BIT | 1 << (64 - n);
    if n > 2 {
        let between = (1u64 << 63) - 1;
        let below = (1u64 << (65 - n)) - 1;
        m |= rng.next_u64() & between & !below;
    }
    m
}

/// [`sparse`] with a number of significant bits drawn from `lo..=hi`.
fn sparse_in(rng: &mut Rng, lo: u64, hi: u64) -> u64 {
    let n = rng.range(lo, hi) as u32;
    sparse(rng, n)
}

/// A mantissa whose first `nbits` bits are random (the first one set) and whose remaining bits are
/// a rounding tie (a one then zeros), just above it, just below it, or random.
fn tie_mantissa(rng: &mut Rng, nbits: i64) -> u64 {
    if nbits >= 64 {
        return rng.next_u64() | INT_BIT;
    }
    if nbits < 1 {
        // Nothing of the operand is kept: the part dropped is what matters.
        return match rng.below(4) {
            0 => INT_BIT,
            1 => INT_BIT | rng.next_u64() >> 1,
            2 => INT_BIT | 1,
            _ => u64::MAX,
        };
    }
    let n = nbits as u32;
    let low = 64 - n;
    let kept = (rng.next_u64() | INT_BIT) >> low << low;
    let half = 1u64 << (low - 1);
    kept | match rng.below(6) {
        0 | 1 => half,
        2 => half | 1,
        3 => half - 1,
        4 => rng.next_u64() & (half | (half - 1)),
        _ => half | rng.next_u64() & (half - 1),
    }
}

/// The unbiased exponents where something changes: the limits of the three precisions, the first
/// exponents of a denormalized result, and the largest exponent.
const THRESHOLDS: [i64; 22] = [
    -16446, -16383, -16384, -16385, 16383, 16382, -126, -127, -149, -150, -148, 127, 128, 126, -1022, -1023,
    -1074, -1075, 1023, 1024, 1022, 0,
];

fn biased(unbiased: i64) -> u64 {
    (unbiased + BIAS).clamp(0, 0x7ffe) as u64
}

/// A biased exponent: random, or at a limit, or next to one.
fn exponent(rng: &mut Rng) -> u64 {
    match rng.below(10) {
        0..=2 => rng.below(0x7fff),
        3 => rng.pick(&[0, 1, 2, 0x7ffd, 0x7ffe, BIAS as u64, BIAS as u64 - 1, BIAS as u64 + 1]),
        4 => rng.below(300) + BIAS as u64 - 150,
        _ => biased(rng.pick(&THRESHOLDS) + rng.range_i64(-3, 4)),
    }
}

/// A precision's way of rounding: (kept bits, smallest normal exponent, extra bits of a denormal).
fn precisions() -> [(i64, i64, i64); 4] {
    [(24, -126, 24), (53, -1022, 53), (64, -16383, 64), (24, -16383, 64)]
}

/// A finite operand next to a rounding tie of one of the precisions, normal or denormalized.
fn tie_operand(rng: &mut Rng) -> u128 {
    let (p, emin, q) = rng.pick(&precisions());
    let e = emin + rng.range_i64(-(q + 3), 8);
    let nbits = if e < emin { e - emin + q } else { p };
    ext(rng.bool(), biased(e), tie_mantissa(rng, nbits))
}

fn mantissa(rng: &mut Rng) -> u64 {
    match rng.below(12) {
        0 => INT_BIT,
        1 => u64::MAX,
        2 => rng.next_u64() | INT_BIT,
        3 => {
            let n = rng.range(1, 64) as u32;
            sparse(rng, n)
        }
        4 => {
            let n = rng.range(1, 31) as u32;
            sparse(rng, n)
        }
        5 => tie_mantissa(rng, 24),
        6 => tie_mantissa(rng, 53),
        7 => rng.next_u64(),
        8 => rng.next_u64() >> rng.below(64),
        9 => {
            let bits = rng.below(40);
            INT_BIT | rng.below(1 << bits)
        }
        10 => (u64::MAX << rng.below(64)) | INT_BIT,
        _ => rng.next_u64() | INT_BIT,
    }
}

/// One operand of any class: zeros, denormals (exponent 0, integer bit clear), pseudo-denormals
/// (exponent 0, integer bit set), unnormals (integer bit clear), infinities (with and without the
/// integer bit), quiet and signalling NaNs of every payload, normal numbers, and random bits.
pub fn operand(rng: &mut Rng) -> u128 {
    let sign = rng.bool();
    match rng.below(100) {
        0..=33 => ext(sign, exponent(rng), mantissa(rng) | INT_BIT),
        34..=45 => tie_operand(rng),
        46..=51 => ext(sign, if rng.bool() { rng.pick(&[0, 1, 0x3fff, 0x7ffe]) } else { rng.below(2) }, 0),
        52..=57 => ext(sign, 0x7fff, if rng.bool() { INT_BIT } else { 0 }),
        58..=65 => {
            // A NaN: a non-zero fraction, quiet or signalling, with or without the integer bit.
            let payload = match rng.below(4) {
                0 => 1,
                1 => rng.next_u64() >> 2 | 1,
                2 => rng.next_u64() >> rng.range(2, 64) | 1,
                _ => (1 << 62) - 1,
            };
            let quiet = if rng.bool() { 1u64 << 62 } else { 0 };
            ext(sign, 0x7fff, payload & !(1 << 62) | quiet | if rng.bool() { INT_BIT } else { 0 })
        }
        66..=75 => ext(sign, 0, mantissa(rng) & !INT_BIT | 1 << rng.below(63)),
        76..=82 => ext(sign, 1 + rng.below(0x7ffe), (mantissa(rng) & !INT_BIT).max(1)),
        83..=87 => ext(sign, 0, mantissa(rng) | INT_BIT),
        88..=91 => ext(sign, rng.below(0x8000), 0),
        _ => rng.next_u128() & ((1 << 80) - 1),
    }
}

fn parts(v: u128) -> (bool, u64, u64) {
    (v >> 79 & 1 == 1, (v >> 64) as u64 & 0x7fff, v as u64)
}

/// An operand whose value is an integer or a half or just off one, of an exponent that matters
/// for conversions to 8, 16 and 32 bits and for the integer part.
fn integer_operand(rng: &mut Rng) -> u128 {
    let e = rng.pick(&[
        -3i64, -2, -1, 0, 1, 2, 5, 6, 7, 8, 9, 14, 15, 16, 17, 30, 31, 32, 33, 62, 63, 64, 65, 66, 100,
    ]) + rng.range_i64(0, 2);
    let mut m = mantissa(rng) | INT_BIT;
    let fraction_bits = 63 - e;
    if (1..=63).contains(&fraction_bits) {
        let fb = fraction_bits as u32;
        let keep = !0u64 << fb;
        let half = 1u64 << (fb - 1);
        m = match rng.below(6) {
            0 => m & keep,
            1 => m & keep | half,
            2 if fb >= 2 => m & keep | half | 1,
            3 => m & keep | (half - 1),
            4 => m & keep | 1 << rng.below(u64::from(fb)),
            _ => m,
        };
    }
    ext(rng.bool(), biased(e), m)
}

/// The biased exponents `(ea, eb)` whose product (`quotient`: ratio) has an exponent next to a
/// limit, `None` when they do not fit.
fn targeted_exponents(rng: &mut Rng, quotient: bool) -> Option<(u64, u64)> {
    let target = BIAS + rng.pick(&THRESHOLDS) + rng.range_i64(-2, 3);
    let ea = rng.range_i64(0, 0x7ffe);
    let eb = if quotient { ea + BIAS - target } else { target - ea + BIAS };
    (0..0x7fff).contains(&eb).then_some((ea as u64, eb as u64))
}

/// The pair of operands `(a, b)` for function `f`: unrelated operands, and the combinations that
/// matter to this function.
pub fn pair(f: FxFn, rng: &mut Rng) -> (u128, u128) {
    let (mut a, mut b) = (operand(rng), operand(rng));
    let style = rng.below(100);
    match f {
        FxFn::Add | FxFn::Sub => match style {
            0..=39 => {}
            40..=64 => {
                // `b` near `a`: the exponent a little or a lot below or above, the mantissa close.
                let (sa, ea, ma) = parts(a);
                let delta = match rng.below(4) {
                    0 => rng.range_i64(-3, 4),
                    1 => rng.pick(&[24i64, 25, 26, 53, 54, 55, 63, 64, 65, 66, 127, 128, 129]),
                    2 => rng.range_i64(0, 140),
                    _ => 0,
                } * if rng.bool() { 1 } else { -1 };
                let mb = match rng.below(4) {
                    0 => ma.wrapping_add(rng.below(3)).wrapping_sub(1),
                    1 => ma,
                    2 => mantissa(rng) | INT_BIT,
                    _ => ma ^ 1 << rng.below(64),
                };
                b = ext(sa ^ rng.bool(), (ea as i64 + delta).clamp(0, 0x7ffe) as u64, mb);
            }
            65..=84 => {
                // A tie: `a` has `k` significant bits and `b` is half of its last place (or a hair
                // more or less), so that the sum falls exactly between two numbers.
                let k = rng.pick(&[24i64, 53, 64]);
                let ea = rng.range_i64(-20, 20) + BIAS;
                let ma = tie_mantissa(rng, k) >> (64 - k) << (64 - k);
                let (eb, mb) = match rng.below(3) {
                    0 => (ea - k, INT_BIT),
                    1 => (ea - k, INT_BIT | 1 << rng.below(63)),
                    _ => (ea - k - 1, u64::MAX),
                };
                a = ext(rng.bool(), ea as u64, ma | INT_BIT);
                b = ext(rng.bool(), eb.clamp(0, 0x7ffe) as u64, mb);
            }
            _ => {
                // Cancellation: `b` is `a` with the sign flipped and the mantissa a little off.
                let (sa, ea, ma) = parts(a);
                let sb = if f == FxFn::Add { !sa } else { sa };
                b = ext(sb, ea, ma.wrapping_add(rng.below(5)).wrapping_sub(2));
            }
        },
        FxFn::Mul | FxFn::SglMul => match style {
            0..=29 => {}
            30..=59 => {
                if let Some((ea, eb)) = targeted_exponents(rng, false) {
                    a = ext(rng.bool(), ea, mantissa(rng) | INT_BIT);
                    b = ext(rng.bool(), eb, mantissa(rng) | INT_BIT);
                }
            }
            _ => {
                // Few significant bits each: exact products and products that sit on a tie.
                a = ext(rng.bool(), BIAS as u64 + rng.below(200) - 100, sparse_in(rng, 1, 40));
                b = ext(rng.bool(), BIAS as u64 + rng.below(200) - 100, sparse_in(rng, 1, 40));
                if rng.below(4) == 0 {
                    a = ext(rng.bool(), exponent(rng), sparse_in(rng, 1, 40));
                }
            }
        },
        FxFn::Div | FxFn::SglDiv => match style {
            0..=29 => {}
            30..=59 => {
                if let Some((ea, eb)) = targeted_exponents(rng, true) {
                    a = ext(rng.bool(), ea, mantissa(rng) | INT_BIT);
                    b = ext(rng.bool(), eb, mantissa(rng) | INT_BIT);
                }
            }
            _ => {
                // `a = q * b` exactly, with `q` of a size that makes the quotient a tie or exact.
                let nb = rng.range(1, 33) as u32;
                let nq = rng.pick(&[24u64, 25, 53, 54, 1, 2, 7, 31]).min(64 - u64::from(nb)).max(1) as u32;
                let (qm, bm) = (sparse(rng, nq) >> (64 - nq), sparse(rng, nb) >> (64 - nb));
                let product = qm * bm;
                let lz = product.leading_zeros();
                let eb = BIAS as u64 + rng.below(100) - 50;
                a = ext(rng.bool(), eb + 20, product << lz);
                b = ext(rng.bool(), eb, bm << (64 - nb));
            }
        },
        FxFn::Sqrt => {
            if style < 45 {
                // A perfect square (exact root), with an even or odd exponent.
                let s = u64::from(rng.next_u32() >> rng.below(32)).max(1);
                let sq = s * s;
                let lz = sq.leading_zeros();
                let e = rng.range_i64(-40, 40) + BIAS;
                a = ext(false, e as u64, sq << lz);
                if rng.below(8) == 0 {
                    a = ext(true, e as u64, sq << lz);
                }
            } else if style < 70 {
                a = ext(false, exponent(rng), mantissa(rng) | INT_BIT);
            }
        }
        FxFn::Cmp => match style {
            0..=39 => {}
            40..=79 => {
                let (sa, ea, ma) = parts(a);
                b = ext(
                    if rng.below(4) == 0 { !sa } else { sa },
                    ea,
                    match rng.below(3) {
                        0 => ma,
                        1 => ma.wrapping_add(rng.below(3)).wrapping_sub(1),
                        _ => rng.next_u64() | INT_BIT,
                    },
                );
            }
            _ => b = a ^ u128::from(rng.below(4) == 0) << 79,
        },
        FxFn::Int | FxFn::IntRz | FxFn::ToI8 | FxFn::ToI16 | FxFn::ToI32 => {
            if style < 75 {
                a = integer_operand(rng);
            }
        }
        FxFn::FromI => {
            let v = match rng.below(8) {
                0 => 0,
                1 => i64::MIN as u64,
                2 => i64::MAX as u64,
                3 => 1u64.wrapping_neg(),
                4 => 1 << rng.below(64),
                5 => (1u64 << rng.below(64)).wrapping_neg(),
                6 => rng.next_u64() >> rng.below(64),
                _ => rng.next_u64(),
            };
            a = a >> 64 << 64 | u128::from(v);
        }
        FxFn::FromF32 | FxFn::FromF64 => {
            let (frac, expb) = if f == FxFn::FromF32 { (23, 8) } else { (52, 11) };
            let emax = (1u64 << expb) - 1;
            let random = rng.below(emax + 1);
            let e = rng.pick(&[0, 1, 2, emax, emax - 1, emax >> 1, random]);
            let fraction = match rng.below(7) {
                0 => 0,
                1 => 1,
                2 => 1 << (frac - 1),
                3 => (1 << frac) - 1,
                4 => (1 << (frac - 1)) - 1,
                5 => (1u64 << rng.below(frac)) | rng.below(2),
                _ => rng.next_u64() & ((1 << frac) - 1),
            };
            let v = u64::from(rng.bool()) << (frac + expb) | e << frac | fraction;
            // The bits above the number are not read.
            a = a >> (frac + expb + 1) << (frac + expb + 1) | u128::from(v);
        }
        FxFn::ToF32 | FxFn::ToF64 => {
            if style < 60 {
                let (p, emin) = if f == FxFn::ToF32 { (24, -126) } else { (53, -1022) };
                let e = emin + rng.range_i64(-(p + 3), 6) + if rng.below(5) == 0 { 2 * -emin } else { 0 };
                let nbits = if e < emin { e - emin + p } else { p };
                a = ext(rng.bool(), biased(e), tie_mantissa(rng, nbits));
            }
        }
        FxFn::Round | FxFn::Neg | FxFn::Abs => {
            if style < 30 {
                a = tie_operand(rng);
            }
        }
    }
    // Bits above the 80 of a register are not read: the helpers must not care.
    if rng.below(8) == 0 {
        a |= rng.next_u128() << 80;
    }
    if rng.below(8) == 0 {
        b |= rng.next_u128() << 80;
    }
    (a, b)
}

/// A control register: all 16 combinations of bits 7-4 by `combo`, with random bits elsewhere
/// (which no function reads) half of the time.
pub fn fpcr(rng: &mut Rng, combo: u32) -> u32 {
    let noise = if rng.bool() { rng.next_u32() & !0xf0 } else { 0 };
    noise | (combo & 15) << 4
}
