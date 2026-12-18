//! Cross-check of `fd_ir::softx80` against the host's x87 FPU (`long double`) on random
//! finite operands, in the four rounding modes and the three rounding precisions.
//!
//! The 68881 and the x87 agree where an operation is a plain correctly rounded IEEE operation
//! of extended precision with the mantissa rounded to 24, 53 or 64 bits and neither side
//! over- or underflows. So the operands here are normalized numbers with an exponent within 60
//! of the bias (a product or quotient stays within 2^+-121, inside the single-precision range
//! too), zeros, and operand mantissas built to make ties and exact results frequent.
//!
//! What is NOT compared, because the two legitimately differ or the x87 has no equivalent:
//! * NaNs (payload and which operand wins), infinities, and the invalid-operation results;
//! * denormals, unnormals and exponent 0 encodings (the 68881 scales a denormal by 2^-16383,
//!   the x87 by 2^-16382), pseudo-denormals;
//! * overflow and underflow, and every UNFL/OVFL/DZ/OPERR flag: the x87 does no range control
//!   for single and double precision, and its out-of-range integer conversions give the
//!   indefinite value where the 68881 clamps;
//! * `fsglmul`/`fsgldiv` (the x87 has nothing like them), `cmp` (the x87 sets other flags),
//!   `fromi`, `fromf32/64` (exact, covered by the vectors), `neg`/`abs` (no rounding on either
//!   side, covered by the vectors);
//! * `int`, `intrz`, `toi32` and `tof32`/`tof64` ignore the precision field on both sides, so
//!   they are compared in every combination only to cover the mode; the x87's `frndint`
//!   ignores the precision control as the 68881's FINT does.
//!
//! Compared: the 80-bit value (or the integer / IEEE bits) and the inexact flag (x87 PE against
//! INEX2); any other exception flag raised by either side excludes the case and is counted.

use fd_ir::FxFn;
use fd_ir::softx80::compute;
use fd_testkit::Rng;

const C_SOURCE: &str = r#"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef union { long double ld; struct { uint64_t m; uint16_t se; } p; } LD;

static void control(int rc, int pc) {
    unsigned short cw;
    __asm__ volatile("fnstcw %0" : "=m"(cw));
    cw = (unsigned short)((cw & ~0x0F00) | (pc << 8) | (rc << 10));
    __asm__ volatile("fldcw %0" : : "m"(cw));
}

int main(void) {
    char line[256];
    while (fgets(line, sizeof line, stdin)) {
        unsigned op, mode, prec;
        unsigned long long am, bm;
        unsigned ae, be;
        if (sscanf(line, "%u %u %u %x %llx %x %llx", &op, &mode, &prec, &ae, &am, &be, &bm) != 7) return 2;
        /* 68881 mode: 0 nearest, 1 zero, 2 down, 3 up -> x87 RC: 0, 3, 1, 2. Precision 0 ext,
           1 single, 2 double -> x87 PC: 3, 0, 2. */
        static const int rc_of[4] = {0, 3, 1, 2};
        static const int pc_of[3] = {3, 0, 2};
        int rc = rc_of[mode];
        if (op == 6) rc = 3;
        control(rc, pc_of[prec]);
        LD a, b, r;
        memset(&a, 0, sizeof a); memset(&b, 0, sizeof b); memset(&r, 0, sizeof r);
        a.p.m = am; a.p.se = (uint16_t)ae;
        b.p.m = bm; b.p.se = (uint16_t)be;
        volatile long double x = a.ld, y = b.ld, one = 1.0L;
        volatile long double res = 0;
        unsigned short sw = 0;
        uint32_t i32 = 0; float f32 = 0; double f64 = 0;
        __asm__ volatile("fnclex");
        switch (op) {
        case 0: res = x + y; break;
        case 1: res = x - y; break;
        case 2: res = x * y; break;
        case 3: res = x / y; break;
        case 4: __asm__ volatile("fldt %1\n\tfsqrt\n\tfstpt %0" : "=m"(res) : "m"(x) : "st"); break;
        case 5: case 6: __asm__ volatile("fldt %1\n\tfrndint\n\tfstpt %0" : "=m"(res) : "m"(x) : "st"); break;
        case 7: res = x * one; break;
        case 8: __asm__ volatile("fldt %1\n\tfistpl %0" : "=m"(i32) : "m"(x) : "st"); break;
        case 9: __asm__ volatile("fldt %1\n\tfstps %0" : "=m"(f32) : "m"(x) : "st"); break;
        case 10: __asm__ volatile("fldt %1\n\tfstpl %0" : "=m"(f64) : "m"(x) : "st"); break;
        default: return 3;
        }
        __asm__ volatile("fnstsw %0" : "=a"(sw));
        __asm__ volatile("fnclex");
        r.ld = res;
        unsigned long long out = r.p.m;
        unsigned hi = r.p.se;
        if (op == 8) { out = i32; hi = 0; }
        if (op == 9) { uint32_t u; memcpy(&u, &f32, 4); out = u; hi = 0; }
        if (op == 10) { memcpy(&out, &f64, 8); hi = 0; }
        printf("%04x %016llx %02x\n", hi, out, sw & 0x3f);
    }
    return 0;
}
"#;

const J: u64 = 1 << 63;
const BIAS: i32 = 0x3FFF;

#[derive(Clone, Copy)]
struct Op {
    code: u32,
    f: FxFn,
    name: &'static str,
    unary: bool,
}

const OPS: [Op; 11] = [
    Op { code: 0, f: FxFn::Add, name: "add", unary: false },
    Op { code: 1, f: FxFn::Sub, name: "sub", unary: false },
    Op { code: 2, f: FxFn::Mul, name: "mul", unary: false },
    Op { code: 3, f: FxFn::Div, name: "div", unary: false },
    Op { code: 4, f: FxFn::Sqrt, name: "sqrt", unary: true },
    Op { code: 5, f: FxFn::Int, name: "int", unary: true },
    Op { code: 6, f: FxFn::IntRz, name: "intrz", unary: true },
    Op { code: 7, f: FxFn::Round, name: "round", unary: true },
    Op { code: 8, f: FxFn::ToI32, name: "toi32", unary: true },
    Op { code: 9, f: FxFn::ToF32, name: "tof32", unary: true },
    Op { code: 10, f: FxFn::ToF64, name: "tof64", unary: true },
];

/// A random mantissa with its integer bit set, of one of several shapes.
fn mantissa(rng: &mut Rng) -> u64 {
    // The integer bit and `k - 1` random bits below it, nothing else.
    fn top_bits(k: u32, random: u64) -> u64 {
        J | (random & !(u64::MAX >> k))
    }
    let random = rng.next_u64();
    match rng.below(9) {
        0..=2 => J | random,
        // A short mantissa: exact results, and exact ties at single and double precision.
        3 => {
            let k = 1 + rng.below(30) as u32;
            top_bits(k, random)
        }
        4 => top_bits(24, random),
        5 => top_bits(53, random),
        // 24 or 53 bits plus a guard bit and nothing below: the operand is exactly a tie
        // when it is rounded to that precision.
        6 => top_bits(24, random) | 1 << 39,
        7 => top_bits(53, random) | 1 << 10,
        _ => J | (1 << rng.below(63)),
    }
}

/// An operand: (sign, biased exponent, mantissa); zero now and then.
fn operand(rng: &mut Rng, around: i32, spread: i32) -> (u8, u16, u64) {
    let sign = rng.below(2) as u8;
    if rng.below(40) == 0 {
        return (sign, 0, 0);
    }
    let e = (around + rng.below(2 * spread as u64 + 1) as i32 - spread).clamp(BIAS - 60, BIAS + 60);
    (sign, e as u16, mantissa(rng))
}

fn pack(sign: u8, e: u16, m: u64) -> u128 {
    (sign as u128) << 79 | (e as u128) << 64 | m as u128
}

struct Case {
    op: Op,
    mode: u32,
    prec: u32,
    a: (u8, u16, u64),
    b: (u8, u16, u64),
}

fn cases(count: usize, seed: u64) -> Vec<Case> {
    let mut rng = Rng::new(seed);
    let mut out = Vec::new();
    for mode in 0..4 {
        for prec in 0..3 {
            for op in OPS {
                let mut made = 0;
                while made < count {
                    let a = match op.f {
                        FxFn::Sqrt => {
                            let (_, e, m) = operand(&mut rng, BIAS, 60);
                            (0, e, m)
                        }
                        // Integers and fractions: exponents from 2^-3 to 2^34 (toi32: below 2^31).
                        FxFn::Int | FxFn::IntRz | FxFn::ToI32 | FxFn::ToF32 | FxFn::ToF64 | FxFn::Round => {
                            let top = if op.f == FxFn::ToI32 { 30 } else { 34 };
                            let around = BIAS + (rng.below(top + 4) as i32 - 3);
                            operand(&mut rng, around, 0)
                        }
                        _ => operand(&mut rng, BIAS, 60),
                    };
                    let b = if op.unary {
                        (0, 0, 0)
                    } else {
                        let b = operand(&mut rng, a.1 as i32, 70);
                        if op.f == FxFn::Div && b.2 == 0 { (b.0, BIAS as u16, J) } else { b }
                    };
                    out.push(Case { op, mode, prec, a, b });
                    made += 1;
                }
            }
        }
    }
    out
}

#[test]
fn matches_the_x87_on_normal_range_operands() {
    if !cfg!(target_arch = "x86_64") {
        eprintln!("softx80_x87: skipped, the host is not x86-64");
        return;
    }
    if !fd_testkit::cc::cc_available() {
        eprintln!("softx80_x87: skipped, no C compiler (cc) on this host");
        return;
    }
    let exe = fd_testkit::cc::compile_c(C_SOURCE, &["-O0", "-w"]).expect("the x87 helper compiles");
    let cases = cases(2500, 0x0006_8881_0087);
    let mut input = String::new();
    for c in &cases {
        let (a, b) = (c.a, c.b);
        input.push_str(&format!(
            "{} {} {} {:x} {:x} {:x} {:x}\n",
            c.op.code,
            c.mode,
            c.prec,
            (a.0 as u32) << 15 | a.1 as u32,
            a.2,
            (b.0 as u32) << 15 | b.1 as u32,
            b.2
        ));
    }
    let mut child = std::process::Command::new(&exe)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("runs the x87 helper");
    let mut stdin = child.stdin.take().unwrap();
    let feeder = std::thread::spawn(move || {
        use std::io::Write;
        stdin.write_all(input.as_bytes()).unwrap();
    });
    let output = child.wait_with_output().expect("the x87 helper finishes");
    feeder.join().unwrap();
    assert!(output.status.success(), "the x87 helper failed: {:?}", output.status);
    let text = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), cases.len());

    let mut compared = std::collections::BTreeMap::<(u32, u32, &str), u32>::new();
    for (c, line) in cases.iter().zip(&lines) {
        let mut it = line.split(' ');
        let hi = u32::from_str_radix(it.next().unwrap(), 16).unwrap();
        let mant = u64::from_str_radix(it.next().unwrap(), 16).unwrap();
        let sw = u32::from_str_radix(it.next().unwrap(), 16).unwrap();
        // x87 status word: IE 0, DE 1, ZE 2, OE 3, UE 4, PE 5. Anything but PE excludes the case.
        let x87_exact_flags = sw & 0x1F == 0;
        let fpcr = c.mode << 4 | c.prec << 6;
        let (a, b) = (pack(c.a.0, c.a.1, c.a.2), pack(c.b.0, c.b.1, c.b.2));
        let ours = compute(c.op.f, a, b, fpcr);
        let their_value: u128 = match c.op.f {
            FxFn::ToI32 | FxFn::ToF32 => mant as u32 as u128,
            FxFn::ToF64 => mant as u128,
            _ => (hi as u128) << 64 | mant as u128,
        };
        // The generator keeps to the normal range: a flag other than inexact on either side is
        // a failure, not an excluded case.
        if !x87_exact_flags || ours.exc & !0x02 != 0 {
            panic!(
                "fx.{} mode {} prec {} a={a:#022x} b={b:#022x}: x87 status {sw:#04x}, ours exc {:#04x}",
                c.op.name, c.mode, c.prec, ours.exc
            );
        }
        let their_inex = sw & 0x20 != 0;
        assert!(
            ours.value == their_value && (ours.exc & 0x02 != 0) == their_inex,
            "fx.{} mode {} prec {} a={a:#022x} b={b:#022x}: x87 value {their_value:#x} inexact {their_inex}, ours value {:#x} exc {:#04x}",
            c.op.name,
            c.mode,
            c.prec,
            ours.value,
            ours.exc
        );
        *compared.entry((c.mode, c.prec, c.op.name)).or_default() += 1;
    }
    // One line per (mode, precision): counts of every function compared.
    for mode in 0..4 {
        for prec in 0..3 {
            let per_op: Vec<String> = OPS
                .iter()
                .map(|op| {
                    format!("{}={}", op.name, compared.get(&(mode, prec, op.name)).copied().unwrap_or(0))
                })
                .collect();
            eprintln!("softx80_x87: mode {mode} prec {prec}: {}", per_op.join(" "));
        }
    }
    let total: u32 = compared.values().sum();
    assert!(total >= 12 * 11 * 2500, "compared {total} cases");
    eprintln!("softx80_x87: {total} comparisons, all equal");
}
