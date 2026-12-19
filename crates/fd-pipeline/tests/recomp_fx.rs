//! The C helpers of the extended-precision float op `fx` (`fd_fx_<fn>` in `fd_recomp.h`) against
//! the Rust evaluator (`fd_ir::softx80`), bit for bit: the value and the exception byte, for every
//! function.
//!
//! The two implementations are written separately (the C from the specification in IR.md, on
//! 64-bit pieces with no wide arithmetic, the Rust on `u128`), so a disagreement is a mistake in
//! one of them. Operands come from `common/fx_operands.rs`: every class of operand (zeros,
//! denormals, pseudo-denormals, unnormals, infinities, quiet and signalling NaNs), exponents at
//! the limits of each precision, mantissas on and next to a rounding tie, pairs built to cancel,
//! to overflow, to underflow and to divide exactly, and random bits; each function runs under all
//! 16 combinations of FPCR bits 7-4 (every rounding mode at every precision, the reserved
//! precision 3 included) with random bits elsewhere. The records go to the C program through its
//! standard input, so that millions of them are never a file. The negative controls run the same
//! comparison on C that has been broken and must report mismatches.

#[path = "common/fx_operands.rs"]
mod fx_operands;

use std::io::Write as _;
use std::process::{Command, Stdio};

use fd_ir::FxFn;
use fd_ir::softx80::compute;
use fd_testkit::Rng;

/// Records per function and per combination of FPCR bits 7-4.
const PER_COMBO: u64 = 25_000;
const SEED: u64 = 0xf0_5e_ed_80;

const DRIVER: &str = r#"
#include <stdio.h>
#include <string.h>

typedef fd_u128 (*fx_fn)(fd_u128, fd_u128, uint64_t);
FNS
static unsigned long records[NFN], bad[NFN];

static fd_u128 get(const unsigned char *p) {
    uint64_t lo, hi;
    memcpy(&lo, p, 8);
    memcpy(&hi, p + 8, 8);
    return ((fd_u128)hi << 64) | lo;
}
static void show(fd_u128 v) { printf("%016llx_%016llx", (unsigned long long)(uint64_t)(v >> 64), (unsigned long long)(uint64_t)v); }

int main(void) {
    static unsigned char buf[56 * 4096];
    unsigned long printed = 0, total = 0;
    size_t n;
    while ((n = fread(buf, 56, 4096, stdin)) > 0) {
        for (size_t i = 0; i < n; i++) {
            const unsigned char *r = buf + 56 * i;
            uint32_t f, fpcr;
            memcpy(&f, r, 4);
            memcpy(&fpcr, r + 4, 4);
            fd_u128 a = get(r + 8), b = get(r + 24), want = get(r + 40);
            fd_u128 got = fns[f](a, b, fpcr);
            records[f]++, total++;
            if (got != want) {
                bad[f]++;
                if (printed++ < 40) {
                    printf("MISMATCH %s fpcr=%02x a=", names[f], (unsigned)(fpcr & 0xff));
                    show(a & ((((fd_u128)1) << 80) - 1));
                    printf(" b=");
                    show(b & ((((fd_u128)1) << 80) - 1));
                    printf(" got=");
                    show(got);
                    printf(" want=");
                    show(want);
                    printf("\n");
                }
            }
        }
    }
    for (unsigned f = 0; f < NFN; f++) printf("FN %s %lu %lu\n", names[f], records[f], bad[f]);
    unsigned long mismatches = 0;
    for (unsigned f = 0; f < NFN; f++) mismatches += bad[f];
    printf("DONE records=%lu mismatches=%lu\n", total, mismatches);
    return 0;
}
"#;

/// The C program: the runtime header (with a made-up one-register machine), the table of the 21
/// helpers in the order of `FxFn::ALL`, and the driver.
fn c_source(header: &str) -> String {
    let table: Vec<String> = FxFn::ALL.iter().map(|f| format!("fd_fx_{}", f.name())).collect();
    let names: Vec<String> = FxFn::ALL.iter().map(|f| format!("\"{}\"", f.name())).collect();
    let fns = format!(
        "static const fx_fn fns[] = {{{}}};\nstatic const char *const names[] = {{{}}};\n",
        table.join(", "),
        names.join(", ")
    );
    let driver = DRIVER.replace("FNS", &fns).replace("NFN", &FxFn::ALL.len().to_string());
    format!("#include <stdint.h>\n{header}\n{driver}")
}

fn header() -> String {
    fd_recomp::file_prologue(1, 0, 4)
}

struct Outcome {
    /// Per function: name, records, mismatches.
    per_fn: Vec<(String, u64, u64)>,
    /// Per function, how many expected results have each bit of the exception byte set.
    exc: Vec<[u64; 8]>,
    records: u64,
    mismatches: u64,
    lines: Vec<String>,
}

/// Streams the records of every function (`per_combo` for each of the 16 control words) to the C
/// program and reads its verdict.
fn run(source: &str, per_combo: u64, flags: &[&str]) -> Outcome {
    assert_eq!(FxFn::ALL.len(), 21, "the driver's total adds up 21 functions");
    let exe = fd_testkit::cc::compile_c(source, flags).unwrap_or_else(|e| panic!("{e}"));
    let mut child =
        Command::new(exe).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("run the harness");
    let mut stdin = child.stdin.take().expect("stdin");
    let writer = std::thread::spawn(move || {
        let mut exc = vec![[0u64; 8]; FxFn::ALL.len()];
        let mut out = std::io::BufWriter::with_capacity(1 << 20, &mut stdin);
        for (index, &f) in FxFn::ALL.iter().enumerate() {
            for combo in 0..16u32 {
                let mut rng = Rng::stream(SEED ^ index as u64, u64::from(combo));
                for _ in 0..per_combo {
                    let (a, b) = fx_operands::pair(f, &mut rng);
                    let fpcr = fx_operands::fpcr(&mut rng, combo);
                    let want = compute(f, a, b, fpcr);
                    for (bit, n) in exc[index].iter_mut().enumerate() {
                        *n += u64::from(want.exc >> bit & 1);
                    }
                    let packed = want.value | u128::from(want.exc) << f.value_bits();
                    let mut record = [0u8; 56];
                    record[..4].copy_from_slice(&(index as u32).to_le_bytes());
                    record[4..8].copy_from_slice(&fpcr.to_le_bytes());
                    record[8..24].copy_from_slice(&a.to_le_bytes());
                    record[24..40].copy_from_slice(&b.to_le_bytes());
                    record[40..].copy_from_slice(&packed.to_le_bytes());
                    if out.write_all(&record).is_err() {
                        return exc;
                    }
                }
            }
        }
        let _ = out.flush();
        exc
    });
    let output = child.wait_with_output().expect("harness output");
    let exc = writer.join().expect("writer");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success(), "the harness ended with {:?}\n{text}", output.status);
    let done =
        text.lines().find(|l| l.starts_with("DONE ")).unwrap_or_else(|| panic!("no DONE line:\n{text}"));
    let field = |name: &str| -> u64 {
        let key = format!("{name}=");
        done.split(' ').find_map(|p| p.strip_prefix(key.as_str())).and_then(|v| v.parse().ok()).expect(name)
    };
    let per_fn = text
        .lines()
        .filter_map(|l| l.strip_prefix("FN "))
        .map(|l| {
            let mut it = l.split(' ');
            let name = it.next().expect("name").to_string();
            let records = it.next().and_then(|v| v.parse().ok()).expect("records");
            let bad = it.next().and_then(|v| v.parse().ok()).expect("mismatches");
            (name, records, bad)
        })
        .collect();
    Outcome {
        per_fn,
        exc,
        records: field("records"),
        mismatches: field("mismatches"),
        lines: text.lines().filter(|l| l.starts_with("MISMATCH ")).map(String::from).collect(),
    }
}

/// Every helper agrees with the evaluator on every operand, at several optimisation levels (the
/// C may not lean on behaviour that only one of them has).
#[test]
fn the_c_helpers_give_the_evaluators_bits() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let source = c_source(&header());
    // The helpers shift, negate and convert unsigned values by counts the specification keeps in
    // range: with the compiler's undefined-behaviour checks on, none may be out of it.
    let checked = ["-O1", "-w", "-fsanitize=undefined", "-fno-sanitize-recover=undefined"];
    let mut runs = vec![(&["-O2", "-w"][..], PER_COMBO), (&["-O0", "-w"], PER_COMBO / 5)];
    if fd_testkit::cc::compile_c("int main(void) { return 0; }", &checked).is_ok() {
        runs.push((&checked, PER_COMBO / 5));
    } else {
        eprintln!("no undefined-behaviour checks in this compiler: that run is skipped");
    }
    for (flags, per_combo) in runs {
        let outcome = run(&source, per_combo, flags);
        for (name, records, bad) in &outcome.per_fn {
            eprintln!("{flags:?} fx.{name}: {records} comparisons, {bad} mismatches");
        }
        eprintln!("{flags:?} total: {} comparisons, {} mismatches", outcome.records, outcome.mismatches);
        // The operands reach the exceptions: expected results with each flag set, per function.
        fn flag(name: &str, bit: usize) -> (&str, usize) {
            (name, bit)
        }
        let wanted = [
            (
                "add",
                vec![flag("SNAN", 6), flag("OPERR", 5), flag("OVFL", 4), flag("UNFL", 3), flag("INEX2", 1)],
            ),
            (
                "sub",
                vec![flag("SNAN", 6), flag("OPERR", 5), flag("OVFL", 4), flag("UNFL", 3), flag("INEX2", 1)],
            ),
            (
                "mul",
                vec![flag("SNAN", 6), flag("OPERR", 5), flag("OVFL", 4), flag("UNFL", 3), flag("INEX2", 1)],
            ),
            (
                "div",
                vec![flag("OPERR", 5), flag("DZ", 2), flag("OVFL", 4), flag("UNFL", 3), flag("INEX2", 1)],
            ),
            ("sglmul", vec![flag("OVFL", 4), flag("UNFL", 3), flag("INEX2", 1)]),
            ("sgldiv", vec![flag("OVFL", 4), flag("UNFL", 3), flag("INEX2", 1)]),
            ("round", vec![flag("OVFL", 4), flag("UNFL", 3), flag("INEX2", 1)]),
            ("sqrt", vec![flag("OPERR", 5), flag("INEX2", 1)]),
            ("neg", vec![flag("UNFL", 3), flag("SNAN", 6)]),
            ("int", vec![flag("INEX2", 1)]),
            ("cmp", vec![flag("SNAN", 6)]),
            ("toi8", vec![flag("OPERR", 5), flag("INEX2", 1), flag("SNAN", 6)]),
            ("toi32", vec![flag("OPERR", 5), flag("INEX2", 1)]),
            ("tof32", vec![flag("OVFL", 4), flag("UNFL", 3), flag("INEX2", 1)]),
            ("tof64", vec![flag("OVFL", 4), flag("UNFL", 3), flag("INEX2", 1)]),
            ("fromf32", vec![flag("SNAN", 6)]),
        ];
        for (name, flags_wanted) in &wanted {
            let at = FxFn::ALL.iter().position(|f| f.name() == *name).expect("function");
            for &(flag_name, bit) in flags_wanted {
                assert!(outcome.exc[at][bit] > 0, "no operand of fx.{name} gives {flag_name}");
            }
        }
        let line: Vec<String> = FxFn::ALL
            .iter()
            .zip(&outcome.exc)
            .map(|(f, e)| {
                format!(
                    "{}: snan {} operr {} ovfl {} unfl {} dz {} inex2 {}",
                    f.name(),
                    e[6],
                    e[5],
                    e[4],
                    e[3],
                    e[2],
                    e[1]
                )
            })
            .collect();
        eprintln!("{flags:?} expected exception bytes\n  {}", line.join("\n  "));
        assert_eq!(outcome.records, 21 * 16 * per_combo);
        assert!(outcome.per_fn.iter().all(|(_, n, _)| *n == 16 * per_combo));
        assert_eq!(outcome.mismatches, 0, "{}", outcome.lines.join("\n"));
    }
}

/// The comparison cannot pass by itself: C that has been broken in one place (a rounding mode,
/// the sticky bit, a flag, a special case) must be reported, by the function that uses the place.
#[test]
fn the_harness_sees_each_helper_go_wrong() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    // (what is broken, the C text, what it becomes, a function that must report it)
    let mutations: [(&str, &str, &str, &str); 26] = [
        (
            "round down inverted",
            "case 2: return sign && (guard || sticky);",
            "case 2: return !sign && (guard || sticky);",
            "add",
        ),
        (
            "round up inverted",
            "default: return !sign && (guard || sticky);",
            "default: return sign && (guard || sticky);",
            "mul",
        ),
        ("toward zero rounds away", "case 1: return 0;", "case 1: return guard || sticky;", "div"),
        ("ties go up", "case 0: return guard && (sticky || (kept & 1));", "case 0: return guard;", "mul"),
        (
            "ties do not look at the sticky bit",
            "case 0: return guard && (sticky || (kept & 1));",
            "case 0: return guard && (kept & 1);",
            "div",
        ),
        ("sticky bit of the rounding lost", "sticky = sticky || low;", "sticky = sticky;", "mul"),
        (
            "sticky bit of a sum lost",
            "else if (sticky) sum = big - small - 1;",
            "else if (sticky) sum = big - small;",
            "sub",
        ),
        (
            "underflow only when inexact",
            "if (tiny) x |= FD_FX_UNFL;",
            "if (tiny && (guard || sticky)) x |= FD_FX_UNFL;",
            "mul",
        ),
        (
            "overflow of the directed modes goes to infinity",
            "int to_inf = mode == 0 || (mode == 2 && sign) || (mode == 3 && !sign);",
            "int to_inf = 1;",
            "add",
        ),
        ("remainder of a quotient not sticky", "fd_pack(q1, q2), r2 != 0,", "fd_pack(q1, q2), 0,", "div"),
        ("square root of an odd exponent taken as even", "odd = (unsigned)(a.exp & 1);", "odd = 0;", "sqrt"),
        (
            "square root of a negative number is not invalid",
            "if (a.sign) return fd_fxi_invalid();",
            "if (a.sign) return fd_fxi_res(fd_fxi_sign(1), 0);",
            "sqrt",
        ),
        (
            "quiet bit one place off",
            "#define FD_FX_QUIET ((uint64_t)1 << 62)",
            "#define FD_FX_QUIET ((uint64_t)1 << 61)",
            "add",
        ),
        (
            "pseudo-denormals read as the x87 does",
            "u.exp = (int)e - FD_FX_BIAS - (int)lz;",
            "u.exp = (int)(e ? e : 1) - FD_FX_BIAS - (int)lz;",
            "mul",
        ),
        (
            "two zeros of a comparison lose the sign",
            "if (dest.cls == FD_FXC_ZERO && src.cls == FD_FXC_ZERO) return fd_fxi_res(4 | n_dest, 0);",
            "if (dest.cls == FD_FXC_ZERO && src.cls == FD_FXC_ZERO) return fd_fxi_res(4, 0);",
            "cmp",
        ),
        ("negative clamp of a conversion", "clamp = a.sign ? max + 1 : max", "clamp = max", "toi16"),
        (
            "largest finite number of double",
            "((emax - 1) << frac) | (((uint64_t)1 << frac) - 1)",
            "((emax - 1) << frac)",
            "tof64",
        ),
        (
            "single mantissa of fsglmul cut to 28 bits",
            "u.m &= 0xffffff0000000000u;",
            "u.m &= 0xfffffff000000000u;",
            "sglmul",
        ),
        (
            "product not renormalized",
            "if (hi >> 63) return fd_fxi_round_ext(sign, fd_pack(hi, lo), 0, a.exp + b.exp + 1, mode, P);",
            "if (hi >> 63) return fd_fxi_round_ext(sign, fd_pack(hi, lo), 0, a.exp + b.exp, mode, P);",
            "mul",
        ),
        ("sign of an integer lost", "uint64_t mag = (v >> 63) ? 0 - v : v;", "uint64_t mag = v;", "fromi"),
        (
            "half of the integer part",
            "guard = 1;\n        sticky = (a.m << 1) != 0;",
            "guard = 0;\n        sticky = (a.m << 1) != 0;",
            "int",
        ),
        (
            "denormal of a binary32 not normalized",
            "return fd_fxi_res(fd_fxi_pack_exact(sign, f << lz, 63 - (int)lz + 1 - bias - (int)frac), 0);",
            "return fd_fxi_res(fd_fxi_pack_exact(sign, f << lz, 63 - (int)lz - bias - (int)frac), 0);",
            "fromf32",
        ),
        ("the denormalized result of neg is not flagged", "a.exp < FD_FX_EMIN ? FD_FX_UNFL : 0", "0", "neg"),
        (
            "fsgldiv truncates its operands",
            "fd_fxi_div(ua, ub, mode, PS))",
            "fd_fxi_div(fd_fxi_trunc24(ua), fd_fxi_trunc24(ub), mode, PS))",
            "sgldiv",
        ),
        (
            "cmp of a NaN takes its sign",
            "return fd_fxi_res(1, x);",
            "return fd_fxi_res(1 | (dest.sign ? 8 : 0), x);",
            "cmp",
        ),
        ("round to single ignored", "if (sel == 1) p.p = 24,", "if (sel == 7) p.p = 24,", "round"),
    ];
    let base = header();
    for (what, from, to, function) in mutations {
        assert!(base.contains(from), "nothing to break for `{what}`: {from}");
        let outcome = run(&c_source(&base.replacen(from, to, 1)), 2_000, &["-O1", "-w"]);
        let (_, _, bad) = outcome
            .per_fn
            .iter()
            .find(|(n, ..)| n == function)
            .unwrap_or_else(|| panic!("no function {function}"));
        eprintln!(
            "broken: {what}: {} mismatching records in all, {bad} of them in fx.{function} (of {})",
            outcome.mismatches,
            16 * 2_000
        );
        assert!(*bad > 0, "the comparison did not see `{what}` in fx.{function}");
    }
}
