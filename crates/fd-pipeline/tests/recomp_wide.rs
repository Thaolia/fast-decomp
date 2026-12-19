//! The C backend on values of 65 to 128 bits (`unsigned __int128`), checked against the IR
//! interpreter, which is the specification.
//!
//! Hand-written register-form IR for a made-up instruction set that has registers of every width
//! the tests need (`g<width>_<k>`, four of each, and a stack pointer): one tiny function per
//! operation and width. Each is run by the interpreter and, as the C the emitter writes for it
//! (host `cc`), natively, over the same pseudo-random states (edge values first: zero, one, all
//! ones, the sign bit, the halves around bit 64), and every register the function names is
//! compared, both halves. A few cases have their result worked out by hand and checked against
//! both. The negative controls run the same comparison on C that has been broken and must report
//! mismatches, so the harness is seen to bite.
//!
//! What stays unsupported (division wider than 64 bits, a load or store of more than 64 bits,
//! values wider than 128 bits, lane-wise operations) is checked to be reported, and the emitted C
//! is compiled for `wasm32` to see that it needs no compiler runtime routine.

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::Command;
use std::sync::OnceLock;

use fd_ir::{
    Effect, Endian, Function, FxFn, Interp, IsaDesc, Memory, Oracle, RegClass, RegDesc, RegId, RegState,
    Trace, Ty, UndefReason, Va, Value,
};
use fd_testkit::Rng;

#[path = "common/fx_operands.rs"]
mod fx_operands;

/// Widths of the registers of the test instruction set: the narrow ones are the sources and
/// destinations of conversions, counts and flags.
const WIDTHS: [u16; 15] = [1, 8, 16, 24, 32, 40, 64, 65, 72, 80, 88, 96, 120, 127, 128];
/// The widths this file is about. 80 is an FPU register, 88 an FPU result with its flags, 128 the
/// product of two 64-bit values.
const WIDE: [u16; 8] = [65, 72, 80, 88, 96, 120, 127, 128];
/// Narrow widths on which the helpers that were rewritten without 128-bit arithmetic are checked.
const NARROW: [u16; 6] = [8, 16, 24, 32, 40, 64];
const STEP_LIMIT: u64 = 100_000;

fn reg_index(width: u16, k: usize) -> usize {
    1 + WIDTHS.iter().position(|&w| w == width).expect("a width of the test ISA") * 4 + k
}

fn reg_name(width: u16, k: usize) -> String {
    format!("g{width}_{k}")
}

fn isa() -> &'static IsaDesc {
    static ISA: OnceLock<&'static IsaDesc> = OnceLock::new();
    ISA.get_or_init(|| {
        let mut regs = vec![RegDesc::new("sp", 32, RegClass::Gpr)];
        for &w in &WIDTHS {
            for k in 0..4 {
                let name: &'static str = Box::leak(reg_name(w, k).into_boxed_str());
                regs.push(RegDesc::new(name, w, if w == 1 { RegClass::Flag } else { RegClass::Gpr }));
            }
        }
        Box::leak(Box::new(IsaDesc {
            name: "wide",
            ptr_bits: 32,
            endian: Endian::Big,
            regs: Box::leak(regs.into_boxed_slice()),
            intrinsics: &[],
        }))
    })
}

struct ZeroOracle;

impl Oracle for ZeroOracle {
    fn begin_effect(&mut self, _effect: &Effect<'_>, _memory: &mut Memory) {}
    fn reg_after(&mut self, _effect: &Effect<'_>, _reg: RegId, ty: Ty) -> Value {
        Value::zero(ty)
    }
    fn intrinsic(&mut self, _isa: &IsaDesc, _id: u32, _index: u64, _args: &[Value], results: &mut [Value]) {
        for result in results {
            *result = Value::zero(result.ty());
        }
    }
    fn undef(&mut self, _va: Va, _reason: UndefReason, ty: Ty) -> Value {
        Value::zero(ty)
    }
}

/// `(width, k, value)` of registers.
type Fixed = Vec<(u16, usize, u128)>;

/// One function: its IR text, the registers it names (inputs are drawn for each, and each is
/// compared at the end), and how many states to run.
struct Case {
    name: String,
    ir: String,
    regs: Vec<(u16, usize)>,
    states: usize,
    /// Worked out by hand: `(register, value)` of the input, and of what must come out. A register
    /// in neither is 0 on the way in and unchanged on the way out when it is an input.
    fixed: Option<(Fixed, Fixed)>,
    /// A case of the `fx` op of this function: `g80_0` and `g80_1` are drawn as the operands of
    /// that function (`common/fx_operands.rs`) and `g32_0` as a control word, not as bit patterns.
    fx: Option<FxFn>,
}

fn function_text(body: &str) -> String {
    format!("func @0x1000 isa=wide form=reg {{\nb0:\n{body}  return []\n}}\n")
}

fn case(name: impl Into<String>, regs: &[(u16, usize)], lines: &[String]) -> Case {
    let mut body = String::new();
    for l in lines {
        let _ = writeln!(body, "  {l}");
    }
    Case {
        name: name.into(),
        ir: function_text(&body),
        regs: regs.to_vec(),
        states: 24,
        fixed: None,
        fx: None,
    }
}

/// A case whose IR is written out in full (several blocks).
fn raw_case(name: &str, regs: &[(u16, usize)], ir: &str) -> Case {
    Case { name: name.into(), ir: ir.to_string(), regs: regs.to_vec(), states: 24, fixed: None, fx: None }
}

fn fixed(mut c: Case, inputs: &[(u16, usize, u128)], expect: &[(u16, usize, u128)]) -> Case {
    c.states = 1;
    c.fixed = Some((inputs.to_vec(), expect.to_vec()));
    c
}

fn offsets(w: u16, d: u16) -> Vec<u16> {
    let mut o: Vec<u16> = [0, 1, 8, 40, 63, 64, 65, w - d, w - d - 1]
        .into_iter()
        .filter(|&o| o + d <= w && w - d >= o)
        .collect();
    o.sort_unstable();
    o.dedup();
    o
}

fn all_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let lines = |v: &[String]| v.to_vec();
    for &w in &WIDE {
        let (a, b, c, d) = (reg_name(w, 0), reg_name(w, 1), reg_name(w, 2), reg_name(w, 3));
        let r3 = [(w, 0), (w, 1), (w, 2)];
        for op in
            ["add", "sub", "mul", "and", "or", "xor", "umin", "umax", "smin", "smax", "mulhiu", "mulhis"]
        {
            cases.push(case(
                format!("{op}{w}"),
                &r3,
                &lines(&[
                    format!("v0:{w} = getreg {a}"),
                    format!("v1:{w} = getreg {b}"),
                    format!("v2:{w} = {op} v0, v1"),
                    format!("setreg {c}, v2"),
                ]),
            ));
        }
        for op in ["not", "neg", "clz", "ctz", "popcnt", "bswap"] {
            if op == "bswap" && w % 8 != 0 {
                continue;
            }
            cases.push(case(
                format!("{op}{w}"),
                &[(w, 0), (w, 2)],
                &lines(&[
                    format!("v0:{w} = getreg {a}"),
                    format!("v1:{w} = {op} v0"),
                    format!("setreg {c}, v1"),
                ]),
            ));
        }
        for op in ["shl", "lshr", "ashr", "rol", "ror"] {
            let mut counts = vec![8, 32, 64, 128];
            if !counts.contains(&w) {
                counts.push(w);
            }
            for cw in counts {
                let n = reg_name(cw, 1);
                cases.push(case(
                    format!("{op}{w}by{cw}"),
                    &[(w, 0), (cw, 1), (w, 2)],
                    &lines(&[
                        format!("v0:{w} = getreg {a}"),
                        format!("v1:{cw} = getreg {n}"),
                        format!("v2:{w} = {op} v0, v1"),
                        format!("setreg {c}, v2"),
                    ]),
                ));
            }
        }
        for cc in ["eq", "ne", "ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge"] {
            cases.push(case(
                format!("icmp{cc}{w}"),
                &[(w, 0), (w, 1), (1, 2)],
                &lines(&[
                    format!("v0:{w} = getreg {a}"),
                    format!("v1:{w} = getreg {b}"),
                    format!("v2:1 = {cc} v0, v1"),
                    "setreg g1_2, v2".into(),
                ]),
            ));
        }
        cases.push(case(
            format!("select{w}"),
            &[(1, 0), (w, 1), (w, 2), (w, 3)],
            &lines(&[
                "v0:1 = getreg g1_0".into(),
                format!("v1:{w} = getreg {b}"),
                format!("v2:{w} = getreg {c}"),
                format!("v3:{w} = select v0, v1, v2"),
                format!("setreg {d}, v3"),
            ]),
        ));
        for op in ["addcarry", "subborrow", "addoverflow", "suboverflow"] {
            cases.push(case(
                format!("{op}{w}"),
                &[(w, 0), (w, 1), (1, 0), (1, 1)],
                &lines(&[
                    format!("v0:{w} = getreg {a}"),
                    format!("v1:{w} = getreg {b}"),
                    "v2:1 = getreg g1_0".into(),
                    format!("v3:1 = {op} v0, v1, v2"),
                    "setreg g1_1, v3".into(),
                ]),
            ));
        }
        cases.push(case(
            format!("parity{w}"),
            &[(w, 0), (1, 1)],
            &lines(&[format!("v0:{w} = getreg {a}"), "v1:1 = parity v0".into(), "setreg g1_1, v1".into()]),
        ));
        for &s in WIDTHS.iter().filter(|&&s| s < w) {
            let sr = reg_name(s, 0);
            for op in ["zext", "sext"] {
                cases.push(case(
                    format!("{op}{s}to{w}"),
                    &[(s, 0), (w, 1)],
                    &lines(&[
                        format!("v0:{s} = getreg {sr}"),
                        format!("v1:{w} = {op} v0"),
                        format!("setreg {b}, v1"),
                    ]),
                ));
            }
            cases.push(case(
                format!("trunc{w}to{s}"),
                &[(w, 0), (s, 1)],
                &lines(&[
                    format!("v0:{w} = getreg {a}"),
                    format!("v1:{s} = trunc v0"),
                    format!("setreg {}, v1", reg_name(s, 1)),
                ]),
            ));
            for o in offsets(w, s) {
                cases.push(case(
                    format!("extract{w}_{s}at{o}"),
                    &[(w, 0), (s, 1)],
                    &lines(&[
                        format!("v0:{w} = getreg {a}"),
                        format!("v1:{s} = extract v0, {o}"),
                        format!("setreg {}, v1", reg_name(s, 1)),
                    ]),
                ));
                cases.push(case(
                    format!("insert{w}_{s}at{o}"),
                    &[(w, 0), (s, 1), (w, 2)],
                    &lines(&[
                        format!("v0:{w} = getreg {a}"),
                        format!("v1:{s} = getreg {}", reg_name(s, 1)),
                        format!("v2:{w} = insert v0, v1, {o}"),
                        format!("setreg {c}, v2"),
                    ]),
                ));
            }
        }
        for &x in WIDTHS.iter().filter(|&&x| x < w) {
            let y = w - x;
            if WIDTHS.contains(&y) {
                cases.push(case(
                    format!("concat{x}_{y}"),
                    &[(x, 0), (y, 1), (w, 2)],
                    &lines(&[
                        format!("v0:{x} = getreg {}", reg_name(x, 0)),
                        format!("v1:{y} = getreg {}", reg_name(y, 1)),
                        format!("v2:{w} = concat v0, v1"),
                        format!("setreg {c}, v2"),
                    ]),
                ));
            }
        }
        // Constants, as an operand and alone: small ones, the halves, the width's own limits.
        let ones = if w == 128 { u128::MAX } else { (1u128 << w) - 1 };
        for (n, k) in [0u128, 1, 0x1234, u128::from(u64::MAX), 1 << 64, (1 << 64) + 5, 1 << (w - 1), ones]
            .into_iter()
            .enumerate()
        {
            cases.push(case(
                format!("const{w}_{n}"),
                &[(w, 0), (w, 1), (w, 2)],
                &lines(&[
                    format!("v0:{w} = getreg {a}"),
                    format!("v1:{w} = const {k:#x}"),
                    format!("v2:{w} = add v0, v1"),
                    format!("setreg {c}, v2"),
                    format!("v3:{w} = const {k:#x}"),
                    format!("setreg {b}, v3"),
                ]),
            ));
        }
        // A value used twice, an expression chain, a value alive across blocks, a register written
        // twice and read between.
        let cw = if w == 128 { 8 } else { 32 };
        cases.push(case(
            format!("chain{w}"),
            &[(w, 0), (w, 1), (cw, 0), (w, 2), (w, 3), (1, 1)],
            &lines(&[
                format!("v0:{w} = getreg {a}"),
                format!("v1:{w} = getreg {b}"),
                format!("v2:{w} = add v0, v1"),
                format!("v3:{cw} = getreg {}", reg_name(cw, 0)),
                format!("v4:{w} = rol v2, v3"),
                "v5:8 = const 64".into(),
                format!("v6:{w} = lshr v0, v5"),
                format!("v7:{w} = xor v4, v6"),
                "v8:1 = ult v7, v2".into(),
                format!("v9:{w} = select v8, v7, v2"),
                format!("setreg {c}, v9"),
                format!("v10:{w} = sub v9, v7"),
                format!("setreg {d}, v10"),
                "setreg g1_1, v8".into(),
            ]),
        ));
        cases.push(raw_case(
            &format!("branch{w}"),
            &[(w, 0), (w, 1), (w, 2), (w, 3)],
            &format!(
                "func @0x1000 isa=wide form=reg {{\nb0:\n  v0:{w} = getreg {a}\n  v1:{w} = getreg {b}\n  \
                 v2:1 = ult v0, v1\n  branch v2, b1, b2\nb1:\n  v3:{w} = add v0, v1\n  setreg {c}, v3\n  \
                 jump b3\nb2:\n  v4:{w} = sub v0, v1\n  setreg {c}, v4\n  jump b3\nb3:\n  \
                 v5:{w} = getreg {c}\n  v6:{w} = mul v5, v5\n  setreg {d}, v6\n  return []\n}}\n"
            ),
        ));
        cases.push(case(
            format!("twice{w}"),
            &[(w, 0), (w, 1), (w, 2), (w, 3)],
            &lines(&[
                format!("v0:{w} = getreg {a}"),
                format!("setreg {c}, v0"),
                format!("v1:{w} = getreg {b}"),
                format!("v2:{w} = getreg {c}"),
                format!("v3:{w} = xor v1, v2"),
                format!("setreg {c}, v1"),
                format!("setreg {d}, v3"),
            ]),
        ));
    }
    // A wide count on a narrow value, and the helpers rewritten without 128-bit arithmetic on
    // narrow widths.
    for vw in [8u16, 16, 32, 64] {
        for cw in [65u16, 80, 128] {
            for op in ["shl", "lshr", "ashr", "rol", "ror"] {
                cases.push(case(
                    format!("{op}{vw}by{cw}"),
                    &[(vw, 0), (cw, 1), (vw, 2)],
                    &[
                        format!("v0:{vw} = getreg {}", reg_name(vw, 0)),
                        format!("v1:{cw} = getreg {}", reg_name(cw, 1)),
                        format!("v2:{vw} = {op} v0, v1"),
                        format!("setreg {}, v2", reg_name(vw, 2)),
                    ],
                ));
            }
        }
    }
    for &w in &NARROW {
        let (a, b, c) = (reg_name(w, 0), reg_name(w, 1), reg_name(w, 2));
        for op in ["mulhiu", "mulhis"] {
            cases.push(case(
                format!("{op}{w}"),
                &[(w, 0), (w, 1), (w, 2)],
                &[
                    format!("v0:{w} = getreg {a}"),
                    format!("v1:{w} = getreg {b}"),
                    format!("v2:{w} = {op} v0, v1"),
                    format!("setreg {c}, v2"),
                ],
            ));
        }
        for op in ["addcarry", "subborrow", "addoverflow", "suboverflow"] {
            cases.push(case(
                format!("{op}{w}"),
                &[(w, 0), (w, 1), (1, 0), (1, 1)],
                &[
                    format!("v0:{w} = getreg {a}"),
                    format!("v1:{w} = getreg {b}"),
                    "v2:1 = getreg g1_0".into(),
                    format!("v3:1 = {op} v0, v1, v2"),
                    "setreg g1_1, v3".into(),
                ],
            ));
        }
    }
    cases.extend(hand_worked());
    cases
}

/// The `fx` op, through the emitter: every function on its own (the 80-bit operands and the control
/// word are drawn as `fx_operands` draws them, the result with its exception byte is stored whole,
/// then split), and a few functions together with the integer ops around them (the helpers' results
/// used once, which the emitter writes inline, and used twice, which it does not).
fn fx_cases() -> Vec<Case> {
    const STATES: usize = 1200;
    let mut cases = Vec::new();
    let with = |mut c: Case, f: FxFn| {
        c.fx = Some(f);
        c.states = STATES;
        c
    };
    let lines = |v: &[&str]| v.iter().map(|l| l.to_string()).collect::<Vec<_>>();
    for &f in FxFn::ALL {
        let name = f.name();
        let vb = f.value_bits() as u16;
        let rw = 8 + vb;
        let mut body = lines(&["v0:80 = getreg g80_0", "v1:80 = getreg g80_1", "v2:32 = getreg g32_0"]);
        body.push(format!("v3:{rw} = fx.{name} v0, v1, v2"));
        // `cmp` gives 12 bits: the test machine has no register that wide.
        let (out_w, out) = if rw == 12 { (16, "v4") } else { (rw, "v3") };
        if rw == 12 {
            body.push("v4:16 = zext v3".into());
        }
        body.push(format!("setreg g{out_w}_0, {out}"));
        cases.push(with(case(format!("fx.{name}"), &[(80, 0), (80, 1), (32, 0), (out_w, 0)], &body), f));
        // The value and the exception byte taken apart (a 4-bit value goes to an 8-bit register).
        let mut body = lines(&["v0:80 = getreg g80_0", "v1:80 = getreg g80_1", "v2:32 = getreg g32_0"]);
        body.push(format!("v3:{rw} = fx.{name} v0, v1, v2"));
        body.push(format!("v4:{vb} = extract v3, 0"));
        body.push(format!("v5:8 = extract v3, {vb}"));
        let (val_w, val) = if vb == 4 { (8, "v6") } else { (vb, "v4") };
        if vb == 4 {
            body.push("v6:8 = zext v4".into());
        }
        body.push(format!("setreg g{val_w}_1, {val}"));
        body.push("setreg g8_0, v5".into());
        cases.push(with(
            case(format!("fx.{name}.split"), &[(80, 0), (80, 1), (32, 0), (val_w, 1), (8, 0)], &body),
            f,
        ));
    }
    let chain = case(
        "fx.chain",
        &[(80, 0), (80, 1), (32, 0), (80, 2), (8, 0), (8, 1)],
        &lines(&[
            "v0:80 = getreg g80_0",
            "v1:80 = getreg g80_1",
            "v2:32 = getreg g32_0",
            "v3:88 = fx.add v0, v1, v2",
            "v4:80 = extract v3, 0",
            "v5:88 = fx.mul v4, v1, v2",
            "v6:80 = extract v5, 0",
            "v7:8 = extract v5, 80",
            "v8:8 = extract v3, 80",
            "setreg g80_2, v6",
            "setreg g8_0, v7",
            "setreg g8_1, v8",
        ]),
    );
    cases.push(with(chain, FxFn::Add));
    let compare = case(
        "fx.compare",
        &[(80, 0), (80, 1), (32, 0), (80, 2), (8, 0), (8, 1)],
        &lines(&[
            "v0:80 = getreg g80_0",
            "v1:80 = getreg g80_1",
            "v2:32 = getreg g32_0",
            "v3:12 = fx.cmp v0, v1, v2",
            "v4:1 = extract v3, 2",
            "v5:80 = select v4, v0, v1",
            "setreg g80_2, v5",
            "v6:8 = extract v3, 4",
            "setreg g8_0, v6",
            "v7:4 = extract v3, 0",
            "v8:8 = zext v7",
            "setreg g8_1, v8",
        ]),
    );
    cases.push(with(compare, FxFn::Cmp));
    // `fmove.l` under a rounding precision: the integer sign-extended to 64 bits, converted, rounded.
    let from_long = case(
        "fx.fromi_round",
        &[(32, 1), (32, 0), (88, 0)],
        &lines(&[
            "v0:32 = getreg g32_1",
            "v1:64 = sext v0",
            "v2:80 = zext v1",
            "v3:32 = getreg g32_0",
            "v4:88 = fx.fromi v2, v2, v3",
            "v5:80 = extract v4, 0",
            "v6:88 = fx.round v5, v5, v3",
            "setreg g88_0, v6",
        ]),
    );
    cases.push(with(from_long, FxFn::FromI));
    // Constant operands: 1.0 in extended precision, a control word for single, one for double and up.
    let constants = case(
        "fx.constants",
        &[(80, 0), (88, 0), (88, 1)],
        &lines(&[
            "v0:80 = const 0x3fff8000000000000000",
            "v1:80 = getreg g80_0",
            "v2:32 = const 0x40",
            "v3:88 = fx.add v0, v1, v2",
            "setreg g88_0, v3",
            "v4:32 = const 0xb0",
            "v5:88 = fx.div v1, v0, v4",
            "setreg g88_1, v5",
        ]),
    );
    cases.push(with(constants, FxFn::Add));
    // A result that lives across blocks.
    let blocks = raw_case(
        "fx.blocks",
        &[(80, 0), (80, 1), (32, 0), (88, 0), (80, 2)],
        "func @0x1000 isa=wide form=reg {\nb0:\n  v0:80 = getreg g80_0\n  v1:80 = getreg g80_1\n  \
         v2:32 = getreg g32_0\n  v3:88 = fx.mul v0, v1, v2\n  v4:1 = extract v3, 84\n  branch v4, b1, b2\n\
         b1:\n  setreg g88_0, v3\n  jump b3\nb2:\n  v5:80 = extract v3, 0\n  setreg g80_2, v5\n  jump b3\n\
         b3:\n  return []\n}\n",
    );
    cases.push(with(blocks, FxFn::Mul));
    cases
}

/// Cases whose result is worked out by hand (and must equal the interpreter's too).
fn hand_worked() -> Vec<Case> {
    let mut v = Vec::new();
    let m = u128::from(u64::MAX);
    // `mulu.l` with a 64-bit result pair: 64 x 64 -> 128 as a zero-extended multiply; its high
    // half also as `mulhiu` at 64 bits.
    let mul64 = |name: &str, a: u64, b: u64, hi: u64, lo: u64| {
        let c = case(
            name,
            &[(64, 0), (64, 1), (64, 2), (64, 3), (128, 0)],
            &[
                "v0:64 = getreg g64_0".into(),
                "v1:64 = getreg g64_1".into(),
                "v2:128 = zext v0".into(),
                "v3:128 = zext v1".into(),
                "v4:128 = mul v2, v3".into(),
                "setreg g128_0, v4".into(),
                "v5:64 = extract v4, 0".into(),
                "setreg g64_2, v5".into(),
                "v6:64 = mulhiu v0, v1".into(),
                "setreg g64_3, v6".into(),
            ],
        );
        fixed(
            c,
            &[(64, 0, a.into()), (64, 1, b.into())],
            &[
                (64, 0, a.into()),
                (64, 1, b.into()),
                (64, 2, lo.into()),
                (64, 3, hi.into()),
                (128, 0, (u128::from(hi) << 64) | u128::from(lo)),
            ],
        )
    };
    // (2^64 - 1)^2 = 2^128 - 2^65 + 1.
    v.push(mul64("mul64x64_max", u64::MAX, u64::MAX, u64::MAX - 1, 1));
    // (2^32 + 1)^2 = 2^64 + 2^33 + 1.
    v.push(mul64("mul64x64_32", (1 << 32) + 1, (1 << 32) + 1, 1, (1 << 33) + 1));
    // 2^63 * 2 = 2^64.
    v.push(mul64("mul64x64_carry", 1 << 63, 2, 1, 0));
    v.push(mul64("mul64x64_zero", 0, u64::MAX, 0, 0));
    // The sign-extending form of the same product, `muls.l`: (-1) * (-1) = 1, -2^63 * 2 = -2^64.
    let muls = |name: &str, a: u64, b: u64, want: u128| {
        let c = case(
            name,
            &[(64, 0), (64, 1), (128, 0)],
            &[
                "v0:64 = getreg g64_0".into(),
                "v1:64 = getreg g64_1".into(),
                "v2:128 = sext v0".into(),
                "v3:128 = sext v1".into(),
                "v4:128 = mul v2, v3".into(),
                "setreg g128_0, v4".into(),
            ],
        );
        fixed(
            c,
            &[(64, 0, a.into()), (64, 1, b.into())],
            &[(64, 0, a.into()), (64, 1, b.into()), (128, 0, want)],
        )
    };
    v.push(muls("muls64x64_minus1", u64::MAX, u64::MAX, 1));
    v.push(muls("muls64x64_min", 1 << 63, 2, 0u128.wrapping_sub(1 << 64)));
    // 80-bit shifts across the 64-bit boundary: a = 2^79 + 2^64 + 3.
    let a80: u128 = (1 << 79) | (1 << 64) | 3;
    let shift = |name: &str, op: &str, w: u16, a: u128, n: u128, want: u128| {
        let c = case(
            name,
            &[(w, 0), (8, 1), (w, 2)],
            &[
                format!("v0:{w} = getreg g{w}_0"),
                "v1:8 = getreg g8_1".into(),
                format!("v2:{w} = {op} v0, v1"),
                format!("setreg g{w}_2, v2"),
            ],
        );
        fixed(c, &[(w, 0, a), (8, 1, n)], &[(w, 0, a), (8, 1, n), (w, 2, want)])
    };
    let mask80 = (1u128 << 80) - 1;
    v.push(shift("shl80_by0", "shl", 80, a80, 0, a80));
    v.push(shift("shl80_by1", "shl", 80, a80, 1, ((1 << 65) | 6) & mask80));
    v.push(shift("shl80_by63", "shl", 80, a80, 63, (3u128 << 63) & mask80));
    // 2^64 + 3 shifted by 64 leaves 3 in the high part.
    v.push(shift("shl80_by64", "shl", 80, a80, 64, (3u128 << 64) & mask80));
    v.push(shift("shl80_by79", "shl", 80, a80, 79, 1u128 << 79));
    v.push(shift("shl80_by80", "shl", 80, a80, 80, 0));
    v.push(shift("shl80_by200", "shl", 80, a80, 200, 0));
    v.push(shift("lshr80_by64", "lshr", 80, a80, 64, (1 << 15) | 1));
    v.push(shift("lshr80_by79", "lshr", 80, a80, 79, 1));
    v.push(shift("lshr80_by80", "lshr", 80, a80, 80, 0));
    // -2^79 + 2^64 + 3 >> 64 (arithmetic) is -2^15 + 1 in 80 bits.
    v.push(shift("ashr80_by64", "ashr", 80, a80, 64, (mask80 + 1 - (1 << 15)) | 1));
    v.push(shift("ashr80_by79", "ashr", 80, a80, 79, mask80));
    v.push(shift("ashr80_by255", "ashr", 80, a80, 255, mask80));
    v.push(shift("rol80_by16", "rol", 80, a80, 16, ((a80 << 16) | (a80 >> 64)) & mask80));
    v.push(shift("rol80_by80", "rol", 80, a80, 80, a80));
    v.push(shift("ror80_by64", "ror", 80, a80, 64, ((a80 >> 64) | (a80 << 16)) & mask80));
    // 128 bits: 1 << 64 and its neighbours.
    v.push(shift("shl128_by64", "shl", 128, 1, 64, 1 << 64));
    v.push(shift("shl128_by127", "shl", 128, 1, 127, 1 << 127));
    v.push(shift("shl128_by128", "shl", 128, 1, 128, 0));
    v.push(shift("lshr128_by64", "lshr", 128, 1 << 127, 64, 1 << 63));
    v.push(shift("ashr128_by64", "ashr", 128, 1 << 127, 64, !((1u128 << 63) - 1)));
    v.push(shift("ror128_by1", "ror", 128, 1, 1, 1 << 127));
    // Comparisons across the boundary: 2^64 against 2^64 - 1, and the sign of 80 bits.
    let cmp = |name: &str, cc: &str, w: u16, a: u128, b: u128, want: u128| {
        let c = case(
            name,
            &[(w, 0), (w, 1), (1, 2)],
            &[
                format!("v0:{w} = getreg g{w}_0"),
                format!("v1:{w} = getreg g{w}_1"),
                format!("v2:1 = {cc} v0, v1"),
                "setreg g1_2, v2".into(),
            ],
        );
        fixed(c, &[(w, 0, a), (w, 1, b)], &[(w, 0, a), (w, 1, b), (1, 2, want)])
    };
    v.push(cmp("ugt80_boundary", "ugt", 80, 1 << 64, m, 1));
    v.push(cmp("ult80_boundary", "ult", 80, 1 << 64, m, 0));
    v.push(cmp("ult80_hi", "ult", 80, m, 1 << 64, 1));
    v.push(cmp("slt80_negative", "slt", 80, 1 << 79, 1, 1));
    v.push(cmp("ult80_negative", "ult", 80, 1 << 79, 1, 0));
    v.push(cmp("sge80_equal", "sge", 80, 1 << 79, 1 << 79, 1));
    v.push(cmp("sgt128_boundary", "sgt", 128, 1 << 64, m, 1));
    v.push(cmp("slt128_negative", "slt", 128, u128::MAX, 0, 1));
    v.push(cmp("ult128_max", "ult", 128, u128::MAX, 0, 0));
    v.push(cmp("eq128_lo_only", "eq", 128, 1 << 64, 0, 0));
    // Add and subtract carry across the boundary and out of the top.
    let addsub = |name: &str, op: &str, w: u16, a: u128, b: u128, want: u128| {
        let c = case(
            name,
            &[(w, 0), (w, 1), (w, 2)],
            &[
                format!("v0:{w} = getreg g{w}_0"),
                format!("v1:{w} = getreg g{w}_1"),
                format!("v2:{w} = {op} v0, v1"),
                format!("setreg g{w}_2, v2"),
            ],
        );
        fixed(c, &[(w, 0, a), (w, 1, b)], &[(w, 0, a), (w, 1, b), (w, 2, want)])
    };
    v.push(addsub("add128_carry", "add", 128, m, 1, 1 << 64));
    v.push(addsub("add128_wrap", "add", 128, u128::MAX, 1, 0));
    v.push(addsub("sub128_borrow", "sub", 128, 1 << 64, 1, m));
    v.push(addsub("add80_wrap", "add", 80, mask80, 1, 0));
    v.push(addsub("sub80_wrap", "sub", 80, 0, 1, mask80));
    v.push(addsub("mul80_wrap", "mul", 80, 1 << 40, 1 << 40, 0));
    v.push(addsub("mul80_cross", "mul", 80, 1 << 40, 1 << 24, 1 << 64));
    v
}

fn sample(rng: &mut Rng, bits: u16, k: usize) -> u128 {
    let bits = u32::from(bits);
    let mask = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
    let edges: [u128; 20] = [
        0,
        1,
        2,
        mask,
        mask.wrapping_sub(1),
        1 << (bits - 1),
        (1 << (bits - 1)) - 1,
        1 << 63,
        1 << 64,
        u128::from(u64::MAX),
        (1 << 64) + 1,
        u128::from(u64::MAX) << 1,
        63,
        64,
        65,
        79,
        80,
        127,
        128,
        255,
    ];
    let raw = match (k, rng.below(10)) {
        (0, _) => 0,
        (1, _) => mask,
        (_, 0..=3) => rng.pick(&edges),
        (_, 4) => u128::from(rng.below(300)),
        (_, 5) => rng.next_u128() << 64,
        (_, 6) => u128::from(rng.next_u64()),
        (_, 7) => rng.next_u128() >> rng.below(128),
        (_, 8) => 1u128 << rng.below(u64::from(bits)),
        _ => rng.next_u128(),
    };
    raw & mask
}

struct Built {
    c: String,
    input: std::path::PathBuf,
    cases: usize,
    records: u64,
    /// The cases the emitter did not translate completely: name and what it reported.
    unsupported: Vec<(String, String)>,
}

impl Drop for Built {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.input);
    }
}

fn parse(case: &Case) -> Function {
    let func = fd_ir::parse(&case.ir, isa()).unwrap_or_else(|e| panic!("{}: {e}\n{}", case.name, case.ir));
    if let Err(violations) = fd_ir::verify(&func) {
        panic!("{}: the IR does not verify: {violations:?}\n{}", case.name, case.ir);
    }
    func
}

const DRIVER: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static jmp_buf escape;
static char note[128];
uint64_t fd_load(fd_state *s, uint64_t a, unsigned n) { return 0; }
void fd_store(fd_state *s, uint64_t a, unsigned n, uint64_t v) { snprintf(note, sizeof note, "store"); longjmp(escape, 1); }
void fd_unknown(fd_state *s, uint64_t va, const char *w) { snprintf(note, sizeof note, "fd_unknown(%s)", w); longjmp(escape, 1); }
void fd_trap(fd_state *s, uint64_t va, const char *k) { snprintf(note, sizeof note, "trap %s", k); longjmp(escape, 1); }
void fd_unresolved(fd_state *s, uint64_t va, uint64_t t) { snprintf(note, sizeof note, "unresolved"); longjmp(escape, 1); }
void fd_system(fd_state *s, uint64_t va, uint64_t next, unsigned kind, uint64_t operand) { snprintf(note, sizeof note, "system"); longjmp(escape, 1); }
void fd_hook(fd_state *s, uint64_t va) { snprintf(note, sizeof note, "hook"); longjmp(escape, 1); }
void fd_lib_call(fd_state *s, const char *l, const char *n, uint32_t v) { snprintf(note, sizeof note, "lib"); longjmp(escape, 1); }

static void must(int ok, const char *what) { if (!ok) { fprintf(stderr, "bad input: %s\n", what); exit(9); } }

int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    must(f != NULL, "open");
    static fd_state st;
    unsigned long records = 0, mismatches = 0, printed = 0;
    for (;; records++) {
        uint32_t head[2];
        if (fread(head, 4, 2, f) != 2) break;
        must(head[0] < sizeof cases / sizeof cases[0], "case number");
        const fd_case *c = &cases[head[0]];
        uint64_t in[8][2], want[8][2];
        must(fread(in, 16, c->n, f) == c->n, "inputs");
        must(fread(want, 16, c->n, f) == c->n, "expectation");
        memset(&st, 0, sizeof st);
        for (unsigned i = 0; i < c->n; i++) {
            unsigned r = c->reg[i];
            if (regbits[r] <= 64) st.r[r] = in[i][0];
            else st.w[r] = ((fd_u128)in[i][1] << 64) | in[i][0];
        }
        note[0] = 0;
        if (setjmp(escape) == 0) c->f(&st);
        char why[400];
        size_t n = 0;
        why[0] = 0;
        if (note[0]) n += snprintf(why + n, sizeof why - n, "%s; ", note);
        for (unsigned i = 0; i < c->n; i++) {
            unsigned r = c->reg[i];
            uint64_t lo, hi;
            if (regbits[r] <= 64) { lo = st.r[r]; hi = 0; }
            else { lo = (uint64_t)st.w[r]; hi = (uint64_t)(st.w[r] >> 64); }
            if (lo != want[i][0] || hi != want[i][1] ) {
                if (n < sizeof why) n += snprintf(why + n, sizeof why - n, "%s C=%llx_%016llx want=%llx_%016llx; ", regname[r],
                    (unsigned long long)hi, (unsigned long long)lo, (unsigned long long)want[i][1], (unsigned long long)want[i][0]);
            }
        }
        if (n) {
            mismatches++;
            if (printed++ < 30) {
                printf("MISMATCH %s state=%u in:", c->name, head[1]);
                for (unsigned i = 0; i < c->n; i++) printf(" %s=%llx_%016llx", regname[c->reg[i]], (unsigned long long)in[i][1], (unsigned long long)in[i][0]);
                printf(" => %s\n", why);
            }
        }
    }
    printf("DONE records=%lu mismatches=%lu\n", records, mismatches);
    return 0;
}
"#;

const PRE: &str = "#include <stdint.h>\n";

/// Runs the interpreter over the states of every case, writes them with its results, and builds
/// the C of every case.
fn build(cases: &[Case]) -> Built {
    let isa = isa();
    let ctx = fd_recomp::Context {
        sp: RegId(0),
        insn_len: &|_| None,
        has_function: &|_| false,
        returns_twice: &|_| false,
        library_call: &|_| None,
        insn_cost: &|_| None,
        system_op: &|_| None,
        hooked: &|_| false,
    };
    let mut c = fd_recomp::file_prologue(isa.regs.len(), 0, 4);
    let mut report = fd_recomp::Report::default();
    let mut unsupported = Vec::new();
    let mut table = String::new();
    let dir = fd_testkit::cc::scratch_dir();
    std::fs::create_dir_all(&dir).expect("scratch");
    let input = dir.join(format!("recomp-wide-{}-{}.bin", std::process::id(), cases.len()));
    let mut out = std::io::BufWriter::new(std::fs::File::create(&input).expect("input file"));
    let (mut interp, mut trace, mut memory) = (Interp::new(), Trace::new(), Memory::new(0));
    let mut records = 0;
    for (n, case) in cases.iter().enumerate() {
        let func = parse(case);
        let before = report.unsupported.len();
        fd_recomp::emit_function(&func, 0x1000, &format!("c{n}"), &ctx, &mut c, &mut report);
        for (_, what) in &report.unsupported[before..] {
            unsupported.push((case.name.clone(), what.clone()));
        }
        let regs: Vec<String> = case.regs.iter().map(|&(w, k)| reg_index(w, k).to_string()).collect();
        let _ = writeln!(table, "    {{\"{}\", c{n}, {}, {{{}}}}},", case.name, regs.len(), regs.join(", "));
        for state in 0..case.states {
            let mut rng = Rng::stream(0x71de_0000 ^ n as u64, state as u64);
            let mut ins: Vec<u128> = case
                .regs
                .iter()
                .map(|&(w, _)| if case.fixed.is_some() { 0 } else { sample(&mut rng, w, state) })
                .collect();
            if let Some(f) = case.fx {
                let (a, b) = fx_operands::pair(f, &mut rng);
                let fpcr = fx_operands::fpcr(&mut rng, state as u32);
                for (at, &(w, k)) in case.regs.iter().enumerate() {
                    match (w, k) {
                        (80, 0) => ins[at] = a & ((1 << 80) - 1),
                        (80, 1) => ins[at] = b & ((1 << 80) - 1),
                        (32, 0) => ins[at] = u128::from(fpcr),
                        _ => {}
                    }
                }
            }
            let mut state_regs = RegState::zeroed(isa);
            if let Some((inputs, _)) = &case.fixed {
                for &(w, k, v) in inputs {
                    let at = case.regs.iter().position(|&r| r == (w, k)).expect("a register of the case");
                    ins[at] = v;
                }
            }
            for (&(w, k), &v) in case.regs.iter().zip(&ins) {
                state_regs
                    .set(RegId(reg_index(w, k) as u16), Value::from_u128(Ty::new(u32::from(w)).unwrap(), v));
            }
            memory.reset(0);
            interp.run(&func, &state_regs, &mut memory, &mut ZeroOracle, STEP_LIMIT, &mut trace);
            let mut outs: Vec<u128> = case
                .regs
                .iter()
                .map(|&(w, k)| {
                    interp.regs()[reg_index(w, k)].low_u128()
                        & (if w == 128 { u128::MAX } else { (1u128 << w) - 1 })
                })
                .collect();
            if let Some((_, expect)) = &case.fixed {
                // What the hand worked out must be what the interpreter did, then it is what the C must do.
                let mut hand = ins.clone();
                for &(w, k, v) in expect {
                    let at = case.regs.iter().position(|&r| r == (w, k)).expect("a register of the case");
                    hand[at] = v;
                }
                assert_eq!(outs, hand, "{}: the interpreter and the hand-worked result differ", case.name);
                outs = hand;
            }
            out.write_all(&(n as u32).to_le_bytes()).unwrap();
            out.write_all(&(state as u32).to_le_bytes()).unwrap();
            for v in ins.iter().chain(&outs) {
                out.write_all(&(*v as u64).to_le_bytes()).unwrap();
                out.write_all(&((*v >> 64) as u64).to_le_bytes()).unwrap();
            }
            records += 1;
        }
    }
    out.flush().expect("flush");
    let bits: Vec<String> = isa.regs.iter().map(|d| d.bits.to_string()).collect();
    let names: Vec<String> = isa.regs.iter().map(|d| format!("\"{}\"", d.name)).collect();
    let _ = write!(
        c,
        "\ntypedef struct {{ const char *name; void (*f)(fd_state *); unsigned n; unsigned reg[8]; }} fd_case;\n\
         static const unsigned char regbits[FD_NREGS] = {{{}}};\n\
         static const char *const regname[FD_NREGS] = {{{}}};\n\
         static const fd_case cases[] = {{\n{table}}};\n",
        bits.join(", "),
        names.join(", ")
    );
    Built { c, input, cases: cases.len(), records, unsupported }
}

struct Outcome {
    records: u64,
    mismatches: u64,
    lines: Vec<String>,
}

fn execute(built: &Built, mutate: &dyn Fn(&str) -> String, flags: &[&str]) -> Outcome {
    let source = format!("{PRE}{}\n{DRIVER}", mutate(&built.c));
    let exe = fd_testkit::cc::compile_c(&source, flags).unwrap_or_else(|e| panic!("{e}"));
    let run = Command::new(exe).arg(&built.input).output().expect("run the harness");
    let text = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(
        run.status.success(),
        "the harness ended with {:?}\n{}\n{text}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    let done =
        text.lines().find(|l| l.starts_with("DONE ")).unwrap_or_else(|| panic!("no DONE line:\n{text}"));
    let field = |name: &str| -> u64 {
        let key = format!("{name}=");
        done.split(' ').find_map(|p| p.strip_prefix(key.as_str())).and_then(|v| v.parse().ok()).expect(name)
    };
    Outcome {
        records: field("records"),
        mismatches: field("mismatches"),
        lines: text.lines().filter(|l| l.starts_with("MISMATCH ")).map(String::from).collect(),
    }
}

fn built_cases() -> &'static Built {
    static BUILT: OnceLock<Built> = OnceLock::new();
    BUILT.get_or_init(|| build(&all_cases()))
}

/// A change of the C text, for a negative control.
type Mutation = Box<dyn Fn(&str) -> String>;

fn c_functions(c: &str) -> (&str, &str) {
    c.split_at(c.find("static void c0(fd_state").expect("a function"))
}

fn assert_all_translated(built: &Built) {
    assert!(
        built.unsupported.is_empty(),
        "{} operations not translated, e.g. {:?}",
        built.unsupported.len(),
        &built.unsupported[..built.unsupported.len().min(8)]
    );
}

/// Every operation of 65 to 128 bits is translated and does what the interpreter does, with
/// the C compiled at several optimisation levels.
#[test]
fn wide_operations_run_in_c_as_the_interpreter_runs_the_ir() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let built = built_cases();
    assert_all_translated(built);
    for flags in [&["-O0", "-w"][..], &["-O1", "-w"], &["-O2", "-w"]] {
        let outcome = execute(built, &|c| c.to_string(), flags);
        eprintln!(
            "{} functions, {} runs compared with {flags:?}: {} mismatches",
            built.cases, outcome.records, outcome.mismatches
        );
        assert_eq!(outcome.records, built.records);
        assert_eq!(outcome.mismatches, 0, "{}", outcome.lines.join("\n"));
    }
}

/// A harness that cannot fail proves nothing: C that has been broken must be seen.
#[test]
fn the_harness_sees_each_wide_operation_go_wrong() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let built = built_cases();
    assert_all_translated(built);
    // The functions only (what a helper's own text says is left alone), or the whole file.
    let in_functions = |from: &'static str, to: &'static str| -> Mutation {
        Box::new(move |c: &str| {
            let (header, body) = c_functions(c);
            assert!(body.contains(from), "nothing to mutate: {from}");
            format!("{header}{}", body.replace(from, to))
        })
    };
    let everywhere = |from: &'static str, to: &'static str| -> Mutation {
        Box::new(move |c: &str| {
            assert!(c.contains(from), "nothing to mutate: {from}");
            c.replace(from, to)
        })
    };
    let mutations: Vec<(&str, Mutation)> = vec![
        ("the carry of an add does not cross the halves", in_functions(" + ", " ^ ")),
        (
            "a shift of 64 done as 0",
            everywhere(
                "fd_shl128(fd_u128 a, unsigned n) {",
                "fd_shl128(fd_u128 a, unsigned n) { if (n == 64) return 0;",
            ),
        ),
        ("rotate left done as right", in_functions("fd_rol_w(", "fd_ror_w(")),
        ("high part of the product done signed", in_functions("fd_mulhiu_w(", "fd_mulhis_w(")),
        ("carry of an add inverted", in_functions("fd_addcarry_w(", "!fd_addcarry_w(")),
        ("leading zeros done as trailing", in_functions("fd_clz_w(", "fd_ctz_w(")),
        (
            "sign extension of 64 bits done as zero extension",
            in_functions("(fd_u128)(fd_i128)fd_sx(", "(fd_u128)(uint64_t)fd_sx("),
        ),
        ("signed compare done unsigned", in_functions(" ^ FD_W(0x8000", " ^ FD_W(0x0000")),
        (
            "a wide register read loses its high half",
            Box::new(|c: &str| {
                let (header, body) = c_functions(c);
                let mut out = String::from(header);
                let mut rest = body;
                let mut changed = 0;
                while let Some(at) = rest.find("s->w[") {
                    let close = at + rest[at..].find(']').expect("a bracket");
                    out.push_str(&rest[..at]);
                    // A write (`s->w[3] = ...`) is left alone, a read is cut to its low half.
                    let write = rest[close + 1..].starts_with(" = ");
                    if !write {
                        out.push_str("(uint64_t)");
                        changed += 1;
                    }
                    out.push_str(&rest[at..=close]);
                    rest = &rest[close + 1..];
                }
                out.push_str(rest);
                assert!(changed > 0, "no wide register read to cut");
                out
            }),
        ),
    ];
    for (name, broken) in &mutations {
        let outcome = execute(built, &**broken, &["-O0", "-w"]);
        eprintln!("mutation `{name}`: {} mismatching runs", outcome.mismatches);
        assert!(outcome.mismatches > 0, "the harness did not see: {name}");
    }
}

fn single(ir_body: &str) -> (String, fd_recomp::Report) {
    let text = function_text(ir_body);
    let func = fd_ir::parse(&text, isa()).unwrap_or_else(|e| panic!("{e}\n{text}"));
    fd_ir::verify(&func).unwrap_or_else(|v| panic!("{v:?}\n{text}"));
    let ctx = fd_recomp::Context {
        sp: RegId(0),
        insn_len: &|_| None,
        has_function: &|_| false,
        returns_twice: &|_| false,
        library_call: &|_| None,
        insn_cost: &|_| None,
        system_op: &|_| None,
        hooked: &|_| false,
    };
    let mut c = fd_recomp::file_prologue(isa().regs.len(), 0, 4);
    let mut report = fd_recomp::Report::default();
    fd_recomp::emit_function(&func, 0x1000, "f", &ctx, &mut c, &mut report);
    (c, report)
}

/// What is not translated is said so, not guessed: division and remainder wider than 64 bits
/// (`__udivti3` and `__umodti3` are compiler runtime routines a freestanding link may lack), a
/// load or store of more than 64 bits (the lifter splits them), and values wider than 128 bits.
#[test]
fn what_stays_unsupported_is_reported() {
    for op in ["udiv", "urem", "sdiv", "srem"] {
        let (c, report) = single(&format!(
            "  v0:128 = getreg g128_0\n  v1:128 = getreg g128_1\n  v2:128 = {op} v0, v1\n  setreg g128_2, v2\n"
        ));
        assert_eq!(report.unsupported.len(), 1, "{op}: {:?}", report.unsupported);
        assert!(c.contains("fd_unknown"), "{op}");
    }
    // A division at 64 bits is as before.
    let (_, report) =
        single("  v0:64 = getreg g64_0\n  v1:64 = getreg g64_1\n  v2:64 = udiv v0, v1\n  setreg g64_2, v2\n");
    assert!(report.unsupported.is_empty(), "{:?}", report.unsupported);
    let (_, report) = single("  v0:32 = getreg g32_0\n  v1:128 = load v0\n  setreg g128_1, v1\n");
    assert_eq!(report.unsupported.len(), 1, "{:?}", report.unsupported);
    let (_, report) = single("  v0:32 = getreg g32_0\n  v1:128 = getreg g128_1\n  store v0, v1\n");
    assert_eq!(report.unsupported.len(), 1, "{:?}", report.unsupported);
    // 129 bits and more, and a lane-wise operation on 128.
    let (_, report) = single(
        "  v0:128 = getreg g128_0\n  v1:128 = getreg g128_1\n  v2:256 = concat v0, v1\n  v3:128 = extract v2, 0\n  \
         setreg g128_2, v3\n",
    );
    assert_eq!(report.unsupported.len(), 2, "{:?}", report.unsupported);
    let (_, report) = single(
        "  v0:128 = getreg g128_0\n  v1:128 = getreg g128_1\n  v2:128 = add.x32 v0, v1\n  setreg g128_2, v2\n",
    );
    assert_eq!(report.unsupported.len(), 1, "{:?}", report.unsupported);
}

/// The compiler runtime routines for 128-bit integers (`__multi3`, `__ashlti3`, `__udivti3`,
/// ...) that the `wasm32` object `c` calls: an undefined function is an import, and its name is
/// in the object. `None` when there is no clang for `wasm32`.
fn wasm32_runtime_routines(c: &str, tag: &str, opt: &str) -> Option<Vec<&'static str>> {
    const ROUTINES: [&str; 12] = [
        "__multi3",
        "__ashlti3",
        "__lshrti3",
        "__ashrti3",
        "__udivti3",
        "__umodti3",
        "__divti3",
        "__modti3",
        "__popcountti2",
        "__clzti2",
        "__ctzti2",
        "__bswapti2",
    ];
    let dir = fd_testkit::cc::scratch_dir();
    std::fs::create_dir_all(&dir).expect("scratch");
    let src = dir.join(format!("recomp-wide-{}-{tag}.c", std::process::id()));
    let obj = dir.join(format!("recomp-wide-{}-{tag}{opt}.wasm.o", std::process::id()));
    std::fs::write(&src, c).expect("write");
    let out = Command::new("clang")
        .args(["--target=wasm32", "-nostdlib", opt, "-w", "-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("clang");
    let _ = std::fs::remove_file(&src);
    if String::from_utf8_lossy(&out.stderr).contains("unknown target") {
        return None;
    }
    assert!(out.status.success(), "{tag} {opt}: {}", String::from_utf8_lossy(&out.stderr));
    let bytes = std::fs::read(&obj).expect("object");
    let _ = std::fs::remove_file(&obj);
    assert_eq!(&bytes[..4], b"\0asm");
    let text = String::from_utf8_lossy(&bytes);
    Some(ROUTINES.into_iter().filter(|name| text.contains(*name)).collect())
}

/// The C of every wide operation, built for `wasm32` at several optimisation levels, calls no
/// routine of the compiler runtime (`__multi3`, `__ashlti3`, ...): a freestanding link needs none.
/// The check is seen to bite: a product, a shift by a variable count and a division of two
/// `unsigned __int128` do name `__multi3`, `__ashlti3` and `__udivti3` at `-O1`.
#[test]
fn the_wide_c_needs_no_compiler_runtime_routine_on_wasm32() {
    if Command::new("clang").arg("--version").output().is_err() {
        eprintln!("skipped: no clang");
        return;
    }
    let control = "#include <stdint.h>\ntypedef unsigned __int128 u;\n\
                   u mul(u a, u b) { return a * b; }\nu shl(u a, unsigned n) { return a << n; }\n\
                   u quot(u a, u b) { return a / b; }\n";
    let Some(found) = wasm32_runtime_routines(control, "control", "-O1") else {
        eprintln!("skipped: clang has no wasm32 target");
        return;
    };
    for name in ["__multi3", "__ashlti3", "__udivti3"] {
        assert!(found.contains(&name), "the check does not see {name} in C that calls it: {found:?}");
    }
    let built = built_cases();
    assert_all_translated(built);
    let c = format!("{PRE}{}\n", built.c);
    for opt in ["-O0", "-O1", "-O2", "-Os"] {
        let found = wasm32_runtime_routines(&c, "wide", opt).expect("wasm32 target");
        assert!(found.is_empty(), "{opt}: the object calls {found:?}");
    }
    // The `fx` helpers, all 21 of them called by the functions of the cases: the same.
    let fx = fx_built();
    assert_all_translated(fx);
    let c = format!("{PRE}{}\n", fx.c);
    for opt in ["-O0", "-O1", "-O2", "-Os"] {
        let found = wasm32_runtime_routines(&c, "fx", opt).expect("wasm32 target");
        assert!(found.is_empty(), "{opt}: the object of the fx helpers calls {found:?}");
    }
}

fn fx_built() -> &'static Built {
    static BUILT: OnceLock<Built> = OnceLock::new();
    BUILT.get_or_init(|| build(&fx_cases()))
}

/// Every function of the `fx` op is translated, and the C the emitter writes for it (operands
/// that are expressions, results used once or twice, constants, a result across blocks) gives the
/// interpreter's bits, exception byte included, over operands of every class and all rounding
/// modes and precisions.
#[test]
fn fx_operations_run_in_c_as_the_interpreter_runs_the_ir() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let built = fx_built();
    assert_all_translated(built);
    for &f in FxFn::ALL {
        let name = format!("fd_fx_{}(", f.name());
        assert!(built.c.contains(&name), "no case calls {name}");
    }
    for flags in [&["-O0", "-w"][..], &["-O1", "-w"], &["-O2", "-w"]] {
        let outcome = execute(built, &|c| c.to_string(), flags);
        eprintln!(
            "{} fx functions, {} runs compared with {flags:?}: {} mismatches",
            built.cases, outcome.records, outcome.mismatches
        );
        assert_eq!(outcome.records, built.records);
        assert_eq!(outcome.mismatches, 0, "{}", outcome.lines.join("\n"));
    }
}

/// The comparison of the emitted `fx` code is not vacuous: a call of the wrong helper, or a result
/// cut to the wrong width, is reported.
#[test]
fn the_harness_sees_the_emitted_fx_calls_go_wrong() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let built = fx_built();
    assert_all_translated(built);
    let in_functions = |from: &'static str, to: &'static str| -> Mutation {
        Box::new(move |c: &str| {
            let (header, body) = c_functions(c);
            assert!(body.contains(from), "nothing to mutate: {from}");
            format!("{header}{}", body.replace(from, to))
        })
    };
    let mutations: Vec<(&str, Mutation)> = vec![
        ("add calls sub", in_functions("fd_fx_add(", "fd_fx_sub(")),
        ("mul calls sglmul", in_functions("fd_fx_mul(", "fd_fx_sglmul(")),
        ("toi8 calls toi16", in_functions("(uint64_t)fd_fx_toi8(", "(uint64_t)fd_fx_toi16(")),
        ("cmp result cut to 8 bits", in_functions("(uint64_t)fd_fx_cmp(", "(uint8_t)fd_fx_cmp(")),
    ];
    for (name, broken) in &mutations {
        let outcome = execute(built, &**broken, &["-O1", "-w"]);
        eprintln!("mutation `{name}`: {} mismatching runs", outcome.mismatches);
        assert!(outcome.mismatches > 0, "the harness did not see: {name}");
    }
}
