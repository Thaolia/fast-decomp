//! The `fx` op: the interpreter and `eval` compute what `softx80` computes, the text form
//! prints and parses back, and the verifier rejects ill-typed uses.

use fd_ir::softx80::compute;
use fd_ir::test_isa::ISA;
use fd_ir::*;

const ONE: u128 = 0x3FFF << 64 | 1 << 63;
const THREE: u128 = 0x4000 << 64 | 0xC000_0000_0000_0000;

fn ext(bits: u128) -> Value {
    Value::from_u128(Ty::new(80).unwrap(), bits)
}

fn expected(function: FxFn, a: u128, b: u128, fpcr: u32) -> Value {
    let r = compute(function, a, b, fpcr);
    Value::from_u128(
        Ty::bits_of(8 + function.value_bits()),
        r.value | (r.exc as u128) << function.value_bits(),
    )
}

#[test]
fn the_interpreter_and_eval_agree_with_softx80() {
    let operands = [
        ONE,
        THREE,
        0x3FFD << 64 | 0xAAAA_AAAA_AAAA_AAAB,
        0xC001 << 64 | 0xA000_0000_0000_0000,
        0,
        1 << 79,
        0x7FFF << 64,
        0x7FFF << 64 | 0x8000_0000_0000_0001,
        0x7FFF << 64 | u64::MAX as u128,
        1,
        0x4000 << 64 | 3,
        0x7FFE << 64 | u64::MAX as u128,
        0x4005 << 64 | 0xFF00_0000_0000_0000,
    ];
    let controls = [0u32, 0x10, 0x20, 0x30, 0x40, 0x50, 0x80, 0xB0, 0xFFFF_FFFF];
    let mut interp = Interp::new();
    let mut trace = Trace::new();
    let mut checked = 0;
    for &function in FxFn::ALL {
        for (i, &a) in operands.iter().enumerate() {
            let b = operands[(i * 5 + 3) % operands.len()];
            let fpcr = controls[i % controls.len()];
            let mut func = Function::new(&ISA);
            let block = func.add_block();
            let mut builder = Builder::new(&mut func);
            builder.switch_to(block);
            let (va, vb) = (builder.const_value(&ext(a)), builder.const_value(&ext(b)));
            let vc = builder.const_value(&Value::new(Ty::I32, fpcr as u64));
            // Not folded here: the builder emits what it is given, the interpreter evaluates.
            let result = builder.fx(function, va, vb, vc);
            builder.trap(TrapKind::Halt);
            if let Err(violations) = verify(&func) {
                panic!("fx.{} does not verify: {:?}", function.name(), violations);
            }
            assert_eq!(func.ty(result), Ty::bits_of(8 + function.value_bits()));
            interp.run(
                &func,
                &RegState::zeroed(&ISA),
                &mut Memory::new(0),
                &mut HashOracle::new(0),
                100,
                &mut trace,
            );
            let want = expected(function, a, b, fpcr);
            assert_eq!(
                interp.value(&func, result),
                want,
                "interpreter: fx.{} {a:#x} {b:#x} {fpcr:#x}",
                function.name()
            );
            let by_eval = eval(
                Op::FExt,
                Sub::kind_only(function as u8),
                func.ty(result),
                0,
                &[ext(a), ext(b), Value::new(Ty::I32, fpcr as u64)],
                &[],
            )
            .unwrap();
            assert_eq!(by_eval, want, "eval: fx.{} {a:#x} {b:#x} {fpcr:#x}", function.name());
            checked += 1;
        }
    }
    assert_eq!(checked, FxFn::ALL.len() * operands.len());
}

#[test]
fn the_exception_byte_sits_above_the_value() {
    // 1 / 3 rounded to nearest: INEX2 (bit 1) of the byte at bits 87-80.
    let div = eval(
        Op::FExt,
        Sub::kind_only(FxFn::Div as u8),
        Ty::bits_of(88),
        0,
        &[ext(ONE), ext(THREE), Value::new(Ty::I32, 0)],
        &[],
    )
    .unwrap();
    assert_eq!(div.low_u128(), 0x02u128 << 80 | 0x3FFD << 64 | 0xAAAA_AAAA_AAAA_AAAB);
    // toi32 of a NaN: 32 bits of value and OPERR above them.
    let toi = eval(
        Op::FExt,
        Sub::kind_only(FxFn::ToI32 as u8),
        Ty::bits_of(40),
        0,
        &[ext(0x7FFF << 64 | u64::MAX as u128), ext(0), Value::new(Ty::I32, 0)],
        &[],
    )
    .unwrap();
    assert_eq!(toi.low_u128(), 0x20u128 << 32 | 0xFFFF_FFFF);
}

#[test]
fn text_form_prints_and_parses_back() {
    let text = "\
func @0x1000 isa=test form=reg {
b0:
  v0:80 = const 0x3fff8000000000000000
  v1:32 = const 0x40
  v2:88 = fx.add v0, v0, v1
  v3:80 = extract v2, 0
  v4:8 = extract v2, 80
  v5:88 = fx.sglmul v3, v0, v1
  v6:12 = fx.cmp v3, v0, v1
  v7:16 = fx.toi8 v3, v0, v1
  v8:24 = fx.toi16 v3, v0, v1
  v9:40 = fx.toi32 v3, v0, v1
  v10:88 = fx.fromi v3, v0, v1
  v11:88 = fx.fromf32 v3, v0, v1
  v12:88 = fx.fromf64 v3, v0, v1
  v13:40 = fx.tof32 v3, v0, v1
  v14:72 = fx.tof64 v3, v0, v1
  v15:88 = fx.round v3, v0, v1
  v16:88 = fx.sub v3, v0, v1
  v17:88 = fx.mul v3, v0, v1
  v18:88 = fx.div v3, v0, v1
  v19:88 = fx.sgldiv v3, v0, v1
  v20:88 = fx.sqrt v3, v0, v1
  v21:88 = fx.neg v3, v0, v1
  v22:88 = fx.abs v3, v0, v1
  v23:88 = fx.int v3, v0, v1
  v24:88 = fx.intrz v3, v0, v1
  trap.hlt
}
";
    let func = parse(text, &ISA).unwrap_or_else(|error| panic!("{error}"));
    if let Err(violations) = verify(&func) {
        panic!("{violations:?}");
    }
    let mut kinds = Vec::new();
    for inst in func.block_insts(func.entry()) {
        if func.op(inst) == Op::FExt {
            assert_eq!(func.args(inst).len(), 3);
            kinds.push(func.inst(inst).fx_fn());
        }
    }
    assert_eq!(kinds.len(), FxFn::ALL.len());
    for &function in FxFn::ALL {
        assert!(kinds.contains(&function), "{} is missing from the text", function.name());
    }
    let printed = func.to_string();
    assert!(printed.contains("fx.toi32 v3, v0, v1"), "{printed}");
    assert!(printed.contains("fx.sglmul"), "{printed}");
    let reparsed = parse(&printed, &ISA).unwrap();
    assert!(reparsed.structural_eq(&func));
    let mut canonical = String::new();
    print_canonical(&func, &mut canonical);
    assert!(parse(&canonical, &ISA).unwrap().structural_eq(&func));
}

#[test]
fn text_errors_name_the_function() {
    let parse_error = |line: &str| {
        let text = format!(
            "func @0x1000 isa=test form=reg {{\nb0:\n  v0:80 = const 0x1\n  v1:32 = const 0\n  {line}\n  trap.hlt\n}}\n"
        );
        parse(&text, &ISA).err().map(|e| e.message)
    };
    assert_eq!(parse_error("v2:88 = fx.add v0, v0, v1"), None);
    assert!(parse_error("v2:88 = fx.bogus v0, v0, v1").unwrap().contains("`bogus` is not a kind of `fx`"));
    assert!(parse_error("v2:88 = fx v0, v0, v1").unwrap().contains("`fx` needs a kind suffix"));
    assert!(parse_error("v2:88 = fx.add.x32 v0, v0, v1").unwrap().contains("cannot be lane-wise"));
    assert!(parse_error("v2:88 = fx.add v0, v0").is_some());
}

fn rules_of(body: &str) -> Vec<Rule> {
    let text = format!("func @0x1000 isa=test form=reg {{\nb0:\n{body}  trap.hlt\n}}\n");
    let func = parse(&text, &ISA).unwrap_or_else(|error| panic!("{error}\n{text}"));
    verify(&func).err().unwrap_or_default().iter().map(|v| v.rule).collect()
}

#[test]
fn the_verifier_checks_operand_and_result_types() {
    let leaves =
        "  v0:80 = const 0x1\n  v1:32 = const 0\n  v8:64 = const 0\n  v9:88 = const 0\n  v10:1 = const 0\n";
    let check = |line: &str| rules_of(&format!("{leaves}  {line}\n"));
    assert_eq!(check("v2:88 = fx.add v0, v0, v1"), []);
    // The result width follows the function: 8 + 80, 4 + 8, 8 + 8, 16 + 8, 32 + 8, 32 + 8, 64 + 8.
    assert_eq!(check("v2:80 = fx.add v0, v0, v1"), [Rule::BadResultType]);
    assert_eq!(check("v2:88 = fx.cmp v0, v0, v1"), [Rule::BadResultType]);
    assert_eq!(check("v2:12 = fx.cmp v0, v0, v1"), []);
    assert_eq!(check("v2:40 = fx.toi32 v0, v0, v1"), []);
    assert_eq!(check("v2:32 = fx.toi32 v0, v0, v1"), [Rule::BadResultType]);
    assert_eq!(check("v2:16 = fx.toi8 v0, v0, v1"), []);
    assert_eq!(check("v2:24 = fx.toi16 v0, v0, v1"), []);
    assert_eq!(check("v2:40 = fx.tof32 v0, v0, v1"), []);
    assert_eq!(check("v2:72 = fx.tof64 v0, v0, v1"), []);
    assert_eq!(check("v2:64 = fx.tof64 v0, v0, v1"), [Rule::BadResultType]);
    // Operands: 80, 80, 32 bits, even for a unary function.
    assert_eq!(check("v2:88 = fx.add v8, v0, v1"), [Rule::OperandType]);
    assert_eq!(check("v2:88 = fx.add v0, v8, v1"), [Rule::OperandType]);
    assert_eq!(check("v2:88 = fx.add v0, v0, v8"), [Rule::OperandType]);
    assert_eq!(check("v2:88 = fx.add v0, v0, v0"), [Rule::OperandType]);
    assert_eq!(check("v2:88 = fx.sqrt v9, v0, v1"), [Rule::OperandType]);
    assert_eq!(check("v2:88 = fx.add v10, v0, v1"), [Rule::OperandType]);
    // A binary32/binary64 float op is not an fx: the old ops still reject 80 bits.
    assert_eq!(check("v2:80 = fadd v0, v0"), [Rule::BadResultType]);
    // No lanes, no stray aux word: the parser rejects the first, the encoding cannot hold the second.
}

#[test]
fn a_bad_sub_kind_is_rejected() {
    let mut func = Function::new(&ISA);
    let block = func.add_block();
    let mut builder = Builder::new(&mut func);
    builder.switch_to(block);
    let a = builder.const_value(&ext(ONE));
    let c = builder.iconst(Ty::I32, 0);
    builder.trap(TrapKind::Halt);
    // Kind 21 and above name no function (the field holds 0 to 31). The builder's own check
    // would refuse the instruction in a debug build, so it goes in by hand.
    let bad = func.push_inst(
        block,
        InstData::ternary(Op::FExt, Sub::kind_only(21), Ty::bits_of(88), a, a, c),
        SYNTHETIC,
    );
    assert_eq!(check_inst(&func, bad), Err(Rule::BadSubKind));
}

#[test]
fn it_is_pure_and_not_lane_capable() {
    assert!(Op::FExt.is_pure());
    assert!(!Op::FExt.is_lane_capable());
    assert!(!Op::FExt.may_trap());
    assert!(!Op::FExt.is_void());
    assert_eq!(Op::FExt.name(), "fx");
    assert_eq!(Op::FExt.shape(), Shape::Fixed(3));
    assert_eq!(Op::FExt.sub_kind(), SubKind::Fx);
    assert_eq!(FxFn::ALL.len(), 21);
    // Appended after every other op: no existing discriminant moved.
    assert_eq!(Op::FExt as usize, Op::ALL.len() - 1);
    assert_eq!(Op::Unreachable as usize, Op::ALL.len() - 2);
}
