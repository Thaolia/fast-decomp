//! `fuse_zero_tests`: two adjacent 32-bit loads ored and compared with zero are one 64-bit load
//! compared with zero, and nothing else is.

use fd_ir::test_isa::{self, SP};
use fd_ir::{Function, parse, print_canonical, verify};
use fd_opt::equiv::{EquivChecker, EquivOptions};
use fd_opt::{WideScratch, fuse_zero_tests};

fn function(body: &str) -> Function {
    let mut text = String::from("func @0x0 isa=test form=ssa {\nb0:\n");
    for line in body.split(';') {
        text.push_str(line.trim());
        text.push('\n');
    }
    text.push_str("}\n");
    parse(&text, &test_isa::ISA).unwrap_or_else(|error| panic!("{error}\n{text}"))
}

fn canonical(func: &Function) -> String {
    let mut text = String::new();
    print_canonical(func, &mut text);
    text
}

/// Runs the pass on `before`, checks the result verifies and is equivalent to the input, and
/// returns it compacted with the number of tests rewritten.
fn fused(before: &str, avoid_stack: bool) -> (Function, u32) {
    let before = function(before);
    verify(&before).unwrap_or_else(|v| panic!("input does not verify: {}", v[0]));
    let mut work = before.clone();
    let count = fuse_zero_tests(&mut work, avoid_stack.then_some(SP), &mut WideScratch::new());
    let mut after = Function::new(&test_isa::ISA);
    work.compact_into(&mut after);
    verify(&after).unwrap_or_else(|v| panic!("result does not verify: {}\n{}", v[0], canonical(&after)));
    let options = EquivOptions { runs: 64, ..EquivOptions::default() };
    if let Err(mismatch) = EquivChecker::new().check(&before, &after, &options) {
        panic!("{mismatch}\n--- before\n{}--- after\n{}", canonical(&before), canonical(&after));
    }
    (after, count)
}

#[track_caller]
fn rule(before: &str, expected: &str) {
    let (after, count) = fused(before, true);
    let expected = function(expected);
    assert_eq!(count, 1, "{}", canonical(&after));
    assert!(
        after.structural_eq(&expected),
        "--- got\n{}--- expected\n{}",
        canonical(&after),
        canonical(&expected)
    );
}

#[track_caller]
fn unchanged(before: &str) {
    let (after, count) = fused(before, true);
    assert_eq!(count, 0, "{}", canonical(&after));
    assert!(after.structural_eq(&function(before)), "{}", canonical(&after));
}

const HALVES: &str = "v0:64 = entryreg r1; v1:64 = const 8; v2:64 = add v0, v1; v3:32 = load v2; \
                      v4:64 = const 12; v5:64 = add v0, v4; v6:32 = load v5";

#[test]
fn two_adjacent_loads_ored_and_tested_are_one_wide_load() {
    for (cc, name) in [("eq", "eq"), ("ne", "ne")] {
        rule(
            &format!("{HALVES}; v7:32 = or v3, v6; v8:32 = const 0; v9:1 = {cc} v7, v8; return [zf=v9]"),
            &format!(
                "v0:64 = entryreg r1; v1:64 = const 8; v2:64 = add v0, v1; v3:64 = load v2; \
                 v4:64 = const 0; v5:1 = {name} v3, v4; return [zf=v5]"
            ),
        );
    }
}

#[test]
fn the_order_of_the_halves_does_not_matter() {
    // The load at the higher address first, and the or's operands the other way.
    rule(
        "v0:64 = entryreg r1; v1:64 = const 12; v2:64 = add v0, v1; v3:32 = load v2; \
         v4:64 = const 8; v5:64 = add v0, v4; v6:32 = load v5; v7:32 = or v6, v3; v8:32 = const 0; \
         v9:1 = eq v7, v8; return [zf=v9]",
        "v0:64 = entryreg r1; v1:64 = const 8; v2:64 = add v0, v1; v3:64 = load v2; v4:64 = const 0; \
         v5:1 = eq v3, v4; return [zf=v5]",
    );
}

#[test]
fn a_base_with_no_offset_on_one_side_is_adjacent_too() {
    rule(
        "v0:64 = entryreg r1; v1:32 = load v0; v2:64 = const 4; v3:64 = add v0, v2; v4:32 = load v3; \
         v5:32 = or v1, v4; v6:32 = const 0; v7:1 = eq v5, v6; return [zf=v7]",
        "v0:64 = entryreg r1; v1:64 = load v0; v2:64 = const 0; v3:1 = eq v1, v2; return [zf=v3]",
    );
}

#[test]
fn pure_operations_and_loads_between_the_two_loads_are_fine() {
    let (after, count) = fused(
        "v0:64 = entryreg r1; v1:64 = const 8; v2:64 = add v0, v1; v3:32 = load v2; v10:64 = entryreg r2; \
         v11:32 = load v10; v4:64 = const 12; v5:64 = add v0, v4; v6:32 = load v5; v7:32 = or v3, v6; \
         v8:32 = const 0; v9:1 = eq v7, v8; v12:32 = add v11, v7; v13:64 = zext v12; return [zf=v9, r0=v13]",
        true,
    );
    // (`v7` is used again, so the or stays: nothing is fused.)
    assert_eq!(count, 0, "{}", canonical(&after));
    let (after, count) = fused(
        "v0:64 = entryreg r1; v1:64 = const 8; v2:64 = add v0, v1; v3:32 = load v2; v10:64 = entryreg r2; \
         v11:32 = load v10; v4:64 = const 12; v5:64 = add v0, v4; v6:32 = load v5; v7:32 = or v3, v6; \
         v8:32 = const 0; v9:1 = eq v7, v8; v12:64 = zext v11; return [zf=v9, r0=v12]",
        true,
    );
    assert_eq!(count, 1, "{}", canonical(&after));
    let text = canonical(&after);
    assert!(text.contains(":64 = load") && !text.contains(" or "), "{text}");
}

#[test]
fn a_store_between_the_loads_keeps_them() {
    unchanged(
        "v0:64 = entryreg r1; v1:64 = const 8; v2:64 = add v0, v1; v3:32 = load v2; v10:64 = entryreg r2; \
         v11:32 = const 0; store v10, v11; v4:64 = const 12; v5:64 = add v0, v4; v6:32 = load v5; \
         v7:32 = or v3, v6; v8:32 = const 0; v9:1 = eq v7, v8; return [zf=v9]",
    );
    // The same with the loads the other way round: the store lies between them in both orders.
    unchanged(
        "v0:64 = entryreg r1; v4:64 = const 12; v5:64 = add v0, v4; v6:32 = load v5; v10:64 = entryreg r2; \
         v11:32 = const 0; store v10, v11; v1:64 = const 8; v2:64 = add v0, v1; v3:32 = load v2; \
         v7:32 = or v3, v6; v8:32 = const 0; v9:1 = eq v7, v8; return [zf=v9]",
    );
}

#[test]
fn a_store_after_the_loads_and_before_the_test_is_fine() {
    let (after, count) = fused(
        &format!(
            "{HALVES}; v10:64 = entryreg r2; v11:32 = const 0; store v10, v11; v7:32 = or v3, v6; \
             v8:32 = const 0; v9:1 = eq v7, v8; return [zf=v9]"
        ),
        true,
    );
    // The wide load stands where the later load stood, before the store.
    assert_eq!(count, 1, "{}", canonical(&after));
    let text = canonical(&after);
    assert!(text.find("load").unwrap() < text.find("store").unwrap(), "{text}");
}

#[test]
fn what_is_not_a_zero_test_of_adjacent_halves_stays() {
    // Not adjacent.
    unchanged(
        "v0:64 = entryreg r1; v1:64 = const 8; v2:64 = add v0, v1; v3:32 = load v2; v4:64 = const 16; \
         v5:64 = add v0, v4; v6:32 = load v5; v7:32 = or v3, v6; v8:32 = const 0; v9:1 = eq v7, v8; \
         return [zf=v9]",
    );
    // Not a test with zero.
    unchanged(&format!("{HALVES}; v7:32 = or v3, v6; v8:32 = const 1; v9:1 = eq v7, v8; return [zf=v9]"));
    // Not a comparison for equality.
    unchanged(&format!("{HALVES}; v7:32 = or v3, v6; v8:32 = const 0; v9:1 = ult v7, v8; return [zf=v9]"));
    // The or as a value.
    let value = format!("{HALVES}; v7:32 = or v3, v6; v8:64 = zext v7; return [r0=v8]");
    unchanged(&value);
    // A half that something else uses.
    unchanged(&format!(
        "{HALVES}; v7:32 = or v3, v6; v8:32 = const 0; v9:1 = eq v7, v8; v10:64 = zext v3; \
         return [zf=v9, r0=v10]"
    ));
    // Loads of other widths.
    unchanged(
        "v0:64 = entryreg r1; v3:16 = load v0; v4:64 = const 2; v5:64 = add v0, v4; v6:16 = load v5; \
         v7:16 = or v3, v6; v8:16 = const 0; v9:1 = eq v7, v8; return [zf=v9]",
    );
}

#[test]
fn addresses_derived_from_the_stack_pointer_are_left_to_the_stack_analysis() {
    let body = "v0:64 = entryreg sp; v1:64 = const 8; v2:64 = add v0, v1; v3:32 = load v2; \
                v4:64 = const 12; v5:64 = add v0, v4; v6:32 = load v5; v7:32 = or v3, v6; \
                v8:32 = const 0; v9:1 = eq v7, v8; return [zf=v9]";
    unchanged(body);
    let (_, count) = fused(body, false);
    assert_eq!(count, 1);
}
