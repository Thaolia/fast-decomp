//! The whole pipeline on Amiga Hunk files: the fixtures of `fd-image` (`tests/fixtures/amiga`,
//! assembled and linked by vasm and vlink from the sources next to them).

use fd_pipeline::{
    FuncId, FuncOptions, MemorySink, Options, RunOptions, Selector, Session, State, VerifyOptions,
};

fn open(name: &str) -> Session {
    let path = format!("{}/../fd-image/tests/fixtures/amiga/{name}", env!("CARGO_MANIFEST_DIR"));
    fd_pipeline::open(&path, &Options { jobs: 2, ..Options::default() })
        .unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn id(session: &Session, name: &str) -> FuncId {
    session.select(Selector::Name(name)).unwrap_or_else(|e| panic!("{name}: {e:?}"))
}

fn text(session: &Session, name: &str) -> String {
    let mut worker = session.new_worker();
    let output = session.decompile_one(id(session, name), &mut worker, &FuncOptions::default());
    assert_eq!(output.state, State::Ok, "{name}");
    output.text.to_string()
}

/// The C function after the header comment.
fn body(text: &str) -> &str {
    &text[text.find("\n// 0x").expect("the function") + 1..]
}

/// `start` (6 instructions) loads a buffer address in `d0`, calls `helper` with it and returns 0;
/// `helper` stores its `d0` argument in the buffer's second long.
#[test]
fn an_executable_decompiles_to_what_its_source_says() {
    let session = open("prog");
    assert_eq!(
        body(&text(&session, "start")),
        "// 0x200008 start (28 bytes)\n// likely: the result (heuristic)\nuint32_t start(void)\n{\n    helper(0x200058);\n    return 0;\n}\n"
    );
    let helper = text(&session, "helper");
    assert!(helper.contains("signature: void helper(i32 a0@d0)"), "{helper}");
    let helper = body(&helper);
    assert!(helper.contains("*(uint32_u *)&g_20005c = a1;"), "{helper}");
    assert!(helper.contains("void helper(uint32_t a1)"), "{helper}");
}

#[test]
fn verification_and_disassembly_work_on_m68k() {
    let session = open("prog");
    let verify = RunOptions {
        func: FuncOptions {
            verify: Some(VerifyOptions { equiv_runs: 8, ..VerifyOptions::default() }),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut sink = MemorySink::default();
    let stats = session.run(&verify, &mut sink).expect("run");
    assert_eq!((stats.verify_failures(), stats.internal_errors()), (0, 0));
    assert_eq!(sink.texts().count(), 2);

    let mut disassembly = String::new();
    session.disassemble(id(&session, "start"), &mut disassembly).expect("disasm");
    assert!(disassembly.contains("  0x200008  41f900200044            lea $200044.l, a0\n"), "{disassembly}");
    assert!(disassembly.contains("jsr $200024.l    ; helper\n"), "{disassembly}");
    assert!(disassembly.contains("  end: return\n"), "{disassembly}");
}

/// The functions a disk library announces are found and named from its resident tags.
#[test]
fn library_vectors_are_functions() {
    let session = open("lib");
    for name in ["sample_init", "sample_Open", "sample_Close", "sample_lvo_30", "sample_resource_init"] {
        id(&session, name);
    }
    let add = text(&session, "sample_lvo_30");
    assert!(add.contains("return"), "{add}");
}

/// `sub sp,#n` on a 32-bit stack pointer adds `$FFFFFFF4`: a negative offset, not a distance of
/// four gigabytes. Frames and pushed registers are the function's own, not arguments of its
/// caller, and the saved registers are not part of what the text says.
#[test]
fn a_32_bit_stack_pointer_moves_down_by_signed_offsets() {
    let session = open("calc");
    for name in ["_sum", "_fact"] {
        let text = text(&session, name);
        assert!(!text.contains("stack_arg_10737"), "{name}: {text}");
        assert!(!text.contains("at entry"), "{name}: {text}");
    }
    // `sum(const long *p, long n)`: two stack arguments, four bytes each, read in a loop.
    let sum = text(&session, "_sum");
    assert!(sum.contains("8 bytes of stack arguments"), "{sum}");
    assert!(sum.contains("*(uint32_u *)"), "{sum}");
}

/// What the C compilers for the Amiga emit: arguments pushed on the stack, one long each, and
/// the scratch registers `d0 d1 a0 a1` no part of the parameter list (a library function names
/// its register arguments, a C function has none).
#[test]
fn stacked_arguments_are_four_bytes_each_and_registers_are_not_parameters() {
    let session = open("calc");
    let max = text(&session, "_max");
    assert!(max.contains("signature: i32@d0 _max(i32 a0@stack+0x4, i32 a1@stack+0x8)"), "{max}");
    assert!(!max.contains("unused"), "{max}");
    assert!(body(&max).contains("uint32_t _max(uint32_t a1, uint32_t a2)\n{"), "{max}");
    let sum = text(&session, "_sum");
    assert!(sum.contains("_sum(i32 a0@stack+0x4, i32 a1@stack+0x8)"), "{sum}");
    assert!(body(&sum).contains("uint32_t _sum(uint32_t a1, uint32_t a2)"), "{sum}");
}

/// The arguments a caller pushes before `bsr` are the callee's parameters, in order.
#[test]
fn pushed_arguments_become_the_arguments_of_the_call() {
    let session = open("calc");
    let clamp = text(&session, "_clamp");
    assert!(body(&clamp).contains("return _max(0, a1);"), "{clamp}");
    let store = text(&session, "_store_fact");
    let store = body(&store);
    assert!(store.contains("v2 = _fact(a2);"), "{store}");
    assert!(store.contains("*(uint32_u *)v1 = v2;"), "{store}");
    // `mulu.w d2,d0` after a recursive call: the callee's result, read as a word.
    let fact = text(&session, "_fact");
    let fact = body(&fact);
    assert!(fact.contains("uint32_t _fact(uint32_t a1)"), "{fact}");
    assert!(fact.contains("(uint16_t)v1 * (uint32_t)(uint16_t)_fact(v1 - 1)"), "{fact}");
}

/// The frame-aware equivalence check runs in the address space of the ISA: with a 32-bit stack
/// pointer its stack window must not wrap around address 0, or the stores the analysis removes
/// (saved registers, `link` frames) are compared and reported as differences.
#[test]
fn frames_verify_with_a_32_bit_stack_pointer() {
    let session = open("calc");
    let verify = RunOptions {
        func: FuncOptions {
            verify: Some(VerifyOptions { equiv_runs: 8, ..VerifyOptions::default() }),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut sink = MemorySink::default();
    let stats = session.run(&verify, &mut sink).expect("run");
    assert_eq!((stats.verify_failures(), stats.internal_errors()), (0, 0));
    assert_eq!(sink.texts().count(), 5);
}

/// `pick` is a switch compiled to a table of 16-bit offsets behind an unsigned guard
/// (`switch.s`): discovery must find the table and its four cases, which no instruction reaches
/// but through the `jmp`.
#[test]
fn a_switch_compiled_to_a_jump_table_is_recovered() {
    let session = open("switch");
    assert_eq!(session.program().stats().jump_tables, 10, "one table in each of the ten `pick`s");
    assert_eq!(session.program().stats().jump_tables_unproven, 0, "their bounds are proven by the guards");
    assert_eq!(session.program().functions().count(), 10, "the cases are part of the `pick`s");
    let c = text(&session, "_pick");
    assert!(c.contains("switch"), "{c}");
    for value in ["10", "20", "30", "40"] {
        assert!(c.contains(&format!("return {value}")) || c.contains(&format!("= {value};")), "{value}: {c}");
    }
    assert!(!c.contains("unresolved"), "{c}");
}

/// FileComp's compiler reads the entry through a word index and takes the offsets from the table's address plus
/// two (`pick8` of `switch.s`, the layout of FileComp): the table is found, bounded by its guard,
/// and its four cases are the function's.
#[test]
fn a_table_of_offsets_from_the_jump_is_recovered() {
    let session = open("switch");
    let c = text(&session, "_pick8");
    assert!(c.contains("switch"), "{c}");
    for value in ["101", "102", "103", "104"] {
        assert!(c.contains(&format!("return {value}")) || c.contains(&format!("= {value};")), "{value}: {c}");
    }
    assert!(!c.contains("unresolved"), "{c}");
}

/// A guard that is signed on both sides (`sub.l d1,d0 ; bmi` and `cmpi.l #n,d0 ; bge`) bounds the
/// table as well: the subtraction leaves the selector non-negative, so the signed bound is an
/// unsigned one (`pick9` of `switch.s`, a switch over a range of characters).
#[test]
fn a_guard_signed_on_both_sides_bounds_the_table() {
    let session = open("switch");
    assert_eq!(session.program().stats().jump_tables_unproven, 0, "every bound is proven by its guard");
    let c = text(&session, "_pick9");
    assert!(c.contains("switch"), "{c}");
    for value in ["111", "112", "113", "114"] {
        assert!(c.contains(&format!("return {value}")) || c.contains(&format!("= {value};")), "{value}: {c}");
    }
    assert!(!c.contains("unresolved"), "{c}");
}

/// A guard on the low byte reaches the index through `andi.l #$ff,d0`, which keeps that byte and
/// clears the rest, as it does through `moveq #0,d0 ; move.b d1,d0` (`pick10` of `switch.s`, the
/// way GCC compiles a switch on `n & 7`).
#[test]
fn a_byte_guard_reaches_the_index_through_a_mask() {
    let session = open("switch");
    assert_eq!(session.program().stats().jump_tables_unproven, 0, "every bound is proven by its guard");
    let c = text(&session, "_pick10");
    assert!(c.contains("switch"), "{c}");
    for value in ["121", "122", "123", "124", "125"] {
        assert!(c.contains(&format!("return {value}")) || c.contains(&format!("= {value};")), "{value}: {c}");
    }
    assert!(!c.contains("unresolved"), "{c}");
}

/// A function that ends in a call that does not return is followed by a `nop` and a zero word that
/// fill up to the next function (GCC's layout); the next function, reached only through a pointer,
/// is not part of the first (`filler.s`).
#[test]
fn alignment_filler_after_a_call_ends_the_function() {
    let session = open("filler");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries, [0x200008, 0x200016, 0x200024, 0x200030], "start, usage, seven, exit");
}

/// SAS/C skips an instruction with `cmpi.w #imm,d0` whose immediate is that instruction, and a
/// branch lands on the immediate: an entry in the middle of another instruction is a function of
/// its own (`skip.s`).
#[test]
fn a_branch_into_an_immediate_enters_a_function_of_its_own() {
    let session = open("skip");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries, [0x200008, 0x200012], "check, and the `moveq #0,d0` inside its `cmpi.w`");
}

/// A function entered by a jump from another one is code of the jumper until something calls it
/// or takes its address: `_t` is called by `_b`, found later, and `_u` is loaded by `_e`
/// (`tail.s`).
#[test]
fn code_that_is_jumped_to_and_later_called_or_loaded_is_a_function() {
    let session = open("tail");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries, [0x200008, 0x20000e, 0x20001a, 0x20001e, 0x200022, 0x20002e, 0x200032]);
}

/// A right shift of a 32-bit register is a 32-bit shift in the text: the lifter widens the
/// operand to get the bit shifted out into the carry, and the widening does not show (`bits.s`).
#[test]
fn right_shifts_of_a_long_are_not_widened_in_the_text() {
    let session = open("bits");
    for (name, expected) in [
        ("_hi24", "return a1 >> 8;"),
        ("_top", "return a1 >> 31;"),
        ("_lo", "return a1 << 4;"),
        ("_sar", "return (int32_t)a1 >> 3;"),
    ] {
        let text = text(&session, name);
        assert!(text.contains(expected), "{name}: {text}");
        assert!(!text.contains("uint64_t"), "{name}: {text}");
    }
}

/// A routine that ends in `jmp -n(a0)` through a library base is a tail call of the library
/// function: it returns what that function returns, and its callers get the result as a value, not
/// through an output parameter (`libjmp.s`).
#[test]
fn a_jump_through_a_library_vector_is_a_tail_call() {
    let session = open("libjmp");
    let mul = text(&session, "_mul");
    assert!(mul.contains("return ((fn_t)(v1 - 138))(a1, a2, v1)"), "{mul}");
    assert!(!mul.contains("__indirect_jump"), "{mul}");
    let square = text(&session, "_square");
    assert!(square.contains("return _mul(v1, v1);"), "{square}");
    assert!(!square.contains("/*out"), "{square}");
}

/// A caller that reads `d1` after a call gets the value the callee left there (the second half of
/// a `long long`), not a clobbered register (`pair.s`).
#[test]
fn the_second_result_register_is_a_result() {
    let session = open("pair");
    let join = text(&session, "_join");
    assert!(join.contains("_split(a1, /*out d1*/ &v2)"), "{join}");
    assert!(join.contains("return v1 + v2;"), "{join}");
    assert!(!join.contains("__clobbered"), "{join}");
    assert!(join.contains("uint32_t _join(uint32_t a1)"), "{join}");
}

/// The callee of that call names the same output: its signature takes the pointer the caller
/// passes, and each return assigns it before returning the first register (`pair.s`).
#[test]
fn the_second_result_register_is_an_output_parameter_of_the_callee() {
    let session = open("pair");
    let split = text(&session, "_split");
    assert!(split.contains("uint32_t _split(uint32_t a1, uint32_t *out_d1)"), "{split}");
    assert!(split.contains("*out_d1 = v1 & 0xffff;"), "{split}");
    assert!(split.contains("signature: i32@d0:d1 _split("), "{split}");
    assert!(!split.contains("__regs"), "{split}");
}

/// A computed pair, a caller that reads only the first register, a leftover constant in `d1`,
/// calls that hand a pair on and a routine that returns the pair on two paths (`pairs.s`).
#[test]
fn a_pair_is_printed_the_same_way_on_both_sides_of_a_call() {
    let session = open("pairs");
    let mk = text(&session, "_mk");
    assert!(mk.contains("uint32_t _mk(uint32_t a1, uint32_t a2, uint32_t *out_d1)"), "{mk}");
    assert!(mk.contains("*out_d1 = v2 - v1;") && mk.contains("return v1 + v2;"), "{mk}");
    // The caller reads d0 only: the call still passes the slot, with no variable behind it.
    let sum = text(&session, "_sum");
    assert!(sum.contains("uint32_t _sum(uint32_t a1, uint32_t a2)"), "{sum}");
    assert!(sum.contains("return _mk(a1, a2, /*out d1*/ NULL) + 1;"), "{sum}");
    // A constant left in d1 is no second result.
    let zero1 = text(&session, "_zero1");
    assert!(zero1.contains("uint32_t _zero1(uint32_t a1)") && !zero1.contains("out_d1"), "{zero1}");
    // A call whose results the function returns unchanged, and a tail call, hand the pair on.
    let wrap = text(&session, "_wrap");
    assert!(wrap.contains("uint32_t _wrap(uint32_t a1, uint32_t a2, uint32_t *out_d1)"), "{wrap}");
    assert!(wrap.contains("_mk(a1, a2, /*out d1*/ &v2);") && wrap.contains("*out_d1 = v2;"), "{wrap}");
    let fwd = text(&session, "_fwd");
    assert!(fwd.contains("uint32_t _fwd(uint32_t a1, uint32_t a2, uint32_t *out_d1)"), "{fwd}");
    assert!(fwd.contains("return _mk(a1, a2, /*out d1*/ out_d1);"), "{fwd}");
    let pick = text(&session, "_pick");
    assert!(pick.contains("uint32_t *out_d1)"), "{pick}");
    assert_eq!(pick.matches("*out_d1 = ").count(), 2, "{pick}");
}

/// A whole-program run of `name`: return demand is computed, and texts are the final ones.
fn whole_program(name: &str) -> (Session, MemorySink) {
    let session = open(name);
    let mut sink = MemorySink::default();
    session.run(&RunOptions::default(), &mut sink).expect("run");
    (session, sink)
}

fn final_text(session: &Session, sink: &MemorySink, name: &str) -> String {
    sink.text(id(session, name)).unwrap_or_else(|| panic!("{name}: no text")).to_string()
}

/// A caller that uses the second register after the call is the evidence that its callee
/// returns a pair, even when the callee's own code shows no value made for the caller (here `d1`
/// is the value `d0` is computed from): the callee takes the output pointer, every caller passes
/// one, a caller that ignores the half passes `NULL` (`pairs2.s`).
#[test]
fn a_caller_that_reads_the_second_register_makes_its_callee_a_pair() {
    let (session, sink) = whole_program("pairs2");
    let wide = final_text(&session, &sink, "_wide");
    assert!(wide.contains("uint32_t _wide(uint32_t a1, uint32_t *out_d1)"), "{wide}");
    assert!(wide.contains("*out_d1 = v1;") && wide.contains("return v1 << 1;"), "{wide}");
    assert!(wide.contains("signature: i32@d0:d1 _wide("), "{wide}");
    let sumw = final_text(&session, &sink, "_sumw");
    assert!(sumw.contains("_wide(a1, /*out d1*/ &v2)"), "{sumw}");
    assert!(sumw.contains("return v1 + v2;"), "{sumw}");
    let incw = final_text(&session, &sink, "_incw");
    assert!(incw.contains("_wide(a1, /*out d1*/ NULL) + 1"), "{incw}");
}

/// A read the call itself may make (an indirect call reads every register) is no evidence, and a
/// function that returns with `d1` as it came in on some path does not define it (`pairs2.s`).
#[test]
fn a_likely_read_and_an_untouched_path_make_no_pair() {
    let (session, sink) = whole_program("pairs2");
    for name in ["_wide2", "_maybe"] {
        let text = final_text(&session, &sink, name);
        assert!(!text.contains("out_d1"), "{name}: {text}");
    }
    let lik = final_text(&session, &sink, "_lik");
    assert!(!lik.contains("/*out"), "{lik}");
}

/// A chain of tail calls ends in a function whose only evidence is a reader of the chain's first
/// link: each link takes the pointer and hands it on (`pairs2.s`).
#[test]
fn a_tail_call_chain_carries_the_second_register() {
    let (session, sink) = whole_program("pairs2");
    for (name, callee) in [("_tc1", "_wide3"), ("_tc2", "_tc1")] {
        let text = final_text(&session, &sink, name);
        assert!(text.contains(&format!("uint32_t {name}(uint32_t a1, uint32_t *out_d1)")), "{text}");
        assert!(text.contains(&format!("return {callee}(a1 + 1, /*out d1*/ out_d1);")), "{text}");
    }
    let wide3 = final_text(&session, &sink, "_wide3");
    assert!(wide3.contains("uint32_t *out_d1)") && wide3.contains("*out_d1 = v1;"), "{wide3}");
    let tcuse = final_text(&session, &sink, "_tcuse");
    assert!(tcuse.contains("_tc2(a1, /*out d1*/ &v2)") && tcuse.contains("return v1 + v2;"), "{tcuse}");
}

/// A pair that calls itself and uses both halves of the call (`d0 = fib(n)`, `d1 = fib(n - 1)`)
/// is a pair like any other: the recursive call passes the pointer of its own variable
/// (`pairs2.s`).
#[test]
fn a_recursive_pair_uses_both_halves_of_its_call() {
    let (session, sink) = whole_program("pairs2");
    let fibp = final_text(&session, &sink, "_fibp");
    assert!(fibp.contains("uint32_t _fibp(uint32_t a1, uint32_t *out_d1)"), "{fibp}");
    assert!(fibp.contains("_fibp(v1 - 1, /*out d1*/ &v3)"), "{fibp}");
    assert_eq!(fibp.matches("*out_d1 = ").count(), 2, "{fibp}");
    let fibsum = final_text(&session, &sink, "_fibsum");
    assert!(fibsum.contains("_fibp(a1, /*out d1*/ &v2)"), "{fibsum}");
}

/// A call through a pointer hands on what the call left in both registers: a function that only
/// returns it and whose callers read the second one is a pair; the pointer is passed on
/// (`pairs2.s`).
#[test]
fn an_unknown_call_returned_as_it_is_hands_on_both_registers() {
    let (session, sink) = whole_program("pairs2");
    let viaptr = final_text(&session, &sink, "_viaptr");
    assert!(viaptr.contains("uint32_t *out_d1)"), "{viaptr}");
    assert!(viaptr.contains("/*out d1*/ &v3") && viaptr.contains("*out_d1 = v3;"), "{viaptr}");
    let useptr = final_text(&session, &sink, "_useptr");
    assert!(useptr.contains("_viaptr(a1, _wide, /*out d1*/ &v2)"), "{useptr}");
}

/// A call through a register that holds the callee's address is lifted with the ABI's defaults,
/// the text calls the callee by name: it passes the output argument of a pair all the same
/// (`pairs2.s`).
#[test]
fn a_call_through_a_register_passes_the_output_of_a_pair() {
    let (session, sink) = whole_program("pairs2");
    let cptr = final_text(&session, &sink, "_cptr");
    assert!(cptr.contains("_wide(/*out d1*/ &v2)") && cptr.contains("return v1 + v2;"), "{cptr}");
    let cptr2 = final_text(&session, &sink, "_cptr2");
    assert!(cptr2.contains("_wide(/*out d1*/ NULL)"), "{cptr2}");
}

/// The top-level arguments of the call whose opening parenthesis is at `open`.
fn call_arguments(text: &str, open: usize) -> Vec<&str> {
    let (mut depth, mut start, mut args) = (0, open + 1, Vec::new());
    for (i, c) in text[open..].char_indices().map(|(i, c)| (open + i, c)) {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => {
                depth -= 1;
                if depth == 0 {
                    args.push(text[start..i].trim());
                    return args;
                }
            }
            ',' if depth == 1 => {
                args.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    panic!("a call without its closing parenthesis");
}

/// The two sides of every call agree: a call of a function that takes `out_d1` passes the
/// argument (`&v`, `NULL` or `out_d1`), a call of any other function does not pass `NULL` or
/// `out_d1`.
fn assert_calls_agree(name: &str) {
    let (_, sink) = whole_program(name);
    let texts: Vec<&str> = sink.texts().map(|(_, t)| body(t)).collect();
    let signature = |text: &str| {
        let head = text.lines().find(|l| l.contains('(') && !l.starts_with("//")).expect("a signature");
        (head[..head.find('(').unwrap()].rsplit(' ').next().unwrap().to_string(), head.contains("*out_d1"))
    };
    let functions: Vec<(String, bool)> = texts.iter().map(|t| signature(t)).collect();
    for text in &texts {
        for (open, _) in text.match_indices('(') {
            let callee = text[..open].rsplit(|c: char| !(c.is_alphanumeric() || c == '_')).next().unwrap();
            let line = &text[text[..open].rfind('\n').map_or(0, |i| i + 1)..];
            if line.starts_with("uint32_t ") || line.starts_with("void ") {
                continue;
            }
            let Some(&(_, pair)) = functions.iter().find(|f| f.0 == callee) else { continue };
            let args = call_arguments(text, open);
            let out = args.iter().find(|a| a.starts_with("/*out d1*/"));
            if pair {
                assert!(out.is_some(), "{name}: a call of the pair {callee} without it: {args:?}");
            } else {
                assert!(
                    out.is_none_or(|a| a["/*out d1*/".len()..].trim_start().starts_with('&')),
                    "{name}: a call of {callee}, no pair, passes {out:?}"
                );
            }
        }
    }
}

#[test]
fn the_two_sides_of_a_call_agree_on_the_pair_fixtures() {
    for name in ["pair", "pairs", "pairs2"] {
        assert_calls_agree(name);
    }
}

/// The text of every pair routine passes the equivalence check, the second register included.
#[test]
fn the_pair_fixtures_verify() {
    for name in ["pair", "pairs", "pairs2"] {
        let session = open(name);
        let verify = RunOptions {
            func: FuncOptions {
                verify: Some(VerifyOptions { equiv_runs: 200, ..VerifyOptions::default() }),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut sink = MemorySink::default();
        let stats = session.run(&verify, &mut sink).expect("run");
        assert_eq!((stats.verify_failures(), stats.internal_errors()), (0, 0), "{name}");
    }
}

/// A `long long` field tested against zero is loaded as two longs and ored (`move.l 8(a0),d0 ;
/// or.l 12(a0),d0`): the test is one 64-bit load (`wide.s`).
#[test]
fn a_64_bit_field_tested_against_zero_is_one_wide_load() {
    let session = open("wide");
    let branch = text(&session, "_branch");
    assert!(body(&branch).contains("if (*(uint64_u *)(a1 + 8) == 0) {"), "{branch}");
    for (name, test) in [("_iszero", "== 0"), ("_nonzero", "!= 0")] {
        let text = text(&session, name);
        assert!(body(&text).contains(&format!("*(uint64_u *)(a1 + 8) {test}")), "{text}");
        assert!(!text.contains("uint32_u"), "{text}");
    }
}

/// What is not that test stays two loads: the or used as a value, a store between the two loads
/// (that may write the second half), two addresses that are not adjacent (`wide.s`).
#[test]
fn two_loads_that_are_not_a_wide_zero_test_stay_two_loads() {
    let session = open("wide");
    for name in ["_ored", "_store_between", "_gap"] {
        let text = text(&session, name);
        assert!(!text.contains("uint64_u"), "{name}: {text}");
        assert_eq!(text.matches("*(uint32_u *)(v1 + ").count(), 2, "{name}: {text}");
    }
}

/// The text of the 64-bit zero tests passes the equivalence check (`wide.s`).
#[test]
fn the_wide_fixture_verifies() {
    let session = open("wide");
    let verify = RunOptions {
        func: FuncOptions {
            verify: Some(VerifyOptions { equiv_runs: 200, ..VerifyOptions::default() }),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut sink = MemorySink::default();
    let stats = session.run(&verify, &mut sink).expect("run");
    assert_eq!((stats.verify_failures(), stats.internal_errors()), (0, 0));
}

/// A word pushed on the stack is two bytes, not a slot of four: the argument after it is two bytes
/// late (`word.s`). The analysis counts slots of four bytes, so it cannot place that argument; the
/// callee's stack parameters and the call that pushes the word say they are guessed, and the
/// header says why, instead of printing the positions as proven.
#[test]
fn a_pushed_word_makes_the_stack_arguments_likely() {
    let session = open("word");
    let callee = text(&session, "_callee");
    assert!(callee.contains("diagnostics:") && callee.contains("not slots of 4 bytes"), "{callee}");
    assert!(callee.contains("[parameters likely"), "{callee}");
    assert!(callee.contains("; parameter a1, a2, a3 (heuristic)"), "{callee}");
    let caller = text(&session, "_caller");
    assert!(body(&caller).contains("_callee(") && body(&caller).contains(") /* likely */;"), "{caller}");
    // A callee that reads only the word at the start of its slot is not told from one that reads
    // the high half of a long: its own list stays proven. The caller that pushes the word says so.
    let wordonly = text(&session, "_wordonly");
    assert!(wordonly.contains("[parameters proven"), "{wordonly}");
    let callword = text(&session, "_callword");
    assert!(
        body(&callword).contains("_wordonly(") && body(&callword).contains(") /* likely */;"),
        "{callword}"
    );
    // A byte in the middle of a long is a field of it (`(x >> 16) & 255`), not a pushed byte.
    let midbyte = text(&session, "_midbyte");
    assert!(midbyte.contains("[parameters proven") && !midbyte.contains("diagnostics:"), "{midbyte}");
    // The slots of every other fixture stay proven.
    let calc = text(&open("calc"), "_max");
    assert!(calc.contains("[parameters proven"), "{calc}");
}

/// A string in the code hunk whose address the code loads is not a function: its bytes decode as
/// instructions whose branches land on odd addresses (`strcode.s`).
#[test]
fn a_string_in_the_code_hunk_is_not_a_function() {
    let session = open("strcode");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert!(!entries.contains(&0x20001a), "the string is no function: {entries:x?}");
    assert!(entries.contains(&0x200008) && entries.contains(&0x200022), "main and run: {entries:x?}");
}

/// A routine that calls the second instruction of another one, the end they share: that address is
/// a function, and the routine it was part of stops there (`shared.s`).
#[test]
fn a_call_into_the_middle_of_a_routine_splits_it() {
    let session = open("shared");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries, [0x200008, 0x20001e, 0x200024, 0x20002e], "main, div, the shared end, mod");
}

/// A routine that looked like data when it was found through a table, and that a function found in
/// the same round calls, is a function (`junk.s`).
#[test]
fn a_call_overrides_the_verdict_of_a_pointer_candidate() {
    let session = open("junk");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries, [0x200008, 0x20000c, 0x200016], "main, p, c");
}

/// Routines found later jump to the end of another one, which runs into it: the end is a function
/// of its own (`tailshare.s`: the handlers of a computed-goto interpreter and their dispatch code).
#[test]
fn code_that_other_functions_jump_to_is_a_function() {
    let session = open("tailshare");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries, [0x200008, 0x200018, 0x200022, 0x200026, 0x20002a], "main, go, d_, h0, h1");
}

/// Runs the fixture `name` with the frame check on 1000 random states and expects no failure.
fn assert_verifies(name: &str) {
    let session = open(name);
    let verify = RunOptions {
        func: FuncOptions {
            verify: Some(VerifyOptions { equiv_runs: 1000, ..VerifyOptions::default() }),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut sink = MemorySink::default();
    let stats = session.run(&verify, &mut sink).expect("run");
    assert_eq!((stats.verify_failures(), stats.internal_errors()), (0, 0));
}

/// A frame address with a signed index may reach the saved registers: the check starts from states
/// where the index leaves its array, and the saves are not promoted away under it (`index.s`).
#[test]
fn a_signed_index_into_the_frame_keeps_the_saved_registers() {
    assert_verifies("index");
}

/// A copy that runs past the end of a frame buffer reads the saved registers as they lie in memory,
/// most significant byte first: the check's seeded copy of them has the same byte order, so the
/// promoted version, which no longer stores them, reads what the original does (`strbuf.s`).
#[test]
fn a_copy_running_into_the_saved_registers_reads_them_in_memory_order() {
    assert_verifies("strbuf");
}

/// Messages kept in the code hunk after the calls that raise them (calls discovery cannot prove
/// never return) are data: their bytes decode as instructions that run across the next function and
/// call into the middle of it, which must leave every function whole, with none at an odd address
/// (`strfn.s`).
#[test]
fn a_message_after_a_call_is_not_code() {
    let session = open("strfn");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(
        entries,
        [0x200008, 0x200024, 0x20002c, 0x20006a, 0x2000c0],
        "main, error, check, again, tail"
    );
}

/// A routine whose last conditional jump leaves the function both ways (to shared code, and on into
/// the next entry) is still code: it is found only after the entry it runs into (`condout.s`).
#[test]
fn a_conditional_jump_that_leaves_both_ways_is_code() {
    let session = open("condout");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries, [0x200008, 0x200018, 0x200022, 0x200026, 0x20002e, 0x200034], "h2 is 0x20002e");
}

fn fixtures() -> String {
    format!("{}/../fd-image/tests/fixtures/amiga", env!("CARGO_MANIFEST_DIR"))
}

fn open_with_fd(name: &str) -> Session {
    let fixtures = fixtures();
    let options = Options { jobs: 2, fd_dir: Some(format!("{fixtures}/fd").into()), ..Options::default() };
    fd_pipeline::open(format!("{fixtures}/{name}"), &options).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn text_at(session: &Session, address: u64) -> String {
    let id = session.select(Selector::Address(fd_pipeline::Va(address))).expect("a function there");
    let mut worker = session.new_worker();
    let output = session.decompile_one(id, &mut worker, &FuncOptions::default());
    assert_eq!(output.state, State::Ok, "{address:#x}");
    output.text.to_string()
}

/// Without `.fd` files a library call is an indirect call to `a6 - n`: nothing says which
/// library `a6` holds (`libcall.s`).
#[test]
fn a_library_call_without_fd_files_is_an_indirect_call() {
    let session = open("libcall");
    let work = text(&session, "_work");
    assert!(work.contains("(fn_t)"), "{work}");
    assert!(!work.contains("Open("), "{work}");
}

/// `jsr -30(a6)` with `a6` loaded from `_DOSBase` is dos.library's `Open`, whose arguments are in
/// `d1` and `d2`; `Read` takes a third in `d3`, a register the convention's argument list does not
/// have, and the registers of the other calls are not read: `d0` holds nothing the call uses. The
/// calls stay `likely`: a name matched a file.
#[test]
fn a_library_call_through_a_named_global_gets_the_name_and_registers_of_its_fd_file() {
    let session = open_with_fd("libcall");
    let work = text(&session, "_work");
    assert_eq!(
        body(&work),
        "// 0x200040 _work (70 bytes)\n// likely: the result (heuristic)\nuint32_t _work(void)\n{\n    \
         uint32_t v1, v2;\n\n    v1 = Open(0x2000dc, 1005) /* likely */;\n    \
         v2 = Read(v1, &g_2000f8, 64) /* likely */;\n    Close(v1) /* likely */;\n    return v2;\n}\n"
    );
    // The header names the calls too.
    assert!(!work.contains("(indirect)"), "{work}");
    let main = text(&session, "_main");
    assert!(main.contains(" *   0x200014 OpenLibrary (library call, likely)\n"), "{main}");
}

/// `movea.l 4.w,a6` is exec's base: `OpenLibrary` takes its name in `a1` and the version in `d0`.
#[test]
fn the_base_pointer_at_address_4_is_exec() {
    let session = open_with_fd("libcall");
    let main = text(&session, "_main");
    assert!(main.contains("OpenLibrary(0x2000be, 36) /* likely */"), "{main}");
}

/// A stripped program has no name for its globals: the string given to `OpenLibrary` says which
/// library the result stored in one is (and a library that another file names stays unnamed).
#[test]
fn the_library_a_global_was_opened_as_names_the_calls_through_it() {
    let session = open_with_fd("libcall-stripped");
    let work = text_at(&session, 0x200040);
    assert!(work.contains("v1 = Open(0x2000dc, 1005) /* likely */;"), "{work}");
    assert!(work.contains("v2 = Read(v1, &g_2000f8, 64) /* likely */;"), "{work}");
    // `_GfxBase` is opened as "intuition.library" and nothing else says otherwise.
    let clash = text_at(&session, 0x2000ae);
    assert!(clash.contains("return OpenIntuition() /* likely */;"), "{clash}");
}

/// A global whose name says graphics and that was opened as intuition.library could be either: no
/// library is guessed, and the call stays an indirect one (`libcall.s`, `_clash`).
#[test]
fn a_global_that_two_sources_name_differently_is_not_resolved() {
    let session = open_with_fd("libcall");
    let clash = text(&session, "_clash");
    assert!(clash.contains("(fn_t)") && !clash.contains("OpenIntuition"), "{clash}");
    assert!(!clash.contains("BltBitMap"), "{clash}");
}

/// `a6` that the caller passes in says nothing about the library; and a routine that ends in
/// `jmp -36(a6)` through `_DOSBase` is a tail call of `Close`.
#[test]
fn a_base_that_is_not_known_stays_indirect_and_a_jump_through_a_known_one_is_a_tail_call() {
    let session = open_with_fd("libcall");
    let pass = text(&session, "_pass");
    assert!(pass.contains("(fn_t)") && !pass.contains("Open("), "{pass}");
    let close = text(&session, "_closeit");
    assert!(body(&close).contains("return Close(a1) /* likely */;"), "{close}");
}

/// The functions named by `.fd` files verify like any other (the frame and equivalence checks run
/// on the lifted calls with their register lists).
#[test]
fn the_functions_with_named_library_calls_verify() {
    let session = open_with_fd("libcall");
    let verify = RunOptions {
        func: FuncOptions {
            verify: Some(VerifyOptions { equiv_runs: 8, ..VerifyOptions::default() }),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut sink = MemorySink::default();
    let stats = session.run(&verify, &mut sink).expect("run");
    assert_eq!((stats.verify_failures(), stats.internal_errors()), (0, 0));
    assert_eq!(sink.texts().count(), 5);
}

/// Small-data programs (`smalldata.s`): a4 is set once by the start-up code and the library bases
/// are `d(a4)` globals, as a 16-bit displacement and as a 32-bit one. The call through the base
/// the program stored is named, and so is the `OpenLibrary` the base was stored from.
#[test]
fn a_base_loaded_through_the_small_data_register_is_named() {
    let session = open_with_fd("smalldata");
    let start = text(&session, "_start");
    assert!(start.contains("OpenLibrary(0x"), "{start}");
    assert!(!start.contains("(fn_t)"), "{start}");
    let work = text(&session, "_sdwork");
    assert!(work.contains("Open(0x"), "{work}");
    let wide = text(&session, "_wide");
    assert!(wide.contains("Close(0) /* likely */"), "{wide}");
}

/// A stripped program names its globals by the string `OpenLibrary` was given: the store went
/// through `d(a4)` too.
#[test]
fn the_library_stored_through_the_small_data_register_names_the_calls_through_it() {
    let session = open_with_fd("smalldata-stripped");
    let work = text_at(&session, 0x200040);
    assert!(work.contains("Open(0x"), "{work}");
    let wide = text_at(&session, 0x200076);
    assert!(wide.contains("Close(0) /* likely */"), "{wide}");
}

/// A function whose callers all load `a6` with the same library is called with that library; one
/// whose callers disagree is not (`ambig` is called with dos.library and with graphics.library).
#[test]
fn a_base_every_caller_passes_in_a6_is_the_base_of_the_callee() {
    let session = open_with_fd("smalldata");
    let inner = text(&session, "_inner");
    assert!(inner.contains("Close(") && !inner.contains("(fn_t)"), "{inner}");
    let ambig = text(&session, "_ambig");
    assert!(ambig.contains("(fn_t)") && !ambig.contains("Open(") && !ambig.contains("BltBitMap"), "{ambig}");
}

/// A function that returns a global holding a library base, or the result of `OpenLibrary`, gives
/// its callers that base in `d0`.
#[test]
fn a_base_a_callee_returns_in_d0_names_the_calls_through_it() {
    let session = open_with_fd("smalldata");
    let fromret = text(&session, "_fromret");
    assert!(fromret.contains("Read(") && !fromret.contains("(fn_t)"), "{fromret}");
    let fromopen = text(&session, "_fromopen");
    assert!(fromopen.contains("Close(") && !fromopen.contains("(fn_t)"), "{fromopen}");
}

/// The functions whose library calls the new sources name verify like the others.
#[test]
fn the_small_data_functions_verify() {
    let session = open_with_fd("smalldata");
    let verify = RunOptions {
        func: FuncOptions {
            verify: Some(VerifyOptions { equiv_runs: 8, ..VerifyOptions::default() }),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut sink = MemorySink::default();
    let stats = session.run(&verify, &mut sink).expect("run");
    assert_eq!((stats.verify_failures(), stats.internal_errors()), (0, 0));
    assert_eq!(sink.texts().count(), 10);
}

/// A directory that cannot be read is an error, and `.fd` lines that cannot be read are reported.
#[test]
fn an_unreadable_fd_directory_is_an_error_and_bad_lines_are_reported() {
    let fixtures = fixtures();
    let missing =
        Options { fd_dir: Some(format!("{fixtures}/no-such-directory").into()), ..Options::default() };
    let error = fd_pipeline::open(format!("{fixtures}/libcall"), &missing).err().expect("an error");
    assert!(
        error.to_string().contains("--fd-dir") && error.to_string().contains("no-such-directory"),
        "{error}"
    );

    let dir = std::env::temp_dir().join(format!("fd-pipeline-fd-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch directory");
    std::fs::write(dir.join("dos_lib.fd"), "##bias 30\nOpen(name,accessMode)(d1)\nClose(file)(d1)\n")
        .expect("write");
    let options = Options { jobs: 2, fd_dir: Some(dir.clone()), ..Options::default() };
    let session = fd_pipeline::open(format!("{fixtures}/libcall"), &options).expect("open");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(session.debug_messages(), ["dos_lib.fd: line 2: `Open` has 2 arguments and 1 registers"]);
    // `Open` is lost and `Close` is where its file puts it: the call through -30 stays indirect.
    let work = text(&session, "_work");
    assert!(work.contains("(fn_t)") && !work.contains("Open("), "{work}");
}

/// A call through an absolute address (`jsr f.l`, `jmp f.l`) carries a relocation in the code. The
/// loader reports it as a pointer slot, which is no use of the address as a value: the callers of
/// the function stay known, and one that none reads is `void`, as it is when the call is
/// pc-relative. A function whose address is stored stays a value, and so does one a caller
/// computes with (`voids.s`).
#[test]
fn a_relocated_call_operand_does_not_hide_the_callers() {
    let (session, sink) = whole_program("voids");
    for name in ["_store", "_store2", "_tail"] {
        let text = final_text(&session, &sink, name);
        assert!(text.contains(&format!("void {name}(")), "{name}: {text}");
    }
    for name in ["_kept", "_calc"] {
        let text = final_text(&session, &sink, name);
        assert!(text.contains(&format!("uint32_t {name}(")), "{name}: {text}");
    }
}

/// A computation on an entry register whose only consumer is a slot of a tail call to a function
/// that never returns and does not read that register is no read of the entry register: nobody
/// can see the value (`noret.s`).
#[test]
fn a_value_only_a_noreturn_tail_callee_would_get_is_no_read() {
    assert_verifies("noret");
}

/// A ROM has no relocations: the address a `move.l #addr,dn` holds is a code address when it falls
/// in the ROM, and the function it names is one even when what comes just before it is code
/// nothing found yet (an x86 rule asked for padding or a claimed byte in front of such a candidate;
/// `exec_Schedule` of a Kickstart, entered only through an immediate, was lost to it).
#[test]
fn an_immediate_address_in_a_rom_is_a_function_whatever_comes_before_it() {
    const BASE: u32 = 0xfc_0000;
    let mut rom = vec![0u8; 256 << 10];
    let mut put = |at: usize, bytes: &[u8]| rom[at..at + bytes.len()].copy_from_slice(bytes);
    // The reset vectors: `jmp entry`.
    put(0, &[0x11, 0x11, 0x4e, 0xf9]);
    put(4, &(BASE + 0x10).to_be_bytes());
    // entry: move.l #target,d0 ; rts
    put(0x10, &[0x20, 0x3c]);
    put(0x12, &(BASE + 0x104).to_be_bytes());
    put(0x16, &[0x4e, 0x75]);
    // Code nobody names (`nop ; rts`), and right behind it the function the immediate names.
    put(0x100, &[0x4e, 0x71, 0x4e, 0x75]);
    put(0x104, &[0x70, 0x01, 0x4e, 0x75]);
    let image = fd_image::Image::parse(rom).expect("a ROM");
    let options = Options { jobs: 2, ..Options::default() };
    let session = Session::from_image(image, &options, std::time::Duration::ZERO).expect("session");
    let target = session
        .program()
        .functions()
        .find(|f| f.entry().0 == u64::from(BASE) + 0x104)
        .expect("the function the immediate names");
    assert_eq!(target.source(), fd_discover::Source::CodeRef);
}

/// A Kickstart is supervisor code: `rte`, `stop` and `move to sr` are what its dispatcher and its
/// exception handlers are made of, so an address a ROM names is not data that happens to decode
/// because the code behind it ends in one. In a program they still reject a candidate.
#[test]
fn a_rom_routine_that_ends_with_rte_is_a_function_when_an_address_names_it() {
    const BASE: u32 = 0xfc_0000;
    let mut rom = vec![0u8; 256 << 10];
    let mut put = |at: usize, bytes: &[u8]| rom[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, &[0x11, 0x11, 0x4e, 0xf9]);
    put(4, &(BASE + 0x10).to_be_bytes());
    // entry: move.l #handler,d0 ; rts
    put(0x10, &[0x20, 0x3c]);
    put(0x12, &(BASE + 0x104).to_be_bytes());
    put(0x16, &[0x4e, 0x75]);
    // handler: move.w #$2700,sr ; moveq #1,d0 ; rte
    put(0x104, &[0x46, 0xfc, 0x27, 0x00, 0x70, 0x01, 0x4e, 0x73]);
    let image = fd_image::Image::parse(rom).expect("a ROM");
    let options = Options { jobs: 2, ..Options::default() };
    let session = Session::from_image(image, &options, std::time::Duration::ZERO).expect("session");
    let handler = session
        .program()
        .functions()
        .find(|f| f.entry().0 == u64::from(BASE) + 0x104)
        .expect("the handler the immediate names");
    assert_eq!(handler.source(), fd_discover::Source::CodeRef);
}

/// A routine that only a `jmp` to its absolute address reaches is a function of its own, not a part of
/// the function that jumps (`tailfn.s`, stripped): `worker`, which a C function tail-calls. A block
/// that begins the same way but is reached by a branch inside its function (`hand`, hand-written
/// code) is not.
#[test]
fn a_routine_only_a_jump_to_its_address_reaches_is_a_function() {
    let session = open("tailfn");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries, [0x200008, 0x20001e, 0x20002e, 0x200042], "start, front, worker, hand");
}

/// A table whose address a register holds (`move.l #tab,d7` before a loop, then `move.w
/// 0(a1,d7.l),d0 ; jmp tab(pc,d0.w)`, `regtable.s`, stripped): the register's value reaches the jump
/// through a loop, the guard bounds the table, and the eight cases are part of `pick` instead of
/// functions of their own.
#[test]
fn a_table_whose_address_a_register_holds_is_recovered() {
    let session = open("regtable");
    let stats = session.program().stats();
    assert_eq!((stats.jump_tables, stats.jump_tables_unproven), (1, 0));
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries.len(), 3, "start, pick, next: {entries:x?}");
    assert!(session.program().functions().all(|f| !f.has_unresolved_jump()));
    let c = text_at(&session, entries[1]);
    assert!(c.contains("switch"), "{c}");
    for value in 60..68 {
        assert!(c.contains(&format!("return {value}")) || c.contains(&format!("= {value};")), "{value}: {c}");
    }
}

/// AmigaOS does not protect a code hunk, and programs keep variables in it: a load from the hunk
/// is not the constant the file holds (`codevar.s`: `_main` stores a word that `_get` reads). The
/// equivalence check finds the folded load as a difference.
#[test]
fn a_variable_kept_in_a_code_hunk_is_not_a_constant() {
    let session = open("codevar");
    let verify = RunOptions {
        func: FuncOptions {
            verify: Some(VerifyOptions { equiv_runs: 8, ..VerifyOptions::default() }),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut sink = MemorySink::default();
    let stats = session.run(&verify, &mut sink).expect("run");
    assert_eq!((stats.verify_failures(), stats.internal_errors()), (0, 0));
    let get = text(&session, "_get");
    assert!(!get.contains("return 0;"), "{get}");
}

/// The custom chip's and the CIAs' registers are named where the code writes them: the constant
/// stays the address, a comment says which register it is (the Hardware Reference Manual's names).
#[test]
fn hardware_registers_are_named_where_the_code_uses_them() {
    let session = open("hwregs");
    let main = text(&session, "_main");
    let main = body(&main);
    assert!(main.contains("*(uint16_u *)0xdff09a /* INTENA */ = 0x7fff;"), "{main}");
    assert!(main.contains("*(uint16_u *)0xdff096 /* DMACON */ = 0x8040;"), "{main}");
    assert!(main.contains("*(uint16_u *)0xdff180 /* COLOR00 */ = 3840;"), "{main}");
    assert!(main.contains("*(uint8_t *)0xbfe001 /* CIAA_PRA */"), "{main}");
    assert!(main.contains("*(uint8_t *)0xbfed01 /* CIAA_ICR */ = 127;"), "{main}");
}

/// A handler a program installs itself (`irq.s`: `_main` stores its address in the level 3 vector,
/// nothing calls it) is a function, though it ends with `rte`, which user code does not otherwise
/// contain.
#[test]
fn an_interrupt_handler_the_program_installs_is_a_function() {
    let session = open("irq");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries.len(), 2, "_main and the handler: {entries:x?}");
    let c = text_at(&session, entries[1]);
    assert!(c.contains("0xdff09c /* INTREQ */"), "{c}");
}

/// A call made by pushing the address to return to and the address to call, then `rts` (`retcall.s`):
/// `rts` enters the callee and the callee returns to the pushed address, so the code after the
/// `rts` is `_main`'s own, the callee is called, and `_main` returns what the code after the calls
/// computes (5 + 2 + 1 + 2 + 3).
#[test]
fn a_call_by_pushing_the_return_address_continues_at_that_address() {
    let session = open("retcall");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries.len(), 2, "_main and _helper: {entries:x?}");
    assert!(session.program().functions().all(|f| !f.has_unresolved_jump()));
    let verify = RunOptions {
        func: FuncOptions {
            verify: Some(VerifyOptions { equiv_runs: 8, ..VerifyOptions::default() }),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut sink = MemorySink::default();
    let stats = session.run(&verify, &mut sink).expect("run");
    assert_eq!((stats.verify_failures(), stats.internal_errors()), (0, 0));
    let main = text(&session, "_main");
    let main = body(&main);
    assert_eq!(main.matches("_helper(").count(), 2, "{main}");
    assert!(!main.contains("return 5;"), "{main}");
}

/// A function the compiler left as a web of labels (`fragweb.s`, stripped): a loop dispatches through
/// a table whose base a register holds, and a case calls a routine by `pea cont(pc) ; move.l
/// d0,-(a7) ; rts`. The continuation is reached by no instruction, only by that address; before it
/// was a jump of the `rts`, it was found apart and the tails and parts around it were promoted to
/// functions (twelve of them, the table unresolved).
#[test]
fn the_pieces_a_call_by_return_address_used_to_split_off_are_one_function() {
    let session = open("fragweb");
    let entries: Vec<u64> = session.program().functions().map(|f| f.entry().0).collect();
    assert_eq!(entries.len(), 2, "_main and _parent: {entries:x?}");
    assert!(session.program().functions().all(|f| !f.has_unresolved_jump()));
    let stats = session.program().stats();
    assert_eq!((stats.jump_tables, stats.jump_tables_unproven), (1, 0));
}

/// A jump through an address register that no table feeds (`regjump.s`): `_call` restores what it
/// saved and jumps to the routine it loaded, with the stack as it found it, a tail call through
/// the register. `_leave` jumps to the address it popped (the stack is below where it found it): a
/// return, which stays an unresolved jump. Nothing says what the stack held when `hidden` was
/// entered (no caller, found by its code alone); it pushes two registers and pops them before its
/// jump, which leaves the stack where it started: a tail call too.
#[test]
fn a_jump_through_an_address_register_with_the_stack_balanced_is_a_tail_call() {
    let session = open("regjump");
    let flagged: Vec<bool> = session.program().functions().map(|f| f.has_unresolved_jump()).collect();
    assert_eq!(flagged, [false, true, false], "_call, _leave, hidden");
    let call = text(&session, "_call");
    assert!(!call.contains("__indirect_jump"), "{call}");
}

/// A switch guarded by a pair of signed comparisons (`signedtab.s`): the selector comes from a
/// `move.l`, whose flags a `blt` reads as the sign, and a `cmp.l` against a register that holds the
/// largest case bounds the other side. The table has six entries and no unresolved jump is left.
#[test]
fn a_table_guarded_by_signed_comparisons_is_bounded() {
    let session = open("signedtab");
    let stats = session.program().stats();
    assert_eq!((stats.jump_tables, stats.jump_tables_unproven), (1, 0));
    assert!(session.program().functions().all(|f| !f.has_unresolved_jump()));
    let c = text_at(&session, session.program().functions().next().unwrap().entry().0);
    assert!(c.contains("switch"), "{c}");
}

/// A switch whose cases start at 257 (`offtab.s`): two signed comparisons hold the selector between
/// 257 and 262, and `subi.l #257` rebases it before it is doubled. The six entries are the table.
#[test]
fn a_selector_rebased_after_its_guards_indexes_a_bounded_table() {
    let session = open("offtab");
    let stats = session.program().stats();
    assert_eq!((stats.jump_tables, stats.jump_tables_unproven), (1, 0));
    assert!(session.program().functions().all(|f| !f.has_unresolved_jump()));
}

/// Stores into the program's own code (`patchself.s`): the word of the immediate of `patch` by an
/// absolute store, the low byte of the immediate of `patch2` through a register that holds the
/// address. The store to `var` (data) is not one. The ranges are sorted `(address, size)`.
#[test]
fn stores_into_the_programs_own_code_are_found() {
    let session = open("patchself");
    assert_eq!(fd_pipeline::patched_code(&session), [(0x200022, 2), (0x200029, 1)]);
    // A program that writes only to its data has none.
    assert!(fd_pipeline::patched_code(&open("calc")).is_empty());
}

/// The constant of an address register across the blocks of a function (`hwflow.s`): written in a
/// block after the one that loads it, after a join of two paths that both carry it, and in a loop;
/// not after a join of two different constants, nor after a call. Those two have the absolute read
/// next to them.
#[test]
fn an_address_register_keeps_its_constant_across_the_blocks_that_agree_on_it() {
    let session = open("hwflow");
    let (main, looping, diverge, callreset) = (0x200008, 0x200024, 0x200036, 0x200054);
    let found: Vec<_> = fd_pipeline::hardware_registers(&session)
        .into_iter()
        .map(|r| (r.name, r.readers, r.writers))
        .collect();
    assert_eq!(
        found,
        [
            ("VHPOSR", vec![diverge], vec![]),
            ("DSKDATR", vec![callreset], vec![]),
            ("DMACON", vec![], vec![main]),
            ("INTENA", vec![], vec![main]),
            ("COLOR00", vec![], vec![looping]),
        ]
    );
}

/// What a call does to the constant of an address register (`callkeep.s`). Kept across a function
/// that does not change the register (`keeps`), that only reads it (`compared`), whose `movem` puts
/// it back (`saved`), whose `link` and `unlk` do (`linked`), that ends in a jump to one that does not
/// change it (`stubbed`) and across a call of a library (`library`, through a6). Lost when the
/// function changes it (`clobbered`), two calls down (`deep`), by a jump into the one that does
/// (`thrown`), by a postincrement (`stepped`) and by a call through a register (`indirect`). Those
/// five have the absolute read next to them.
#[test]
fn an_address_register_keeps_its_constant_across_a_call_that_leaves_it_alone() {
    let session = open("callkeep");
    let (keeps, clobbered, saved, deep, library) = (0x200032, 0x20004a, 0x200070, 0x200082, 0x200096);
    let (indirect, linked, stubbed, thrown) = (0x2000a6, 0x2000c4, 0x2000d6, 0x2000e8);
    let (compared, stepped) = (0x200100, 0x200112);
    let found: Vec<_> = fd_pipeline::hardware_registers(&session)
        .into_iter()
        .map(|r| (r.name, r.readers, r.writers))
        .collect();
    assert_eq!(
        found,
        [
            ("VHPOSR", vec![clobbered], vec![]),
            ("DSKDATR", vec![deep], vec![]),
            ("JOY0DAT", vec![indirect], vec![]),
            ("JOY1DAT", vec![thrown], vec![]),
            ("CLXDAT", vec![stepped], vec![]),
            ("BLTCON0", vec![], vec![keeps]),
            ("BLTAFWM", vec![], vec![saved]),
            ("BLTCPTH", vec![], vec![library]),
            ("BLTBPTH", vec![], vec![linked]),
            ("BLTBPTL", vec![], vec![stubbed]),
            ("BLTAPTL", vec![], vec![compared]),
        ]
    );
}

/// An access through an index names the register its base and displacement give, for the role of the
/// function and for nothing else (`indexed.s`): the index is not known, so the register is the first
/// of those it walks, and the lists of who accesses what and the stores into the code stay the exact
/// ones. `voices` picks a voice by a number and is the sound's (AUD0VOL, marked `[idx]`); `mixed` has
/// COLOR00 by address and AUD0LCH by index, a tie that goes to the core; `table` adds a register
/// number to the start of the chip, which is no register, `memory` indexes plain memory and `selfmod`
/// its own code; `both` writes AUD0VOL by its address and by an index: one register, one vote;
/// `ports` reads the game port an index picks, JOY0DAT or JOY1DAT, the mouse's or the joystick's: a
/// tie, so the core's.
#[test]
fn an_indexed_access_names_the_first_register_it_walks_for_the_roles_only() {
    let session = open("indexed");
    let entry = |name: &str| session.program().function(id(&session, name)).entry().0;
    let (mixed, both) = (entry("mixed"), entry("both"));
    let found: Vec<_> = fd_pipeline::hardware_registers(&session)
        .into_iter()
        .map(|r| (r.name, r.readers, r.writers))
        .collect();
    assert_eq!(found, [("AUD0VOL", vec![], vec![both]), ("COLOR00", vec![], vec![mixed])]);
    assert!(fd_pipeline::patched_code(&session).is_empty());
    let table = fd_pipeline::RoleTable::default();
    let roles = fd_pipeline::classify_roles(&session, &table);
    let role_of = |name: &str| {
        let entry = session.program().function(id(&session, name)).entry().0;
        let r = roles.iter().find(|r| r.entry == entry).unwrap_or_else(|| panic!("{name}: no role"));
        let role = table.roles.get(r.role).unwrap_or(&table.core).name.as_str();
        (role.to_string(), r.evidence.clone())
    };
    assert_eq!(role_of("voices"), ("sound".into(), "registers:AUD0VOL[idx]".into()));
    assert_eq!(role_of("mixed"), ("core".into(), "mixed:screen=1,sound=1".into()));
    assert_eq!(role_of("table"), ("core".into(), "none".into()));
    assert_eq!(role_of("memory"), ("core".into(), "none".into()));
    assert_eq!(role_of("selfmod"), ("core".into(), "none".into()));
    assert_eq!(role_of("both"), ("sound".into(), "registers:AUD0VOL".into()));
    // An index that can pick the next register too: JOY0DAT or JOY1DAT, the mouse's or the joystick's.
    assert_eq!(role_of("ports"), ("core".into(), "mixed:joystick=1,mouse=1".into()));
}

/// A memory indirection with an index (`move.w d0,([8,a1],d1.w)`, 68020, `indexed020.s`) goes to the
/// address stored in memory: a1 and the displacement name nothing, so no register is voted for.
#[test]
fn a_memory_indirection_with_an_index_names_no_register() {
    let session = open("indexed020");
    assert!(fd_pipeline::hardware_registers(&session).is_empty());
    let table = fd_pipeline::RoleTable::default();
    let roles = fd_pipeline::classify_roles(&session, &table);
    let entry = session.program().function(id(&session, "through")).entry().0;
    let r = roles.iter().find(|r| r.entry == entry).expect("a role");
    assert_eq!((table.roles.get(r.role).is_none(), r.evidence.as_str()), (true, "none"));
}

/// A register stepped by the source of a move (`move.w (a0)+,(a1)+`, `patchstep.s`) is stepped for
/// the store through it that follows: the word rewritten is the second of `patch`, not the first.
#[test]
fn a_register_stepped_by_the_source_of_a_move_is_stepped_for_the_store_after_it() {
    assert_eq!(fd_pipeline::patched_code(&open("patchstep")), [(0x20001e, 2)]);
}

/// Who reads and who writes the hardware registers (`hwaccess.s`): `_main` writes INTENA through a6,
/// the two halves of COP1LC by one absolute long store and reads VHPOSR; `other` reads CIAA_PRA and
/// reads and writes it with `bset`, reads COLOR00 through a register that its postincrement leaves on
/// COLOR01, which it writes. The store to data is no hardware. Sorted by address.
#[test]
fn the_functions_that_read_and_write_each_hardware_register_are_found() {
    let session = open("hwaccess");
    let (main, other) = (0x200008, 0x200024);
    let found: Vec<_> = fd_pipeline::hardware_registers(&session)
        .into_iter()
        .map(|r| (r.address, r.name, r.readers, r.writers))
        .collect();
    assert_eq!(
        found,
        [
            (0xbfe001, "CIAA_PRA", vec![other], vec![other]),
            (0xdff006, "VHPOSR", vec![main], vec![]),
            (0xdff080, "COP1LCH", vec![], vec![main]),
            (0xdff082, "COP1LCL", vec![], vec![main]),
            (0xdff09a, "INTENA", vec![], vec![main]),
            (0xdff180, "COLOR00", vec![other], vec![]),
            (0xdff182, "COLOR01", vec![], vec![other]),
        ]
    );
    // A program that never touches the hardware has none.
    assert!(fd_pipeline::hardware_registers(&open("calc")).is_empty());
}

/// The role of each function of a program, from the hardware registers it accesses (`roles.s`):
/// the display (BPL1PTH, COLOR00), the joystick (JOY1DAT), the mouse (JOY0DAT), the keyboard
/// (CIAA_SDR), the sound (AUD0LCH), the serial port (SERDAT), the blitter (BLTSIZE), the disk drive
/// (CIAB_PRB, DSKLEN), and the engine, which touches none. A function with more registers of one role than of any other
/// has it (`blend`); a tie goes to the engine (`tie`). A leaf that no function but one of a role
/// calls works for it (`plot`); one that functions of two roles call does not (`shared`). The
/// entry and the first call of its loop are the engine and say so.
#[test]
fn the_functions_get_the_role_of_the_hardware_they_touch() {
    let session = open("roles");
    let table = fd_pipeline::RoleTable::default();
    let roles = fd_pipeline::classify_roles(&session, &table);
    let role_of = |name: &str| {
        let entry = session.program().function(id(&session, name)).entry().0;
        let r = roles.iter().find(|r| r.entry == entry).unwrap_or_else(|| panic!("{name}: no role"));
        let role = table.roles.get(r.role).unwrap_or(&table.core).name.as_str();
        (role.to_string(), r.evidence.clone())
    };
    assert_eq!(role_of("_draw"), ("screen".into(), "registers:BPL1PTH,BPL1PTL,COLOR00".into()));
    assert_eq!(role_of("_plot"), ("screen".into(), "helper".into()));
    assert_eq!(role_of("_stick"), ("joystick".into(), "registers:JOY1DAT".into()));
    assert_eq!(role_of("_motor"), ("drive".into(), "registers:CIAB_PRB,DSKLEN".into()));
    assert_eq!(role_of("_blend"), ("screen".into(), "registers:BPL1PTH,BPL1PTL,COLOR01".into()));
    assert_eq!(role_of("_tie"), ("core".into(), "mixed:screen=1,drive=1".into()));
    assert_eq!(role_of("_pointer"), ("mouse".into(), "registers:JOY0DAT".into()));
    assert_eq!(role_of("_typing"), ("keyboard".into(), "registers:CIAA_SDR".into()));
    assert_eq!(role_of("_voice"), ("sound".into(), "registers:AUD0LCH,AUD0LCL,AUD0VOL".into()));
    assert_eq!(role_of("_comm"), ("serial".into(), "registers:SERDAT,SERPER".into()));
    assert_eq!(role_of("_fill"), ("blitter".into(), "registers:BLTCON0,BLTSIZE".into()));
    assert_eq!(role_of("_step"), ("core".into(), "none".into()));
    assert_eq!(role_of("_shared"), ("core".into(), "none".into()));
    assert_eq!(role_of("_main"), ("core".into(), "engine-root:entry".into()));
    assert_eq!(role_of("_frame"), ("core".into(), "engine-root:main-loop".into()));
}

/// An entry with no loop of its own does not hide the main loop: the loops that call something
/// that reads the raster position (`mainloop.s`) are the program's, and the outermost of them
/// names its first call, whatever register it reads (VHPOSR, INTREQR, VPOSR) and whether it calls
/// what reads it or reads it itself. A counted loop that waits for nothing, in a function that waits
/// elsewhere (`setup`), and a loop inside a loop (`level` calls `tick`), are not.
#[test]
fn the_main_loop_is_found_by_what_it_waits_for_when_the_entry_has_no_loop() {
    let session = open("mainloop");
    let table = fd_pipeline::RoleTable::default();
    let roles = fd_pipeline::classify_roles(&session, &table);
    let evidence = |name: &str| {
        let entry = session.program().function(id(&session, name)).entry().0;
        roles.iter().find(|r| r.entry == entry).unwrap_or_else(|| panic!("{name}: no role")).evidence.clone()
    };
    assert_eq!(evidence("_start"), "engine-root:entry");
    assert_eq!(evidence("_level"), "engine-root:main-loop");
    assert_eq!(evidence("_pulse"), "engine-root:main-loop", "the loop reads INTREQR itself");
    assert_eq!(evidence("_ping"), "engine-root:main-loop", "the loop reads VPOSR itself");
    assert_eq!(evidence("_clear"), "none", "setup waits, but not in its loop");
    assert_eq!(evidence("_tick"), "none", "inside the loop of game");
    assert_eq!(evidence("_game"), "none");
    let marked = roles.iter().filter(|r| r.evidence == "engine-root:main-loop").count();
    assert_eq!(marked, 3);
    // The loop of the entry comes first: a loop that waits elsewhere is not looked for then.
    let entry_loop = open("mainentry");
    let roles = fd_pipeline::classify_roles(&entry_loop, &table);
    let evidence = |name: &str| {
        let entry = entry_loop.program().function(id(&entry_loop, name)).entry().0;
        roles.iter().find(|r| r.entry == entry).unwrap_or_else(|| panic!("{name}: no role")).evidence.clone()
    };
    assert_eq!(evidence("_frame"), "engine-root:main-loop");
    assert_eq!(evidence("_beat"), "none");
    // No wait for the raster anywhere: no main loop is invented.
    let calc = open("calc");
    let calc_roles = fd_pipeline::classify_roles(&calc, &table);
    assert!(calc_roles.iter().all(|r| r.evidence != "engine-root:main-loop"));
}

/// A 512 KiB firmware image that starts with the reset vectors (the entry at the start of the
/// code) and holds the code of a fixture at its entry.
fn rom_with_code(name: &str) -> Vec<u8> {
    let code =
        std::fs::read(format!("{}/../fd-image/tests/fixtures/amiga/{name}", env!("CARGO_MANIFEST_DIR")))
            .expect("the code of the image");
    let mut rom = vec![0u8; 512 << 10];
    rom[0..4].copy_from_slice(&0x8000u32.to_be_bytes());
    rom[4..8].copy_from_slice(&0xf8_0010u32.to_be_bytes());
    rom[0x10..0x10 + code.len()].copy_from_slice(&code);
    rom
}

/// Firmware has no main loop to find by what it waits for: the same code as a program of its own
/// (a loop that calls and waits for the raster, below an entry with no loop) is marked in a program
/// and not in a ROM image (`romwait.bin`, padded to the size and address of a ROM).
#[test]
fn a_rom_image_gets_no_main_loop_from_what_it_waits_for() {
    let path = std::env::temp_dir().join(format!("fd-romwait-{}.rom", std::process::id()));
    std::fs::write(&path, rom_with_code("romwait.bin")).expect("a temporary image");
    let session = fd_pipeline::open(&path, &Options { jobs: 2, ..Options::default() });
    let _ = std::fs::remove_file(&path);
    let session = session.expect("the image opens");
    assert_eq!(session.image().format(), fd_image::Format::AmigaRom);
    let roles = fd_pipeline::classify_roles(&session, &fd_pipeline::RoleTable::default());
    let evidence = |entry: u64| roles.iter().find(|r| r.entry == entry).map(|r| r.evidence.as_str());
    assert_eq!(evidence(0xf8_0010), Some("engine-root:entry"));
    assert_eq!(evidence(0xf8_0026), Some("none"), "the call of the loop, which no register names");
    assert!(roles.iter().all(|r| r.evidence != "engine-root:main-loop"));
}

/// Addresses where the program waits for a frame, given by the caller (`RoleTable::wait_sites`),
/// name the main loop where no register that waits does (`waitsite.s`: the wait is a bit of an
/// interface adapter): the loop that calls the function holding an address, or holds it itself,
/// the outermost, names its first call. They replace the registers (`mainloop.s`: only the loop
/// they reach is marked), come before the loop of the entry (`mainentry.s`), apply to a ROM image,
/// and an address in no function, or outside the loop of its function, names nothing: with only
/// those the rest is looked at as before.
#[test]
fn addresses_given_for_the_wait_name_the_main_loop() {
    let marks = |session: &Session, sites: Vec<u64>| -> Vec<u64> {
        let table = fd_pipeline::RoleTable { wait_sites: sites, ..fd_pipeline::RoleTable::default() };
        let mut found: Vec<u64> = fd_pipeline::classify_roles(session, &table)
            .iter()
            .filter(|r| r.evidence == "engine-root:main-loop")
            .map(|r| r.entry)
            .collect();
        found.sort();
        found
    };
    let entry = |session: &Session, name: &str| session.program().function(id(session, name)).entry().0;

    let wait = open("waitsite");
    assert_eq!(marks(&wait, vec![]), Vec::<u64>::new(), "no register that waits");
    let site = entry(&wait, "_sync") + 8;
    assert_eq!(marks(&wait, vec![site]), [entry(&wait, "_tick")], "an address inside the function");
    assert_eq!(marks(&wait, vec![0x1234, site]), [entry(&wait, "_tick")], "one in no function is ignored");
    assert_eq!(marks(&wait, vec![0x1234]), Vec::<u64>::new(), "and with only that nothing is invented");

    // The registers are replaced: the loops of `pump` and `beam` are not marked.
    let program = open("mainloop");
    assert_eq!(marks(&program, vec![entry(&program, "_vwait")]), [entry(&program, "_level")]);
    // An address in a function but outside its loop does not make the loop the program's; nothing
    // is named by the addresses, and the registers are looked at as without them.
    let by_registers = marks(&program, vec![]);
    assert_eq!(by_registers.len(), 3);
    assert_eq!(marks(&program, vec![entry(&program, "_setup")]), by_registers);

    // The loop the addresses name comes before the loop of the entry.
    let entry_loop = open("mainentry");
    assert_eq!(marks(&entry_loop, vec![entry(&entry_loop, "_aux") + 6]), [entry(&entry_loop, "_beat")]);
    assert_eq!(marks(&entry_loop, vec![]), [entry(&entry_loop, "_frame")]);

    // A ROM image: the registers are not looked at, an address given is.
    let path = std::env::temp_dir().join(format!("fd-romsite-{}.rom", std::process::id()));
    std::fs::write(&path, rom_with_code("romwait.bin")).expect("a temporary image");
    let rom = fd_pipeline::open(&path, &Options { jobs: 2, ..Options::default() });
    let _ = std::fs::remove_file(&path);
    let rom = rom.expect("the image opens");
    assert_eq!(marks(&rom, vec![]), Vec::<u64>::new());
    assert_eq!(marks(&rom, vec![0xf8_002a]), [0xf8_0026]);
}

/// What the addresses given for the waits reach is counted: the distinct addresses, those in a
/// function, those in the loop of their function (its outermost backward jump) and the main loops
/// they name. An address in a function but outside its loop (`mainloop.s`, `_setup`) and a loop that
/// no loop calls and that calls nothing (`waitsite.s`, `_spin`) are told from one that names its
/// caller's loop.
#[test]
fn the_report_of_the_wait_addresses_counts_what_they_reach() {
    let report = |session: &Session, sites: Vec<u64>| fd_pipeline::wait_site_report(session, &sites);
    let counts = |r: fd_pipeline::WaitSiteReport| (r.given, r.in_function, r.in_loop, r.named);
    let entry = |session: &Session, name: &str| session.program().function(id(session, name)).entry().0;

    let wait = open("waitsite");
    let sync = entry(&wait, "_sync") + 8;
    let spin = entry(&wait, "_spin") + 8;
    assert_eq!(counts(report(&wait, vec![])), (0, 0, 0, 0));
    assert_eq!(counts(report(&wait, vec![sync])), (1, 1, 1, 1), "the loop of run calls sync");
    assert_eq!(counts(report(&wait, vec![0x1234])), (1, 0, 0, 0), "in no function");
    assert_eq!(counts(report(&wait, vec![sync, 0x1234, sync])), (2, 1, 1, 1), "distinct addresses");
    assert_eq!(counts(report(&wait, vec![spin])), (1, 1, 1, 0), "a loop that nothing makes the program's");
    assert_eq!(counts(report(&wait, vec![sync, spin, 0x1234])), (3, 2, 2, 1));

    let program = open("mainloop");
    assert_eq!(counts(report(&program, vec![entry(&program, "_setup")])), (1, 1, 0, 0), "outside its loop");
    assert_eq!(counts(report(&program, vec![entry(&program, "_vwait")])), (1, 1, 1, 1));
}

/// What the functions that wait come to is counted by reason, to read a result that names nothing:
/// those that hold an address or reach one through calls, those with a loop, those whose loop calls
/// another function, the candidates (their loop holds an address or calls what waits) and the
/// outermost of these (the root groups, with their sizes), whose loops are the ones named. A loop
/// that waits and calls nothing (`waitsite.s`, `_sync`) falls out at the third step, a function
/// whose loop calls what waits is a candidate, and two that call each other from their loops
/// (`loopshape.s`, `_ping`, `_pong`) are candidates that the loop of a third (`_frame`) reaches.
#[test]
fn the_report_counts_the_functions_that_wait_by_reason() {
    let funnel = |session: &Session, sites: Vec<u64>| {
        let r = fd_pipeline::wait_site_report(session, &sites);
        (r.waiting, r.with_loop, r.with_call, r.candidates, r.named)
    };
    let entry = |session: &Session, name: &str| session.program().function(id(session, name)).entry().0;

    let wait = open("waitsite");
    let sync = entry(&wait, "_sync") + 8;
    let spin = entry(&wait, "_spin") + 8;
    assert_eq!(funnel(&wait, vec![]), (0, 0, 0, 0, 0), "no address");
    assert_eq!(funnel(&wait, vec![0x1234]), (0, 0, 0, 0, 0), "in no function");
    // sync, run (calls it from its loop), start (no loop): two loops, one that calls.
    assert_eq!(funnel(&wait, vec![sync]), (3, 2, 1, 1, 1));
    // spin is called by no one and calls nothing.
    assert_eq!(funnel(&wait, vec![spin]), (1, 1, 0, 0, 0));
    assert_eq!(funnel(&wait, vec![sync, spin]), (4, 3, 1, 1, 1));
    let groups =
        |session: &Session, sites: Vec<u64>| fd_pipeline::wait_site_report(session, &sites).root_groups;
    assert_eq!(groups(&wait, vec![sync]), [1], "run's loop is a group of one");
    assert_eq!(groups(&wait, vec![spin]), Vec::<usize>::new(), "no candidate, no group");

    let shapes = open("loopshape");
    let sync = entry(&shapes, "_sync") + 8;
    // start, frame, sync, ping, pong, mix, twin and gate wait; all but start have a loop; sync calls
    // nothing from it; mix calls, but not what waits (sync comes after its loop); twin has two
    // loops one after the other and the first is the one taken (it calls tick, not what waits);
    // gate jumps forward to a point before its loop, which is not a loop of its own, and calls
    // what waits from the loop; frame, ping, pong and gate are candidates; only frame is not
    // called from another candidate.
    assert_eq!(funnel(&shapes, vec![sync]), (8, 7, 6, 4, 1));
    assert_eq!(groups(&shapes, vec![sync]), [1], "ping and pong are reached from the loop of frame");
}

/// Functions whose loops call each other and that no other loop that waits reaches are the roots
/// together: the first call of the loop of each is named (`loopcycle.s`: `_alpha` and `_beta` call
/// each other, `_solo` stands alone, `_leaf` is called from the loop of `_alpha` and is not a
/// root). Two groups, of two and of one.
#[test]
fn loops_that_call_each_other_are_the_roots_together() {
    let entry = |session: &Session, name: &str| session.program().function(id(session, name)).entry().0;
    let session = open("loopcycle");
    let sync = entry(&session, "_sync") + 8;
    let table = fd_pipeline::RoleTable { wait_sites: vec![sync], ..fd_pipeline::RoleTable::default() };
    let mut marks: Vec<u64> = fd_pipeline::classify_roles(&session, &table)
        .iter()
        .filter(|r| r.evidence == "engine-root:main-loop")
        .map(|r| r.entry)
        .collect();
    marks.sort();
    let mut expected = vec![entry(&session, "_beta"), entry(&session, "_alpha"), entry(&session, "_sync")];
    expected.sort();
    assert_eq!(marks, expected, "alpha names beta, beta names alpha, solo names sync; leaf is not a root");
    let report = fd_pipeline::wait_site_report(&session, &[sync]);
    assert_eq!((report.waiting, report.with_loop, report.with_call, report.candidates), (6, 5, 4, 4));
    assert_eq!((report.named, report.root_groups), (3, vec![2, 1]));
}

/// The loop of a function reaches as far as its last jump back to the top, not the first one: a
/// loop that jumps back to its top early (a test right at the top) and again at its end still
/// calls what comes between (`loopshape.s`, `_frame`: the calls come after the first jump back).
#[test]
fn a_loop_with_several_jumps_back_keeps_all_its_calls() {
    let entry = |session: &Session, name: &str| session.program().function(id(session, name)).entry().0;
    let session = open("loopshape");
    let sync = entry(&session, "_sync") + 8;
    let table = fd_pipeline::RoleTable { wait_sites: vec![sync], ..fd_pipeline::RoleTable::default() };
    let mut marks: Vec<u64> = fd_pipeline::classify_roles(&session, &table)
        .iter()
        .filter(|r| r.evidence == "engine-root:main-loop")
        .map(|r| r.entry)
        .collect();
    marks.sort();
    assert_eq!(
        marks,
        [entry(&session, "_tick")],
        "the first call of the loop, which comes after a jump back"
    );
    assert_eq!(fd_pipeline::wait_site_report(&session, &[sync]).named, 1);
}

/// A program that waits through the system names its main loop too: a call of `WaitTOF`, `WaitBOVP`
/// or `VBeamPos` (graphics.library), `Wait` or `WaitPort` (exec.library) or `Delay` (dos.library),
/// once the `.fd` files say which library the call goes to, counts like a read of a register that
/// waits. A jump counts as a call, and a function of another library that is named like a wait is
/// not one (`libwait.s`: six loops each wait through one of them, the seventh calls what is named
/// `WaitTOF` in dos.library). Without `.fd` files the calls are indirect and nothing is named.
#[test]
fn library_calls_that_wait_name_the_main_loop() {
    let marks = |session: &Session| -> Vec<u64> {
        let mut found: Vec<u64> = fd_pipeline::classify_roles(session, &fd_pipeline::RoleTable::default())
            .iter()
            .filter(|r| r.evidence == "engine-root:main-loop")
            .map(|r| r.entry)
            .collect();
        found.sort();
        found
    };
    let entry = |session: &Session, name: &str| session.program().function(id(session, name)).entry().0;

    let plain = open("libwait");
    assert_eq!(marks(&plain), Vec::<u64>::new(), "no .fd file: the calls are indirect");

    let fixtures = format!("{}/../fd-image/tests/fixtures/amiga", env!("CARGO_MANIFEST_DIR"));
    let options =
        Options { jobs: 2, fd_dir: Some(format!("{fixtures}/fdwait").into()), ..Options::default() };
    let session = fd_pipeline::open(format!("{fixtures}/libwait"), &options).expect("the fixture opens");
    let mut expected: Vec<u64> =
        ["_tick", "_bstep", "_bmark", "_snore", "_poll", "_nod"].iter().map(|n| entry(&session, n)).collect();
    expected.sort();
    assert_eq!(
        marks(&session),
        expected,
        "the first call of each loop that waits, whatever the library, a jump too; not `_step`'s"
    );
}

/// The functions that have no name take the prefix of their role (`rolesbare`: `roles` linked
/// without symbols): in the title, in the header, and where another function calls them. The
/// prefix is the role's name and an underscore; the engine's is `core_`. Without prefixes the
/// names are `sub_<hex>`.
#[test]
fn the_unnamed_functions_take_the_prefix_of_their_role() {
    let mut session = open("rolesbare");
    let name_at = |session: &Session, entry: u64| {
        let id = session.program().function_at(fd_core::Va(entry)).expect("a function");
        session.names().function(id).to_string()
    };
    assert_eq!(name_at(&session, 0x20005e), "sub_20005e");
    let table = fd_pipeline::RoleTable::default();
    session.set_name_prefixes(fd_pipeline::role_prefixes(&session, &table));
    let expected = [
        (0x200008, "core_sub_200008"),
        (0x20001a, "core_sub_20001a"),
        (0x20005e, "screen_sub_20005e"),
        (0x20007c, "screen_sub_20007c"),
        (0x200082, "joystick_sub_200082"),
        (0x20008a, "drive_sub_20008a"),
        (0x2000a2, "screen_sub_2000a2"),
        (0x2000ba, "core_sub_2000ba"),
        (0x2000e0, "mouse_sub_2000e0"),
        (0x2000e8, "keyboard_sub_2000e8"),
        (0x2000f0, "sound_sub_2000f0"),
        (0x200100, "serial_sub_200100"),
        (0x200110, "blitter_sub_200110"),
    ];
    for (entry, name) in expected {
        assert_eq!(name_at(&session, entry), name, "{entry:#x}");
    }
    // The role's name is a derived one, not a symbol of the image.
    let id = session.program().function_at(fd_core::Va(0x20005e)).expect("a function");
    assert!(matches!(session.names().function(id), fd_pipeline::FuncName::Derived("screen_sub_20005e")));
    // The title, the header and the calls of another function use the new name.
    let draw = text_at(&session, 0x20005e);
    assert!(draw.starts_with("/* screen_sub_20005e @ 0x20005e\n"), "{draw}");
    assert!(draw.contains(" * name: screen_sub_20005e (role prefix, likely)"), "{draw}");
    assert!(draw.contains("uint32_t screen_sub_20005e("), "{draw}");
    assert!(draw.contains("screen_sub_20007c();") && draw.contains("return core_sub_2000dc();"), "{draw}");
    let frame = text_at(&session, 0x20001a);
    assert!(frame.contains("screen_sub_20005e("), "{frame}");
    assert!(frame.contains("mouse_sub_2000e0(") && frame.contains("blitter_sub_200110("), "{frame}");
    // No prefixes: the names are what they were.
    session.set_name_prefixes(Vec::new());
    assert_eq!(name_at(&session, 0x20005e), "sub_20005e");
}

#[test]
fn a_name_the_image_gives_is_kept_under_the_role_prefixes() {
    let mut session = open("roles");
    let name_at = |session: &Session, entry: u64| {
        let id = session.program().function_at(fd_core::Va(entry)).expect("a function");
        session.names().function(id).to_string()
    };
    let before: Vec<String> = [0x200008, 0x20005e, 0x200110].map(|e| name_at(&session, e)).to_vec();
    assert!(before.iter().all(|n| !n.starts_with("sub_")), "{before:?}");
    let table = fd_pipeline::RoleTable::default();
    session.set_name_prefixes(fd_pipeline::role_prefixes(&session, &table));
    let after: Vec<String> = [0x200008, 0x20005e, 0x200110].map(|e| name_at(&session, e)).to_vec();
    assert_eq!(before, after);
}
