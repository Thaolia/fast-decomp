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
    assert_eq!(session.program().stats().jump_tables, 7, "one table in each of the seven `pick`s");
    assert_eq!(session.program().stats().jump_tables_unproven, 0, "their bounds are proven by the guards");
    assert_eq!(session.program().functions().count(), 7, "the cases are part of the `pick`s");
    let c = text(&session, "_pick");
    assert!(c.contains("switch"), "{c}");
    for value in ["10", "20", "30", "40"] {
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

/// The text of every pair routine passes the equivalence check, the second register included.
#[test]
fn the_pair_fixtures_verify() {
    for name in ["pair", "pairs"] {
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

/// A frame address with a signed index may reach the saved registers: the check starts from states
/// where the index leaves its array, and the saves are not promoted away under it (`index.s`).
#[test]
fn a_signed_index_into_the_frame_keeps_the_saved_registers() {
    let session = open("index");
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
