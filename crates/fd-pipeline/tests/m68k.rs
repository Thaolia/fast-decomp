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
    assert_eq!(sink.texts().count(), 4);
}
