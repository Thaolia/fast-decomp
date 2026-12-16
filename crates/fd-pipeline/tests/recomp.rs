//! The C backend: the Amiga fixtures recompiled to C, compiled by the host `cc`, and run.
//!
//! The harness is C: a flat memory, big-endian loads and stores, the m68k's stack discipline (a
//! call pushes its arguments, then the return address, and the callee pops the address), and
//! the registers by IR number (`d0` is 0, `sp` is 15).

use std::path::Path;
use std::process::Command;

use fd_pipeline::{Options, Session};

fn open(name: &str) -> Session {
    let path = format!("{}/../fd-image/tests/fixtures/amiga/{name}", env!("CARGO_MANIFEST_DIR"));
    fd_pipeline::open(Path::new(&path), &Options { jobs: 2, ..Options::default() }).expect("open")
}

/// The hooks and helpers of the C test program. `MEM_BASE` is the address of `mem[0]`.
const HARNESS: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define MEM_BASE 0x200000ull
#define MEM_SIZE (1u << 20)
#define SP 15
#define D0 0
static uint8_t mem[MEM_SIZE];
static uint8_t *at(uint64_t a, unsigned n) {
    if (a < MEM_BASE || a - MEM_BASE + n > MEM_SIZE) { printf("access outside the memory: %llx\n", (unsigned long long)a); exit(5); }
    return mem + (a - MEM_BASE);
}
uint64_t fd_load(fd_state *s, uint64_t a, unsigned n) {
    uint8_t *p = at(a, n); uint64_t v = 0;
    for (unsigned i = 0; i < n; i++) v = (v << 8) | p[i];
    return v;
}
void fd_store(fd_state *s, uint64_t a, unsigned n, uint64_t v) {
    uint8_t *p = at(a, n);
    for (unsigned i = 0; i < n; i++) p[i] = (uint8_t)(v >> (8 * (n - 1 - i)));
}
void fd_unknown(fd_state *s, uint64_t va, const char *w) { printf("unknown %s\n", w); exit(2); }
void fd_trap(fd_state *s, uint64_t va, const char *k) { printf("trap %s at %llx\n", k, (unsigned long long)va); exit(3); }
void fd_unresolved(fd_state *s, uint64_t va, uint64_t t) { printf("unresolved %llx\n", (unsigned long long)t); exit(4); }

#define STACK_TOP (MEM_BASE + MEM_SIZE - 16)
static fd_state st;
static void reset(void) { memset(&st, 0, sizeof st); st.r[SP] = STACK_TOP; }
static void push(uint32_t v) { st.r[SP] -= 4; fd_store(&st, st.r[SP], 4, v); }
/* A C-convention call: the arguments pushed right to left, the result in d0. The stack pointer
 * comes back where it was before the arguments. */
static uint32_t call(uint64_t f, int n, const uint32_t *args) {
    uint64_t top = st.r[SP];
    for (int i = n - 1; i >= 0; i--) push(args[i]);
    push(0xdead0000u);
    fd_dispatch(&st, f);
    if (st.r[SP] != top - 4 * (uint64_t)n) { printf("stack pointer %llx, expected %llx\n", (unsigned long long)st.r[SP], (unsigned long long)(top - 4 * n)); exit(6); }
    st.r[SP] = top;
    return (uint32_t)st.r[D0];
}
#define CALL(f, ...) call(f, (int)(sizeof((uint32_t[]){__VA_ARGS__}) / 4), (uint32_t[]){__VA_ARGS__})
"#;

fn run(c: &str, main: &str) -> String {
    run_with_hooks(c, "", main)
}

/// [`run`] with more file-scope C (hooks) after the harness.
fn run_with_hooks(c: &str, hooks: &str, main: &str) -> String {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return String::new();
    }
    let source = format!("{c}\n{HARNESS}\n{hooks}\nint main(void) {{ reset();\n{main}\nreturn 0; }}\n");
    let exe = fd_testkit::cc::compile_c(&source, &["-O1", "-w"]).unwrap_or_else(|e| panic!("{e}"));
    let out = Command::new(exe).output().expect("run");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "exit {:?}: {text}", out.status.code());
    text
}

#[test]
fn compiled_c_functions_compute_what_their_source_does() {
    let c = open("calc").recompile().expect("recompile").c;
    // `_max` 200008, `_sum` 200018, `_fact` 20003a, `_clamp` 200056, `_store_fact` 200062.
    let text = run(
        &c,
        r#"
        printf("max %d %d %d\n", (int)CALL(0x200008, 3, 9), (int)CALL(0x200008, 9, 3), (int)CALL(0x200008, -4, -9));
        uint32_t array[4] = {1, 2, 3, 40};
        for (int i = 0; i < 4; i++) fd_store(&st, 0x201000 + 4 * i, 4, array[i]);
        printf("sum %d %d\n", (int)CALL(0x200018, 0x201000, 4), (int)CALL(0x200018, 0x201000, 0));
        printf("fact %d %d %d\n", (int)CALL(0x20003a, 1), (int)CALL(0x20003a, 5), (int)CALL(0x20003a, 7));
        printf("clamp %d %d\n", (int)CALL(0x200056, -5), (int)CALL(0x200056, 7));
        CALL(0x200062, 0x201100, 6);
        printf("store_fact %d\n", (int)fd_load(&st, 0x201100, 4));
        "#,
    );
    if text.is_empty() {
        return;
    }
    assert_eq!(text, "max 9 9 -4\nsum 46 0\nfact 1 120 5040\nclamp 0 7\nstore_fact 720\n");
}

/// `start` calls `helper(buffer)`, which stores its argument in the buffer's second long: the
/// program runs on the memory the C embeds (`--embed-image`), relocations applied, with no file.
#[test]
fn a_program_runs_on_the_image_the_c_embeds() {
    let c = open("prog").recompile_with(true).expect("recompile").c;
    let text = run(
        &c,
        r#"
        for (unsigned i = 0; i < fd_num_segments; i++)
            if (fd_segments[i].bytes_len) memcpy(at(fd_segments[i].va, fd_segments[i].bytes_len), fd_segments[i].bytes, fd_segments[i].bytes_len);
        push(0xdead0000u);
        fd_dispatch(&st, fd_entry);
        printf("d0 %u buffer+4 %x\n", (unsigned)st.r[D0], (unsigned)fd_load(&st, 0x20005c, 4));
        "#,
    );
    if text.is_empty() {
        return;
    }
    assert_eq!(text, "d0 0 buffer+4 200058\n");
}

/// The same C compiles for a 32-bit WebAssembly target (an object: no linker is needed).
#[test]
fn the_c_compiles_for_wasm32() {
    if Command::new("clang").arg("--version").output().is_err() {
        eprintln!("skipped: no clang");
        return;
    }
    let c = open("calc").recompile().expect("recompile").c;
    let dir = fd_testkit::cc::scratch_dir();
    std::fs::create_dir_all(&dir).expect("scratch");
    let (src, obj) = (dir.join("recomp-calc.c"), dir.join("recomp-calc.wasm.o"));
    std::fs::write(&src, format!("{c}\n")).expect("write");
    let out = Command::new("clang")
        .args([
            "--target=wasm32",
            "-nostdlib",
            "-O1",
            "-Wno-unused-label",
            "-Wno-unused-variable",
            "-c",
            "-o",
        ])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("clang");
    if String::from_utf8_lossy(&out.stderr).contains("unknown target") {
        eprintln!("skipped: clang has no wasm32 target");
        return;
    }
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let bytes = std::fs::read(&obj).expect("object");
    assert_eq!(&bytes[..4], b"\0asm", "a WebAssembly object");
}

/// The cases of a jump table, reached through the table, return what the source says; a selector
/// beyond the guard takes the default.
#[test]
fn a_jump_table_switch_runs_in_c() {
    let c = open("switch").recompile().expect("recompile").c;
    let text = run(
        &c,
        r#"
        for (int i = -1; i < 6; i++) printf("%d ", (int)CALL(0x200008, i));
        printf("\n");
        for (int i = -1; i < 6; i++) printf("%d ", (int)CALL(0x200038, i));
        printf("\n");
        for (int i = 96; i < 102; i++) printf("%d ", (int)CALL(0x20006c, i));
        printf("\n");
        for (int i = -1; i < 6; i++) printf("%d ", (int)CALL(0x2000a6, i));
        printf("\n");
        for (int i = -1; i < 6; i++) printf("%d ", (int)CALL(0x2000d6, i));
        printf("\n");
        for (int i = -1; i < 6; i++) printf("%d ", (int)CALL(0x20010a, i));
        printf("\n");
        for (int i = -1; i < 6; i++) printf("%d ", (int)CALL(0x20013c, i));
        printf("\n");
        "#,
    );
    if text.is_empty() {
        return;
    }
    assert_eq!(
        text,
        "-1 10 20 30 40 -1 -1 \n-2 11 22 33 44 -2 -2 \n-3 51 52 53 54 -3 \n-4 61 62 63 64 -4 -4 \n-5 71 72 73 74 -5 -5 \n-6 81 82 83 84 -6 -6 \n-7 91 92 93 94 -7 -7 \n"
    );
}

/// The same code runs: the path that skips `moveq #0,d0` and the path that lands on it.
#[test]
fn an_instruction_inside_another_runs_in_c() {
    let c = open("skip").recompile().expect("recompile").c;
    let text = run(
        &c,
        r#"
        long values[] = {5, 0, -1};
        for (int i = 0; i < 3; i++) {
            reset(); st.r[D0] = (uint32_t)values[i]; push(0xdead0000u);
            fd_dispatch(&st, 0x200008);
            printf("%d ", (int)st.r[D0]);
        }
        printf("\n");
        "#,
    );
    if text.is_empty() {
        return;
    }
    assert_eq!(text, "20 0 20 \n");
}

/// `longjmp` returns into the middle of the function that called `setjmp`: the C functions between
/// them return, and that one resumes after the call, with the value `longjmp` gave (`jmp.s`).
#[test]
fn a_longjmp_resumes_the_function_that_called_setjmp() {
    let c = open("jmp").recompile().expect("recompile").c;
    let text = run(
        &c,
        r#"
        for (int i = 0; i < 4; i++) printf("%d ", (int)CALL(0x200044, i * 3));
        printf("\n");
        "#,
    );
    if text.is_empty() {
        return;
    }
    assert_eq!(text, "0 103 106 109 \n");
}

fn open_with_fd(name: &str) -> Session {
    let fixtures = format!("{}/../fd-image/tests/fixtures/amiga", env!("CARGO_MANIFEST_DIR"));
    let options = Options { jobs: 2, fd_dir: Some(format!("{fixtures}/fd").into()), ..Options::default() };
    fd_pipeline::open(Path::new(&format!("{fixtures}/{name}")), &options).expect("open")
}

/// With `--fd-dir` a library call reaches `fd_lib_call` with the library, the function and the
/// vector, so a host switches on names; without it the call is the unresolved address it was.
/// `_work` of `libcall.s` calls `Open`, `Read` and `Close` through `_DOSBase`; `_pass` calls
/// through an `a6` nothing names and stays on `fd_unresolved`.
#[test]
fn a_named_library_call_reaches_the_hook_with_its_names() {
    let plain = open("libcall").recompile().expect("recompile").c;
    assert!(!plain.contains("fd_lib_call(s,"), "no hook call without --fd-dir");
    let c = open_with_fd("libcall").recompile().expect("recompile").c;
    assert!(c.contains("fd_lib_call(s, \"dos.library\", \"Open\", 30);"), "{c}");
    assert!(c.contains("fd_lib_call(s, \"exec.library\", \"OpenLibrary\", 552);"), "{c}");
    // The tail jump of `_closeit` is a hook call followed by the return.
    assert!(c.contains("fd_lib_call(s, \"dos.library\", \"Close\", 36);\n    return;"), "{c}");
    let hooks = r#"
void fd_lib_call(fd_state *s, const char *lib, const char *name, uint32_t lvo) {
    printf("%s %s %u\n", lib, name, (unsigned)lvo);
    s->r[D0] = 7;
    fd_host_return(s);
}
"#;
    let text = run_with_hooks(&c, hooks, "printf(\"result %u\\n\", (unsigned)CALL(0x200040, 0));");
    if text.is_empty() {
        return;
    }
    assert_eq!(text, "dos.library Open 30\ndos.library Read 42\ndos.library Close 36\nresult 7\n");
}
