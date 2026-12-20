//! The C backend: the Amiga fixtures recompiled to C, compiled by the host `cc`, and run.
//!
//! The harness is C: a flat memory, big-endian loads and stores, the m68k's stack discipline (a
//! call pushes its arguments, then the return address, and the callee pops the address), and
//! the registers by IR number (`d0` is 0, `sp` is 15).

use std::path::Path;
use std::process::Command;

use fd_pipeline::{CpuModel, Options, RecompOptions, Session};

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

// ---- memory snapshots: the hooks a host of bare-metal code needs ----------------------------

/// A memory snapshot file (`fd-image`, `amigamem.rs`) of one run of bytes, opened.
fn snapshot(name: &str, base: u32, code: &[u8], entries: &[u32]) -> Session {
    snapshot_with_volatile(name, base, code, entries, &[])
}

/// [`snapshot`] with the bytes the program rewrites, as `(address, size)`.
fn snapshot_with_volatile(
    name: &str,
    base: u32,
    code: &[u8],
    entries: &[u32],
    volatile: &[(u32, u32)],
) -> Session {
    let mut file = b"FDMEM68K".to_vec();
    for word in [1, 1, entries.len() as u32, volatile.len() as u32, base, code.len() as u32] {
        file.extend_from_slice(&word.to_be_bytes());
    }
    for entry in entries {
        file.extend_from_slice(&entry.to_be_bytes());
    }
    for (va, size) in volatile {
        file.extend_from_slice(&va.to_be_bytes());
        file.extend_from_slice(&size.to_be_bytes());
    }
    file.extend_from_slice(code);
    let dir = fd_testkit::cc::scratch_dir();
    std::fs::create_dir_all(&dir).expect("scratch");
    let path = dir.join(format!("recomp-{name}-{}.fdmem", std::process::id()));
    std::fs::write(&path, file).expect("write");
    let session = fd_pipeline::open(&path, &Options { jobs: 2, ..Options::default() }).expect("open");
    let _ = std::fs::remove_file(&path);
    session
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
}

/// The instructions a host performs reach `fd_system` with their address, the address after
/// them, the operation and its operand; execution goes on where the hook says. `trap #3` runs
/// its handler as a call, and the handler's `rte` returns to the instruction after the trap.
///
/// ```text
/// 200100  move.w #$2700,sr    200110  move.w d1,sr     200118  trap #3     200124  addq.l #2,d2
/// 200104  ori.w  #$0010,sr    200112  move.w (a0)+,sr  20011a  moveq #5,d0 200126  rte
/// 200108  andi.w #$f8ff,sr    200114  move.l a1,usp    20011c  stop #$2000
/// 20010c  eori.w #$0001,sr    200116  move.l usp,a2    200120  addq.l #1,d0 ; rts
///
/// The moves of the user stack pointer (200114, 200116) are not the host's: the lifter keeps the
/// pointer in a register of its own, so `a2` holds what `a1` held.
/// ```
#[test]
fn privileged_instructions_and_traps_reach_the_host() {
    let code =
        hex("46fc2700 007c0010 027cf8ff 0a7c0001 46c1 46d8 4e61 4e6a 4e43 7005 4e722000 5280 4e75 5482 4e73");
    let session = snapshot("sys", 0x20_0100, &code, &[0x20_0100, 0x20_0124]);
    let result = session.recompile().expect("recompile");
    assert_eq!(result.unsupported, [], "every instruction is translated or the host's");
    let hooks = r#"
void fd_system(fd_state *s, uint64_t va, uint64_t next, unsigned kind, uint64_t operand) {
    printf("%llx %llx %u %llx\n", (unsigned long long)va, (unsigned long long)next, kind, (unsigned long long)operand);
    s->ra = next;
    if (kind == FD_SYS_EXCEPTION) {
        /* A 68000 frame: the status word, then the address to return to. */
        s->r[SP] -= 6; fd_store(s, s->r[SP], 2, 0x2000); fd_store(s, s->r[SP] + 2, 4, next);
        fd_dispatch(s, 0x200124);
    } else if (kind == FD_SYS_EXCEPTION_RETURN) {
        s->ra = fd_load(s, s->r[SP] + 2, 4); s->r[SP] += 6;
    }
}
"#;
    let text = run_with_hooks(
        &result.c,
        hooks,
        r#"
        st.r[1] = 0xffff2015; st.r[8] = 0x201000; st.r[9] = 0xaa55;
        fd_store(&st, 0x201000, 2, 0x2704);
        printf("d0 %u ", (unsigned)CALL(0x200100, 0));
        printf("d2 %u a0 %x a2 %x\n", (unsigned)st.r[2], (unsigned)st.r[8], (unsigned)st.r[10]);
        "#,
    );
    if text.is_empty() {
        return;
    }
    assert_eq!(
        text,
        "200100 200104 0 2700\n200104 200108 2 10\n200108 20010c 1 f8ff\n20010c 200110 3 1\n\
         200110 200112 0 2015\n200112 200114 0 2704\n\
         200118 20011a 6 23\n200126 200128 7 0\n20011c 200120 4 2000\nd0 6 d2 2 a0 201002 a2 aa55\n"
    );
}

/// `FD_ENTER` is the first statement of a function and `FD_TICK` stands before the first
/// instruction of each block, with the cost of the block's instructions (four cycles a word):
/// a host counts time there and can run an interrupt between two instructions.
///
/// ```text
/// 200200  moveq #3,d0
/// 200202  add.l d0,d1 ; subq.l #1,d0 ; bne.s 200202
/// 200208  rts
/// ```
#[test]
fn every_block_announces_its_address_and_its_cost() {
    let session = snapshot("tick", 0x20_0200, &hex("7003 d280 5380 66fa 4e75"), &[0x20_0200]);
    let c = session.recompile().expect("recompile").c;
    let prelude = "void enter(unsigned long long va);\nvoid tick(unsigned long long va, unsigned cost);\n\
                   #define FD_ENTER(va) enter(va)\n#define FD_TICK(va, cost) tick(va, cost)\n";
    let hooks = r#"
void enter(unsigned long long va) { printf("enter %llx\n", va); }
void tick(unsigned long long va, unsigned cost) { printf("tick %llx %u\n", va, cost); }
"#;
    let text = run_with_hooks(
        &format!("{prelude}{c}"),
        hooks,
        "CALL(0x200200, 0); printf(\"d1 %u\\n\", (unsigned)st.r[1]);",
    );
    if text.is_empty() {
        return;
    }
    assert_eq!(
        text,
        "enter 200200\ntick 200200 4\ntick 200202 12\ntick 200202 12\ntick 200202 12\ntick 200208 4\nd1 6\n"
    );
    // Without the definitions the same file compiles and runs: the macros are empty.
    let plain = run(&c, "CALL(0x200200, 0); printf(\"d1 %u\\n\", (unsigned)st.r[1]);");
    assert_eq!(plain, "d1 6\n");
}

/// A function the host stands for is a call of `fd_hook` with its address, whoever calls it.
///
/// ```text
/// 200300  bsr.s 200306 ; addq.l #1,d0 ; rts
/// 200306  moveq #9,d0 ; rts
/// ```
#[test]
fn a_hooked_function_is_the_hosts() {
    let session = snapshot("hook", 0x20_0300, &hex("6104 5280 4e75 7009 4e75"), &[0x20_0300]);
    let own =
        run(&session.recompile().expect("recompile").c, "printf(\"%u\\n\", (unsigned)CALL(0x200300, 0));");
    if own.is_empty() {
        return;
    }
    assert_eq!(own, "10\n");
    let hooked = |hooks: &[u64]| session.recompile_opts(&RecompOptions { hooks, ..RecompOptions::default() });
    let c = hooked(&[0x20_0306]).expect("recompile").c;
    let hooks = r#"
void fd_hook(fd_state *s, uint64_t addr) {
    printf("hook %llx\n", (unsigned long long)addr);
    s->r[D0] = 40;
    fd_host_return(s);
}
"#;
    let text = run_with_hooks(&c, hooks, "printf(\"%u\\n\", (unsigned)CALL(0x200300, 0));");
    assert_eq!(text, "hook 200306\n41\n");
    // No function starts in the middle of `a`.
    let error = hooked(&[0x20_0302]).err().expect("refused");
    assert_eq!(error, "no function starts at the hooked address 0x200302");

    // `FD_RETURNED` stands where a call comes back, with the return address: once here, in `a`.
    let prelude = "void returned(unsigned long long va);\n#define FD_RETURNED(va) returned(va)\n";
    let hooks = "void returned(unsigned long long va) { printf(\"returned %llx\\n\", va); }\n";
    let own = session.recompile().expect("recompile").c;
    let text =
        run_with_hooks(&format!("{prelude}{own}"), hooks, "printf(\"%u\\n\", (unsigned)CALL(0x200300, 0));");
    assert_eq!(text, "returned 200302\n10\n");
}

/// The function table says which bytes each function was translated from and gives their hash
/// (FNV-1a, 64 bits): a host compares it with its memory, where a loader may have put other code
/// since. The two functions of `hook.s` are 6 and 4 bytes; a changed byte changes the hash.
#[test]
fn the_function_table_hashes_the_bytes_of_each_function() {
    let fnv = |bytes: &[u8]| {
        bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3))
    };
    let code = hex("6104 5280 4e75 7009 4e75");
    let session = snapshot("table", 0x20_0300, &code, &[0x20_0300]);
    let plain = session.recompile().expect("recompile").c;
    assert!(!plain.contains("fd_functions"), "only when asked for");
    let c = session
        .recompile_opts(&RecompOptions { function_table: true, ..RecompOptions::default() })
        .expect("recompile")
        .c;
    assert!(
        c.contains(
            "const fd_code_range fd_code_ranges[] = {\n    {0x200300ull, 6},\n    {0x200306ull, 4},\n};"
        ),
        "{c}"
    );
    let expected = format!(
        "const fd_function fd_functions[] = {{\n    {{0x200300ull, {:#x}ull, 0, 1}},\n    {{0x200306ull, {:#x}ull, 1, 1}},\n}};\nconst unsigned fd_num_functions = 2;",
        fnv(&code[..6]),
        fnv(&code[6..])
    );
    assert!(c.contains(&expected), "{c}");
    let text = run(&c, "printf(\"%u %u\\n\", fd_num_functions, (unsigned)fd_code_ranges[1].size);");
    if text.is_empty() {
        return;
    }
    assert_eq!(text, "2 4\n");
}

/// Code that stores into its own operands: the snapshot holds one of the values, and names the
/// bytes (*volatile*). An operand that holds one is read from memory when its instruction runs,
/// so the translation follows the program; its bytes are left out of the function's hash, since
/// they change without the function becoming another one.
///
/// ```text
/// 200400  move.w #$0005,d0         303c 0005            the immediate, at 200402
/// 200404  add.w  $00201000.l,d0    d079 0020 1000       the address, at 200406
/// 20040a  rts
/// ```
#[test]
fn an_operand_the_program_rewrites_is_read_when_the_instruction_runs() {
    let code = hex("303c 0005 d079 0020 1000 4e75");
    // The program is in the memory it runs in: its operands are read there.
    let main = r#"
        static const uint8_t code[] = {0x30, 0x3c, 0x00, 0x05, 0xd0, 0x79, 0x00, 0x20, 0x10, 0x00, 0x4e, 0x75};
        memcpy(at(0x200400, sizeof code), code, sizeof code);
        fd_store(&st, 0x201000, 2, 100); fd_store(&st, 0x201010, 2, 1000);
        printf("%u ", (unsigned)(CALL(0x200400, 0) & 0xffff));
        fd_store(&st, 0x200402, 2, 77); fd_store(&st, 0x200406, 4, 0x201010);
        printf("%u\n", (unsigned)(CALL(0x200400, 0) & 0xffff));
        "#;
    // The snapshot's values are constants of the translation: the stores change nothing.
    let fixed = snapshot("fixed", 0x20_0400, &code, &[0x20_0400]);
    let text = run(&fixed.recompile().expect("recompile").c, main);
    if text.is_empty() {
        return;
    }
    assert_eq!(text, "105 105\n");

    let session =
        snapshot_with_volatile("volatile", 0x20_0400, &code, &[0x20_0400], &[(0x20_0402, 2), (0x20_0406, 4)]);
    let result = session
        .recompile_opts(&RecompOptions { function_table: true, ..RecompOptions::default() })
        .expect("recompile");
    assert_eq!(result.unsupported, []);
    assert_eq!(run(&result.c, main), "105 1077\n");
    // The operation words and the `rts`: 303c, d079, 4e75.
    assert!(
        result.c.contains(
            "fd_code_ranges[] = {\n    {0x200400ull, 2},\n    {0x200404ull, 2},\n    {0x20040aull, 2},\n};"
        ),
        "{}",
        result.c
    );
    let hash = hex("303c d079 4e75")
        .iter()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
    assert!(result.c.contains(&format!("{{0x200400ull, {hash:#x}ull, 0, 3}}")), "{}", result.c);

    // An operation word cannot be read at run time: the instruction is reported, not translated
    // as if the snapshot's word were what runs.
    let opcode = snapshot_with_volatile("opcode", 0x20_0400, &code, &[0x20_0400], &[(0x20_0404, 2)]);
    let result = opcode.recompile().expect("recompile");
    assert_eq!(
        result.unsupported,
        [(
            0x20_0404,
            "the program rewrites this instruction, outside an operand that is read when it runs".to_string()
        )]
    );
}

/// The data of a `moveq` is the low byte of its operation word, and programs store into it as
/// they do into an immediate (`move.b d1,patch+1` ahead of `patch: moveq #0,d0`). Named volatile,
/// it is read from memory when the instruction runs, sign-extended, with the flags of that value.
///
/// ```text
/// 200400  moveq  #5,d0             7005                 the data, at 200401
/// 200402  bpl.s  200406            6a02
/// 200404  neg.l  d0                4480
/// 200406  rts                      4e75
/// ```
#[test]
fn the_data_of_a_moveq_the_program_rewrites_is_read_when_it_runs() {
    let code = hex("7005 6a02 4480 4e75");
    let main = r#"
        static const uint8_t code[] = {0x70, 0x05, 0x6a, 0x02, 0x44, 0x80, 0x4e, 0x75};
        memcpy(at(0x200400, sizeof code), code, sizeof code);
        printf("%u ", (unsigned)(CALL(0x200400, 0) & 0xffffffff));
        fd_store(&st, 0x200401, 1, 0x7f);
        printf("%u ", (unsigned)(CALL(0x200400, 0) & 0xffffffff));
        fd_store(&st, 0x200401, 1, 0x80);
        printf("%u\n", (unsigned)(CALL(0x200400, 0) & 0xffffffff));
        "#;
    let fixed = snapshot("moveq-fixed", 0x20_0400, &code, &[0x20_0400]);
    let text = run(&fixed.recompile().expect("recompile").c, main);
    if text.is_empty() {
        return;
    }
    assert_eq!(text, "5 5 5\n");

    let session = snapshot_with_volatile("moveq-volatile", 0x20_0400, &code, &[0x20_0400], &[(0x20_0401, 1)]);
    let result = session
        .recompile_opts(&RecompOptions { function_table: true, ..RecompOptions::default() })
        .expect("recompile");
    assert_eq!(result.unsupported, []);
    // $7f is 127; $80 is -128, negative, so the branch is not taken and `neg` makes it 128.
    assert_eq!(run(&result.c, main), "5 127 128\n");
    // The byte of the operation, then the rest: the data byte is not part of the function's hash.
    assert!(
        result.c.contains("fd_code_ranges[] = {\n    {0x200400ull, 1},\n    {0x200402ull, 6},\n};"),
        "{}",
        result.c
    );
}

/// A loop that runs through two functions: `turn` is entered in its middle from elsewhere, so
/// its second half (`body`) is a function of its own, which `turn` falls into and which jumps
/// back to `turn`. Both are tail calls. Three million turns must not be six million C frames:
/// where the compiler can be told so (`FD_TAIL`), a tail call to a function of the file is a jump.
/// ```text
/// 200400  turn:  tst.l   d1         4a81
/// 200402         beq.s   $20040c    6708
/// 200404  body:  addq.l  #3,d0      5680
/// 200406         subq.l  #1,d1      5381
/// 200408         bra.s   turn       60f6
/// 20040a         nop                4e71
/// 20040c         rts                4e75
/// ```
#[test]
fn a_loop_that_runs_through_two_functions_does_not_grow_the_c_stack() {
    let code = hex("4a81 6708 5680 5381 60f6 4e71 4e75");
    let session = snapshot("tail-loop", 0x20_0400, &code, &[0x20_0400, 0x20_0404]);
    let c = session.recompile().expect("recompile").c;
    // The compiler of this test may be one that cannot be told: the loop is then as deep as it
    // is long, and the run would say nothing about the macro.
    let probe = "#if !defined(__has_attribute)\n#error none\n#elif !__has_attribute(musttail)\n#error none\n#endif\nint main(void) { return 0; }\n";
    if !fd_testkit::cc::cc_available() || fd_testkit::cc::compile_c(probe, &["-w"]).is_err() {
        eprintln!("skipped: the host cc has no musttail attribute (clang, or GCC 15 and later)");
        return;
    }
    let main = r#"
        static const uint8_t code[] = {0x4a, 0x81, 0x67, 0x08, 0x56, 0x80, 0x53, 0x81, 0x60, 0xf6, 0x4e, 0x71, 0x4e, 0x75};
        memcpy(at(0x200400, sizeof code), code, sizeof code);
        st.r[1] = 3000000;
        printf("%u\n", (unsigned)(CALL(0x200400, 0) & 0xffffffff));
        "#;
    assert_eq!(run(&c, main), "9000000\n");
    assert!(c_function(&c, 0x20_0400).contains("    FD_TAIL(f_200404(s));\n"), "{c}");
    assert!(c_function(&c, 0x20_0404).contains("    FD_TAIL(f_200400(s));\n"), "{c}");
}

/// The same loop for WebAssembly: a jump (`return_call`) when the target has tail calls, a call
/// when it has not, which is what a host must then know (the loop is as deep as it is long).
/// Compiled without optimisation: a compiler that optimises makes a loop of this small one by
/// itself, either way, which it cannot be counted on to do for a real one.
#[test]
fn for_wasm32_a_tail_call_is_a_jump_when_the_target_has_tail_calls() {
    if Command::new("clang").arg("--version").output().is_err() {
        eprintln!("skipped: no clang");
        return;
    }
    let code = hex("4a81 6708 5680 5381 60f6 4e71 4e75");
    let c = snapshot("tail-loop-wasm", 0x20_0400, &code, &[0x20_0400, 0x20_0404])
        .recompile()
        .expect("recompile")
        .c;
    let dir = fd_testkit::cc::scratch_dir();
    std::fs::create_dir_all(&dir).expect("scratch");
    let src = dir.join("recomp-tail-loop.c");
    std::fs::write(&src, format!("{c}\n")).expect("write");
    for (flags, jumps) in [(&["-mtail-call"][..], true), (&[][..], false)] {
        let out = Command::new("clang")
            .args(["--target=wasm32", "-nostdlib", "-O0", "-w", "-S", "-o", "-"])
            .args(flags)
            .arg(&src)
            .output()
            .expect("clang");
        if String::from_utf8_lossy(&out.stderr).contains("unknown target") {
            eprintln!("skipped: clang has no wasm32 target");
            return;
        }
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let assembly = String::from_utf8_lossy(&out.stdout);
        assert_eq!(assembly.contains("return_call\tf_200400"), jumps, "{flags:?}:\n{assembly}");
        assert_eq!(assembly.contains("return_call\tf_200404"), jumps, "{flags:?}:\n{assembly}");
    }
}

// ---- the size of the C: values written once and read once are expressions, dead stores go -----

/// The text of the C function `f_<hex>` in `c`, up to its closing brace.
fn c_function(c: &str, entry: u64) -> &str {
    let head = format!("static void f_{entry:x}(fd_state *s)\n{{");
    let start = c.find(&head).unwrap_or_else(|| panic!("no function at {entry:#x}"));
    let rest = &c[start..];
    &rest[..rest.find("\n}\n").expect("an end") + 3]
}

fn count(text: &str, needle: &str) -> usize {
    text.matches(needle).count()
}

/// `add.l d1,d0 ; add.l d2,d0 ; rts` at $200100: the second `add` overwrites the five condition code
/// registers the first one wrote, with nothing in between that reads them or can see them, so
/// they are stored once; `d0` is read by the second `add`, so both its writes stay. No constant
/// is a local of its own.
#[test]
fn a_flag_store_that_the_next_instruction_overwrites_is_not_emitted() {
    let code = hex("d081 d082 4e75");
    let session = snapshot("deadflags", 0x20_0100, &code, &[0x20_0100]);
    let c = session.recompile().expect("recompile").c;
    let body = c_function(&c, 0x20_0100);
    for flag in 16..=20 {
        assert_eq!(count(body, &format!("s->r[{flag}] = ")), 1, "flag register {flag}:\n{body}");
    }
    assert_eq!(count(body, "s->r[0] = "), 2, "d0 is read between its two writes:\n{body}");
    let constants = body.lines().filter(|l| {
        let l = l.trim();
        l.starts_with('v') && l.contains(" = 0x") && l.ends_with("ull;") && !l.contains(['(', '&', '|'])
    });
    assert_eq!(constants.count(), 0, "a constant is written where it is used:\n{body}");
    // What the machine does: d0 = 0x7fffffff + 1 + 0 = 0x80000000: N set, V (set by the first add) cleared again.
    let hooks = "";
    let text = run_with_hooks(
        &c,
        hooks,
        r#"
        st.r[0] = 0x7fffffff; st.r[1] = 1; st.r[2] = 0;
        fd_dispatch(&st, 0x200100);
        printf("d0 %x x%u n%u z%u v%u c%u\n", (unsigned)st.r[0], (unsigned)st.r[16], (unsigned)st.r[17], (unsigned)st.r[18], (unsigned)st.r[19], (unsigned)st.r[20]);
        "#,
    );
    if text.is_empty() {
        return;
    }
    assert_eq!(text, "d0 80000000 x0 n1 z0 v0 c0\n");
}

// ---- registers wider than 64 bits (the FPU's 80-bit ones) ---------------------------------------

/// `fmovem.x fp0-fp1,-(a7) ; fmovem.x (a7)+,fp2-fp3 ; rts` at $200100: the lifter reads the 80-bit
/// registers whole, cuts them into the sign and exponent word and the mantissa (`extract`), and
/// joins them again (`concat`). Memory holds, per register, the word, a zero pad word and the
/// 64-bit mantissa, fp0 first; fp2 and fp3 come back equal to fp0 and fp1 and the stack pointer
/// is where it was. The wide registers are `st.w[n]`, by the register's own number (fp0 is 30),
/// and the narrow ones, the stack pointer included, are where they were.
#[test]
fn an_fmovem_of_fpu_registers_to_memory_and_back_runs_in_c() {
    let code = hex("f227e003 f21fd030 4e75");
    let session = snapshot("fmovem", 0x20_0100, &code, &[0x20_0100]);
    let result = session.recompile().expect("recompile");
    assert_eq!(result.unsupported, [], "the 80-bit registers are translated");
    let text = run_with_hooks(
        &result.c,
        "#include <stddef.h>\n",
        r#"
        st.w[30] = FD_W(0x4000, 0xc000000000000000ull);
        st.w[31] = FD_W(0xbfff, 0x8000000000000001ull);
        uint64_t top = st.r[SP];
        call(0x200100, 0, 0);
        printf("sp %s\n", st.r[SP] == top ? "back" : "moved");
        uint64_t at = top - 4 - 24;
        for (int i = 0; i < 2; i++, at += 12)
            printf("mem %llx %llx %llx\n", (unsigned long long)fd_load(&st, at, 2),
                   (unsigned long long)fd_load(&st, at + 2, 2), (unsigned long long)fd_load(&st, at + 4, 8));
        for (int n = 30; n < 34; n++)
            printf("fp%d %llx_%016llx\n", n - 30, (unsigned long long)(st.w[n] >> 64), (unsigned long long)st.w[n]);
        printf("layout %d\n", offsetof(fd_state, ra) == 8 * FD_NREGS && offsetof(fd_state, user) == 8 * FD_NREGS + 8
                              && offsetof(fd_state, w) % 16 == 0 && offsetof(fd_state, w) >= 8 * FD_NREGS + 16);
        "#,
    );
    if text.is_empty() {
        return;
    }
    assert_eq!(
        text,
        "sp back\n\
         mem 4000 0 c000000000000000\n\
         mem bfff 0 8000000000000001\n\
         fp0 4000_c000000000000000\n\
         fp1 bfff_8000000000000001\n\
         fp2 4000_c000000000000000\n\
         fp3 bfff_8000000000000001\n\
         layout 1\n"
    );
}

// ---- the CPU model: a 68020 program read as a 68000 ----

fn open_for(name: &str, cpu_model: CpuModel) -> Session {
    let path = format!("{}/../fd-image/tests/fixtures/amiga/{name}", env!("CARGO_MANIFEST_DIR"));
    fd_pipeline::open(Path::new(&path), &Options { jobs: 2, cpu_model, ..Options::default() }).expect("open")
}

/// The address of the symbol `name`.
fn symbol(session: &Session, name: &str) -> u64 {
    session.image().symbols().find(|s| s.name == name).unwrap_or_else(|| panic!("symbol {name}")).va
}

/// [`run`] that lets the program end with a trap (exit status 3): its output and status.
fn run_status(c: &str, main: &str) -> Option<(i32, String)> {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return None;
    }
    let source = format!("{c}\n{HARNESS}\nint main(void) {{ reset();\n{main}\nreturn 0; }}\n");
    let exe = fd_testkit::cc::compile_c(&source, &["-O1", "-w"]).unwrap_or_else(|e| panic!("{e}"));
    let out = Command::new(exe).output().expect("run");
    Some((out.status.code().expect("an exit status"), String::from_utf8_lossy(&out.stdout).into_owned()))
}

/// The addresses of the `fd_trap(.., "<kind>")` calls of `c`, in order, whether or not a condition
/// guards them (`if (c) fd_trap(...)`).
fn traps_of_kind(c: &str, kind: &str) -> Vec<u64> {
    let tail = format!("ull, \"{kind}\");");
    c.lines()
        .filter_map(|l| {
            let (_, rest) = l.trim().split_once("fd_trap(s, 0x")?;
            rest.strip_suffix(tail.as_str())
        })
        .map(|hex| u64::from_str_radix(hex, 16).expect("an address"))
        .collect()
}

/// The addresses of the `fd_trap(.., "illegal")` calls of `c`, in order.
fn illegal_traps(c: &str) -> Vec<u64> {
    traps_of_kind(c, "illegal")
}

/// `cpumodel` holds words of the 68020 and later in functions with code before and after them, a
/// line A word, line F words and branches to odd addresses. Read as a 68000, each word it lacks is
/// one trap of kind `illegal` at its operation word (`line_f` for a line F word, `line_a` for line A, and
/// `address` for a branch to an odd address), and the rest of the function runs; read as the family,
/// they are the instructions they are.
#[test]
fn a_68000_traps_on_the_words_it_lacks_and_runs_the_rest() {
    let session = open_for("cpumodel", CpuModel::M68000);
    let c = session.recompile().expect("recompile").c;
    let at = |name: &str| symbol(&session, name);
    // `unpk` in `mid`, `bfextu` in `head`, `cas` of `entry`, and one for each of the eight paths of
    // `many`: extb, mul.l, div.l, bkpt, tst.w a0, cmpi to the program counter, link.l (illegal
    // instructions), and an FPU word (line F).
    let expected = [at("_mid") + 8, at("_head") + 10, at("_entry")];
    let found = illegal_traps(&c);
    for want in &expected {
        assert_eq!(found.iter().filter(|&&va| va == *want).count(), 1, "{want:#x} in {found:x?}");
    }
    // Seven illegal instructions in `many`, one for each path but the last, each at the first word
    // of its path; the eighth path is the FPU word, a trap of kind `line_f` (the family decodes it).
    let many = at("_many");
    let in_many: Vec<u64> = found.iter().copied().filter(|&va| (many..many + 0x80).contains(&va)).collect();
    assert_eq!(in_many.len(), 7, "{found:x?}");
    assert_eq!(found.len(), 10, "one trap for each of the words: {found:x?}");
    let line_f = traps_of_kind(&c, "line_f");
    let fnop = *line_f.iter().find(|&&va| (many..many + 0x80).contains(&va)).expect("the FPU word of many");
    assert_eq!(
        line_f,
        [fnop, at("_linef") + 6, at("_lines") + 18, at("_firstf")],
        "the FPU word, the word of `linef`, the path of `lines` and the first word of `firstf`"
    );
    assert!(!found.contains(&fnop) && fnop > *in_many.last().expect("traps in many"));
    assert_eq!(
        traps_of_kind(&c, "line_a"),
        [at("_linea") + 6, at("_lines") + 14, at("_firsta")],
        "the word of `linea`, the path of `lines` and the first word of `firsta`"
    );
    assert_eq!(
        traps_of_kind(&c, "address"),
        [at("_wide") + 4, at("_odd") + 6, at("_odd") + 14],
        "the branches to odd addresses of `wide` and `odd`"
    );
    assert!(!c.contains("\"ud\"") && !c.contains("\"other\"") && !c.contains("fd_unknown(s, 0x"));

    let Some((status, text)) = run_status(
        &c,
        &format!(
            r#"
        printf("mid0 %d\n", (int)CALL({mid:#x}, 0));
        printf("head %d\n", (int)CALL({head:#x}, 3));
        printf("many %d\n", (int)CALL({many:#x}, 77));
        printf("plain %d\n", (int)CALL({plain:#x}, 7));
        printf("wide %d\n", (int)CALL({wide:#x}, 5));
        printf("odd %d\n", (int)CALL({odd:#x}, 1));
        CALL({mid:#x}, 5);
        printf("not reached\n");
        "#,
            mid = at("_mid"),
            head = at("_head"),
            many = at("_many"),
            plain = at("_plain"),
            wide = at("_wide"),
            odd = at("_odd"),
        ),
    ) else {
        return;
    };
    assert_eq!(status, 3, "{text}");
    assert_eq!(
        text,
        format!("mid0 1\nhead 4\nmany 99\nplain 21\nwide 14\nodd 2\ntrap illegal at {:x}\n", at("_mid") + 8)
    );
    // The negative path of `head` and each path of `many` traps at its own word, the one of the FPU
    // word with the kind `line_f`.
    for (function, argument) in [("_head", -1i64), ("_entry", 0), ("_many", 1), ("_many", 4)] {
        let Some((status, text)) =
            run_status(&c, &format!("CALL({:#x}, {});", at(function), argument as i32))
        else {
            return;
        };
        assert_eq!(status, 3, "{function}({argument}): {text}");
        let va: u64 = text
            .trim()
            .strip_prefix("trap illegal at ")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .unwrap_or_else(|| panic!("{function}({argument}): {text}"));
        assert!(found.contains(&va), "{function}({argument}): {va:#x} is not among {found:x?}");
    }

    // `many(8)` takes the path of the FPU word (line F), `linea` and `linef` reach their own words.
    for (function, argument, kind, offset) in [
        ("_many", 8, "line_f", None),
        ("_linea", 0, "line_a", Some(6)),
        ("_linef", 0, "line_f", Some(6)),
        // `lines(0)` branches to a path that starts with a line A word, `lines(1)` to a line F one;
        // a function that starts with one.
        ("_lines", 0, "line_a", Some(14)),
        ("_lines", 1, "line_f", Some(18)),
        ("_firsta", 0, "line_a", Some(0)),
        ("_firstf", 0, "line_f", Some(0)),
        // `odd(0)` runs into `bra.s -1`; `odd(5)` takes the `beq` to an odd address.
        ("_odd", 0, "address", Some(6)),
        ("_odd", 5, "address", Some(14)),
    ] {
        let Some((status, text)) = run_status(&c, &format!("CALL({:#x}, {argument});", at(function))) else {
            return;
        };
        assert_eq!(status, 3, "{function}({argument}): {text}");
        let va: u64 = text
            .trim()
            .strip_prefix(&format!("trap {kind} at "))
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .unwrap_or_else(|| panic!("{function}({argument}): {text}"));
        match offset {
            Some(offset) => assert_eq!(va, at(function) + offset, "{function}({argument})"),
            None => assert_eq!(va, fnop, "{function}({argument})"),
        }
    }

    // `beq` with the displacement byte $FF is a branch by -1: taken it is an address error (a trap
    // of kind `address`, at the branch), not taken the 68000 goes on at the next word, which is
    // `ori.b #8,d0` there, not the tail of a 32-bit branch.
    let Some((status, text)) = run_status(&c, &format!("CALL({:#x}, 0);", at("_wide"))) else { return };
    assert_eq!((status, text.trim()), (3, format!("trap address at {:x}", at("_wide") + 4).as_str()));

    // The family reads the same bytes as instructions: no trap of the kinds of the model (`unpk`
    // lifted), and its line A and line F words are not traps.
    let family = open_for("cpumodel", CpuModel::M68020Plus).recompile().expect("recompile").c;
    for kind in ["illegal", "line_a", "line_f", "address"] {
        assert!(!family.contains(&format!("\"{kind}\"")), "{kind}");
    }
    let Some((_, text)) = run_status(
        &family,
        &format!(
            r#"printf("mid5 %d\n", (int)CALL({:#x}, 5)); printf("head -1 %d\n", (int)CALL({:#x}, -1));
               printf("wide %d %d\n", (int)CALL({:#x}, 5), (int)CALL({:#x}, 0));"#,
            at("_mid"),
            at("_head"),
            at("_wide"),
            at("_wide")
        ),
    ) else {
        return;
    };
    // mid: 5 + 5 = 10, unpk leaves d0, + 7. head(-1): bfextu d0{4:8} of 0xffffffff = 0xff.
    assert_eq!(text, "mid5 17\nhead -1 255\nwide 6 0\n");
}

/// The 68000 ignores the scale of an index: `move.l (a0,d1.l*4),d0` loads from `a0 + d1`.
#[test]
fn a_68000_reads_a_scaled_index_unscaled() {
    let main = |session: &Session| {
        format!(
            r#"
        fd_store(&st, 0x201004, 4, 5); fd_store(&st, 0x201008, 4, 7);
        fd_store(&st, 0x201010, 4, 100); fd_store(&st, 0x201014, 4, 200);
        printf("scaled %d\n", (int)CALL({:#x}, 0x201000, 4));
        "#,
            symbol(session, "_scaled")
        )
    };
    for (model, want) in [(CpuModel::M68000, "scaled 12\n"), (CpuModel::M68020Plus, "scaled 300\n")] {
        let session = open_for("cpumodel", model);
        let c = session.recompile().expect("recompile").c;
        let Some((status, text)) = run_status(&c, &main(&session)) else { return };
        assert_eq!((status, text.as_str()), (0, want), "{model}");
    }
}

// ---- the CPU model: a 68010 ----

/// `cpu68010` holds what the 68010 has over the 68000 (`move from CCR`, `movec` of the function
/// codes, the vector base and the user stack pointer, `moves`, `rtd`, `bkpt`), words of the 68020 it
/// lacks, a control register of the 68020, a scaled index and a `$FF` branch. Read as a 68010 the
/// first group runs and the second is one trap of kind `illegal` at the operation word, as on a
/// 68000, where the first group is `illegal` too.
#[test]
fn a_68010_runs_what_it_added_and_traps_on_what_the_68020_added() {
    let session = open_for("cpu68010", CpuModel::M68010);
    let c = session.recompile().expect("recompile").c;
    let at = |name: &str| symbol(&session, name);
    assert!(!c.contains("fd_unknown(s, 0x"), "everything the 68010 has is translated");
    // `unpk` in `mid`, `bfextu` in `head`, the register of the 68020 in `creg`, and the five words of
    // `many`: extb, mul.l, cas, tst.w a0, link.l.
    let many = at("_many");
    let found = illegal_traps(&c);
    for want in [at("_mid") + 8, at("_head") + 10, at("_creg") + 6] {
        assert_eq!(found.iter().filter(|&&va| va == want).count(), 1, "{want:#x} in {found:x?}");
    }
    assert_eq!(found.iter().filter(|&&va| (many..many + 0x40).contains(&va)).count(), 5, "{found:x?}");
    assert_eq!(found.len(), 8, "one trap for each word of the 68020, none for the 68010's: {found:x?}");
    assert_eq!(traps_of_kind(&c, "bp"), [at("_brk") + 8], "bkpt");
    assert_eq!(traps_of_kind(&c, "line_a"), [at("_linea") + 6]);
    assert_eq!(traps_of_kind(&c, "line_f"), [at("_linef") + 6]);
    assert_eq!(traps_of_kind(&c, "address"), [at("_wide") + 4]);

    let call = |name: &str, arguments: &str| {
        format!("printf(\"{name} %d\\n\", (int)CALL({:#x}, {arguments}));", at(name))
    };
    let Some((status, text)) = run_status(
        &c,
        &format!(
            r#"
        {ten21} {ten5}
        {brk0}
        {mid0} {head3}
        {many99} {plain}
        fd_store(&st, 0x201004, 4, 5); fd_store(&st, 0x201008, 4, 7);
        fd_store(&st, 0x201010, 4, 100); fd_store(&st, 0x201014, 4, 200);
        printf("scaled %d\n", (int)CALL({scaled:#x}, 0x201000, 4));
        uint64_t top = st.r[SP];
        push(7); push(0xdead0000u);
        fd_dispatch(&st, {ret:#x});
        printf("ret %d sp %s\n", (int)st.r[D0], st.r[SP] == top ? "popped" : "not popped");
        CALL({brk:#x}, 1);
        printf("not reached\n");
        "#,
            ten21 = call("_ten", "21"),
            ten5 = call("_ten", "5"),
            brk0 = call("_brk", "0"),
            mid0 = call("_mid", "0"),
            head3 = call("_head", "3"),
            many99 = call("_many", "99"),
            plain = call("_plain", "7"),
            scaled = at("_scaled"),
            ret = at("_ret"),
            brk = at("_brk"),
        ),
    ) else {
        return;
    };
    // ten(21): 21 + (21 & 7) = 26, then 26 + (26 & 7) = 28 through the function codes, and the
    // value goes through the stack by `moves`. The scaled index is read unscaled: 5 + 7.
    assert_eq!(status, 3, "{text}");
    assert_eq!(
        text,
        format!(
            "_ten 28\n_ten 12\n_brk 9\n_mid 1\n_head 4\n_many 99\n_plain 21\nscaled 12\nret 10 sp popped\ntrap bp at {:x}\n",
            at("_brk") + 8
        )
    );
    // Each word of the 68020 traps at its own address, with its kind.
    for (function, argument, kind, offset) in [
        ("_mid", 5, "illegal", 8),
        ("_head", -1, "illegal", 10),
        ("_creg", 1, "illegal", 6),
        ("_linea", 0, "line_a", 6),
        ("_linef", 0, "line_f", 6),
        ("_wide", 0, "address", 4),
    ] {
        let Some((status, text)) = run_status(&c, &format!("CALL({:#x}, {argument});", at(function))) else {
            return;
        };
        assert_eq!(
            (status, text.trim()),
            (3, format!("trap {kind} at {:x}", at(function) + offset).as_str()),
            "{function}({argument})"
        );
    }
    for argument in 1..=5 {
        let Some((status, text)) = run_status(&c, &format!("CALL({many:#x}, {argument});")) else { return };
        let va =
            text.trim().strip_prefix("trap illegal at ").and_then(|hex| u64::from_str_radix(hex, 16).ok());
        assert!(status == 3 && va.is_some_and(|va| found.contains(&va)), "many({argument}): {text}");
    }

    // As a 68000 the same bytes trap on the 68010's words too: the first instruction of `ten`
    // that a 68010 added, `rtd`, `bkpt`.
    let session = open_for("cpu68010", CpuModel::M68000);
    let c = session.recompile().expect("recompile").c;
    let found = illegal_traps(&c);
    for want in [at("_ten") + 4, at("_ret") + 6, at("_brk") + 8, at("_creg") + 6] {
        assert_eq!(found.iter().filter(|&&va| va == want).count(), 1, "{want:#x} in {found:x?}");
    }
    assert!(traps_of_kind(&c, "bp").is_empty());
    let Some((status, text)) = run_status(&c, &format!("CALL({:#x}, 21);", at("_ten"))) else { return };
    assert_eq!((status, text.trim()), (3, format!("trap illegal at {:x}", at("_ten") + 4).as_str()));
    let Some((status, text)) = run_status(&c, &format!("CALL({:#x}, 1);", at("_brk"))) else { return };
    assert_eq!((status, text.trim()), (3, format!("trap illegal at {:x}", at("_brk") + 8).as_str()));

    // The family reads the 68010's words as they are and has no trap kind of the models.
    let family = open_for("cpu68010", CpuModel::M68020Plus).recompile().expect("recompile").c;
    for kind in ["illegal", "line_a", "line_f", "address"] {
        assert!(!family.contains(&format!("\"{kind}\"")), "{kind}");
    }
}
