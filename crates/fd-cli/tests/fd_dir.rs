//! `--fd-dir DIR`: the Amiga library calls of a program named from the user's `.fd` files.

use std::process::{Command, Output};

fn fast_decomp(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fast-decomp")).args(args).output().expect("run fast-decomp")
}

#[test]
fn library_calls_are_named_with_fd_dir_and_not_without() {
    let fixtures = format!("{}/../fd-image/tests/fixtures/amiga", env!("CARGO_MANIFEST_DIR"));
    let program = format!("{fixtures}/libcall");
    let fd_dir = format!("{fixtures}/fd");
    let args = |extra: &'static [&str]| {
        let mut args = vec!["decompile", program.as_str(), "--function", "_work"];
        args.extend_from_slice(extra);
        args
    };

    let plain = fast_decomp(&args(&[]));
    assert!(plain.status.success(), "{}", String::from_utf8_lossy(&plain.stderr));
    let plain = String::from_utf8(plain.stdout).expect("UTF-8");
    assert!(plain.contains("(fn_t)") && !plain.contains("Open("), "{plain}");

    let mut named = args(&["--fd-dir"]);
    named.push(&fd_dir);
    let named = fast_decomp(&named);
    assert!(named.status.success(), "{}", String::from_utf8_lossy(&named.stderr));
    let named = String::from_utf8(named.stdout).expect("UTF-8");
    assert!(named.contains("Open(0x") && named.contains("Read(") && named.contains("Close("), "{named}");
    assert!(!named.contains("(fn_t)"), "{named}");

    let missing = format!("{fixtures}/no-such-directory");
    let mut bad = args(&["--fd-dir"]);
    bad.push(&missing);
    let bad = fast_decomp(&bad);
    assert_eq!(bad.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("--fd-dir") && stderr.contains("no-such-directory"), "{stderr}");
}

#[test]
fn recomp_names_library_calls_with_fd_dir() {
    let fixtures = format!("{}/../fd-image/tests/fixtures/amiga", env!("CARGO_MANIFEST_DIR"));
    let program = format!("{fixtures}/libcall");
    let fd_dir = format!("{fixtures}/fd");
    let out = std::env::temp_dir().join(format!("fd-cli-recomp-fd-dir-{}", std::process::id()));
    std::fs::create_dir_all(&out).expect("scratch directory");
    let (named, plain) = (out.join("named.c"), out.join("plain.c"));
    let run = |path: &std::path::Path, extra: &[&str]| {
        let mut args = vec!["recomp", program.as_str(), "--out", path.to_str().expect("UTF-8")];
        args.extend_from_slice(extra);
        let output = fast_decomp(&args);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        std::fs::read_to_string(path).expect("the C file")
    };
    let named = run(&named, &["--fd-dir", &fd_dir]);
    let plain = run(&plain, &[]);
    let _ = std::fs::remove_dir_all(&out);
    assert!(named.contains("fd_lib_call(s, \"dos.library\", \"Read\", 42);"), "{named}");
    assert!(!plain.contains("fd_lib_call(s,"), "no hook call without --fd-dir");
}
