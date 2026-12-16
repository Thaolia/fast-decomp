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
