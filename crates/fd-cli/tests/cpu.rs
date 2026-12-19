//! `--cpu`: the CPU model of an m68k image, on the fixture `cpumodel` (words of the 68020 inside
//! functions: `crates/fd-image/tests/fixtures/amiga/cpumodel.s`).

use std::path::PathBuf;
use std::process::{Command, Output};

fn fast_decomp(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fast-decomp")).args(args).output().expect("run fast-decomp")
}

fn ok(args: &[&str]) -> String {
    let output = fast_decomp(args);
    assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn fixture() -> String {
    let path: PathBuf =
        [env!("CARGO_MANIFEST_DIR"), "../fd-image/tests/fixtures/amiga/cpumodel"].iter().collect();
    path.to_str().expect("UTF-8 path").to_string()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fd-cpu-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

#[test]
fn an_unknown_model_is_refused_with_the_list() {
    let output = fast_decomp(&["functions", &fixture(), "--cpu", "68010"]);
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("68010") && error.contains("68000") && error.contains("68020"), "{error}");
}

#[test]
fn the_default_is_the_family_and_the_names_of_it_are_the_same() {
    let file = fixture();
    let default = ok(&["functions", &file]);
    for name in ["68020", "68020+", "family", "68030", "68040"] {
        assert_eq!(ok(&["functions", &file, "--cpu", name]), default, "{name}");
    }
    assert_ne!(ok(&["functions", &file, "--cpu", "68000"]), default);
}

#[test]
fn disasm_names_the_word_a_68000_lacks() {
    let file = fixture();
    let family = ok(&["disasm", &file, "--function", "_mid"]);
    assert!(family.contains("unpk") && !family.contains("not a 68000"), "{family}");
    let model = ok(&["disasm", &file, "--cpu", "68000", "--function", "_mid"]);
    assert!(
        model.contains(".word $8380 ; not a 68000 instruction (illegal-instruction trap)")
            && !model.contains("unpk"),
        "{model}"
    );
    // The word that starts a path and the function that starts with one.
    let entry = ok(&["disasm", &file, "--cpu", "68000", "--function", "_entry"]);
    assert!(entry.contains(".word $0ed0 ;") && entry.contains("end: trap"), "{entry}");
}

#[test]
fn recomp_gives_one_illegal_trap_for_each_word_and_the_default_none() {
    let file = fixture();
    let dir = scratch("recomp");
    let (c68000, c68020) = (dir.join("a.c"), dir.join("b.c"));
    ok(&["recomp", &file, "--cpu", "68000", "--out", c68000.to_str().unwrap()]);
    ok(&["recomp", &file, "--cpu", "68020", "--out", c68020.to_str().unwrap()]);
    let model = std::fs::read_to_string(&c68000).unwrap();
    let family = std::fs::read_to_string(&c68020).unwrap();
    assert_eq!(
        model.matches("\"illegal\");").count(),
        11,
        "unpk, bfextu, cas, and the eight paths of `many`"
    );
    assert!(!family.contains("\"illegal\""));
    // Without the flag: the family, byte for byte.
    let plain = dir.join("c.c");
    ok(&["recomp", &file, "--out", plain.to_str().unwrap()]);
    assert_eq!(std::fs::read_to_string(&plain).unwrap(), family);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_decompiled_text_traps_with_the_kind() {
    let file = fixture();
    let text = ok(&["decompile", &file, "--cpu", "68000", "--function", "_entry"]);
    assert!(text.contains("__trap(\"illegal\")"), "{text}");
    let family = ok(&["decompile", &file, "--function", "_entry"]);
    assert!(!family.contains("illegal"), "{family}");
}

#[test]
fn selfcheck_passes_with_the_model() {
    let file = fixture();
    for cpu in ["68000", "68020"] {
        let output = fast_decomp(&["selfcheck", &file, "--cpu", cpu]);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && text.contains("PASS"),
            "{cpu}: {text} {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
