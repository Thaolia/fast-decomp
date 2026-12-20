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

/// The fixture `cpu68010`: what the 68010 added, and words of the 68020 it lacks.
fn fixture_68010() -> String {
    fixture().replace("cpumodel", "cpu68010")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fd-cpu-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

#[test]
fn an_unknown_model_is_refused_with_the_list() {
    let output = fast_decomp(&["functions", &fixture(), "--cpu", "68060"]);
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("68060")
            && error.contains("68000")
            && error.contains("68010")
            && error.contains("68020"),
        "{error}"
    );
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
fn recomp_gives_one_trap_of_its_kind_for_each_word_and_the_default_none() {
    let file = fixture();
    let dir = scratch("recomp");
    let (c68000, c68020) = (dir.join("a.c"), dir.join("b.c"));
    ok(&["recomp", &file, "--cpu", "68000", "--out", c68000.to_str().unwrap()]);
    ok(&["recomp", &file, "--cpu", "68020", "--out", c68020.to_str().unwrap()]);
    let model = std::fs::read_to_string(&c68000).unwrap();
    let family = std::fs::read_to_string(&c68020).unwrap();
    assert_eq!(
        model.matches("\"illegal\");").count(),
        10,
        "unpk, bfextu, cas, and seven of the eight paths of `many`"
    );
    // The kinds of the other exceptions: the line F words (the FPU word of `many`, `linef`, `lines`,
    // `firstf`), the line A words (`linea`, `lines`, `firsta`), and the branches to odd addresses of
    // `wide` and `odd` (an address error).
    assert_eq!(model.matches("\"line_f\");").count(), 4, "many, linef, a path of lines, firstf");
    assert_eq!(model.matches("\"line_a\");").count(), 3, "linea, a path of lines, firsta");
    assert_eq!(model.matches("\"address\");").count(), 3, "wide, and the two of odd");
    assert!(!model.contains("\"other\""));
    for kind in ["illegal", "line_a", "line_f", "address"] {
        assert!(!family.contains(&format!("\"{kind}\"")), "{kind}");
    }
    // Without the flag: the family, byte for byte.
    let plain = dir.join("c.c");
    ok(&["recomp", &file, "--out", plain.to_str().unwrap()]);
    assert_eq!(std::fs::read_to_string(&plain).unwrap(), family);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn disasm_names_line_a_and_line_f_words() {
    let file = fixture();
    let linea = ok(&["disasm", &file, "--cpu", "68000", "--function", "_linea"]);
    assert!(linea.contains(".word $a123 ; line A (trap, vector 10)"), "{linea}");
    let linef = ok(&["disasm", &file, "--cpu", "68000", "--function", "_linef"]);
    assert!(linef.contains(".word $ffff ; line F (trap, vector 11)"), "{linef}");
    // The default model has no such word: nothing is said of line A.
    let family = ok(&["disasm", &file, "--function", "_linea"]);
    assert!(!family.contains("line A") && !family.contains(".word"), "{family}");
    // An odd branch target is an `address` trap in the decompiled text.
    let odd = ok(&["decompile", &file, "--cpu", "68000", "--function", "_odd"]);
    assert!(odd.contains("__trap(\"address\")"), "{odd}");
    let line_a = ok(&["decompile", &file, "--cpu", "68000", "--function", "_linea"]);
    assert!(line_a.contains("__trap(\"line_a\")"), "{line_a}");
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
    for cpu in ["68000", "68010", "68020"] {
        let output = fast_decomp(&["selfcheck", &file, "--cpu", cpu]);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && text.contains("PASS"),
            "{cpu}: {text} {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// `--cpu 68010`: `move from CCR`, `movec` and `moves` are instructions of the 68010 and illegal
/// words of the 68000; a word of the 68020 is an illegal word of both.
#[test]
fn the_68010_has_its_own_words_and_the_68020s_are_illegal() {
    let file = fixture_68010();
    let ten = ok(&["disasm", &file, "--cpu", "68010", "--function", "_ten"]);
    assert!(
        ten.contains("move.w ccr, d1") && ten.contains("movec d0, sfc") && ten.contains("moves.l d0, -(a7)"),
        "{ten}"
    );
    assert!(!ten.contains("not a 68010"), "{ten}");
    let as_68000 = ok(&["disasm", &file, "--cpu", "68000", "--function", "_ten"]);
    assert!(
        as_68000.contains(".word $42c1 ; not a 68000 instruction (illegal-instruction trap)"),
        "{as_68000}"
    );
    let mid = ok(&["disasm", &file, "--cpu", "68010", "--function", "_mid"]);
    assert!(mid.contains(".word $8380 ; not a 68010 instruction (illegal-instruction trap)"), "{mid}");
    // The decompiled text of `ten`: the function codes and the stack round trip are computed.
    let text = ok(&["decompile", &file, "--cpu", "68010", "--function", "_ten"]);
    assert!(text.contains("& 7") && !text.contains("__trap") && !text.contains("__unknown"), "{text}");
    let brk = ok(&["decompile", &file, "--cpu", "68010", "--function", "_brk"]);
    assert!(brk.contains("__trap(\"bp\")"), "{brk}");
    let mid = ok(&["decompile", &file, "--cpu", "68010", "--function", "_mid"]);
    assert!(mid.contains("__trap(\"illegal\")"), "{mid}");
    // The functions differ between the models where a word differs.
    let (m68000, m68010) =
        (ok(&["functions", &file, "--cpu", "68000"]), ok(&["functions", &file, "--cpu", "68010"]));
    assert_ne!(m68000, m68010);
    assert_ne!(m68010, ok(&["functions", &file]));
}

#[test]
fn recomp_gives_the_68010_its_trap_kinds() {
    let file = fixture_68010();
    let dir = scratch("recomp-68010");
    let out = dir.join("a.c");
    ok(&["recomp", &file, "--cpu", "68010", "--out", out.to_str().unwrap()]);
    let c = std::fs::read_to_string(&out).unwrap();
    // `unpk`, `bfextu`, `movec cacr`, and the five words of `many`; `bkpt`; the line A and F words and
    // the `$FF` branch.
    assert_eq!(c.matches("\"illegal\");").count(), 8);
    assert_eq!(c.matches("\"bp\");").count(), 1);
    assert_eq!((c.matches("\"line_a\");").count(), c.matches("\"line_f\");").count()), (1, 1));
    assert_eq!(c.matches("\"address\");").count(), 1);
    assert!(!c.contains("fd_unknown(s, 0x"));
    ok(&["recomp", &file, "--cpu", "68000", "--out", out.to_str().unwrap()]);
    let c = std::fs::read_to_string(&out).unwrap();
    assert!(c.matches("\"illegal\");").count() > 8 && !c.contains("\"bp\""));
    let _ = std::fs::remove_dir_all(&dir);
}
