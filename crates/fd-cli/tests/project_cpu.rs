//! The CPU model in a project (`project.toml`, key `cpu`): `project init --cpu 68000` stores it,
//! every command that opens the project reads the image with it, and a `--cpu` that differs from
//! the stored one is an error. On the fixture `cpumodel`, whose functions differ between the
//! models (`crates/fd-image/tests/fixtures/amiga/cpumodel.s`).

use std::path::PathBuf;
use std::process::{Command, Output};

use fd_pipeline::fd_project;

fn fast_decomp(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fast-decomp")).args(args).output().expect("run fast-decomp")
}

#[track_caller]
fn ok(args: &[&str]) -> String {
    let output = fast_decomp(args);
    assert!(
        output.status.success(),
        "{args:?} failed with {:?}:\n{}\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

/// The standard error of a command that must fail with a usage error (exit code 2).
#[track_caller]
fn refused(args: &[&str]) -> String {
    let output = fast_decomp(args);
    assert_eq!(output.status.code(), Some(2), "{args:?}: {}", String::from_utf8_lossy(&output.stdout));
    String::from_utf8(output.stderr).expect("UTF-8 output")
}

fn fixture_path(name: &str) -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "../fd-image/tests/fixtures", name].iter().collect()
}

/// A scratch directory holding a copy of the fixture `source` (a path under `fixtures/`) as
/// `prog`: its project, `prog.fdproj`, lives next to it.
fn copy_of(test: &str, source: &str) -> (PathBuf, String) {
    let dir = fd_testkit::cc::scratch_dir().join("fd-cli-project-cpu").join(test);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let file = dir.join("prog");
    std::fs::copy(fixture_path(source), &file).expect("copy the fixture");
    (dir, file.to_str().expect("UTF-8 path").to_string())
}

fn cpumodel(test: &str) -> (PathBuf, String) {
    copy_of(test, "amiga/cpumodel")
}

fn toml(file: &str) -> String {
    std::fs::read_to_string(format!("{file}.fdproj/project.toml")).expect("project.toml")
}

fn meta(file: &str) -> fd_project::Meta {
    fd_project::Meta::parse(&toml(file)).expect("project.toml reads")
}

/// The entry addresses of the functions of `file` under `--cpu`, with their names.
fn functions(file: &str, args: &[&str]) -> Vec<(String, String)> {
    let mut all = vec!["functions", file];
    all.extend_from_slice(args);
    ok(&all)
        .lines()
        .skip(1)
        .map(|l| {
            let mut cells = l.split('\t');
            (cells.next().unwrap_or("").to_string(), cells.nth(2).unwrap_or("").to_string())
        })
        .collect()
}

/// A function the 68000 reads and the family does not: its address.
fn only_under_the_68000(file: &str) -> String {
    let family = functions(file, &["--no-project"]);
    functions(file, &["--no-project", "--cpu", "68000"])
        .into_iter()
        .find(|(address, name)| name.starts_with("sub_") && !family.iter().any(|f| f.0 == *address))
        .map(|(address, _)| address)
        .expect("a function only the 68000 finds")
}

#[test]
fn init_stores_a_model_that_is_not_the_default() {
    let (_, file) = cpumodel("stores");
    ok(&["project", "init", &file, "--cpu", "68000"]);
    let text = toml(&file);
    assert!(text.lines().any(|l| l == "cpu = \"68000\""), "{text}");
    assert_eq!(meta(&file).cpu.as_deref(), Some("68000"));
    // The instructions for agents say so; a default project's do not.
    let agents = |file: &str| std::fs::read_to_string(format!("{file}.fdproj/AGENTS.md")).expect("AGENTS.md");
    assert!(agents(&file).contains("## CPU model") && agents(&file).contains("68000"));
    let (_, plain) = cpumodel("stores-default");
    ok(&["project", "init", &plain]);
    assert!(!agents(&plain).contains("CPU model"));
}

#[test]
fn the_default_model_stores_nothing_whatever_its_spelling() {
    let (_, plain) = cpumodel("default-plain");
    ok(&["project", "init", &plain]);
    assert!(!toml(&plain).contains("cpu"), "{}", toml(&plain));
    assert_eq!(meta(&plain).cpu, None);
    for (k, name) in ["68020", "68030", "family"].into_iter().enumerate() {
        let (_, file) = cpumodel(&format!("default-{k}"));
        ok(&["project", "init", &file, "--cpu", name]);
        assert_eq!(toml(&file), toml(&plain), "--cpu {name}");
    }
}

#[test]
fn a_project_without_a_model_reads_as_before() {
    let (_, file) = cpumodel("old");
    ok(&["project", "init", &file]);
    let stored = ok(&["functions", &file]);
    assert_eq!(stored, ok(&["functions", &file, "--no-project", "--cpu", "68020"]));
    assert_eq!(stored, ok(&["functions", &file, "--cpu", "68020"]));
}

#[test]
fn the_stored_model_is_the_one_every_command_reads_with() {
    let (_, file) = cpumodel("used");
    let (_, bare) = cpumodel("used-bare");
    ok(&["project", "init", &file, "--cpu", "68000"]);
    let flag = ["--no-project", "--cpu", "68000"];
    let both = |args: &[&str]| -> (String, String) {
        let mut stored = args.to_vec();
        stored.insert(1, &file);
        let mut explicit = args.to_vec();
        explicit.insert(1, &bare);
        explicit.extend(flag);
        (ok(&stored), ok(&explicit))
    };
    for args in [
        vec!["functions"],
        vec!["disasm", "--function", "_mid"],
        vec!["decompile", "--function", "_entry"],
        vec!["decompile", "--function", "_linea", "--json"],
    ] {
        let (stored, explicit) = both(&args);
        assert_eq!(stored, explicit, "{args:?}");
    }
    assert_ne!(ok(&["functions", &file]), ok(&["functions", &bare]));
    // The files commands write.
    let (c_stored, c_explicit) = (format!("{file}-stored.c"), format!("{bare}-explicit.c"));
    ok(&["recomp", &file, "--out", &c_stored]);
    ok(&["recomp", &bare, "--out", &c_explicit, "--no-project", "--cpu", "68000"]);
    assert_eq!(std::fs::read(&c_stored).expect("recomp"), std::fs::read(&c_explicit).expect("recomp"));
    let (e_stored, e_explicit) = (format!("{file}-export"), format!("{bare}-export"));
    ok(&["export", &file, "--out", &e_stored]);
    ok(&["export", &bare, "--out", &e_explicit, "--no-project", "--cpu", "68000"]);
    let listing = |dir: &str| -> Vec<(String, Vec<u8>)> {
        let mut all: Vec<_> = std::fs::read_dir(dir)
            .expect("export directory")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.is_file())
            .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read(&p).unwrap()))
            .collect();
        all.sort();
        all
    };
    assert!(!listing(&e_stored).is_empty());
    assert_eq!(listing(&e_stored), listing(&e_explicit));
    // `project status` counts the functions of the 68000's reading.
    let status = ok(&["project", "status", &file, "--json"]);
    let total = format!("\"total\": {}", functions(&bare, &["--no-project", "--cpu", "68000"]).len());
    assert!(status.contains(&total) || status.contains(&total.replace(": ", ":")), "{total}: {status}");
}

#[test]
fn an_explicit_model_equal_to_the_stored_one_is_fine() {
    let (_, file) = cpumodel("equal");
    ok(&["project", "init", &file, "--cpu", "68000"]);
    assert_eq!(ok(&["functions", &file, "--cpu", "68000"]), ok(&["functions", &file]));
    let (_, default) = cpumodel("equal-default");
    ok(&["project", "init", &default]);
    for name in ["68020", "68030"] {
        assert_eq!(ok(&["functions", &default, "--cpu", name]), ok(&["functions", &default]));
    }
}

#[test]
fn a_model_that_differs_from_the_stored_one_is_an_error_naming_both() {
    let (dir, file) = cpumodel("conflict");
    ok(&["project", "init", &file, "--cpu", "68000"]);
    let dir = dir.to_str().unwrap();
    for args in [
        vec!["functions", &file, "--cpu", "68020"],
        vec!["disasm", &file, "--cpu", "68020", "--function", "_mid"],
        vec!["decompile", &file, "--cpu", "68020", "--function", "_mid"],
        vec!["recomp", &file, "--cpu", "68020", "--out", "/nonexistent/x.c"],
        vec!["project", "check", &file, "--cpu", "68020"],
        vec!["project", "status", &file, "--cpu", "68020"],
        vec!["project", "compact", &file, "--cpu", "68020"],
        vec!["annotate", &file, "func", "0x200008", "--name", "m", "--cpu", "68020"],
    ] {
        let error = refused(&args);
        assert!(
            error.contains("68000")
                && error.contains("68020")
                && error.contains(dir)
                && error.contains("project.toml"),
            "{args:?}: {error}"
        );
    }
    // The project that stores nothing is the default model's, and says so.
    let (_, default) = cpumodel("conflict-default");
    ok(&["project", "init", &default]);
    let error = refused(&["functions", &default, "--cpu", "68000"]);
    assert!(error.contains("68000") && error.contains("68020") && error.contains("no CPU model"), "{error}");
    // Reading without the project is the way out.
    ok(&["functions", &default, "--no-project", "--cpu", "68000"]);
    ok(&["functions", &file, "--no-project", "--cpu", "68020"]);
}

#[test]
fn a_stored_value_that_is_no_model_is_an_error_with_the_project_path() {
    let (_, file) = cpumodel("bad");
    ok(&["project", "init", &file, "--cpu", "68000"]);
    let path = format!("{file}.fdproj/project.toml");
    let text = std::fs::read_to_string(&path).unwrap().replace("cpu = \"68000\"", "cpu = \"z80\"");
    std::fs::write(&path, text).unwrap();
    for args in [
        vec!["functions", &file],
        vec!["project", "check", &file],
        vec!["annotate", &file, "func", "0x200008", "--name", "m"],
        vec!["info", &file],
    ] {
        let error = refused(&args);
        assert!(
            error.contains(&path) && error.contains("z80") && error.contains("68000"),
            "{args:?}: {error}"
        );
    }
    // A project that does not want to be read is still readable without it.
    ok(&["functions", &file, "--no-project"]);
}

#[test]
fn project_check_of_a_68000_project_finds_the_functions_only_that_model_has() {
    let (_, file) = cpumodel("check");
    ok(&["project", "init", &file, "--cpu", "68000"]);
    let address = only_under_the_68000(&file);
    ok(&["annotate", &file, "types", "--decl", "struct Probe { long first; long second; };"]);
    ok(&["annotate", &file, "func", &address, "--name", "probe", "--sig", "void probe(struct Probe *p)"]);
    ok(&["annotate", &file, "func", &address, "--comment", "reached only by a 68000"]);
    let check = ok(&["project", "check", &file]);
    assert!(check.contains("0 errors, 0 warnings"), "{check}");
    assert!(!check.contains("no-anchor") && !check.contains("dangling"), "{check}");
    let json = ok(&["project", "check", &file, "--json"]);
    assert!(json.contains("\"ok\": true") || json.contains("\"ok\":true"), "{json}");
    assert!(ok(&["functions", &file, "--name", "probe"]).contains("probe"));
}

#[test]
fn a_project_of_an_image_that_is_not_m68k_ignores_the_flag_as_the_commands_do() {
    let (_, file) = copy_of("not-m68k", "pe-gnu.exe");
    ok(&["project", "init", &file, "--cpu", "68000"]);
    assert!(!toml(&file).contains("cpu"), "{}", toml(&file));
    let plain = ok(&["functions", &file]);
    assert_eq!(plain, ok(&["functions", &file, "--cpu", "68000"]));
    assert_eq!(plain, ok(&["functions", &file, "--cpu", "68020"]));
}

#[test]
fn the_serve_session_reads_the_stored_model() {
    let (_, file) = cpumodel("serve");
    ok(&["project", "init", &file, "--cpu", "68000"]);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_fast-decomp"))
        .args(["serve", &file])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("serve");
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("CPU model 68000"), "{log}");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_fast-decomp"))
        .args(["serve", &file, "--cpu", "68020"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("serve");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("project.toml"));
}

#[test]
fn the_project_a_serve_session_creates_stores_its_model() {
    use std::io::Write as _;
    for (name, flags, want) in
        [("serve-init-68000", vec!["--cpu", "68000"], Some("68000")), ("serve-init-default", vec![], None)]
    {
        let (_, file) = cpumodel(name);
        let mut child = Command::new(env!("CARGO_BIN_EXE_fast-decomp"))
            .arg("serve")
            .arg(&file)
            .args(&flags)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("serve");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(b"{\"id\":1,\"op\":\"project_init\"}\n")
            .expect("request");
        let output = child.wait_with_output().expect("serve ends with its input");
        let answer = String::from_utf8_lossy(&output.stdout);
        assert!(answer.contains("\"ok\":true") || answer.contains("\"ok\": true"), "{answer}");
        assert_eq!(meta(&file).cpu.as_deref(), want, "{name}");
    }
}
