//! `export --group-by device`: the functions of an Amiga program in one file per role.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fast_decomp(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fast-decomp")).args(args).output().expect("run fast-decomp")
}

fn fixture(name: &str) -> String {
    format!("{}/../fd-image/tests/fixtures/amiga/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// An empty directory of this test, under the target directory.
fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("roles-{name}"));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn export(args: &[&str]) -> Output {
    let out = fast_decomp(&[&["export"], args].concat());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    out
}

fn rows(path: &Path) -> Vec<Vec<String>> {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .lines()
        .skip(1)
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect()
}

/// The text of a function in a file: from its header comment (`/* name @ address`) to the next
/// function's.
fn text_of<'a>(file: &'a str, name: &str) -> &'a str {
    let start = file.find(&format!("/* {name} @ ")).unwrap_or_else(|| panic!("{name} not in the file"));
    let end = file[start + 1..].find("\n/* ").map_or(file.len(), |at| start + 1 + at + 1);
    &file[start..end]
}

#[test]
fn the_functions_are_written_one_file_per_role_with_the_text_a_directory_export_gives() {
    let (grouped, plain) = (scratch("grouped"), scratch("plain"));
    let program = fixture("roles");
    export(&[&program, "--out", grouped.to_str().unwrap(), "--group-by", "device"]);
    export(&[&program, "--out", plain.to_str().unwrap()]);

    assert!(!grouped.join("functions").exists(), "no function files next to the role files");
    let groups = rows(&grouped.join("groups.tsv"));
    let role_of: Vec<(&str, &str, &str)> =
        groups.iter().map(|r| (r[1].as_str(), r[2].as_str(), r[3].as_str())).collect();
    assert_eq!(
        role_of,
        [
            ("_main", "core", "maincore.c"),
            ("_frame", "core", "maincore.c"),
            ("_draw", "screen", "screen.c"),
            ("_plot", "screen", "screen.c"),
            ("_stick", "joystick", "joystick.c"),
            ("_motor", "drive", "drive.c"),
            ("_blend", "screen", "screen.c"),
            ("_tie", "core", "maincore.c"),
            ("_step", "core", "maincore.c"),
            ("_shared", "core", "maincore.c"),
            ("_pointer", "mouse", "mouse.c"),
            ("_typing", "keyboard", "keyboard.c"),
            ("_voice", "sound", "sound.c"),
            ("_comm", "serial", "serial.c"),
            ("_fill", "blitter", "blitter.c"),
        ]
    );
    assert!(groups.iter().all(|r| r[5] == "likely"), "{groups:?}");

    // `index.tsv` says where each function is; each text is the directory export's.
    let index = rows(&grouped.join("index.tsv"));
    let plain_index = rows(&plain.join("index.tsv"));
    assert_eq!(index.len(), 15);
    for (row, plain_row) in index.iter().zip(&plain_index) {
        let name = &row[2];
        let file = fs::read_to_string(grouped.join(&row[4])).expect("role file");
        let alone = fs::read_to_string(plain.join(&plain_row[4])).expect("function file");
        assert_eq!(text_of(&file, name).trim_end(), alone.trim_end(), "{name}");
        assert!(file.contains("#include \"fd_prelude.h\""), "{file}");
    }

    // Each file holds its role's functions, by address.
    let screen = fs::read_to_string(grouped.join("screen.c")).expect("screen.c");
    let at = |name: &str| screen.find(&format!("/* {name} @ ")).expect(name);
    assert!(at("_draw") < at("_plot") && at("_plot") < at("_blend"));
    assert!(!screen.contains("/* _stick @ ") && !screen.contains("/* _main @ "));
    assert!(screen.starts_with("/* fast-decomp: the 3 functions of role screen"), "{screen}");
}

/// An export of the same directory without `--group-by` leaves no role file behind, and the
/// other way round.
#[test]
fn a_new_export_replaces_the_files_of_the_earlier_one() {
    let dir = scratch("replace");
    let program = fixture("roles");
    let out = dir.to_str().unwrap();
    export(&[&program, "--out", out, "--group-by", "device"]);
    assert!(dir.join("screen.c").is_file() && dir.join("groups.tsv").is_file());
    export(&[&program, "--out", out]);
    assert!(
        !dir.join("screen.c").exists()
            && !dir.join("groups.tsv").exists()
            && !dir.join("maincore.c").exists()
    );
    assert!(dir.join("functions").is_dir());
    export(&[&program, "--out", out, "--group-by", "device"]);
    assert!(!dir.join("functions").exists());
    assert!(dir.join("drive.c").is_file());
}

#[test]
fn group_by_is_refused_where_it_means_nothing() {
    let dir = scratch("refused");
    let out = dir.to_str().unwrap();
    let program = fixture("roles");
    let word = fast_decomp(&["export", &program, "--out", out, "--group-by", "files"]);
    assert_eq!(word.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&word.stderr).contains("--group-by takes `device`"));
    let single = fast_decomp(&["export", &program, "--out", out, "--single-file", "--group-by", "device"]);
    assert_eq!(single.status.code(), Some(2));
    let x86 = format!("{}/../fd-image/tests/fixtures/pe-gnu.exe", env!("CARGO_MANIFEST_DIR"));
    let other = fast_decomp(&["export", &x86, "--out", out, "--group-by", "device"]);
    assert_eq!(other.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&other.stderr).contains("Amiga image"),
        "{}",
        String::from_utf8_lossy(&other.stderr)
    );
    assert!(!dir.exists(), "nothing is written when the option is refused");
}

/// `--wait-sites FILE` (one address per line, `#` starts a comment) gives the places where the
/// program waits for a frame: the loop that holds or calls one is the main loop, here a wait on an
/// interface adapter's bit that no register names (`waitsite`). It goes with `--group-by device`,
/// and its addresses must be addresses.
#[test]
fn the_places_where_the_program_waits_name_its_main_loop() {
    let program = fixture("waitsite");
    let plain = scratch("waits-plain");
    export(&[&program, "--out", plain.to_str().unwrap(), "--group-by", "device"]);
    let rows_of = |dir: &Path| -> Vec<(String, String, String)> {
        rows(&dir.join("groups.tsv"))
            .into_iter()
            .map(|r| (r[0].clone(), r[1].clone(), r[4].clone()))
            .collect()
    };
    let before = rows_of(&plain);
    let address_of = |name: &str| {
        let row = before.iter().find(|r| r.1 == name).expect("a row");
        u64::from_str_radix(row.0.trim_start_matches("0x"), 16).unwrap()
    };
    let site = format!("{:#x}", address_of("_sync") + 8);
    let (spin, finish) = (format!("{:#x}", address_of("_spin") + 8), format!("{:#x}", address_of("_finish")));
    assert!(before.iter().all(|r| r.2 != "engine-root:main-loop"));

    let file = scratch("waits-file").with_extension("txt");
    fs::write(
        &file,
        format!("# where the frame ends\n{site}  # the branch of sync\n\n0x1234\n{spin}\n{finish}\n"),
    )
    .unwrap();
    let marked = scratch("waits-marked");
    let out = export(&[
        &program,
        "--out",
        marked.to_str().unwrap(),
        "--group-by",
        "device",
        "--wait-sites",
        file.to_str().unwrap(),
    ]);
    // The counts of what the addresses reached go to standard error, only when they are given.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("wait-sites: given 4, in a function 3, in a loop 2, main loops named 1\n"),
        "{stderr}"
    );
    let plain_out =
        export(&[&program, "--out", scratch("waits-plain2").to_str().unwrap(), "--group-by", "device"]);
    assert!(!String::from_utf8_lossy(&plain_out.stderr).contains("wait-sites"));
    let after = rows_of(&marked);
    let evidence = |name: &str| after.iter().find(|r| r.1 == name).expect("a row").2.clone();
    assert_eq!(evidence("_tick"), "engine-root:main-loop");
    assert_eq!(evidence("_start"), "engine-root:entry");
    assert_eq!(after.iter().filter(|r| r.2 == "engine-root:main-loop").count(), 1);

    // Not without the grouping, and not with something that is no address; nothing is written.
    let refused = scratch("waits-refused");
    let out = refused.to_str().unwrap();
    let alone = fast_decomp(&["export", &program, "--out", out, "--wait-sites", file.to_str().unwrap()]);
    assert_eq!(alone.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&alone.stderr).contains("--wait-sites goes with --group-by device"));
    fs::write(&file, "0x200010\nnot an address\n").unwrap();
    let bad = fast_decomp(&[
        "export",
        &program,
        "--out",
        out,
        "--group-by",
        "device",
        "--wait-sites",
        file.to_str().unwrap(),
    ]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("not an address"),
        "{}",
        String::from_utf8_lossy(&bad.stderr)
    );
    assert!(!refused.exists(), "nothing is written when the option is refused");
    let _ = fs::remove_file(&file);
}

/// The second line of the counts tells where the functions that wait fall out (`loopshape`): eight
/// wait, seven have a loop, six call a function from it, four are candidates, of which one group is
/// the outermost, of one; the first line says one loop is named. In `loopcycle` two groups are, of
/// two and of one, and three loops are named. Nothing is printed without the option.
#[test]
fn the_functions_that_wait_are_counted_by_reason_on_standard_error() {
    // The standard error of an export of `name` with these addresses (`None`: the one of `_sync`'s
    // branch, 8 bytes in).
    let stderr_of = |name: &str, sites: Option<&str>| -> String {
        let program = fixture(name);
        let plain = scratch(&format!("{name}-plain"));
        export(&[&program, "--out", plain.to_str().unwrap(), "--group-by", "device"]);
        let sync = rows(&plain.join("groups.tsv"))
            .into_iter()
            .find(|r| r[1] == "_sync")
            .map(|r| u64::from_str_radix(r[0].trim_start_matches("0x"), 16).unwrap())
            .expect("a row for sync");
        let file = scratch(&format!("{name}-file")).with_extension("txt");
        fs::write(&file, sites.map_or_else(|| format!("{:#x}\n", sync + 8), |s| format!("{s}\n"))).unwrap();
        let out = export(&[
            &program,
            "--out",
            scratch(&format!("{name}-marked")).to_str().unwrap(),
            "--group-by",
            "device",
            "--wait-sites",
            file.to_str().unwrap(),
        ]);
        let _ = fs::remove_file(&file);
        String::from_utf8_lossy(&out.stderr).to_string()
    };

    let shapes = stderr_of("loopshape", None);
    assert!(
        shapes.contains("wait-sites: given 1, in a function 1, in a loop 1, main loops named 1\n"),
        "{shapes}"
    );
    assert!(
        shapes.contains(
            "wait-sites: functions that wait 8, with a loop 7, calling a function from it 6, candidates 4, \
             root groups 1 of sizes 1\n"
        ),
        "{shapes}"
    );
    let cycle = stderr_of("loopcycle", None);
    assert!(
        cycle.contains("wait-sites: given 1, in a function 1, in a loop 1, main loops named 3\n"),
        "{cycle}"
    );
    assert!(
        cycle.contains(
            "wait-sites: functions that wait 6, with a loop 5, calling a function from it 4, candidates 4, \
             root groups 2 of sizes 2, 1\n"
        ),
        "{cycle}"
    );
    let nothing = stderr_of("loopshape", Some("0x1234"));
    assert!(
        nothing.contains(
            "wait-sites: functions that wait 0, with a loop 0, calling a function from it 0, candidates 0, \
             root groups 0\n"
        ),
        "{nothing}"
    );

    let program = fixture("loopshape");
    let plain = scratch("loopshape-plain");
    let none = String::from_utf8_lossy(
        &export(&[&program, "--out", plain.to_str().unwrap(), "--group-by", "device"]).stderr,
    )
    .to_string();
    assert!(!none.contains("wait-sites"), "{none}");
}

/// A program that waits through library calls names its main loop when the `.fd` files (`--fd-dir`)
/// say which library the calls go to (`libwait`): six loops wait, the seventh calls a function that
/// only has a wait's name. Without the files nothing is named.
#[test]
fn library_calls_that_wait_name_the_main_loop_with_fd_files() {
    let program = fixture("libwait");
    let fd_dir = fixture("fdwait");
    let evidence_of = |name: &str, extra: &[&str]| -> Vec<(String, String)> {
        let dir = scratch(name);
        export(
            &[&[program.as_str(), "--out", dir.to_str().unwrap(), "--group-by", "device"], extra].concat(),
        );
        rows(&dir.join("groups.tsv")).into_iter().map(|r| (r[1].clone(), r[4].clone())).collect()
    };
    let without = evidence_of("libwait-plain", &[]);
    assert!(without.iter().all(|r| r.1 != "engine-root:main-loop"), "{without:?}");

    let with = evidence_of("libwait-fd", &["--fd-dir", &fd_dir]);
    let mut marked: Vec<&str> =
        with.iter().filter(|r| r.1 == "engine-root:main-loop").map(|r| r.0.as_str()).collect();
    marked.sort();
    assert_eq!(marked, ["_bmark", "_bstep", "_nod", "_poll", "_snore", "_tick"]);
}

/// The functions of a program without symbols take the prefix of their role in their names: in
/// the role files (the title, the calls), `groups.tsv` and `index.tsv`, whose `source` says `role`.
/// Not without `--group-by`.
#[test]
fn the_unnamed_functions_are_named_after_their_role() {
    let dir = scratch("prefix");
    let program = fixture("rolesbare");
    export(&[&program, "--out", dir.to_str().unwrap(), "--group-by", "device"]);

    let groups = rows(&dir.join("groups.tsv"));
    let names: Vec<(&str, &str)> = groups.iter().map(|r| (r[1].as_str(), r[2].as_str())).collect();
    assert_eq!(names[0], ("core_sub_200008", "core"));
    assert_eq!(names[2], ("screen_sub_20005e", "screen"));
    assert_eq!(names[4], ("joystick_sub_200082", "joystick"));
    assert_eq!(names[14], ("blitter_sub_200110", "blitter"));
    let index = rows(&dir.join("index.tsv"));
    let draw = index.iter().find(|r| r[0] == "0x20005e").expect("a row");
    assert_eq!(
        (draw[2].as_str(), draw[4].as_str(), draw[5].as_str()),
        ("screen_sub_20005e", "screen.c", "screen_sub_20005e")
    );
    assert_eq!(draw[8], "role");
    let screen = fs::read_to_string(dir.join("screen.c")).expect("screen.c");
    assert!(screen.contains("/* screen_sub_20005e @ 0x20005e\n"), "{screen}");
    assert!(screen.contains("screen_sub_20007c();"), "{screen}");
    assert!(!screen.contains(" sub_20007c"), "{screen}");

    // Without the option the names are the plain ones.
    let plain = scratch("noprefix");
    export(&[&program, "--out", plain.to_str().unwrap()]);
    let plain_index = rows(&plain.join("index.tsv"));
    assert_eq!(plain_index[2][5], "sub_20005e");
    assert_eq!(plain_index[2][8], "-");
}
