//! Discovery on Amiga Hunk files: the fixtures of `fd-image` (`tests/fixtures/amiga`, built by
//! vasm and vlink from the sources next to them).

use fd_core::Va;
use fd_discover::{Options, Program, Source, discover};
use fd_image::Image;

fn fixture(name: &str) -> Image {
    let path = format!("{}/../fd-image/tests/fixtures/amiga/{name}", env!("CARGO_MANIFEST_DIR"));
    Image::open(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn run(image: &Image) -> Program {
    run_for(image, fd_m68k::Model::default())
}

/// Discovery of an m68k image for CPU `model`.
fn run_for(image: &Image, model: fd_m68k::Model) -> Program {
    let options = Options {
        m68k_model: model,
        noreturn_import: &|_, _| false,
        noreturn_symbol: None,
        extra_entries: &[],
        debug_entries: &[],
        use_hints: true,
        unproven_tables: true,
        pointer_scan: true,
        gap_scan: true,
    };
    discover(image, &options).expect("an m68k image")
}

fn entries(program: &Program) -> Vec<u64> {
    program.functions().map(|f| f.entry().0).collect()
}

#[test]
fn an_executable_has_its_entry_and_what_it_calls() {
    let image = fixture("prog");
    let program = run(&image);
    // `start` from the entry point, `helper` as its callee; the data hunk is not code.
    assert_eq!(entries(&program), [0x20_0008, 0x20_0024]);
    let start = program.function_at(Va(0x20_0008)).map(|id| program.function(id)).unwrap();
    assert_eq!((start.source(), start.num_instructions(), start.code_size()), (Source::EntryPoint, 6, 28));
    let helper = program.function_at(Va(0x20_0024)).unwrap();
    assert_eq!(
        program
            .callees(program.function_at(Va(0x20_0008)).unwrap())
            .iter()
            .map(|c| c.function())
            .collect::<Vec<_>>(),
        [helper]
    );
    assert_eq!(program.function(helper).num_instructions(), 2);
    assert!(program.diagnostics().is_empty(), "{:?}", program.diagnostics());
}

#[test]
fn resident_tag_data_is_not_code() {
    // The tags, the auto-init table, the function table and the names sit in the code hunk;
    // only the routines they name are functions (the entry runs `moveq #-1,d0; rts`).
    let image = fixture("lib");
    let program = run(&image);
    assert_eq!(entries(&program), [0x20_0008, 0x20_0044, 0x20_0048, 0x20_004c, 0x20_0050, 0x20_006e]);
    let names: Vec<_> = program.functions().map(|f| f.name()).collect();
    assert_eq!(
        names,
        [
            None,
            Some("sample_init"),
            Some("sample_Open"),
            Some("sample_Close"),
            Some("sample_lvo_30"),
            Some("sample_resource_init")
        ]
    );
    assert!(program.functions().all(|f| !f.has_invalid_code() && !f.has_unknown_flow()));
}

/// `cpumodel` holds words of the 68020 inside functions. The family decodes them: eight functions,
/// each whole. A 68000 does not: a path that reaches one ends there in a trap block (its
/// function is still found, even the one that starts with one), the other paths of the function
/// are explored, and the `beq` with the displacement byte `$FF` is the branch by -1 the 68000
/// reads: its odd target is not followed and the path where it is not taken is.
#[test]
fn a_68000_ends_a_path_at_a_word_it_lacks_and_keeps_the_function() {
    use fd_m68k::Model;
    let image = fixture("cpumodel");
    let symbol = |name: &str| image.symbols().find(|s| s.name == name).unwrap_or_else(|| panic!("{name}")).va;
    let names = ["_mid", "_head", "_entry", "_many", "_scaled", "_wide", "_plain", "_start"];
    let family = run_for(&image, Model::M68020Plus);
    for name in names {
        let f = family.function(family.function_at(Va(symbol(name))).expect(name));
        assert!(!f.has_invalid_code() && !f.has_unknown_flow(), "{name}");
    }
    assert_eq!(family.num_functions(), names.len());

    let program = run_for(&image, Model::M68000);
    for name in names {
        let id = program.function_at(Va(symbol(name))).unwrap_or_else(|| panic!("{name} is a function"));
        let f = program.function(id);
        assert!(!f.has_invalid_code(), "{name}: a lacked word is a trap, not invalid code");
        assert!(!f.has_unknown_flow(), "{name}");
    }
    // `entry` is one trap block of the length of the `cas` it starts with.
    let entry = program.function(program.function_at(Va(symbol("_entry"))).unwrap());
    assert_eq!((entry.num_instructions(), entry.code_size()), (1, 4));
    // `mid` explores both paths of its `beq`: the block before `unpk`, and `.zero`.
    let mid = program.function(program.function_at(Va(symbol("_mid"))).unwrap());
    assert_eq!(mid.code_size(), 12 + 4);
    // `wide` keeps its not-taken path in the function: `beq.s`, `ori.b #8,d0` (what the 68000
    // reads after the two bytes of the branch), `addq.l #1,d0`, `rts`.
    let wide = program.function(program.function_at(Va(symbol("_wide"))).unwrap());
    assert_eq!(wide.num_instructions(), 2 + 1 + 1 + 1, "move, beq, ori, addq, rts");
}
