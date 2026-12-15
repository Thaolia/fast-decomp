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
    let options = Options {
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
