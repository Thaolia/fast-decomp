//! Discovery for the 68010 model, on the fixture `cpu68010` (`crates/fd-image/tests/fixtures/amiga`):
//! what the 68010 added is code (`bkpt` ends its path), a word of the 68020 ends its path in a trap
//! block, as for a 68000.

use fd_core::Va;
use fd_discover::{Function, Options, Program, discover};
use fd_image::Image;
use fd_m68k::Model;

fn fixture(name: &str) -> Image {
    let path = format!("{}/../fd-image/tests/fixtures/amiga/{name}", env!("CARGO_MANIFEST_DIR"));
    Image::open(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn run_for(image: &Image, model: Model) -> Program {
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

/// `(instructions, bytes)` of the function `name` of `program`, which must be one without invalid
/// code or unknown flow.
fn shape(image: &Image, program: &Program, name: &str) -> (u32, u64) {
    let va = image.symbols().find(|s| s.name == name).unwrap_or_else(|| panic!("{name}")).va;
    let f: Function<'_> = program.function(program.function_at(Va(va)).unwrap_or_else(|| panic!("{name}")));
    assert!(!f.has_invalid_code() && !f.has_unknown_flow(), "{name}");
    (f.num_instructions(), f.code_size())
}

/// The family and the 68010 find every function of the fixture; the 68010 keeps `ten` (a `move from
/// CCR`, `movec`, `moves`), `ret` (`rtd`) and `brk` (`bkpt`) whole, as the family does, where the
/// 68000 ends them at the first of those words; a word of the 68020 (`unpk`, `bfextu`, `movec` of
/// the cache control register, `extb`...) ends its path in a trap block for the 68010 as for the
/// 68000.
#[test]
fn a_68010_keeps_what_it_added_and_ends_a_path_at_what_the_68020_added() {
    let image = fixture("cpu68010");
    let family = run_for(&image, Model::M68020Plus);
    let m68010 = run_for(&image, Model::M68010);
    let m68000 = run_for(&image, Model::M68000);
    for name in ["_ten", "_ret"] {
        assert_eq!(shape(&image, &m68010, name), shape(&image, &family, name), "{name}");
    }
    assert_eq!(shape(&image, &m68010, "_ten"), (16, 54));
    assert_eq!(shape(&image, &m68010, "_ret"), (3, 10));
    // The 68000 stops at `move ccr,d1` in `ten`: a trap block of its own.
    assert_eq!(shape(&image, &m68000, "_ten"), (2, 6));
    // `bkpt` takes the illegal-instruction exception of a 68010 without breakpoint hardware: nothing
    // after it runs, so `brk` stops there (the family goes on, and so has the `addq` and `rts` behind it).
    assert_eq!(shape(&image, &family, "_brk"), (8, 18));
    assert_eq!(shape(&image, &m68010, "_brk"), (6, 14));
    // The words of the 68020: `mid` (the block before `unpk`, and `.zero`), `head`, `creg` (the
    // cache control register is not one of a 68010), `many`; the same for the 68000.
    for name in ["_brk", "_mid", "_head", "_creg", "_many", "_scaled", "_wide", "_plain"] {
        assert_eq!(shape(&image, &m68010, name), shape(&image, &m68000, name), "{name}");
    }
    assert_eq!(shape(&image, &m68010, "_mid"), (6, 16));
    assert_eq!(shape(&image, &m68010, "_creg"), (3, 10));
    assert_eq!(shape(&image, &family, "_creg"), (5, 14));
    assert_eq!(shape(&image, &m68010, "_wide"), (5, 14), "move, beq, ori, addq, rts");
    // Line A and line F words are handled as the 68000 model handles them (a trap block or invalid
    // code: the discovery of the models before the 68020 is one), and the same functions are found.
    for name in ["_linea", "_linef"] {
        let va = image.symbols().find(|s| s.name == name).expect(name).va;
        let of = |p: &Program| {
            let f = p.function(p.function_at(Va(va)).expect(name));
            (f.num_instructions(), f.code_size(), f.has_invalid_code(), f.has_unknown_flow())
        };
        assert_eq!(of(&m68010), of(&m68000), "{name}");
    }
    assert_eq!(m68010.num_functions(), m68000.num_functions() - 1, "`ten` loses its tail in the 68000");
}
