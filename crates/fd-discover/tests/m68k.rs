//! Discovery on Amiga Hunk files: the fixtures of `fd-image` (`tests/fixtures/amiga`, built by
//! vasm and vlink from the sources next to them).

use fd_core::Va;
use fd_discover::{Function, Options, Program, Source, discover};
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
/// reads: its odd target is not followed and the path where it is not taken is. `odd` has branches
/// to odd addresses of its own, a line A word and a line F word follow.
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
    // The family has no use for the branches to odd addresses of `odd` (it follows them: the
    // function has an unknown flow), and a line A or line F word is invalid code in every model.
    fn symbol_function<'p>(p: &'p Program, va: u64, name: &str) -> Function<'p> {
        p.function(p.function_at(Va(va)).expect(name))
    }
    assert!(symbol_function(&family, symbol("_odd"), "_odd").has_unknown_flow());
    for name in ["_linea", "_linef"] {
        assert!(symbol_function(&family, symbol(name), name).has_invalid_code(), "{name}");
    }

    // The family finds 18 functions; the model 31: the straight line behind each word it lacks, or
    // takes an exception at, is code nothing reaches, which the scan of the gaps finds as a function
    // (the one behind the line A word of `firsta` as well as the one behind the line F word of `firstf`).
    assert_eq!(family.num_functions(), 18);
    let program = run_for(&image, Model::M68000);
    assert_eq!(program.num_functions(), 31);
    for name in ["_firsta", "_firstf"] {
        let behind = symbol(name) + 2;
        assert!(program.function_at(Va(behind)).is_some(), "{name}: the code behind its first word is found");
    }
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
    // `odd` holds a `bne.s` over a `bra.s` to an odd address and a `beq.s` to an odd address, and
    // is found: it is called, a function that a candidate reaches is not rejected for what it holds.
    // Its blocks: the `bne`, the `bra` (a trap block of its own), the compare and the `beq`, and the
    // path where it is not taken (`addq`, `rts`); nothing follows the odd targets.
    let odd = symbol_function(&program, symbol("_odd"), "_odd");
    assert!(!odd.has_unknown_flow() && !odd.has_invalid_code());
    assert_eq!(odd.num_instructions(), 2 + 1 + 2 + 2, "move, bne ; bra ; cmp, beq ; addq, rts");
    // A line A word, and a line F word the family refuses too, is a trap of two bytes for the model,
    // as a word it lacks is (the lifter gives it its kind): where it starts a path or a function it is
    // a block of its own, and after other instructions it ends the block that holds them; the
    // function is not invalid code. In the family the block ends `Invalid` just before it.
    for (name, insns) in [("_firsta", 1), ("_firstf", 1)] {
        let f = symbol_function(&program, symbol(name), name);
        assert!(!f.has_invalid_code() && !f.has_unknown_flow(), "{name}");
        assert_eq!(f.num_instructions(), insns, "{name}");
    }
    for name in ["_linea", "_linef"] {
        let f = symbol_function(&program, symbol(name), name);
        assert!(!f.has_invalid_code() && !f.has_unknown_flow(), "{name}");
        assert_eq!(f.num_instructions(), 3, "{name}: the move and the addq before the word, and the word");
    }
    // `lines`: `beq` to a path that starts with a line A word, `beq` to one that starts with a line F word,
    // `moveq #7` and `rts` for the rest.
    let lines = symbol_function(&program, symbol("_lines"), "_lines");
    assert!(!lines.has_invalid_code() && !lines.has_unknown_flow());
    assert_eq!(
        (lines.num_instructions(), lines.code_size()),
        (2 + 2 + 2 + 1 + 1, 4 + 2 + 2 + 2 + 2 + 2 + 2 + 2)
    );
    // In the family they are invalid code and the path is cut: the model is the one that knows them.
    for name in ["_linea", "_linef", "_firsta", "_firstf"] {
        let id = family.function_at(Va(symbol(name)));
        assert!(id.is_none_or(|id| family.function(id).has_invalid_code()), "{name}");
    }
}

/// `oddtext` keeps text and odd bytes between its functions. Read as code, they are branches whose
/// target is odd; a 68000 takes an address error on one that is taken, so for the model they are
/// `bcc` that goes on, and no longer ends a candidate as the family does (a jump to an odd address). The scan
/// of the gaps must still not take them for functions: with the model, the same functions as with the
/// family, each of them at the same address and as long.
#[test]
fn a_68000_does_not_find_functions_in_text_that_decodes_to_odd_branches() {
    use fd_m68k::Model;
    let image = fixture("oddtext");
    let family = run_for(&image, Model::M68020Plus);
    let model = run_for(&image, Model::M68000);
    let shape = |program: &Program| -> Vec<(u64, u64, u32)> {
        program.functions().map(|f| (f.entry().0, f.code_size(), f.num_instructions())).collect()
    };
    // The five functions of the source: the entry, `first`, `second`, `third` and `fourth`.
    for entry in [0x20_0008, 0x20_001e, 0x20_0106, 0x20_017a, 0x20_01d4] {
        assert!(family.function_at(Va(entry)).is_some(), "{entry:#x}: the family finds it");
        assert!(model.function_at(Va(entry)).is_some(), "{entry:#x}: the 68000 model finds it");
    }
    assert_eq!(shape(&model), shape(&family), "no function of the model starts in the data or slides");
}

/// `indexjunk` keeps, in front of three functions nothing calls, `lea (bd,a0,a2.w),a0` with an index
/// extension word the family refuses (bit 8 set, base displacement size 0). The 68000 and the 68010
/// read it as the brief format and ignore bit 8, so for them it is a valid instruction, and the data
/// swallows the start of the function after it: the scan of the gaps finds the function a few bytes
/// early. In front of one of them (`fourth`, a head that returns and a branch over it) the data holds an
/// `ori.b #0,d0` too, so that the probe is rejected, and its run crosses the data and the head up to the
/// `bne.s`: the scan resumed at the `rts` behind it, a function of one instruction, and the head was
/// never found. No program for these CPUs has such a word, so for a candidate it is data: with the model,
/// the same functions as with the family, each at the same address and as long.
#[test]
fn a_68000_does_not_read_an_index_word_of_the_family_as_the_start_of_a_function() {
    use fd_m68k::Model;
    let image = fixture("indexjunk");
    let family = run_for(&image, Model::M68020Plus);
    let shape = |program: &Program| -> Vec<(u64, u64, u32)> {
        program.functions().map(|f| (f.entry().0, f.code_size(), f.num_instructions())).collect()
    };
    // The six functions of the source: the entry, `first`, `second`, `third`, `fourth` and `fifth`.
    assert_eq!(
        family.functions().map(|f| f.entry().0).collect::<Vec<_>>(),
        [0x20_0008, 0x20_001e, 0x20_0026, 0x20_003c, 0x20_0050, 0x20_0082]
    );
    for model in [Model::M68000, Model::M68010] {
        let program = run_for(&image, model);
        assert_eq!(shape(&program), shape(&family), "{model:?}: no function starts in the data or slides");
    }
}

/// `shiftentry`: six functions that start with a long operand (`movea.l #imm`, `lea abs.l`,
/// `move.l #imm`), each behind data the scan of the gaps reads as code, and a function that calls
/// them. For the 68000 and the 68010 the scan accepted a candidate four bytes into the operand of
/// each (the run of the data rejected ended inside the first instruction), and the direct call,
/// whose target is the real entry, found no function there: the entry was lost and a function
/// started in the middle of its first instruction. A call of a function is better evidence of its
/// entry than a candidate of the scan that starts inside the call's target, so the candidate goes
/// and the called function is found, as long as the family finds it.
#[test]
fn a_68000_finds_the_called_function_when_the_scan_took_a_candidate_inside_its_first_instruction() {
    use fd_m68k::Model;
    let image = fixture("shiftentry");
    let family = run_for(&image, Model::M68020Plus);
    let shape = |program: &Program, entry: u64| {
        let function = program.function(program.function_at(Va(entry))?);
        Some((function.code_size(), function.num_instructions()))
    };
    // The six functions, then `callers`, which calls them.
    let wanted = [0x20_000c, 0x20_0026, 0x20_003c, 0x20_0054, 0x20_006a, 0x20_0086, 0x20_00a0];
    for entry in wanted {
        assert!(shape(&family, entry).is_some(), "{entry:#x}: the family finds it");
    }
    for model in [Model::M68000, Model::M68010] {
        let program = run_for(&image, model);
        for entry in wanted {
            assert_eq!(
                shape(&program, entry),
                shape(&family, entry),
                "{model:?}: {entry:#x}: the family's function"
            );
        }
        // Nothing starts inside the first instruction (six bytes, the operand from the third).
        let starts = entries(&program);
        for entry in &wanted[..6] {
            assert!(
                starts.iter().all(|s| !(entry + 1..entry + 6).contains(s)),
                "{model:?}: inside {entry:#x}"
            );
        }
    }
}

/// `zeropad`: two functions that nothing calls, behind a word of zero padding, whose first instruction
/// is a wait on a custom register (`cmpi.b #n,$dffXXX.l`: the low half of the address is a line F
/// word). The padding word and the opcode read as `ori.b #imm,d0`, the next two words as another
/// instruction, and the line F word ends the probe of the scan of the gaps that starts on the
/// padding; the scan went on at an odd address and then in the middle of the function, and found the
/// function from the code behind its first branch, eight bytes late. The probe two bytes on is the
/// function: for the 68000 and the 68010 the scan keeps it when it decodes cleanly. The default model
/// is left as it was (it finds the late entry as well).
#[test]
fn a_68000_scan_retries_behind_a_zero_word_it_rejected() {
    use fd_m68k::Model;
    let image = fixture("zeropad");
    // The late entries the default model gives, and the entries of the source.
    let late = [0x20_0020, 0x20_005c];
    let family = run_for(&image, Model::M68020Plus);
    for entry in late {
        assert!(family.function_at(Va(entry)).is_some(), "{entry:#x}: the family's late entry");
    }
    for model in [Model::M68000, Model::M68010] {
        let program = run_for(&image, model);
        for (entry, instructions) in [(0x20_0018, 11), (0x20_0054, 10)] {
            let function = program.function_at(Va(entry)).map(|id| program.function(id));
            let function =
                function.unwrap_or_else(|| panic!("{model:?}: {entry:#x}: the function is not found"));
            assert_eq!(function.num_instructions(), instructions, "{model:?}: {entry:#x}");
        }
        let starts = entries(&program);
        for entry in late {
            assert!(!starts.contains(&entry), "{model:?}: no function starts at {entry:#x}, inside one");
        }
    }
}

/// `zerodata`: three functions that nothing calls behind a word of zero padding and a table of
/// pointers (1 to 3 of them) whose high word, `0001` to `0007`, reads as `ori.b #imm,dN`. The retry of
/// the scan behind a zero word it rejected (`zeropad`) took the table for the start of the function:
/// the zero word and the pointers decode cleanly and run on into the function behind them, which was
/// found four to twelve bytes early. No function starts with an `ori`: the retry is not taken where
/// it begins with one, and the scan goes on where it did.
#[test]
fn a_68000_scan_does_not_retry_into_data_that_decodes_to_ori() {
    use fd_m68k::Model;
    let image = fixture("zerodata");
    let family = run_for(&image, Model::M68020Plus);
    let truth = [0x20_0018, 0x20_0036, 0x20_0058];
    for model in [Model::M68000, Model::M68010] {
        let program = run_for(&image, model);
        for entry in truth {
            assert!(program.function_at(Va(entry)).is_some(), "{model:?}: {entry:#x}: the function is found");
        }
        let starts = entries(&program);
        let before: Vec<u64> =
            starts.iter().copied().filter(|&s| (0x20_0014..0x20_0018).contains(&s)).collect();
        assert!(before.is_empty(), "{model:?}: nothing starts in the table: {before:x?}");
        for early in [0x20_002e, 0x20_004c] {
            assert!(!starts.contains(&early), "{model:?}: no function starts at {early:#x}");
        }
    }
    // The default model finds all three, as the model without the retry did.
    for entry in truth {
        assert!(family.function_at(Va(entry)).is_some(), "{entry:#x}: the family finds it");
    }
}

/// `stubtable`: a table of `jmp abs.l` stubs, each followed by a zero word, whose targets are four
/// functions behind the table that nothing else calls (no word of the file is relocated, so
/// nothing but the jumps says where they are). The probe from the zero word in front of the table is
/// rejected, and the scan's retry (`zeropad`) found each stub as a function; the probe of a stub
/// followed its jump, the target was never a candidate, and the function that the scan found took it
/// as a block of its own (a stub of 16 bytes, five instructions), where the model before the retry, and
/// the family, find the four functions. A stub is a function that jumps to another one: the target
/// stays a function.
#[test]
fn a_jump_stub_found_by_the_scan_does_not_take_its_target_for_a_block() {
    use fd_m68k::Model;
    let image = fixture("stubtable");
    let family = run_for(&image, Model::M68020Plus);
    let targets = [0x20_0034, 0x20_003e, 0x20_0048, 0x20_0052];
    for entry in targets {
        assert!(family.function_at(Va(entry)).is_some(), "{entry:#x}: the family finds it");
    }
    for model in [Model::M68000, Model::M68010] {
        let program = run_for(&image, model);
        for entry in targets {
            let function = program.function_at(Va(entry)).map(|id| program.function(id));
            let function =
                function.unwrap_or_else(|| panic!("{model:?}: {entry:#x}: a target is not a function"));
            assert_eq!(function.num_instructions(), 4, "{model:?}: {entry:#x}");
        }
        for function in program.functions().filter(|f| (0x20_0010..0x20_0030).contains(&f.entry().0)) {
            assert_eq!(
                function.num_instructions(),
                1,
                "{model:?}: the stub at {:#x} is one instruction",
                function.entry().0
            );
        }
    }
}
