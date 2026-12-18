//! Amiga Hunk load files and Kickstart ROM images.
//!
//! The Hunk fixtures are assembled and linked by vasm and vlink from the sources next to them
//! (`fixtures/amiga/build.sh`); the expected addresses follow from the layout rule of
//! `hunk.rs`: segments 8-aligned from `$200000`, each hunk 8 bytes after its segment. The ROM
//! images are synthetic. No byte of a real Kickstart is used here; `FD_KICKSTART` names a ROM
//! file to check structural invariants on, outside the repository.

mod support;

use support::amiga::Rom;

use fd_image::{
    Abi, Arch, Binding, Format, HintSource, Image, LoadError, Mapping, Perm, PointerSlot, ResidentTag,
    SectionKind, SymbolKind, SymbolSource, Table,
};

fn amiga(name: &str) -> Image {
    let bytes = support::fixture(&format!("amiga/{name}"));
    Image::parse(bytes).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn unsupported(bytes: Vec<u8>) -> String {
    match Image::parse(bytes) {
        Err(LoadError::Unsupported { found }) => found,
        Err(e) => panic!("refused for another reason: {e}"),
        Ok(image) => panic!("loaded: {image:?}"),
    }
}

fn symbol(image: &Image, name: &str) -> u64 {
    image.symbols().find(|s| s.name == name).unwrap_or_else(|| panic!("no symbol {name}")).va
}

// ---- Hunk fixtures ---------------------------------------------------------------------------

#[test]
fn hunks_are_laid_out_like_loadseg() {
    let image = amiga("prog");
    assert_eq!((image.format(), image.arch(), image.abi()), (Format::AmigaHunk, Arch::M68k, Abi::AmigaOs));
    assert_eq!(image.warnings(), []);
    assert_eq!(image.image_base(), 0x20_0000);
    assert_eq!(image.entry(), Some(0x20_0008));

    let sections: Vec<_> =
        image.sections().map(|s| (s.name, s.va, s.size, s.kind, s.perm, s.flags)).collect();
    // AmigaOS protects nothing: a code hunk is writable too (programs keep variables in it).
    let rwx = Perm::R.union(Perm::W).union(Perm::X);
    let rw = Perm::R.union(Perm::W);
    assert_eq!(
        sections,
        [
            ("hunk0", 0x20_0008, 36, SectionKind::Code, rwx, 0),
            ("hunk1", 0x20_0038, 20, SectionKind::Data, rw, 0),
            // `bss_c`: HUNKF_CHIP in the header's size word.
            ("hunk2", 0x20_0058, 64, SectionKind::Bss, rw, 0x4000_0000),
        ]
    );
    // A section's file range is where its contents are in the file.
    let code = image.sections().next().unwrap();
    assert_eq!(&image.data()[code.file_off as usize..][..2], [0x41, 0xf9]);

    // Each hunk is preceded by a read-only header: the segment's size and the BCPL link to the
    // next segment.
    let r = Perm::R;
    let maps: Vec<(u64, u64, u64, Perm)> =
        image.mappings().iter().map(|m| (m.va, m.mem_size, m.file_size, m.perm)).collect();
    assert_eq!(
        maps,
        [
            (0x20_0000, 8, 8, r),
            (0x20_0008, 36, 36, rwx),
            (0x20_0030, 8, 8, r),
            (0x20_0038, 20, 20, rw),
            (0x20_0050, 8, 8, r),
            (0x20_0058, 64, 0, rw),
        ]
    );
    assert!(!image.is_executable(0x20_0000), "the segment header is not code");
    let link = |va| (image.read_u32(va).unwrap(), image.read_u32(va + 4).unwrap());
    assert_eq!(link(0x20_0000), (44, (0x20_0038 - 4) >> 2));
    assert_eq!(link(0x20_0030), (28, (0x20_0058 - 4) >> 2));
    assert_eq!(link(0x20_0050), (72, 0));
    assert_eq!(image.read_u32(0x20_0058), Some(0), "bss reads as zero");
}

#[test]
fn relocations_are_applied_in_memory_only() {
    let image = amiga("prog");
    // lea message,a0 / move.l #buffer,d0 / jsr helper / move.l table,a1 / move.l d0,buffer+4
    let operand = |at: u64| image.read_u32(0x20_0008 + at).unwrap();
    assert_eq!(
        [operand(2), operand(8), operand(0xe), operand(0x14), operand(0x1e)],
        [0x20_0044, 0x20_0058, 0x20_0024, 0x20_0038, 0x20_005c]
    );
    // The data hunk's pointer table.
    assert_eq!(
        [0, 4, 8].map(|i| image.read_pointer(0x20_0038 + i).unwrap()),
        [0x20_0008, 0x20_0024, 0x20_0044]
    );
    let slots: Vec<PointerSlot> = image.pointer_slots().to_vec();
    let expect: Vec<PointerSlot> = [
        (0x20_000a, 0x20_0044),
        (0x20_0010, 0x20_0058),
        (0x20_0016, 0x20_0024),
        (0x20_001c, 0x20_0038),
        (0x20_0026, 0x20_005c),
        (0x20_0038, 0x20_0008),
        (0x20_003c, 0x20_0024),
        (0x20_0040, 0x20_0044),
    ]
    .map(|(slot, target)| PointerSlot { slot, target })
    .to_vec();
    assert_eq!(slots, expect);

    // The file is untouched: `data` is what is on disk, `memory` what runs.
    let file = support::fixture("amiga/prog");
    assert_eq!(image.data(), file.as_slice());
    assert_eq!(&file[0x2a..0x2e], [0, 0, 0, 0x0c], "the operand of lea in the file is hunk-relative");
    let code = image.mapping_at(0x20_0008).unwrap();
    let off = image.va_to_file_offset(0x20_000a).unwrap();
    assert_eq!(off - code.file_off, 2);
    assert_eq!(&image.memory()[off as usize..][..4], 0x20_0044u32.to_be_bytes());
    assert_eq!(image.file_offset_to_va(off), Some(0x20_000a));
}

#[test]
fn hunk_symbols_name_addresses_without_claiming_functions() {
    let image = amiga("prog");
    let symbols: Vec<_> = image.symbols().map(|s| (s.name, s.va, s.kind, s.source)).collect();
    let other = |name, va| (name, va, SymbolKind::Other, SymbolSource::HunkSymbol);
    assert_eq!(
        symbols,
        [
            other("start", 0x20_0008),
            other("helper", 0x20_0024),
            other("table", 0x20_0038),
            other("message", 0x20_0044),
            other("buffer", 0x20_0058),
        ]
    );
    assert!(image.symbols().all(|s| s.binding == Binding::Global));
    assert_eq!(image.function_hints(), [], "an untyped label is not a function start");
}

#[test]
fn short_relocations_load_the_same_image() {
    let long = amiga("prog");
    let short = amiga("prog-short");
    assert_ne!(long.data(), short.data());
    assert_eq!(short.warnings(), []);
    assert_eq!(long.mappings(), short.mappings());
    assert_eq!(long.pointer_slots(), short.pointer_slots());
    for m in long.mappings() {
        assert_eq!(long.bytes_at(m.va, m.file_size), short.bytes_at(m.va, m.file_size));
    }
}

#[test]
fn a_disk_library_announces_itself_with_resident_tags() {
    let image = amiga("lib");
    assert_eq!(image.warnings(), []);
    let tags: Vec<ResidentTag<'_>> = image.resident_tags().collect();
    assert_eq!(tags.len(), 2);

    let lib = &tags[0];
    assert_eq!((lib.name, lib.id_string), ("sample.library", "sample 40.1 (15.12.2026)\r\n"));
    assert_eq!((lib.flags, lib.version, lib.node_type, lib.pri), (ResidentTag::RTF_AUTOINIT, 40, 9, 0));
    assert_eq!(image.read_pointer(lib.va + 2), Some(lib.va), "rt_MatchTag is relocated");
    assert_eq!(lib.end_skip, lib.va + 26);
    let auto = lib.auto_init.expect("auto-init");
    assert!(auto.relative);
    assert_eq!((auto.data_size, auto.struct_init), (64, 0));
    assert_eq!(auto.init_fn, symbol(&image, "sample_init"));
    let names = ["sample_Open", "sample_Close", "sample_Expunge", "sample_Reserved", "sample_lvo_30"];
    assert_eq!(auto.functions, names.map(|n| symbol(&image, n)));
    // lib_close, lib_expunge and lib_null are one routine.
    assert_eq!(auto.functions[1], auto.functions[3]);
    // add.l d1,d0 / rts
    assert_eq!(image.read_u32(auto.functions[4]), Some(0xd081_4e75));

    let res = &tags[1];
    assert_eq!((res.name, res.id_string, res.node_type, res.pri), ("sample.resource", "", 8, -10));
    assert!(res.auto_init.is_none());
    assert_eq!(res.init, symbol(&image, "sample_resource_init"));
    assert_eq!(image.read_u32(res.init), Some(0x7000_4e75));

    let romtag = image.symbols().find(|s| s.name == "sample_romtag").unwrap();
    assert_eq!((romtag.va, romtag.kind, romtag.source), (lib.va, SymbolKind::Object, SymbolSource::RomTag));
    let mut seeds: Vec<u64> =
        image.function_hints().iter().filter(|h| h.source == HintSource::RomTag).map(|h| h.start).collect();
    seeds.dedup();
    let mut expect = vec![auto.init_fn, res.init, auto.functions[0], auto.functions[1], auto.functions[4]];
    expect.sort_unstable();
    assert_eq!(seeds, expect);
}

// ---- synthetic Hunk files --------------------------------------------------------------------

/// A big-endian long-word buffer.
#[derive(Default)]
struct Longs(Vec<u8>);

impl Longs {
    fn l(&mut self, values: &[u32]) -> &mut Longs {
        for v in values {
            self.0.extend_from_slice(&v.to_be_bytes());
        }
        self
    }
}

/// A load file whose header lists `sizes` (one per hunk, plus the attribute long that follows
/// a size with both memory bits), followed by `body`.
fn hunk_file(sizes: &[u32], body: &[u32]) -> Vec<u8> {
    let count = sizes.len() - sizes.iter().filter(|&&s| s & 0xc000_0000 == 0xc000_0000).count();
    let mut f = Longs::default();
    f.l(&[0x3f3, 0, count as u32, 0, count as u32 - 1]).l(sizes).l(body);
    f.0
}

const CODE: u32 = 0x3e9;
const BSS: u32 = 0x3eb;
const RELOC32: u32 = 0x3ec;
const END: u32 = 0x3f2;

#[test]
fn damaged_relocations_are_skipped_with_a_warning() {
    // Two longs of code; a relocation to hunk 5, one past the contents, one that is fine.
    let file = hunk_file(&[2], &[CODE, 2, 0x4e75_4e71, 0, RELOC32, 1, 5, 0, 1, 0, 8, 1, 0, 4, 0, END]);
    let image = Image::parse(file).unwrap();
    let warnings: Vec<&str> = image.warnings().iter().map(|w| w.what).collect();
    assert_eq!(
        warnings,
        ["relocation to a hunk that does not exist", "relocation outside the hunk contents"]
    );
    assert!(image.warnings().iter().all(|w| w.table == Table::Relocations));
    assert_eq!(image.pointer_slots(), [PointerSlot { slot: 0x20_000c, target: 0x20_0008 }]);
}

#[test]
fn large_hunks_move_above_the_custom_chips() {
    // 16 MiB of bss does not fit below $A00000.
    let image =
        Image::parse(hunk_file(&[1, 0x40_0000], &[CODE, 1, 0x4e75_4e71, END, BSS, 0x40_0000, END])).unwrap();
    assert_eq!(image.image_base(), 0x4000_0000);
    assert_eq!(image.warnings(), []);
    // Hunks that do not fit in 32 bits are refused.
    let huge = hunk_file(&[0x3fff_ffff, 0x3fff_ffff], &[BSS, 0, END, BSS, 0, END]);
    assert!(matches!(Image::parse(huge), Err(LoadError::Malformed { .. })));
}

#[test]
fn optional_hunk_blocks() {
    // HUNK_NAME, a header size with both memory bits and its attribute long, an advisory block,
    // HUNK_EXT with a definition and a reference, HUNK_DEBUG, and no final HUNK_END.
    let file = hunk_file(
        &[0xc000_0001, 0x0000_0001, 0x0000_0001],
        &[
            0x3e8,
            1,
            u32::from_be_bytes(*b"MAIN"),
            CODE,
            1,
            0x4e75_4e71,
            0x2000_0444,
            1,
            0xdead_beef,
            0x3ef,
            0x0100_0001,
            u32::from_be_bytes(*b"ent\0"),
            2,
            0x8100_0001,
            u32::from_be_bytes(*b"ref\0"),
            1,
            0,
            0,
            0x3f1,
            1,
            0,
            END,
            BSS,
            1,
        ],
    );
    let image = Image::parse(file).unwrap();
    let warnings: Vec<&str> = image.warnings().iter().map(|w| w.what).collect();
    assert_eq!(warnings, ["unknown advisory hunk block skipped"]);
    assert_eq!(image.sections().map(|s| s.name).collect::<Vec<_>>(), ["MAIN", "hunk1"]);
    assert_eq!(image.sections().next().unwrap().flags, 0xc000_0000);
    let ext: Vec<_> = image.symbols().map(|s| (s.name, s.va)).collect();
    assert_eq!(ext, [("ent", 0x20_000a)]);
}

#[test]
fn unsupported_hunk_files_say_what_they_are() {
    let mut unit = Longs::default();
    unit.l(&[0x3e7, 1, 0]);
    assert!(unsupported(unit.0).contains("object file"));
    let mut lib = Longs::default();
    lib.l(&[0x3fa, 0]);
    assert!(unsupported(lib.0).contains("link library"));
    assert!(unsupported(hunk_file(&[1], &[CODE, 1, 0, END, 0x3f5, 0])).contains("overlaid"));
    let mut residents = Longs::default();
    residents.l(&[0x3f3, 1, 0, 0, 0, 0, 0]);
    assert!(unsupported(residents.0).contains("resident libraries"));
    assert!(unsupported(hunk_file(&[1], &[CODE, 1, 0, 0x3fd, 0])).contains("RELRELOC32"));
    assert!(matches!(Image::parse(hunk_file(&[1], &[0x3e0])), Err(LoadError::Malformed { .. })));
}

// ---- synthetic Kickstart ROMs ----------------------------------------------------------------

#[test]
fn kickstart_roms_are_mapped_where_the_cpu_sees_them() {
    for (size, base) in [(256 << 10, 0xfc_0000u64), (512 << 10, 0xf8_0000)] {
        let image = Image::parse(Rom::new(size).bytes).unwrap();
        assert_eq!((image.format(), image.arch(), image.abi()), (Format::AmigaRom, Arch::M68k, Abi::AmigaOs));
        assert_eq!(image.warnings(), []);
        assert_eq!(image.image_base(), base);
        assert_eq!(image.entry(), Some(base + 0x10));
        let rx = Perm::R.union(Perm::X);
        let whole =
            Mapping { va: base, mem_size: size as u64, file_off: 0, file_size: size as u64, perm: rx };
        assert_eq!(image.mappings(), [whole]);
        assert_eq!(image.memory().as_ptr(), image.data().as_ptr());
        assert_eq!(image.read_u16(base), Some(if size == 256 << 10 { 0x1111 } else { 0x1114 }));
        assert_eq!(image.read_pointer(base + 4), Some(base + 0x10), "a 32-bit big-endian pointer");
    }
}

/// A ROM that starts with the vector table the CPU reads at reset (the stack pointer, then the
/// program counter) instead of a Kickstart header: another firmware for the same machine. It is
/// mapped like a Kickstart, and the checks that only a Kickstart has (the checksum, the size
/// long) are not made.
#[test]
fn a_rom_that_starts_with_the_reset_vectors_is_mapped_like_a_kickstart() {
    let mut rom = Rom::new(512 << 10);
    rom.bytes[..0x10].fill(0);
    rom.put32(0, 0x8000);
    rom.put32(4, 0xf8_0010);
    let image = Image::parse(rom.bytes.clone()).unwrap();
    assert_eq!((image.format(), image.arch(), image.abi()), (Format::AmigaRom, Arch::M68k, Abi::AmigaOs));
    assert_eq!(image.warnings(), [], "no Kickstart checksum to check");
    assert_eq!((image.image_base(), image.entry()), (0xf8_0000, Some(0xf8_0010)));
    // Not a ROM: a stack in the ROM's own block, an odd program counter, a program counter in RAM.
    for (sp, pc) in [(0xf8_1000u32, 0xf8_0010u32), (0x8000, 0xf8_0011), (0x8000, 0x0001_0000)] {
        rom.put32(0, sp);
        rom.put32(4, pc);
        assert!(Image::parse(rom.bytes.clone()).is_err(), "{sp:#x} {pc:#x}");
    }
}

#[test]
fn rom_tags_seed_functions_and_name_them() {
    let image = Image::parse(Rom::new(256 << 10).bytes).unwrap();
    let base = 0xfc_0000u64;
    let tags: Vec<ResidentTag<'_>> = image.resident_tags().collect();
    assert_eq!(tags.len(), 2, "the match word at $500 does not point to itself");
    assert_eq!(
        (tags[0].va, tags[0].name, tags[0].pri, tags[0].init),
        (base + 0x100, "test.resource", 5, base + 0x20)
    );
    assert_eq!(
        (tags[1].va, tags[1].name, tags[1].id_string, tags[1].pri),
        (base + 0x200, "test.library", "test 40.1\r\n", -120)
    );
    let auto = tags[1].auto_init.unwrap();
    assert!(!auto.relative);
    assert_eq!((auto.data_size, auto.vectors, auto.init_fn), (0x30, base + 0x300, base + 0x44));
    assert_eq!(auto.functions, [0x30, 0x34, 0x38, 0x3c, 0x40].map(|f| base + f));
    for (name, at) in [
        ("test_resource_init", 0x20),
        ("test_init", 0x44),
        ("test_Open", 0x30),
        ("test_Reserved", 0x3c),
        ("test_lvo_30", 0x40),
    ] {
        assert_eq!(symbol(&image, name), base + at, "{name}");
    }
    let seeds = image.function_hints().iter().filter(|h| h.source == HintSource::RomTag).count();
    assert_eq!(seeds, 7);
}

#[test]
fn damaged_roms_load_with_warnings() {
    let mut rom = Rom::new(512 << 10);
    rom.bytes[0x1000] ^= 1;
    let len = rom.bytes.len();
    rom.put32(len - 0x14, 0);
    let image = Image::parse(rom.bytes).unwrap();
    let warnings: Vec<&str> = image.warnings().iter().map(|w| w.what).collect();
    assert_eq!(
        warnings,
        ["Kickstart checksum does not match", "Kickstart size field does not match the file size"]
    );

    // A function table that runs off the ROM, a tag pointing to code outside it.
    let mut rom = Rom::new(256 << 10);
    let len = rom.bytes.len();
    for at in (0x300..len - 0x20).step_by(4) {
        rom.put32(at, 0xfc_0030);
    }
    rom.put32(0x100 + 22, 0x0100_0000);
    rom.fix_checksum();
    let image = Image::parse(rom.bytes).unwrap();
    let warnings: Vec<&str> = image.warnings().iter().map(|w| w.what).collect();
    assert_eq!(
        warnings,
        [
            "resident tag names code outside executable memory",
            "resident tag function table has no end marker"
        ]
    );
    assert_eq!(image.resident_tags().nth(1).unwrap().auto_init.unwrap().functions.len(), 1024);
}

#[test]
fn shared_function_tables_cannot_multiply_the_symbols() {
    // Thousands of auto-init tags whose init tables all name one unterminated function table:
    // the entries read stay proportional to the image, not to tags times table length.
    let mut rom = Rom::new(512 << 10);
    let len = rom.bytes.len();
    let (table, init) = (0x1000, 0x800);
    for at in (table..table + 0x1000).step_by(4) {
        rom.put32(at, rom.base + 0x30);
    }
    for (i, v) in [0x30, rom.base + table as u32, 0, 0].into_iter().enumerate() {
        rom.put32(init + 4 * i, v);
    }
    let mut at = 0x3000;
    while at + 26 < len - 0x40 {
        rom.tag(at, ResidentTag::RTF_AUTOINIT, ResidentTag::NT_LIBRARY, 0, 0x410, 0, rom.base + init as u32);
        at += 26;
    }
    rom.fix_checksum();
    let image = Image::parse(rom.bytes).unwrap();
    assert!(image.resident_tags().len() > 15_000);
    let vectors: usize = image.resident_tags().filter_map(|t| t.auto_init).map(|a| a.functions.len()).sum();
    assert!(vectors <= len / 2, "{vectors} vectors read from a {len}-byte image");
    assert!(image.symbols().len() <= len, "{} symbols", image.symbols().len());
    assert!(image.warnings().iter().any(|w| w.what == "resident tag function tables longer than the image"));
}

#[test]
fn roms_in_other_shapes_are_refused_with_a_reason() {
    let rom = Rom::new(256 << 10).bytes;
    let swapped: Vec<u8> = rom.as_chunks::<2>().0.iter().flat_map(|w| [w[1], w[0]]).collect();
    assert!(unsupported(swapped).contains("byte-swapped"));
    let mut encrypted = b"AMIROMTYPE1".to_vec();
    encrypted.resize(256 << 10, 0);
    assert!(unsupported(encrypted).contains("rom.key"));
    let mut odd_size = rom.clone();
    odd_size.extend_from_slice(&[0; 4]);
    assert!(unsupported(odd_size).starts_with("unknown format"));
    let mut odd_pc = Rom::new(256 << 10);
    odd_pc.put32(4, 0xfc_0011);
    assert!(matches!(Image::parse(odd_pc.bytes), Err(LoadError::Malformed { .. })));
}

/// `FD_KICKSTART=<file>`: structural invariants of a real ROM, printed as counts only.
#[test]
fn a_real_kickstart_when_given() {
    let Ok(path) = std::env::var("FD_KICKSTART") else { return };
    let image = Image::open(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(image.format(), Format::AmigaRom);
    assert_eq!(image.warnings(), [], "checksum and size field");
    let entry = image.entry().unwrap();
    assert!(image.is_executable(entry));
    let tags: Vec<ResidentTag<'_>> = image.resident_tags().collect();
    assert!(!tags.is_empty());
    assert!(tags.iter().all(|t| !t.name.is_empty()));
    let auto = tags.iter().filter(|t| t.auto_init.is_some()).count();
    let vectors: usize = tags.iter().filter_map(|t| t.auto_init).map(|a| a.functions.len()).sum();
    assert!(image.function_hints().iter().all(|h| image.is_executable(h.start) && h.start % 2 == 0));
    println!("{} resident tags ({auto} auto-init), {vectors} vectors", tags.len());
}

// ---- memory snapshots ------------------------------------------------------------------------

/// A memory snapshot file: the header, the runs and the entries, then the bytes of each run.
fn snapshot(runs: &[(u32, &[u8])], entries: &[u32]) -> Vec<u8> {
    snapshot_with_volatile(runs, entries, &[])
}

fn snapshot_with_volatile(runs: &[(u32, &[u8])], entries: &[u32], volatile: &[(u32, u32)]) -> Vec<u8> {
    let mut out = b"FDMEM68K".to_vec();
    for word in [1, runs.len() as u32, entries.len() as u32, volatile.len() as u32] {
        out.extend_from_slice(&word.to_be_bytes());
    }
    for (va, bytes) in runs {
        out.extend_from_slice(&va.to_be_bytes());
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    }
    for entry in entries {
        out.extend_from_slice(&entry.to_be_bytes());
    }
    for (va, size) in volatile {
        out.extend_from_slice(&va.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
    }
    for (_, bytes) in runs {
        out.extend_from_slice(bytes);
    }
    out
}

/// A snapshot of an Amiga's memory (what a trackloader left there) is mapped at the addresses
/// the bytes were at, with no relocation: a function's address, a return address and a
/// PC-relative pointer are the ones the machine has. Its entries are where the producer saw
/// control arrive; the first is the image's entry.
#[test]
fn a_memory_snapshot_is_mapped_at_its_own_addresses() {
    // $3f000: moveq #1,d0 ; rts ; $c00000: rts.
    let chip = [0x70, 0x01, 0x4e, 0x75, 0x00, 0x03, 0xf0, 0x00];
    let slow = [0x4e, 0x75];
    let image =
        Image::parse(snapshot(&[(0x3_f000, &chip), (0xc0_0000, &slow)], &[0x3_f000, 0xc0_0000])).unwrap();
    assert_eq!((image.format(), image.arch(), image.abi()), (Format::AmigaMemory, Arch::M68k, Abi::AmigaOs));
    assert_eq!(image.warnings(), []);
    assert_eq!((image.image_base(), image.entry()), (0x3_f000, Some(0x3_f000)));
    // RAM: the code is writable, so a load from it is not the constant the file holds.
    let rwx = Perm::R.union(Perm::W).union(Perm::X);
    assert_eq!(
        image.mappings(),
        [
            Mapping { va: 0x3_f000, mem_size: 8, file_off: 48, file_size: 8, perm: rwx },
            Mapping { va: 0xc0_0000, mem_size: 2, file_off: 56, file_size: 2, perm: rwx },
        ]
    );
    let sections: Vec<_> = image.sections().map(|s| (s.name, s.va, s.size, s.kind, s.perm)).collect();
    assert_eq!(
        sections,
        [("mem0", 0x3_f000, 8, SectionKind::Code, rwx), ("mem1", 0xc0_0000, 2, SectionKind::Code, rwx)]
    );
    assert_eq!(image.read_u16(0x3_f002), Some(0x4e75));
    // The long is the address it holds, not one a loader would move.
    assert_eq!(image.read_pointer(0x3_f004), Some(0x3_f000));
    assert_eq!(image.pointer_slots(), []);
    let hints: Vec<_> = image.function_hints().iter().map(|h| (h.start, h.source)).collect();
    assert_eq!(hints, [(0x3_f000, HintSource::Snapshot), (0xc0_0000, HintSource::Snapshot)]);
}

/// The bytes a snapshot says the program rewrites are the image's volatile ranges; an empty one
/// says nothing.
#[test]
fn a_snapshot_tells_the_bytes_the_program_rewrites() {
    let code = [0x36, 0x3c, 0x00, 0x00, 0x4e, 0x75];
    let plain = Image::parse(snapshot(&[(0x1000, &code)], &[0x1000])).unwrap();
    assert_eq!(plain.volatile(), []);
    let image = Image::parse(snapshot_with_volatile(
        &[(0x1000, &code)],
        &[0x1000],
        &[(0x1002, 2), (0x1004, 0), (0x2000, 4)],
    ))
    .unwrap();
    assert_eq!(image.warnings(), []);
    assert_eq!(image.volatile(), [(0x1002, 2), (0x2000, 4)]);
    assert_eq!(image.entry(), Some(0x1000));
    assert_eq!(image.read_u16(0x1004), Some(0x4e75), "the runs start after the volatile ranges");
    match Image::parse(snapshot_with_volatile(&[(0x1000, &code)], &[], &[(0x1002, 4), (0x1004, 2)])) {
        Err(LoadError::Malformed { what, .. }) => {
            assert_eq!(what, "memory snapshot volatile ranges overlap or are not in address order");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_snapshot_entry_outside_its_memory_is_skipped_with_a_warning() {
    let code = [0x4e, 0x75, 0x4e, 0x75];
    // An odd address and one in no run; the entry is the first that is in the memory.
    let image = Image::parse(snapshot(&[(0x1000, &code)], &[0x1001, 0x2000, 0x1002])).unwrap();
    // Repeats of a warning are counted; `at` is the first.
    let warnings: Vec<_> = image.warnings().iter().map(|w| (w.table, w.what, w.at, w.count)).collect();
    assert_eq!(warnings, [(Table::Entries, "snapshot entry is odd or outside the memory", 0x1001, 2)]);
    assert_eq!(image.entry(), Some(0x1002));
    assert_eq!(image.function_hints().len(), 1);
}

#[test]
fn damaged_snapshots_are_refused_with_a_reason() {
    let code = [0x4e, 0x75, 0x4e, 0x75];
    let malformed = |bytes: Vec<u8>| match Image::parse(bytes) {
        Err(LoadError::Malformed { what, .. }) => what,
        Err(e) => panic!("refused for another reason: {e}"),
        Ok(image) => panic!("loaded: {image:?}"),
    };
    let mut version = snapshot(&[(0x1000, &code)], &[0x1000]);
    version[11] = 2;
    assert_eq!(malformed(version), "memory snapshot version");
    let mut short = snapshot(&[(0x1000, &code)], &[0x1000]);
    short.truncate(short.len() - 1);
    assert_eq!(malformed(short), "memory snapshot is shorter than its runs");
    assert_eq!(malformed(snapshot(&[], &[])), "memory snapshot has no run");
    assert_eq!(malformed(b"FDMEM68K\0\0\0\x01\0\0\0\x01".to_vec()), "memory snapshot header");
    assert_eq!(
        malformed(snapshot(&[(0x1000, &code), (0x1002, &code)], &[])),
        "memory snapshot runs overlap or are not in address order"
    );
    assert_eq!(malformed(snapshot(&[(0x1001, &code)], &[])), "memory snapshot run at an odd address");
    assert_eq!(
        malformed(snapshot(&[(0xffff_fffe, &code)], &[])),
        "memory snapshot run outside the 32-bit address space"
    );
}
