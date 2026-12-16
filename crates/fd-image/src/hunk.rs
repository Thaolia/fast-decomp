//! AmigaDOS load files (the Hunk format of `dos/doshunks.h`), laid out the way `LoadSeg` leaves
//! them in memory.
//!
//! A load file is a header (`HUNK_HEADER`: the number of hunks and the size of each) followed
//! by the hunks. A hunk is a `HUNK_CODE`, `HUNK_DATA` or `HUNK_BSS` block, then relocation,
//! symbol and debug blocks, then `HUNK_END`. Code refers to other hunks through 32-bit
//! addresses that `LoadSeg` relocates, so the bytes of the file are not what runs: this loader
//! places the hunks at synthetic addresses, applies the relocations in a buffer of its own
//! ([`Image::memory`](crate::Image::memory)) and records each relocated long as a pointer slot.
//!
//! Each hunk is preceded by the 8 bytes `LoadSeg` puts there: the size of the allocation and
//! the BCPL pointer to the next hunk's link word (0 for the last one), so code that walks its own
//! segment list reads what it would on the machine. They are a read-only mapping of their own;
//! the image base is the first of them. The first hunk is at `$200000` (the start
//! of Zorro II fast memory), or at `$40000000` when the hunks do not fit below `$A00000`: never
//! on page zero, where `4.w` holds the address of exec, nor on chip registers or the ROM.
//!
//! Overlaid files, object files, link libraries and the rare `HUNK_RELRELOC32` and
//! `HUNK_ABSRELOC16` relocations are refused; object-file relocations found in a load file
//! are skipped with a warning.

use crate::build::{Builder, Name, SectionRow, SymbolRow, Tables};
use crate::read;
use crate::types::*;

const HUNK_NAME: u32 = 0x3E8;
const HUNK_CODE: u32 = 0x3E9;
const HUNK_DATA: u32 = 0x3EA;
const HUNK_BSS: u32 = 0x3EB;
const HUNK_RELOC32: u32 = 0x3EC;
const HUNK_RELOC16: u32 = 0x3ED;
const HUNK_RELOC8: u32 = 0x3EE;
const HUNK_EXT: u32 = 0x3EF;
const HUNK_SYMBOL: u32 = 0x3F0;
const HUNK_DEBUG: u32 = 0x3F1;
const HUNK_END: u32 = 0x3F2;
const HUNK_HEADER: u32 = 0x3F3;
const HUNK_OVERLAY: u32 = 0x3F5;
const HUNK_BREAK: u32 = 0x3F6;
/// In a load file, `LoadSeg` (V37 and later) reads this type as `HUNK_RELOC32SHORT`.
const HUNK_DREL32: u32 = 0x3F7;
const HUNK_DREL16: u32 = 0x3F8;
const HUNK_DREL8: u32 = 0x3F9;
const HUNK_RELOC32SHORT: u32 = 0x3FC;
const HUNK_RELRELOC32: u32 = 0x3FD;
const HUNK_ABSRELOC16: u32 = 0x3FE;
/// A block type with this bit can be skipped by a loader that does not know it.
const HUNKF_ADVISORY: u32 = 1 << 29;
/// The memory-type bits of a hunk size or block type (`HUNKF_CHIP`, `HUNKF_FAST`).
const MEM_FLAGS: u32 = 0xC000_0000;

const EXT_DEF: u32 = 1;
const EXT_COMMON: u32 = 130;
const EXT_RELCOMMON: u32 = 137;

const BASE_LOW: u64 = 0x0020_0000;
const LOW_END: u64 = 0x00A0_0000;
const BASE_HIGH: u64 = 0x4000_0000;
/// The allocation size and the next-segment link before each hunk.
const SEG_HEADER: u64 = 8;

pub(crate) fn is_hunk(data: &[u8]) -> bool {
    read::u32_be(data, 0) == Some(HUNK_HEADER)
}

/// A file range: offset and length.
type Span = (u64, u64);

#[derive(Default)]
struct Hunk {
    /// Bytes allocated: the header's size, or the contents when they are longer.
    alloc: u64,
    mem_flags: u32,
    kind: Option<SectionKind>,
    contents: Span,
    name: Option<Span>,
    /// `(target hunk number, offset)` of each 32-bit relocation.
    relocs: Vec<(u32, u32)>,
    symbols: Vec<(Span, u32)>,
}

struct Reader<'d> {
    d: &'d [u8],
    pos: u64,
}

impl Reader<'_> {
    fn u32(&mut self, what: &'static str) -> Result<u32, LoadError> {
        let v = read::u32_be(self.d, self.pos).ok_or(LoadError::Malformed { what, at: self.pos })?;
        self.pos += 4;
        Ok(v)
    }

    fn u16(&mut self, what: &'static str) -> Result<u16, LoadError> {
        let v = read::u16_be(self.d, self.pos).ok_or(LoadError::Malformed { what, at: self.pos })?;
        self.pos += 2;
        Ok(v)
    }

    /// Skips `count` units of `unit` bytes that must lie in the file; returns where they start.
    fn skip(&mut self, count: u32, unit: u64, what: &'static str) -> Result<u64, LoadError> {
        let start = self.pos;
        let end = start + u64::from(count) * unit;
        if end > self.d.len() as u64 {
            return Err(LoadError::Malformed { what, at: start });
        }
        self.pos = end;
        Ok(start)
    }

    fn at_end(&self) -> bool {
        self.pos >= self.d.len() as u64
    }
}

fn unsupported(found: &str) -> LoadError {
    LoadError::Unsupported { found: found.to_string() }
}

pub(crate) fn load(data: &[u8]) -> Result<(Tables, Vec<u8>), LoadError> {
    let mut r = Reader { d: data, pos: 4 };
    if r.u32("resident library list")? != 0 {
        return Err(unsupported("Amiga load file whose header names resident libraries"));
    }
    let table_size = r.u32("hunk table size")?;
    let first = r.u32("first hunk number")?;
    let last = r.u32("last hunk number")?;
    if last < first || last >= table_size {
        return Err(LoadError::Malformed { what: "hunk numbers", at: r.pos - 8 });
    }
    let count = u64::from(last - first) + 1;
    if count > (data.len() as u64).saturating_sub(r.pos) / 4 {
        return Err(LoadError::Malformed { what: "hunk table longer than the file", at: r.pos });
    }
    let mut hunks: Vec<Hunk> = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let raw = r.u32("hunk size")?;
        if raw & MEM_FLAGS == MEM_FLAGS {
            r.u32("hunk memory attributes")?;
        }
        hunks.push(Hunk {
            alloc: u64::from(raw & !MEM_FLAGS) * 4,
            mem_flags: raw & MEM_FLAGS,
            ..Hunk::default()
        });
    }

    let mut warnings: Vec<(Table, &'static str, u64)> = Vec::new();
    let mut cur = 0usize;
    while !r.at_end() {
        let at = r.pos;
        let ty = r.u32("hunk block type")? & !MEM_FLAGS;
        // The overlay table follows the root hunks, past the last one the header counts.
        if matches!(ty, HUNK_OVERLAY | HUNK_BREAK) {
            return Err(unsupported("Amiga overlaid load file (HUNK_OVERLAY)"));
        }
        let Some(h) = hunks.get_mut(cur) else {
            warnings.push((Table::Headers, "data after the last hunk ignored", at));
            break;
        };
        match ty {
            HUNK_NAME => {
                let n = r.u32("hunk name")?;
                h.name = Some((r.skip(n, 4, "hunk name")?, u64::from(n) * 4));
            }
            HUNK_CODE | HUNK_DATA | HUNK_BSS => {
                if h.kind.is_some() {
                    return Err(LoadError::Malformed { what: "two content blocks in one hunk", at });
                }
                let n = r.u32("hunk length")?;
                let len = u64::from(n) * 4;
                h.kind = Some(match ty {
                    HUNK_CODE => SectionKind::Code,
                    HUNK_DATA => SectionKind::Data,
                    _ => SectionKind::Bss,
                });
                if ty != HUNK_BSS {
                    h.contents = (r.skip(n, 4, "hunk contents")?, len);
                }
                if len > h.alloc {
                    if ty != HUNK_BSS {
                        warnings.push((Table::Headers, "hunk longer than its size in the header", at));
                    }
                    h.alloc = len;
                }
            }
            HUNK_RELOC32 => relocs_long(&mut r, Some(&mut h.relocs))?,
            HUNK_RELOC32SHORT | HUNK_DREL32 => relocs_short(&mut r, &mut h.relocs)?,
            HUNK_RELOC16 | HUNK_RELOC8 | HUNK_DREL16 | HUNK_DREL8 => {
                relocs_long(&mut r, None)?;
                warnings.push((Table::Relocations, "object-file relocation in a load file ignored", at));
            }
            HUNK_RELRELOC32 | HUNK_ABSRELOC16 => {
                return Err(unsupported(
                    "Amiga load file with HUNK_RELRELOC32 or HUNK_ABSRELOC16 relocations",
                ));
            }
            HUNK_SYMBOL => loop {
                let n = r.u32("symbol")? & 0x00FF_FFFF;
                if n == 0 {
                    break;
                }
                let name = (r.skip(n, 4, "symbol name")?, u64::from(n) * 4);
                h.symbols.push((name, r.u32("symbol value")?));
            },
            HUNK_EXT => ext(&mut r, &mut h.symbols)?,
            HUNK_DEBUG => {
                let n = r.u32("debug block")?;
                r.skip(n, 4, "debug block")?;
            }
            HUNK_END => cur += 1,
            _ if ty & HUNKF_ADVISORY != 0 => {
                let n = r.u32("advisory block")?;
                r.skip(n, 4, "advisory block")?;
                warnings.push((Table::Headers, "unknown advisory hunk block skipped", at));
            }
            _ => return Err(LoadError::Malformed { what: "unknown hunk block type", at }),
        }
    }
    for h in &mut hunks {
        if h.kind.is_none() {
            warnings.push((Table::Headers, "hunk of the header missing from the file", 0));
            h.kind = Some(SectionKind::Bss);
        }
    }

    let starts = layout(&hunks)?;
    let mut mem: Vec<u8> = Vec::with_capacity(data.len() + hunks.len() * SEG_HEADER as usize);
    let mut maps = Vec::with_capacity(hunks.len());
    let mut mem_offsets = Vec::with_capacity(hunks.len());
    for (i, h) in hunks.iter().enumerate() {
        let off = mem.len() as u64;
        let next = starts.get(i + 1).map_or(0, |&va| ((va - 4) >> 2) as u32);
        let size = u32::try_from(h.alloc + SEG_HEADER).unwrap_or(u32::MAX);
        mem.extend_from_slice(&size.to_be_bytes());
        mem.extend_from_slice(&next.to_be_bytes());
        mem.extend_from_slice(read::slice(data, h.contents.0, h.contents.1).unwrap_or(&[]));
        let perm = hunk_perm(h.kind.unwrap_or(SectionKind::Bss));
        // The segment header is data even in a code hunk.
        maps.push(Mapping {
            va: starts[i] - SEG_HEADER,
            mem_size: SEG_HEADER,
            file_off: off,
            file_size: SEG_HEADER,
            perm: Perm::R,
        });
        maps.push(Mapping {
            va: starts[i],
            mem_size: h.alloc,
            file_off: off + SEG_HEADER,
            file_size: h.contents.1,
            perm,
        });
        mem_offsets.push(off + SEG_HEADER);
    }

    let mut slots = Vec::new();
    for (i, h) in hunks.iter().enumerate() {
        for &(target, offset) in &h.relocs {
            let Some(&base) = target.checked_sub(first).and_then(|t| starts.get(t as usize)) else {
                warnings.push((Table::Relocations, "relocation to a hunk that does not exist", starts[i]));
                continue;
            };
            if u64::from(offset) + 4 > h.contents.1 {
                warnings.push((Table::Relocations, "relocation outside the hunk contents", starts[i]));
                continue;
            }
            let at = (mem_offsets[i] + u64::from(offset)) as usize;
            let Some(field) = mem.get_mut(at..at + 4) else { continue };
            let value =
                u32::from_be_bytes([field[0], field[1], field[2], field[3]]).wrapping_add(base as u32);
            field.copy_from_slice(&value.to_be_bytes());
            slots.push(starts[i] + u64::from(offset));
        }
    }

    let tables = {
        let mut b = Builder::with_memory(data, &mem, Format::AmigaHunk, Arch::M68k, Abi::AmigaOs);
        for (table, what, at) in warnings {
            b.warn(table, what, at);
        }
        b.set_mappings(maps);
        b.t.image_base = starts.first().map_or(BASE_LOW, |&va| va - SEG_HEADER);
        for slot in slots {
            if let Some(target) = b.va_u32_be(slot) {
                b.t.pointer_slots.push(PointerSlot { slot, target: u64::from(target) });
            }
        }
        for (i, h) in hunks.iter().enumerate() {
            section(&mut b, i, h, starts[i]);
        }
        match hunks.first() {
            Some(h) if h.kind == Some(SectionKind::Code) => b.entry(starts[0], EntryKind::Main),
            Some(_) => b.warn(Table::Entries, "first hunk is not code", starts[0]),
            None => {}
        }
        crate::romtag::scan(&mut b);
        b.finish()
    };
    Ok((tables, mem))
}

/// The address of each hunk's first byte.
fn layout(hunks: &[Hunk]) -> Result<Vec<u64>, LoadError> {
    let place = |base: u64| {
        let mut va = base;
        let mut starts = Vec::with_capacity(hunks.len());
        for h in hunks {
            let start = va.next_multiple_of(8) + SEG_HEADER;
            starts.push(start);
            va = start + h.alloc;
        }
        (starts, va)
    };
    let (starts, end) = place(BASE_LOW);
    if end <= LOW_END {
        return Ok(starts);
    }
    let (starts, end) = place(BASE_HIGH);
    if end <= 1 << 32 {
        return Ok(starts);
    }
    Err(LoadError::Malformed { what: "hunks larger than the 32-bit address space", at: 0 })
}

/// AmigaOS does not protect memory: a code hunk is writable, and programs keep variables in it
/// (an assembler program's `_var: dc.w 0` after its code), so a load from it is no constant.
fn hunk_perm(kind: SectionKind) -> Perm {
    if kind == SectionKind::Code { Perm::R.union(Perm::W).union(Perm::X) } else { Perm::R.union(Perm::W) }
}

fn section(b: &mut Builder<'_>, index: usize, h: &Hunk, va: u64) {
    let kind = h.kind.unwrap_or(SectionKind::Bss);
    let name = match h.name {
        Some((off, len)) => b.fixed_name(off, len),
        None => b.arena_name(&format!("hunk{index}")),
    };
    let perm = hunk_perm(kind);
    b.t.sections.push(SectionRow {
        name,
        segment: Name::EMPTY,
        va,
        size: h.alloc,
        file_off: h.contents.0,
        file_size: h.contents.1,
        flags: u64::from(h.mem_flags),
        kind,
        perm,
        addressable: true,
    });
    for &((off, len), value) in &h.symbols {
        if u64::from(value) > h.alloc {
            b.warn(Table::Symbols, "symbol outside its hunk", va);
            continue;
        }
        let name = b.fixed_name(off, len);
        // The table has no types: a label in a code hunk may be a function, a loop head or
        // data, so a symbol names an address without claiming a function starts there.
        b.t.symbols.push(SymbolRow {
            va: va + u64::from(value),
            size: 0,
            name,
            kind: SymbolKind::Other,
            binding: Binding::Global,
            source: SymbolSource::HunkSymbol,
        });
    }
}

/// A `HUNK_RELOC32`-layout block: groups of (count, hunk, offsets) in longs, ending with a
/// count of 0. `None` skips it.
fn relocs_long(r: &mut Reader<'_>, mut out: Option<&mut Vec<(u32, u32)>>) -> Result<(), LoadError> {
    loop {
        let n = r.u32("relocation count")?;
        if n == 0 {
            return Ok(());
        }
        let target = r.u32("relocation hunk")?;
        let at = r.skip(n, 4, "relocation offsets")?;
        if let Some(out) = out.as_deref_mut() {
            for k in 0..u64::from(n) {
                out.push((target, read::u32_be(r.d, at + 4 * k).unwrap_or(0)));
            }
        }
    }
}

/// A `HUNK_RELOC32SHORT` block: the same groups in 16-bit words, then padding to a long.
fn relocs_short(r: &mut Reader<'_>, out: &mut Vec<(u32, u32)>) -> Result<(), LoadError> {
    loop {
        let n = r.u16("relocation count")?;
        if n == 0 {
            break;
        }
        let target = r.u16("relocation hunk")?;
        let at = r.skip(u32::from(n), 2, "relocation offsets")?;
        for k in 0..u64::from(n) {
            out.push((u32::from(target), u32::from(read::u16_be(r.d, at + 2 * k).unwrap_or(0))));
        }
    }
    if !r.pos.is_multiple_of(4) {
        r.u16("relocation padding")?;
    }
    Ok(())
}

/// A `HUNK_EXT` block: keeps the `EXT_DEF` definitions as symbols, skips the references.
fn ext(r: &mut Reader<'_>, symbols: &mut Vec<(Span, u32)>) -> Result<(), LoadError> {
    loop {
        let w = r.u32("external symbol")?;
        if w == 0 {
            return Ok(());
        }
        let (ty, n) = (w >> 24, w & 0x00FF_FFFF);
        let name = (r.skip(n, 4, "external symbol name")?, u64::from(n) * 4);
        match ty {
            0..=3 => {
                let value = r.u32("external symbol value")?;
                if ty == EXT_DEF {
                    symbols.push((name, value));
                }
            }
            EXT_COMMON | EXT_RELCOMMON => {
                r.u32("common symbol size")?;
                let refs = r.u32("external references")?;
                r.skip(refs, 4, "external references")?;
            }
            129..=139 => {
                let refs = r.u32("external references")?;
                r.skip(refs, 4, "external references")?;
            }
            _ => return Err(LoadError::Malformed { what: "unknown external symbol type", at: r.pos - 4 }),
        }
    }
}
