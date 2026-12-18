//! Amiga memory snapshots: runs of bytes at the addresses the CPU sees them, as a program that
//! loads itself (a trackloader, a decruncher) left them.
//!
//! Such a program has no load file: its code reaches memory through its own loader, at absolute
//! addresses, and every pointer it holds is already the address it means. A Hunk file cannot say
//! that (`LoadSeg` chooses the addresses and relocates), so the producer of the snapshot writes
//! this container instead. All fields are big-endian:
//!
//! ```text
//!  0  "FDMEM68K"
//!  8  version (1)
//! 12  number of runs R
//! 16  number of entries E
//! 20  number of volatile ranges V
//! 24  R times: address, size in bytes      ascending, not overlapping, even addresses
//!     E times: address                     where control was seen to arrive; the first is the entry
//!     V times: address, size in bytes      ascending, not overlapping
//!     the bytes of each run, in order
//! ```
//!
//! Nothing is relocated and no long is a pointer slot. The memory is RAM: readable, writable and
//! executable, so a load from it is not the constant the file holds.
//!
//! A *volatile range* is code bytes the program was seen to store into after it ran them: the
//! operand of an instruction that another instruction patches (`move.w d1,patch+2`). The snapshot
//! holds one of the values; `fd-m68k` reads such an operand from memory when the instruction runs.

use crate::build::{Builder, SectionRow};
use crate::read;
use crate::types::*;

const MAGIC: &[u8; 8] = b"FDMEM68K";
const VERSION: u32 = 1;
const HEADER: u64 = 24;

pub(crate) fn is_snapshot(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

pub(crate) fn load(data: &[u8]) -> Result<Builder<'_>, LoadError> {
    let field = |at: u64| {
        read::u32_be(data, at)
            .map(u64::from)
            .ok_or(LoadError::Malformed { what: "memory snapshot header", at })
    };
    if field(8)? != u64::from(VERSION) {
        return Err(LoadError::Malformed { what: "memory snapshot version", at: 8 });
    }
    let (runs, entries, volatile) = (field(12)?, field(16)?, field(20)?);
    if runs == 0 {
        return Err(LoadError::Malformed { what: "memory snapshot has no run", at: 12 });
    }
    let entries_at = HEADER + runs * 8;
    let volatile_at = entries_at + entries * 4;
    let mut file_off = volatile_at + volatile * 8;

    let rwx = Perm::R.union(Perm::W).union(Perm::X);
    let mut mappings = Vec::new();
    let mut end = 0;
    for i in 0..runs {
        let at = HEADER + i * 8;
        let (va, size) = (field(at)?, field(at + 4)?);
        if va & 1 != 0 {
            return Err(LoadError::Malformed { what: "memory snapshot run at an odd address", at });
        }
        if va + size > 1 << 32 {
            return Err(LoadError::Malformed {
                what: "memory snapshot run outside the 32-bit address space",
                at,
            });
        }
        if va < end {
            return Err(LoadError::Malformed {
                what: "memory snapshot runs overlap or are not in address order",
                at,
            });
        }
        if read::slice(data, file_off, size).is_none() {
            return Err(LoadError::Malformed { what: "memory snapshot is shorter than its runs", at });
        }
        mappings.push(Mapping { va, mem_size: size, file_off, file_size: size, perm: rwx });
        end = va + size;
        file_off += size;
    }

    let mut b = Builder::new(data, Format::AmigaMemory, Arch::M68k, Abi::AmigaOs);
    b.t.image_base = mappings[0].va;
    for (i, m) in mappings.iter().enumerate() {
        let name = b.arena_name(&format!("mem{i}"));
        b.t.sections.push(SectionRow {
            name,
            segment: crate::build::Name::EMPTY,
            va: m.va,
            size: m.mem_size,
            file_off: m.file_off,
            file_size: m.file_size,
            flags: 0,
            kind: SectionKind::Code,
            perm: rwx,
            addressable: true,
        });
    }
    let inside = |va: u64| va & 1 == 0 && mappings.iter().any(|m| m.contains(va));
    let mut first = true;
    for i in 0..entries {
        let va = field(entries_at + i * 4)?;
        if !inside(va) {
            b.warn(Table::Entries, "snapshot entry is odd or outside the memory", va);
            continue;
        }
        if std::mem::take(&mut first) {
            b.entry(va, EntryKind::Main);
        }
        b.hint(va, 0, HintSource::Snapshot, HintFlags::NONE);
    }
    let mut end = 0;
    for i in 0..volatile {
        let at = volatile_at + i * 8;
        let (va, size) = (field(at)?, field(at + 4)?);
        if va < end || va + size > 1 << 32 {
            return Err(LoadError::Malformed {
                what: "memory snapshot volatile ranges overlap or are not in address order",
                at,
            });
        }
        if size != 0 {
            b.t.volatile.push((va, size));
        }
        end = va + size;
    }
    b.set_mappings(mappings);
    Ok(b)
}
