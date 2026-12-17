//! Amiga Kickstart ROM images: the raw bytes of a 256 KiB or 512 KiB ROM, mapped where the CPU
//! sees them.
//!
//! A Kickstart has no file header. It is recognised by its size and its first two words: `$1111`
//! (256 KiB) or `$1114` (512 KiB), then `jmp abs.l` (`$4EF9`). At reset the 68000 reads its
//! initial PC from offset 4, the operand of that `jmp`. The ROM is mapped at the size-aligned
//! block that holds this PC (`$FC0000` or `$F80000`). Two checks report a damaged or patched
//! image without refusing it: the checksum (the sum of every long word with the carries added
//! back in is `$FFFFFFFF`) and the size long 20 bytes before the end.
//!
//! Another firmware for the same machine starts with the vectors the CPU reads at reset instead:
//! the initial stack pointer (an even address in RAM), then the initial PC (an even address in the
//! ROM's own block, at `$E00000` or above). It is mapped the same way, without the two checks that
//! only a Kickstart passes.

use crate::build::{Builder, SectionRow};
use crate::read;
use crate::types::*;

const SIZES: [usize; 2] = [256 << 10, 512 << 10];
const JMP_ABS_L: u16 = 0x4EF9;

/// The first two words of a Kickstart: `$1111` or `$1114`, then `jmp abs.l`.
fn signature(head: [u8; 4]) -> bool {
    matches!(u16::from_be_bytes([head[0], head[1]]), 0x1111 | 0x1114)
        && u16::from_be_bytes([head[2], head[3]]) == JMP_ABS_L
}

pub(crate) fn is_rom(data: &[u8]) -> bool {
    match data {
        [a, b, c, d, ..] => {
            (SIZES.contains(&data.len()) && signature([*a, *b, *c, *d])) || is_vector_rom(data)
        }
        _ => false,
    }
}

/// The reset vectors of a ROM that has no Kickstart header: a stack pointer in RAM and a program
/// counter inside the block the ROM is mapped at, both even.
fn is_vector_rom(data: &[u8]) -> bool {
    let (Some(sp), Some(pc)) = (read::u32_be(data, 0), read::u32_be(data, 4)) else { return false };
    let size = data.len() as u32;
    SIZES.contains(&data.len())
        && sp != 0
        && sp & 1 == 0
        && sp < 0xe0_0000
        && pc & 1 == 0
        && (0xe0_0000..0x100_0000).contains(&pc)
        && (pc & !(size - 1)) + size <= 0x100_0000
}

/// A Kickstart whose 16-bit words have their two bytes exchanged (some ROM readers write that).
pub(crate) fn is_byte_swapped_rom(data: &[u8]) -> bool {
    match data {
        [a, b, c, d, ..] => SIZES.contains(&data.len()) && signature([*b, *a, *d, *c]),
        _ => false,
    }
}

pub(crate) fn load(data: &[u8]) -> Result<Builder<'_>, LoadError> {
    let size = data.len() as u64;
    let pc = u64::from(read::u32_be(data, 4).ok_or(LoadError::Malformed { what: "ROM header", at: 4 })?);
    let base = pc & !(size - 1);
    if pc & 1 != 0 || base + size > 1 << 24 {
        return Err(LoadError::Malformed { what: "ROM initial PC outside the 24-bit address space", at: 4 });
    }

    let mut b = Builder::new(data, Format::AmigaRom, Arch::M68k, Abi::AmigaOs);
    b.t.image_base = base;
    b.set_mappings(vec![Mapping {
        va: base,
        mem_size: size,
        file_off: 0,
        file_size: size,
        perm: Perm::R.union(Perm::X),
    }]);
    let name = b.arena_name("rom");
    b.t.sections.push(SectionRow {
        name,
        segment: crate::build::Name::EMPTY,
        va: base,
        size,
        file_off: 0,
        file_size: size,
        flags: 0,
        kind: SectionKind::Code,
        perm: Perm::R.union(Perm::X),
        addressable: true,
    });
    b.entry(pc, EntryKind::Main);

    if signature([data[0], data[1], data[2], data[3]]) {
        if checksum(data) != 0xFFFF_FFFF {
            b.warn(Table::Headers, "Kickstart checksum does not match", size - 24);
        }
        if read::u32_be(data, size - 20).map(u64::from) != Some(size) {
            b.warn(Table::Headers, "Kickstart size field does not match the file size", size - 20);
        }
    }
    crate::romtag::scan(&mut b);
    Ok(b)
}

/// The sum of the big-endian long words with every carry added back in.
fn checksum(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    for word in data.as_chunks::<4>().0 {
        let v = u32::from_be_bytes(*word);
        let (s, carry) = sum.overflowing_add(v);
        sum = s.wrapping_add(u32::from(carry));
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_adds_the_carries_back() {
        let data = [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x02];
        assert_eq!(checksum(&data), 2);
    }
}
