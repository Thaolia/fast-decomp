//! Synthetic Amiga Kickstart ROM images: no byte of a real Kickstart is used.

use fd_image::ResidentTag;

/// A ROM image being built, and the address it is mapped at.
pub struct Rom {
    pub bytes: Vec<u8>,
    pub base: u32,
}

impl Rom {
    pub fn put16(&mut self, at: usize, v: u16) {
        self.bytes[at..at + 2].copy_from_slice(&v.to_be_bytes());
    }

    pub fn put32(&mut self, at: usize, v: u32) {
        self.bytes[at..at + 4].copy_from_slice(&v.to_be_bytes());
    }

    pub fn text(&mut self, at: usize, s: &[u8]) {
        self.bytes[at..at + s.len()].copy_from_slice(s);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tag(&mut self, at: usize, flags: u8, node_type: u8, pri: i8, name: usize, id: usize, init: u32) {
        let va = self.base + at as u32;
        self.put16(at, 0x4afc);
        self.put32(at + 2, va);
        self.put32(at + 6, va + 26);
        self.text(at + 10, &[flags, 40, node_type, pri as u8]);
        self.put32(at + 14, self.base + name as u32);
        self.put32(at + 18, if id == 0 { 0 } else { self.base + id as u32 });
        self.put32(at + 22, init);
    }

    /// A ROM with a plain resource tag, an auto-init library with an absolute function table,
    /// and a match word that does not point to itself.
    pub fn new(size: usize) -> Rom {
        let base = if size == 256 << 10 { 0xfc_0000 } else { 0xf8_0000 };
        let mut rom = Rom { bytes: vec![0; size], base };
        rom.put16(0, if size == 256 << 10 { 0x1111 } else { 0x1114 });
        rom.put16(2, 0x4ef9);
        rom.put32(4, base + 0x10);
        for at in (0x10..0x50).step_by(4) {
            rom.put32(at, 0x7000_4e75); // moveq #0,d0 / rts
        }
        rom.tag(0x100, 0, ResidentTag::NT_RESOURCE, 5, 0x400, 0, base + 0x20);
        rom.tag(0x200, ResidentTag::RTF_AUTOINIT, ResidentTag::NT_LIBRARY, -120, 0x410, 0x420, base + 0x280);
        let init = [0x30, base + 0x300, 0, base + 0x44];
        for (i, v) in init.into_iter().enumerate() {
            rom.put32(0x280 + 4 * i, v);
        }
        for (i, f) in [0x30, 0x34, 0x38, 0x3c, 0x40].into_iter().enumerate() {
            rom.put32(0x300 + 4 * i, base + f);
        }
        rom.put32(0x314, 0xffff_ffff);
        rom.text(0x400, b"test.resource\0");
        rom.text(0x410, b"test.library\0");
        rom.text(0x420, b"test 40.1\r\n\0");
        rom.put16(0x500, 0x4afc);
        rom.put32(size - 0x14, size as u32);
        rom.fix_checksum();
        rom
    }

    pub fn fix_checksum(&mut self) {
        let len = self.bytes.len();
        self.put32(len - 0x18, 0);
        let mut sum: u32 = 0;
        for w in self.bytes.as_chunks::<4>().0 {
            let (s, carry) = sum.overflowing_add(u32::from_be_bytes(*w));
            sum = s + carry as u32;
        }
        self.put32(len - 0x18, !sum);
    }
}
