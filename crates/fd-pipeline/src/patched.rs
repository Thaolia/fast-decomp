//! The bytes of its own code that a program writes (self-modifying code).

use fd_image::Arch;

use crate::memscan::scan;
use crate::session::Session;

/// The bytes of the program's instructions that an instruction of the program stores to at an
/// address it names, as sorted, merged `(address, size)` ranges. An address is named by the
/// instruction (`move.w d1,$3f7a0.l`) or by an address register that holds a constant there, in
/// the same function (`lea $3f7a0,a0` then `move.b d0,(a0)`, `move.b d0,(a0)+`, `move.b d0,2(a0)`;
/// see `memscan::scan`). A store through any other register, or through an index, is not found. Empty on an image that is not
/// an Amiga one.
pub fn patched_code(session: &Session) -> Vec<(u64, u32)> {
    if session.image().arch() != Arch::M68k {
        return Vec::new();
    }
    let program = session.program();
    let mut blocks: Vec<(u64, u64)> = Vec::new();
    for f in session.functions() {
        blocks.extend(program.function(f.id).block_ranges().map(|(start, end)| (start.0, end.0)));
    }
    blocks.sort_unstable();
    blocks.dedup();
    let mut code: Vec<(u64, u64)> = Vec::new();
    for &(start, end) in &blocks {
        match code.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => code.push((start, end)),
        }
    }
    let mut hits: Vec<(u64, u64)> = Vec::new();
    scan(session, |_, _, accesses| {
        for access in accesses.iter().filter(|a| a.write) {
            let (low, high) = (u64::from(access.address), u64::from(access.address) + u64::from(access.size));
            for &(from, to) in &code {
                let (a, b) = (low.max(from), high.min(to));
                if a < b {
                    hits.push((a, b));
                }
            }
        }
    });
    hits.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (a, b) in hits {
        match merged.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    merged.into_iter().map(|(a, b)| (a, (b - a) as u32)).collect()
}
