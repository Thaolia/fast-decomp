//! Which functions read and which write each hardware register of an Amiga program.

use std::collections::BTreeMap;

use crate::amiga_hw;
use crate::memscan::{scan, scan_indexed};
use crate::session::Session;

/// A hardware register and the entry addresses of the functions that read it and write it.
#[derive(Debug, PartialEq, Eq)]
pub struct HardwareRegister {
    /// The register's address: the even one of a custom chip register, the one of a CIA register.
    pub address: u32,
    pub name: &'static str,
    /// The entry addresses of the functions that read it, sorted.
    pub readers: Vec<u64>,
    /// The entry addresses of the functions that write it, sorted.
    pub writers: Vec<u64>,
}

/// The hardware registers (the custom chip's and the two CIAs') that the program's instructions
/// access at an address the instruction or an address register that holds a constant there names
/// (see `memscan::scan`: the constant follows the function's blocks and the calls that leave the
/// register alone), with
/// the functions that read and write them, by address. A word or long access covers every register
/// it spans. A read-modify-write (`bset`, `add` to memory) is both. Empty on an image that is not
/// an Amiga one.
pub fn hardware_registers(session: &Session) -> Vec<HardwareRegister> {
    registers(session, false)
        .into_iter()
        .map(|r| HardwareRegister {
            address: r.address,
            name: r.name,
            readers: r.readers,
            writers: r.writers,
        })
        .collect()
}

/// A hardware register and who accesses it, with the functions that reach it only through an index.
pub(crate) struct RegisterUse {
    pub address: u32,
    pub name: &'static str,
    pub readers: Vec<u64>,
    pub writers: Vec<u64>,
    /// The entry addresses of the functions that access it by an index and by no address that names
    /// it (`move.w d0,8(a1,d1.w)` where a1 holds the base of the four voices names the first voice's
    /// register, and the index picks the voice): sorted. Not in `readers` or `writers`.
    pub indexed: Vec<u64>,
}

/// The registers the program accesses, as the roles see them: [`hardware_registers`] and the ones
/// reached through an index (see `memscan::scan_indexed`).
pub(crate) fn register_uses(session: &Session) -> Vec<RegisterUse> {
    registers(session, true)
}

fn registers(session: &Session, with_indexed: bool) -> Vec<RegisterUse> {
    let mut found: BTreeMap<u32, (&'static str, Vec<u64>, Vec<u64>, Vec<u64>)> = BTreeMap::new();
    let mut visit = |entry: u64, accesses: &[crate::memscan::Access]| {
        for access in accesses {
            let (low, high) = (u64::from(access.address), u64::from(access.address) + u64::from(access.size));
            // A custom chip register is a word at an even address; a byte at the odd half of it names
            // the word. A CIA register is a byte.
            let custom = (0xdff000..0xe00000).contains(&low);
            for address in (if custom { low & !1 } else { low })..high {
                let Some(name) = amiga_hw::register(address) else { continue };
                let key = if custom { address & !1 } else { address } as u32;
                let row = found.entry(key).or_insert((name, Vec::new(), Vec::new(), Vec::new()));
                if access.indexed {
                    row.3.push(entry);
                    continue;
                }
                if access.read {
                    row.1.push(entry);
                }
                if access.write {
                    row.2.push(entry);
                }
            }
        }
    };
    if with_indexed {
        scan_indexed(session, |entry, _, accesses| visit(entry, accesses));
    } else {
        scan(session, |entry, _, accesses| visit(entry, accesses));
    }
    found
        .into_iter()
        .map(|(address, (name, mut readers, mut writers, mut indexed))| {
            readers.sort_unstable();
            readers.dedup();
            writers.sort_unstable();
            writers.dedup();
            indexed.sort_unstable();
            indexed.dedup();
            indexed.retain(|e| readers.binary_search(e).is_err() && writers.binary_search(e).is_err());
            RegisterUse { address, name, readers, writers, indexed }
        })
        .collect()
}
