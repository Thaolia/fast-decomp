//! Amiga resident tags (`struct Resident`, exec's `resident.h`): the modules of a Kickstart ROM
//! and the tag a disk library, device or resource carries.
//!
//! exec finds a tag by scanning for the match word `$4AFC` followed by a pointer to that same
//! word, then resumes at the tag's `rt_EndSkip`. The scan here is the same. Each tag yields
//! function starts: its `rt_Init` routine, or for an auto-init tag the routine and every entry
//! of the function table `MakeLibrary` installs. The entries are named after the tag
//! (`sample_Open`, `sample_lvo_30`); function names from `.fd` files come later, by LVO.

use crate::build::{AutoInitRow, Builder, NO_INDEX, ResidentRow, SymbolRow};
use crate::types::*;

const MATCH_WORD: u16 = 0x4AFC;
/// `sizeof(struct Resident)`.
const TAG_SIZE: u64 = 26;
/// Most entries read from one function table. exec.library, the largest, has under 200.
const MAX_VECTORS: u64 = 1024;

/// Scans every file-backed mapping for resident tags. Needs the mappings.
pub(crate) fn scan(b: &mut Builder<'_>) {
    let maps: Vec<Mapping> = b.t.map.mappings().to_vec();
    for m in maps {
        let len = m.file_size;
        let mut off = m.va & 1;
        while off + TAG_SIZE <= len {
            let va = m.va + off;
            if b.va_u16_be(va) == Some(MATCH_WORD) && b.va_u32_be(va + 2).map(u64::from) == Some(va) {
                let end_skip = tag(b, va);
                // exec resumes at rt_EndSkip when it points forward inside the same area.
                off = match end_skip {
                    Some(end) if end > va + 2 && end - m.va <= len => (end - m.va + 1) & !1,
                    _ => off + TAG_SIZE,
                };
                continue;
            }
            off += 2;
        }
    }
}

/// Records the tag at `va` and returns its `rt_EndSkip`.
fn tag(b: &mut Builder<'_>, va: u64) -> Option<u64> {
    let field = |b: &Builder<'_>, at: u64| b.va_u32_be(va + at).map(u64::from);
    let end_skip = field(b, 6)?;
    let head = b.va_slice(va + 10, 4)?;
    let (flags, version, node_type, pri) = (head[0], head[1], head[2], head[3] as i8);
    let name_va = field(b, 14)?;
    let id_va = field(b, 18)?;
    let init = field(b, 22)?;

    let name = if name_va != 0 { b.cstr_va(name_va) } else { None };
    let id_string = if id_va != 0 { b.cstr_va(id_va) } else { None };
    // What the tag is made of is data, not code, wherever the image keeps it executable.
    b.data_in_code(va, TAG_SIZE, DataKind::Data);
    for (string, at) in [(name, name_va), (id_string, id_va)] {
        if let Some(string) = string {
            let len = b.name_bytes(string).len() as u64 + 1;
            b.data_in_code(at, len, DataKind::Data);
        }
    }
    let stem = stem(name.map(|n| String::from_utf8_lossy(b.name_bytes(n)).into_owned()), va);

    symbol(b, va, format!("{stem}_romtag"), SymbolKind::Object);
    let mut auto_init = None;
    if flags & ResidentTag::RTF_AUTOINIT != 0 {
        auto_init = auto(b, va, init, node_type, &stem);
    } else {
        function(b, init, format!("{stem}_init"));
    }
    b.t.residents.push(ResidentRow {
        va,
        end_skip,
        flags,
        version,
        node_type,
        pri,
        name: name.unwrap_or(crate::build::Name::EMPTY),
        id_string: id_string.unwrap_or(crate::build::Name::EMPTY),
        init,
        auto_init,
    });
    Some(end_skip)
}

/// Reads the auto-init table at `init` and its function table.
fn auto(b: &mut Builder<'_>, tag: u64, init: u64, node_type: u8, stem: &str) -> Option<AutoInitRow> {
    let long = |b: &Builder<'_>, at: u64| b.va_u32_be(init.checked_add(at)?).map(u64::from);
    let (Some(size), Some(vectors), Some(struct_init), Some(init_fn)) =
        (long(b, 0), long(b, 4), long(b, 8), long(b, 12))
    else {
        b.warn(Table::Entries, "resident tag auto-init table is not mapped", tag);
        return None;
    };
    function(b, init_fn, format!("{stem}_init"));
    b.data_in_code(init, 16, DataKind::Data);

    let relative = b.va_u16_be(vectors) == Some(0xFFFF);
    // Tags can share a table, so a bound per table does not bound the total: all the tables
    // together read at most one entry per two bytes of the image.
    let budget = (b.mem.len() as u64 / 2).saturating_sub(b.t.resident_functions.len() as u64);
    let mut functions = Vec::new();
    let mut terminated = false;
    for i in 0..MAX_VECTORS.min(budget) {
        // An entry that cannot be read ends the table without its marker.
        let entry = if relative {
            b.va_u16_be(vectors + 2 * (i + 1)).map(|w| (w == 0xFFFF, vectors.wrapping_add(w as i16 as u64)))
        } else {
            b.va_u32_be(vectors + 4 * i).map(|l| (l == 0xFFFF_FFFF, u64::from(l)))
        };
        let Some((end, target)) = entry else { break };
        if end {
            terminated = true;
            break;
        }
        let target = target & 0xFFFF_FFFF;
        functions.push(target);
    }
    if !terminated && functions.len() as u64 == budget {
        b.warn(Table::Entries, "resident tag function tables longer than the image", vectors);
    } else if !terminated {
        b.warn(Table::Entries, "resident tag function table has no end marker", vectors);
    }
    // The table, its leading `-1` and its terminator.
    let entry = if relative { 2 } else { 4 };
    let lead = if relative { 2 } else { 0 };
    b.data_in_code(vectors, lead + (functions.len() as u64 + u64::from(terminated)) * entry, DataKind::Data);
    for (i, &target) in functions.iter().enumerate() {
        function(b, target, format!("{stem}_{}", vector_name(node_type, i)));
    }

    let functions_at = u32::try_from(b.t.resident_functions.len()).unwrap_or(NO_INDEX);
    let functions_len = functions.len() as u32;
    b.t.resident_functions.extend(functions);
    Some(AutoInitRow {
        data_size: size as u32,
        vectors,
        relative,
        struct_init,
        init_fn,
        functions_at,
        functions_len,
    })
}

/// The name of function table entry `i`: the standard vectors of a library or device by their
/// NDK names, the others by their negative offset from the base.
fn vector_name(node_type: u8, i: usize) -> String {
    const LIBRARY: [&str; 4] = ["Open", "Close", "Expunge", "Reserved"];
    const DEVICE: [&str; 6] = ["Open", "Close", "Expunge", "Reserved", "BeginIO", "AbortIO"];
    let standard: &[&str] = match node_type {
        ResidentTag::NT_LIBRARY => &LIBRARY,
        ResidentTag::NT_DEVICE => &DEVICE,
        _ => &[],
    };
    match standard.get(i) {
        Some(name) => (*name).to_string(),
        None => format!("lvo_{}", 6 * (i + 1)),
    }
}

/// An identifier from a tag name: `exec.library` gives `exec`, `trackdisk.device` gives
/// `trackdisk_device`; a tag without a name is `rt_<address>`.
fn stem(name: Option<String>, va: u64) -> String {
    let name = name.map(|n| n.trim().to_string());
    let Some(name) = name.filter(|n| !n.is_empty()) else { return format!("rt_{va:x}") };
    let name = name.strip_suffix(".library").unwrap_or(&name);
    let mut out: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

/// A function start named after a tag, when `va` is even executable memory.
fn function(b: &mut Builder<'_>, va: u64, name: String) {
    if va == 0 {
        return;
    }
    if va & 1 != 0 || !b.t.map.is_executable(va) {
        b.warn(Table::Entries, "resident tag names code outside executable memory", va);
        return;
    }
    b.hint(va, 0, HintSource::RomTag, HintFlags::NONE);
    symbol(b, va, name, SymbolKind::Function);
}

fn symbol(b: &mut Builder<'_>, va: u64, name: String, kind: SymbolKind) {
    let name = b.arena_name(&name);
    b.t.symbols.push(SymbolRow {
        va,
        size: 0,
        name,
        kind,
        binding: Binding::Global,
        source: SymbolSource::RomTag,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stems_are_identifiers() {
        assert_eq!(stem(Some("exec.library".into()), 0), "exec");
        assert_eq!(stem(Some("trackdisk.device".into()), 0), "trackdisk_device");
        assert_eq!(stem(Some("68040.library".into()), 0), "_68040");
        assert_eq!(stem(None, 0xf80000), "rt_f80000");
        // Some ROM modules end their name with a line break.
        assert_eq!(stem(Some("ramlib.library\r\n".into()), 0), "ramlib");
    }

    #[test]
    fn vectors_have_ndk_names_then_offsets() {
        assert_eq!(vector_name(ResidentTag::NT_LIBRARY, 0), "Open");
        assert_eq!(vector_name(ResidentTag::NT_LIBRARY, 4), "lvo_30");
        assert_eq!(vector_name(ResidentTag::NT_DEVICE, 4), "BeginIO");
        assert_eq!(vector_name(ResidentTag::NT_RESOURCE, 0), "lvo_6");
    }
}
