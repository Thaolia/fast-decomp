//! Library calls of an Amiga program, named from `.fd` files the user supplies.
//!
//! `jsr -30(a6)` calls an unknown function until something says which library `a6` holds. A
//! forward dataflow over the blocks of each function (the 16 integer registers; a block starts
//! with what all its predecessors agree on) finds out in three ways:
//!
//! - `movea.l 4.w,a6` is exec's base;
//! - a base loaded from a global (`move.l _DOSBase,a6`) is the library the global is named for
//!   (`##base _DOSBase` of an `.fd` file; `_SysBase` and `_ExecBase` are exec's), or the library
//!   whose name was passed to exec's `OpenLibrary` when the result of that call was stored
//!   there (`move.l d0,_DOSBase`);
//! - the result of `OpenLibrary` itself, still in `d0` (`move.l d0,a6`).
//!
//! When the two ways to name a global disagree, or a global is given two libraries, the call stays
//! indirect: no library is guessed. The table of the globals is built by running the scan again
//! until it stops growing (a `_SysBase` stored from `4.w` in a start-up routine makes the
//! `OpenLibrary` called through it elsewhere known).

use std::path::Path;

use fd_core::{FgBlock, FuncGraph, FuncGraphBuilder};
use fd_discover::Program;
use fd_image::Image;
use fd_libdata::fd::{self, FdFile, Func};
use fd_m68k::{Ea, Insn, Op, Operand, decode};
use rustc_hash::{FxHashMap, FxHashSet};

/// The `.fd` files of a directory.
pub(crate) struct FdSet {
    files: Vec<Entry>,
}

struct Entry {
    file: FdFile,
    /// The library the file is named for (`dos_lib.fd`: `dos.library`), lower case.
    library: String,
    /// The `##base` name without its underscore, lower case.
    base: String,
}

/// A call instruction and the library function it calls.
pub(crate) struct Named<'a> {
    pub site: u64,
    /// `jmp -n(a6)`: the routine runs the library function in place of its own return.
    pub tail: bool,
    pub func: &'a Func,
}

/// exec's `OpenLibrary` is at -552 in every Kickstart; its name argument is in `a1`.
const OPEN_LIBRARY: u32 = 552;

const A1: usize = 9;
const A6: usize = 14;
/// `ExecBase` is the long at address 4.
const EXEC_BASE_POINTER: u32 = 4;

/// A name without its leading underscores, lower case: `_DOSBase` and `DOSBase` are one.
fn key(name: &str) -> String {
    name.trim_start_matches('_').to_ascii_lowercase()
}

fn is_exec_symbol(name: &str) -> bool {
    matches!(key(name).as_str(), "sysbase" | "execbase")
}

impl FdSet {
    /// Reads every `*.fd` file of `dir` (any case), in name order. The messages say what in the
    /// files could not be read.
    pub(crate) fn load(dir: &Path) -> Result<(FdSet, Vec<String>), String> {
        let read = std::fs::read_dir(dir).map_err(|e| format!("--fd-dir {}: {e}", dir.display()))?;
        let mut paths: Vec<_> = read
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("fd")) && p.is_file())
            .collect();
        paths.sort();
        let mut messages = Vec::new();
        let mut files = Vec::new();
        for path in &paths {
            let name = path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let bytes = std::fs::read(path).map_err(|e| format!("--fd-dir {}: {e}", path.display()))?;
            // The files are Latin-1 or ASCII; only comments can hold anything else.
            let file = fd::parse(&String::from_utf8_lossy(&bytes));
            messages.extend(file.warnings.iter().map(|w| format!("{name}: {w}")));
            let stem = name.rsplit_once('.').map_or(name.as_str(), |s| s.0).to_ascii_lowercase();
            let stem = stem.strip_suffix("_lib").unwrap_or(&stem);
            files.push(Entry { library: format!("{stem}.library"), base: key(&file.base), file });
        }
        if files.is_empty() {
            messages.push(format!("--fd-dir {}: no .fd file", dir.display()));
        }
        Ok((FdSet { files }, messages))
    }

    fn exec(&self) -> Option<usize> {
        self.files.iter().position(|e| e.library == "exec.library" || is_exec_symbol(&e.base))
    }

    fn by_library(&self, name: &str) -> Option<usize> {
        let name = name.to_ascii_lowercase();
        self.files.iter().position(|e| e.library == name)
    }

    fn by_symbol(&self, name: &str) -> Option<usize> {
        if is_exec_symbol(name) {
            return self.exec();
        }
        let key = key(name);
        self.files.iter().position(|e| !e.base.is_empty() && e.base == key)
    }

    /// The calls of `image`'s functions whose library and function are known.
    pub(crate) fn find_calls(&self, image: &Image, program: &Program) -> Vec<Named<'_>> {
        let mut known = Known::default();
        let mut scan = scan_blocks(image, program, &known);
        // A global that holds exec's base lets `OpenLibrary` be recognised through it, and the
        // libraries it opens name more globals.
        for _ in 0..3 {
            let next = Known::of(&scan, image);
            if next == known {
                break;
            }
            known = next;
            scan = scan_blocks(image, program, &known);
        }
        let mut out = Vec::new();
        for (&site, call) in &scan.sites {
            let Some((base, lvo, tail)) = *call else { continue };
            let Some(file) = self.file_of(base, &known, image) else { continue };
            if let Some(func) = self.files[file].file.at(lvo) {
                out.push(Named { site: u64::from(site), tail, func });
            }
        }
        out.sort_unstable_by_key(|n| n.site);
        out
    }

    /// The file of the library `base` holds, when exactly one says so.
    fn file_of(&self, base: Val, known: &Known, image: &Image) -> Option<usize> {
        match base {
            Val::Exec => self.exec(),
            Val::Lib(at) => self.by_library(&string_at(image, at)?),
            Val::Global(at) => {
                let mut found: Option<usize> = None;
                let mut candidates = Vec::new();
                for symbol in image.symbols_at(u64::from(at)) {
                    candidates.extend(self.by_symbol(symbol.name));
                }
                if known.exec_globals.contains(&at) {
                    candidates.extend(self.exec());
                }
                match known.lib_globals.get(&at) {
                    Some(Some(name)) => candidates.extend(self.by_library(name)),
                    Some(None) => return None,
                    None => {}
                }
                for candidate in candidates {
                    if found.is_some_and(|f| f != candidate) {
                        return None;
                    }
                    found = Some(candidate);
                }
                found
            }
            Val::Unknown | Val::Const(_) => None,
        }
    }
}

/// What a register holds at a point of a block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Val {
    Unknown,
    /// A constant or an address.
    Const(u32),
    /// exec's base, loaded from address 4.
    Exec,
    /// The result of `OpenLibrary`, whose name string is at the address.
    Lib(u32),
    /// The long stored at this address.
    Global(u32),
}

/// What the scan learned about the globals.
#[derive(Default, PartialEq, Eq)]
struct Known {
    /// Globals that hold exec's base.
    exec_globals: FxHashSet<u32>,
    /// The library name `OpenLibrary` was given for the result stored in a global; `None` when it
    /// was given two.
    lib_globals: FxHashMap<u32, Option<String>>,
}

impl Known {
    fn of(scan: &Scan, image: &Image) -> Known {
        let mut known = Known::default();
        for &(at, val) in &scan.stores {
            match val {
                Val::Exec => {
                    known.exec_globals.insert(at);
                }
                Val::Lib(name) => {
                    let name = string_at(image, name).map(|n| n.to_ascii_lowercase());
                    match known.lib_globals.get(&at) {
                        Some(old) if *old != name => {
                            known.lib_globals.insert(at, None);
                        }
                        _ => {
                            known.lib_globals.insert(at, name);
                        }
                    }
                }
                _ => {}
            }
        }
        known
    }
}

/// One scan of every block.
#[derive(Default)]
struct Scan {
    /// Per call (or tail jump) instruction, the base register's value, the vector and whether it
    /// is a jump: `None` when two blocks disagree.
    sites: std::collections::BTreeMap<u32, Option<(Val, u32, bool)>>,
    /// Stores of an interesting value to an absolute address.
    stores: Vec<(u32, Val)>,
}

/// Runs the abstract interpreter over every function, to a fixpoint per function: the state at
/// the start of a block is what all its predecessors leave in common.
fn scan_blocks(image: &Image, program: &Program, known: &Known) -> Scan {
    let mut out = Scan::default();
    let (mut builder, mut graph) = (FuncGraphBuilder::new(), FuncGraph::new());
    let mut machine = Machine { image, known, out: &mut out, record: false };
    for function in program.functions() {
        if function.graph(&mut builder, &mut graph).is_err() {
            continue;
        }
        let blocks = graph.num_blocks();
        let mut entry: Vec<Option<[Val; 16]>> = vec![None; blocks];
        let mut work: Vec<FgBlock> = Vec::new();
        let first = graph.entry_block();
        // A block nothing in the graph reaches starts from nothing known.
        let roots = first.into_iter().chain((0..blocks).map(|b| FgBlock::from_u32(b as u32)));
        for root in roots {
            if entry[root.index()].is_some() {
                continue;
            }
            entry[root.index()] = Some([Val::Unknown; 16]);
            work.push(root);
            while let Some(block) = work.pop() {
                let mut regs = entry[block.index()].unwrap_or([Val::Unknown; 16]);
                let data = graph.block(block);
                machine.record = false;
                machine.run(data.start.0, data.end.0, &mut regs);
                for edge in graph.succs(block) {
                    let slot = &mut entry[edge.target.index()];
                    match slot {
                        None => *slot = Some(regs),
                        Some(old) => {
                            let mut changed = false;
                            for (o, n) in old.iter_mut().zip(regs) {
                                if *o != n && *o != Val::Unknown {
                                    *o = Val::Unknown;
                                    changed = true;
                                }
                            }
                            if !changed {
                                continue;
                            }
                        }
                    }
                    work.push(edge.target);
                }
            }
        }
        machine.record = true;
        for (block, state) in entry.iter().enumerate() {
            let mut regs = state.unwrap_or([Val::Unknown; 16]);
            let data = graph.block(FgBlock::from_u32(block as u32));
            machine.run(data.start.0, data.end.0, &mut regs);
        }
    }
    out
}

struct Machine<'a> {
    image: &'a Image,
    known: &'a Known,
    out: &'a mut Scan,
    /// Whether calls and stores are written to `out`: the last pass over a block, with the state
    /// the fixpoint settled on.
    record: bool,
}

impl Machine<'_> {
    fn run(&mut self, start: u64, end: u64, regs: &mut [Val; 16]) {
        let mut pc = start;
        while pc < end {
            let Some(bytes) = self.image.bytes_from(pc) else { break };
            let Ok(insn) = decode(&bytes[..bytes.len().min(22)], pc as u32) else { break };
            self.step(&insn, regs);
            pc += u64::from(insn.len);
        }
    }

    /// The value of a source operand: registers, the base pointer and globals read from memory.
    fn eval(regs: &[Val; 16], ea: Ea) -> Val {
        match ea {
            Ea::D(r) | Ea::A(r) => regs[usize::from(r)],
            Ea::AbsW(at) | Ea::AbsL(at) | Ea::PcDisp(at) if at == EXEC_BASE_POINTER => Val::Exec,
            Ea::AbsW(at) | Ea::AbsL(at) | Ea::PcDisp(at) => Val::Global(at),
            Ea::Imm(imm) => Val::Const(imm.value as u32),
            _ => Val::Unknown,
        }
    }

    fn is_exec(&self, val: Val) -> bool {
        match val {
            Val::Exec => true,
            Val::Global(at) => {
                self.known.exec_globals.contains(&at)
                    || self.image.symbols_at(u64::from(at)).any(|s| is_exec_symbol(s.name))
            }
            _ => false,
        }
    }

    fn write(&mut self, regs: &mut [Val; 16], dst: Operand, val: Val) {
        match dst {
            Operand::Ea(Ea::D(r) | Ea::A(r)) => regs[usize::from(r)] = val,
            Operand::Ea(Ea::AbsW(at) | Ea::AbsL(at)) if self.record => self.out.stores.push((at, val)),
            _ => {}
        }
    }

    fn step(&mut self, insn: &Insn, regs: &mut [Val; 16]) {
        match insn.op {
            Op::Move | Op::Movea => {
                let val = match (insn.size, insn.ops[0]) {
                    (fd_m68k::Size::Long, Operand::Ea(src)) => Self::eval(regs, src),
                    _ => Val::Unknown,
                };
                self.write(regs, insn.ops[1], val);
            }
            Op::Lea => {
                let val = match insn.ops[0] {
                    Operand::Ea(Ea::AbsW(at) | Ea::AbsL(at) | Ea::PcDisp(at)) => Val::Const(at),
                    _ => Val::Unknown,
                };
                self.write(regs, insn.ops[1], val);
            }
            Op::Jsr | Op::Bsr => self.call(insn, regs),
            Op::Jmp => {
                self.vector(insn, regs[A6], true);
            }
            Op::Trap => Self::clobber_scratch(regs),
            // Nothing is written but the address registers an addressing mode steps.
            Op::Cmp | Op::Cmpa | Op::Cmpi | Op::Cmpm | Op::Tst | Op::Btst | Op::Pea | Op::Chk | Op::Nop => {}
            Op::Movem => {
                if let Operand::RegList(mask) = insn.ops[1] {
                    for (r, reg) in regs.iter_mut().enumerate() {
                        if mask & (1 << r) != 0 {
                            *reg = Val::Unknown;
                        }
                    }
                }
            }
            _ => {
                for op in insn.operands() {
                    match *op {
                        Operand::Ea(Ea::D(r) | Ea::A(r)) => regs[usize::from(r)] = Val::Unknown,
                        Operand::Pair(a, b) => {
                            regs[usize::from(a)] = Val::Unknown;
                            regs[usize::from(b)] = Val::Unknown;
                        }
                        _ => {}
                    }
                }
            }
        }
        for op in insn.operands() {
            if let Operand::Ea(Ea::PostInc(r) | Ea::PreDec(r)) = *op {
                regs[usize::from(r)] = Val::Unknown;
            }
        }
    }

    /// What a call leaves: the library functions and the routines of the program keep `d2`-`d7`
    /// and `a2`-`a6`, and scribble on the rest.
    fn clobber_scratch(regs: &mut [Val; 16]) {
        for r in [0, 1, 8, A1] {
            regs[r] = Val::Unknown;
        }
    }

    /// Notes a call or jump through `-n(a6)` and the library `base` it goes to.
    fn vector(&mut self, insn: &Insn, base: Val, tail: bool) -> Option<u32> {
        let Operand::Ea(Ea::Disp(14, d)) = insn.ops[0] else { return None };
        if d >= 0 || d % 6 != 0 {
            return None;
        }
        let lvo = u32::from(d.unsigned_abs());
        if self.record {
            self.out
                .sites
                .entry(insn.pc)
                .and_modify(|old| {
                    if *old != Some((base, lvo, tail)) {
                        *old = None;
                    }
                })
                .or_insert(Some((base, lvo, tail)));
        }
        Some(lvo)
    }

    fn call(&mut self, insn: &Insn, regs: &mut [Val; 16]) {
        let mut result = Val::Unknown;
        if insn.op == Op::Jsr
            && self.vector(insn, regs[A6], false) == Some(OPEN_LIBRARY)
            && self.is_exec(regs[A6])
            && let Val::Const(name) = regs[A1]
            && string_at(self.image, name).is_some_and(|n| n.to_ascii_lowercase().ends_with(".library"))
        {
            result = Val::Lib(name);
        }
        Self::clobber_scratch(regs);
        regs[0] = result;
    }
}

/// The NUL-terminated printable string at `at`, up to 64 bytes.
fn string_at(image: &Image, at: u32) -> Option<String> {
    let bytes = image.bytes_from(u64::from(at))?;
    let len = bytes.iter().take(64).position(|&b| b == 0)?;
    let text = &bytes[..len];
    (len > 0 && text.iter().all(|b| (0x20..0x7f).contains(b)))
        .then(|| String::from_utf8_lossy(text).into_owned())
}
