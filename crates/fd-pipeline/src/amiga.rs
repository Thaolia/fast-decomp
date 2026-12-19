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
//! Three more sources widen what the three can reach:
//!
//! - a small-data global (`move.l _DOSBase(a4),a6`): `a4` is the constant the program's entry
//!   function loads into it (`lea ___LinkerDB,a4`), assumed to hold at every function's start,
//!   and `d(a4)` is the global at that address;
//! - a function that returns a library base in `d0` (a global's value, or the result of
//!   `OpenLibrary`) gives its callers that base;
//! - a function whose every caller passes the same base in `a6` starts with it.
//!
//! When the two ways to name a global disagree, or a global is given two libraries, the call stays
//! indirect: no library is guessed. The table of the globals is built by running the scan again
//! until it stops growing (a `_SysBase` stored from `4.w` in a start-up routine makes the
//! `OpenLibrary` called through it elsewhere known).

use std::path::Path;

use fd_core::{FgBlock, FuncGraph, FuncGraphBuilder, Va};
use fd_discover::Program;
use fd_image::Image;
use fd_libdata::fd::{self, FdFile, Func};
use fd_m68k::{Base, Ea, Indexed, Insn, Model, Op, Operand, decode_for};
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
    /// The library of the `.fd` file (`dos.library`).
    pub library: &'a str,
    /// `jmp -n(a6)`: the routine runs the library function in place of its own return.
    pub tail: bool,
    pub func: &'a Func,
}

/// exec's `OpenLibrary` is at -552 in every Kickstart; its name argument is in `a1`.
const OPEN_LIBRARY: u32 = 552;

const A1: usize = 9;
const A4: usize = 12;
const A6: usize = 14;
/// `ExecBase` is the long at address 4.
const EXEC_BASE_POINTER: u32 = 4;

/// The rounds of the scan: each can teach it a global, a returned base or a base passed in `a6`
/// that the next uses.
const MAX_ROUNDS: usize = 8;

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
    pub(crate) fn find_calls(&self, image: &Image, program: &Program, model: Model) -> Vec<Named<'_>> {
        let mut known = Known::default();
        let mut scan = scan_blocks(image, program, &known, model);
        // A global that holds exec's base lets `OpenLibrary` be recognised through it, the
        // libraries it opens name more globals, and what a function returns or is called with
        // reaches the functions around it one call further each time.
        for _ in 0..MAX_ROUNDS {
            let next = Known::of(&scan, image, program);
            if next == known {
                break;
            }
            known = next;
            scan = scan_blocks(image, program, &known, model);
        }
        let mut out = Vec::new();
        for (&site, call) in &scan.sites {
            let Some((base, lvo, tail)) = *call else { continue };
            let Some(file) = self.file_of(base, &known, image) else { continue };
            if let Some(func) = self.files[file].file.at(lvo) {
                out.push(Named { site: u64::from(site), library: &self.files[file].library, tail, func });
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

/// What the scan learned about the program.
#[derive(Default, PartialEq, Eq)]
struct Known {
    /// Globals that hold exec's base.
    exec_globals: FxHashSet<u32>,
    /// The library name `OpenLibrary` was given for the result stored in a global; `None` when it
    /// was given two.
    lib_globals: FxHashMap<u32, Option<String>>,
    /// The value `a4` has at the start of every function: what the entry function loads into it.
    a4: Option<u32>,
    /// Functions whose every return leaves the same library base in `d0`.
    returns: FxHashMap<u32, Val>,
    /// Functions whose every caller passes the same library base in `a6`.
    a6_in: FxHashMap<u32, Val>,
}

/// A value that stands for a library base (as opposed to a constant or something unknown).
fn is_base(val: Val) -> bool {
    matches!(val, Val::Exec | Val::Lib(_) | Val::Global(_))
}

impl Known {
    fn of(scan: &Scan, image: &Image, program: &Program) -> Known {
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
        // Small-data compilers point a4 at the data once, in the start-up code, and keep it.
        if let Some(entry) = image.entry() {
            let mut loaded =
                scan.a4_loads.iter().filter(|l| u64::from(l.0) == entry).filter_map(|l| match l.1 {
                    Val::Const(base) => Some(base),
                    _ => None,
                });
            if let Some(first) = loaded.next()
                && loaded.all(|other| other == first)
            {
                known.a4 = Some(first);
            }
        }
        for (&function, &ret) in &scan.returns {
            if let Some(val) = ret.filter(|v| is_base(*v)) {
                known.returns.insert(function, val);
            }
        }
        // A function is entered with the base all its callers pass, when nothing else can call
        // it: every caller the program graph knows is among the recorded call sites, and its
        // address is never loaded into a register.
        let mut by_target: FxHashMap<u32, Vec<(u32, Val)>> = FxHashMap::default();
        for &(caller, target, val) in &scan.passed {
            by_target.entry(target).or_default().push((caller, val));
        }
        for (target, sites) in by_target {
            let Some(base) = sites.first().map(|s| s.1).filter(|v| is_base(*v)) else { continue };
            let Some(id) = program.function_at(Va(u64::from(target))) else { continue };
            let callers: FxHashSet<u32> = sites.iter().map(|s| s.0).collect();
            let seen_all = program.callers(id).iter().all(|edge| {
                let caller = program.function(edge.function()).entry();
                callers.contains(&(caller.0 as u32))
            });
            if sites.iter().all(|s| s.1 == base) && seen_all && !scan.taken.contains(&target) {
                known.a6_in.insert(target, base);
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
    /// Stores of an interesting value to an address.
    stores: Vec<(u32, Val)>,
    /// What was loaded into `a4`, per function (its entry).
    a4_loads: Vec<(u32, Val)>,
    /// What `d0` holds at the returns of each function (its entry): `None` when two returns
    /// disagree or the function can leave another way (a jump).
    returns: FxHashMap<u32, Option<Val>>,
    /// (caller, callee, `a6`) of every direct call and jump to the start of code.
    passed: Vec<(u32, u32, Val)>,
    /// Addresses loaded as constants (`lea f(pc),a0`, `pea f`, `move.l #f,d0`): code addresses
    /// among them may be called from where the scan cannot see.
    taken: FxHashSet<u32>,
}

/// Runs the abstract interpreter over every function, to a fixpoint per function: the state at
/// the start of a block is what all its predecessors leave in common.
fn scan_blocks(image: &Image, program: &Program, known: &Known, model: Model) -> Scan {
    let mut out = Scan::default();
    let (mut builder, mut graph) = (FuncGraphBuilder::new(), FuncGraph::new());
    let mut machine = Machine { image, known, model, out: &mut out, record: false, function: 0 };
    for function in program.functions() {
        if function.graph(&mut builder, &mut graph).is_err() {
            continue;
        }
        machine.function = function.entry().0 as u32;
        let mut start = [Val::Unknown; 16];
        if let Some(base) = known.a4 {
            start[A4] = Val::Const(base);
        }
        let mut start_here = start;
        if let Some(&base) = known.a6_in.get(&machine.function) {
            start_here[A6] = base;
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
            entry[root.index()] = Some(if Some(root) == first { start_here } else { start });
            work.push(root);
            while let Some(block) = work.pop() {
                let mut regs = entry[block.index()].unwrap_or(start);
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
            let mut regs = state.unwrap_or(start);
            let data = graph.block(FgBlock::from_u32(block as u32));
            machine.run(data.start.0, data.end.0, &mut regs);
        }
    }
    out
}

struct Machine<'a> {
    image: &'a Image,
    known: &'a Known,
    /// The CPU model the instructions are decoded with (the session's).
    model: Model,
    out: &'a mut Scan,
    /// Whether calls and stores are written to `out`: the last pass over a block, with the state
    /// the fixpoint settled on.
    record: bool,
    /// The entry of the function being scanned.
    function: u32,
}

impl Machine<'_> {
    fn run(&mut self, start: u64, end: u64, regs: &mut [Val; 16]) {
        let mut pc = start;
        while pc < end {
            let Some(bytes) = self.image.bytes_from(pc) else { break };
            let Ok(insn) = decode_for(self.model, &bytes[..bytes.len().min(22)], pc as u32) else { break };
            self.step(&insn, regs);
            pc += u64::from(insn.len);
        }
    }

    /// The address an operand designates when it is a constant: an absolute address, or a
    /// displacement from a register that holds one (`d(a4)` of a small-data program).
    fn address_of(regs: &[Val; 16], ea: Ea) -> Option<u32> {
        let from = |reg: u8, disp: i32| match regs[usize::from(reg)] {
            Val::Const(base) => Some(base.wrapping_add(disp as u32)),
            _ => None,
        };
        match ea {
            Ea::AbsW(at) | Ea::AbsL(at) | Ea::PcDisp(at) => Some(at),
            Ea::Ind(r) => from(r, 0),
            Ea::Disp(r, d) => from(r, i32::from(d)),
            Ea::Indexed(Indexed { base: Base::A(r), index: None, disp, mem: None, .. }) => from(r, disp),
            _ => None,
        }
    }

    /// The value of a source operand: registers, the base pointer and globals read from memory.
    fn eval(regs: &[Val; 16], ea: Ea) -> Val {
        match ea {
            Ea::D(r) | Ea::A(r) => regs[usize::from(r)],
            Ea::Imm(imm) => Val::Const(imm.value as u32),
            _ => match Self::address_of(regs, ea) {
                Some(EXEC_BASE_POINTER) => Val::Exec,
                Some(at) => Val::Global(at),
                None => Val::Unknown,
            },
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
            Operand::Ea(Ea::D(r) | Ea::A(r)) => {
                if usize::from(r) == A4 && self.record {
                    self.out.a4_loads.push((self.function, val));
                }
                regs[usize::from(r)] = val;
            }
            Operand::Ea(ea @ (Ea::AbsW(_) | Ea::AbsL(_) | Ea::Ind(_) | Ea::Disp(..) | Ea::Indexed(_)))
                if self.record =>
            {
                if let Some(at) = Self::address_of(regs, ea) {
                    self.out.stores.push((at, val));
                }
            }
            _ => {}
        }
    }

    /// A code address loaded as a constant may be called from anywhere.
    fn take(&mut self, val: Val) {
        if let (true, Val::Const(at)) = (self.record, val) {
            self.out.taken.insert(at);
        }
    }

    fn step(&mut self, insn: &Insn, regs: &mut [Val; 16]) {
        match insn.op {
            Op::Move | Op::Movea => {
                let val = match (insn.size, insn.ops[0]) {
                    (fd_m68k::Size::Long, Operand::Ea(src)) => Self::eval(regs, src),
                    _ => Val::Unknown,
                };
                if matches!(insn.ops[0], Operand::Ea(Ea::Imm(_))) {
                    self.take(val);
                }
                self.write(regs, insn.ops[1], val);
            }
            Op::Lea => {
                let val = match insn.ops[0] {
                    Operand::Ea(ea) => Self::address_of(regs, ea).map_or(Val::Unknown, Val::Const),
                    _ => Val::Unknown,
                };
                self.take(val);
                self.write(regs, insn.ops[1], val);
            }
            Op::Pea => {
                if let Operand::Ea(ea) = insn.ops[0]
                    && let Some(at) = Self::address_of(regs, ea)
                {
                    self.take(Val::Const(at));
                }
            }
            Op::Jsr | Op::Bsr => self.call(insn, regs),
            Op::Jmp => {
                if self.vector(insn, regs[A6], true).is_none()
                    && let Some(target) = Self::direct_target(insn)
                {
                    self.pass_base(target, regs);
                }
                self.leave(None);
            }
            Op::Rts => self.leave(Some(regs[0])),
            Op::Rtd | Op::Rtr => self.leave(None),
            Op::Trap => Self::clobber_scratch(regs),
            // Nothing is written but the address registers an addressing mode steps.
            Op::Cmp | Op::Cmpa | Op::Cmpi | Op::Cmpm | Op::Tst | Op::Btst | Op::Chk | Op::Nop => {}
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

    /// The target of a call or jump to a fixed address.
    fn direct_target(insn: &Insn) -> Option<u32> {
        match insn.ops[0] {
            Operand::Target(at) | Operand::Ea(Ea::AbsW(at) | Ea::AbsL(at) | Ea::PcDisp(at)) => Some(at),
            _ => None,
        }
    }

    /// Notes the base a direct call or jump to `target` passes in `a6`.
    fn pass_base(&mut self, target: u32, regs: &[Val; 16]) {
        if self.record {
            self.out.passed.push((self.function, target, regs[A6]));
        }
    }

    /// Notes what `d0` holds where the function returns; `None` when it leaves in another way.
    fn leave(&mut self, d0: Option<Val>) {
        if !self.record {
            return;
        }
        self.out
            .returns
            .entry(self.function)
            .and_modify(|old| {
                if *old != d0 {
                    *old = None;
                }
            })
            .or_insert(d0);
    }

    fn call(&mut self, insn: &Insn, regs: &mut [Val; 16]) {
        let mut result = Val::Unknown;
        if let Some(target) = Self::direct_target(insn) {
            self.pass_base(target, regs);
            if let Some(&base) = self.known.returns.get(&target) {
                result = base;
            }
        }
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
