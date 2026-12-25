//! The role of each function of an Amiga program: which part of the machine it works with
//! (the display, the joystick, the disk drive) or none (the engine). The roles come from the
//! hardware registers the function accesses (`hardware_registers`), never from names.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use fd_core::{Diagnostic, FuncGraph, FuncGraphBuilder, Va};
use fd_discover::FuncId;
use fd_image::Format;

use crate::amiga_hw;
use crate::hwregs::register_uses;
use crate::session::Session;
use crate::sink::{
    Entry, GLOBALS_FILE, PRELUDE_FILE, STRUCTS_FILE, Sink, TYPES_FILE, tsv, with_header_lines,
};

/// A role: the file its functions go to and the registers that vote for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleDef {
    pub name: String,
    /// The file the functions of the role are written to (`screen.c`).
    pub file: String,
    /// What the functions of the role that have no name are named after (`screen_`: `screen_sub_3f99a`).
    pub prefix: String,
    /// The registers that vote for the role: a name, or a prefix followed by `*` (`BPL*`).
    pub registers: Vec<String>,
}

/// The roles of an export, and the one the functions that none claims go to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleTable {
    pub roles: Vec<RoleDef>,
    /// The role of what touches no register of any other role (the engine).
    pub core: RoleDef,
    /// Addresses where the program waits for the end of a frame, from the caller (an execution's
    /// report, say): the main loop is the loop that holds or calls one. Empty: the registers that
    /// wait name it (`engine_roots`).
    pub wait_sites: Vec<u64>,
}

/// Why a function has the role it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionRole {
    pub entry: u64,
    /// Index into [`RoleTable::roles`]; `roles.len()` is the core.
    pub role: usize,
    /// `registers:BPL1PTH,COLOR00`, `helper`, `mixed:screen=1,drive=1`, `engine-root:entry`,
    /// `engine-root:main-loop` or `none`.
    pub evidence: String,
}

impl Default for RoleTable {
    fn default() -> RoleTable {
        let def = |name: &str, file: &str, registers: &[&str]| RoleDef {
            name: name.to_string(),
            file: file.to_string(),
            prefix: format!("{name}_"),
            registers: registers.iter().map(|r| r.to_string()).collect(),
        };
        RoleTable {
            roles: vec![
                def("screen", "screen.c", &["BPL*", "COP*", "DIW*", "DDF*", "COLOR*", "SPR*", "CLX*"]),
                def("blitter", "blitter.c", &["BLT*"]),
                def("sound", "sound.c", &["AUD*"]),
                // The first port is the mouse's, the second the joystick's, as on the machine.
                def("joystick", "joystick.c", &["JOY1DAT", "JOYTEST", "POT1DAT", "POTGO", "POTGOR"]),
                def("mouse", "mouse.c", &["JOY0DAT", "POT0DAT"]),
                def("keyboard", "keyboard.c", &["CIAA_SDR"]),
                def("drive", "drive.c", &["DSK*", "CIAB_PRB"]),
                def("serial", "serial.c", &["SER*"]),
            ],
            core: def("core", "maincore.c", &[]),
            wait_sites: Vec::new(),
        }
    }
}

impl RoleTable {
    /// The index of the role that `register` votes for, if one does.
    fn role_of_register(&self, register: &str) -> Option<usize> {
        self.roles.iter().position(|role| {
            role.registers.iter().any(|pattern| match pattern.strip_suffix('*') {
                Some(prefix) => register.starts_with(prefix),
                None => register == pattern,
            })
        })
    }
}

/// The prefix each function's name takes from its role, by address (`Session::set_name_prefixes`).
pub fn role_prefixes(session: &Session, table: &RoleTable) -> Vec<(u64, String)> {
    classify_roles(session, table)
        .into_iter()
        .map(|r| (r.entry, table.roles.get(r.role).unwrap_or(&table.core).prefix.clone()))
        .collect()
}

/// Whether the image has roles to find: an Amiga one (m68k code; the registers are the Amiga's).
pub fn roles_apply(session: &Session) -> bool {
    session.image().arch() == fd_image::Arch::M68k
}

/// The most registers of a role a function is listed with in its evidence.
const MAX_LISTED: usize = 6;

/// The role of every function of the program, by address. Empty on an image that is not an
/// Amiga one.
///
/// A function votes with each hardware register it accesses (`hardware_registers`) for the role
/// that names the register: the role with the most registers wins, a tie (or no role) goes to the
/// core. A function that touches no register and calls no function (a leaf) takes the role of its
/// callers when they all have the same one, which is not the core's. The entry of the image and
/// the first function called inside the loop of the entry are the engine's roots: they keep the
/// core's role unless they touch a register themselves, and say so. Nothing else is inherited
/// through calls: an engine that calls the display is the engine.
pub fn classify_roles(session: &Session, table: &RoleTable) -> Vec<FunctionRole> {
    let program = session.program();
    let core = table.roles.len();
    // The registers each function accesses, per role: (address, name), sorted.
    let mut votes: BTreeMap<u64, Vec<BTreeSet<Vote>>> = BTreeMap::new();
    let uses = register_uses(session);
    for register in &uses {
        let Some(role) = table.role_of_register(register.name) else { continue };
        let direct = register.readers.iter().chain(&register.writers).map(|&e| (e, false));
        for (entry, indexed) in direct.chain(register.indexed.iter().map(|&e| (e, true))) {
            let row = votes.entry(entry).or_insert_with(|| vec![BTreeSet::new(); core]);
            row[role].insert((register.address, register.name, indexed));
            // An index that picks the register may as well pick the next one: when that one is another
            // role's (JOY0DAT, the mouse's, and JOY1DAT, the joystick's), the access is both, a tie.
            if indexed
                && (0xdff000..0xe00000).contains(&register.address)
                && let Some(name) = amiga_hw::register(u64::from(register.address) + 2)
                && let Some(other) = table.role_of_register(name)
                && other != role
            {
                row[other].insert((register.address + 2, name, true));
            }
        }
    }
    let mut waiters: Vec<u64> = uses
        .iter()
        .filter(|r| WAIT_REGISTERS.contains(&r.name))
        .flat_map(|r| r.readers.iter().copied())
        .collect();
    let calls: Vec<u64> = session
        .imports
        .library_calls()
        .filter(|&(_, library, name)| WAIT_CALLS.contains(&(library, name)))
        .map(|(site, ..)| site.0)
        .collect();
    waiters.extend(functions_holding(session, &calls).into_iter().map(|f| program.function(f).entry().0));
    let roots = engine_roots(session, &waiters, &table.wait_sites);
    let mut out: Vec<FunctionRole> = Vec::with_capacity(program.num_functions());
    let mut leaves: Vec<usize> = Vec::new();
    for f in program.functions() {
        let entry = f.entry().0;
        let (role, evidence) = match votes.get(&entry) {
            Some(row) => vote(table, row),
            None => match roots.iter().find(|(root, _)| *root == entry) {
                Some((_, why)) => (core, format!("engine-root:{why}")),
                None => {
                    if program.callees(f.id()).is_empty() {
                        leaves.push(out.len());
                    }
                    (core, "none".to_string())
                }
            },
        };
        out.push(FunctionRole { entry, role, evidence });
    }
    // A leaf's callers' roles are the ones the votes gave: a helper does not make another.
    let direct: Vec<usize> = out.iter().map(|r| r.role).collect();
    let ids: Vec<_> = program.functions().map(|f| f.id()).collect();
    for i in leaves {
        let id = ids[i];
        let mut role = None;
        let mut agree = true;
        for edge in program.callers(id) {
            let caller = edge.function();
            if caller == id {
                continue;
            }
            let caller_role = direct[caller.index()];
            if role.is_some_and(|r| r != caller_role) {
                agree = false;
                break;
            }
            role = Some(caller_role);
        }
        if let (true, Some(role)) = (agree, role)
            && role != core
        {
            out[i].role = role;
            out[i].evidence = "helper".to_string();
        }
    }
    out.sort_by_key(|r| r.entry);
    out
}

/// A register a function accesses: its address, its name, and whether only through an index.
type Vote = (u32, &'static str, bool);

/// The winning role of a function from the registers of each role it accesses, and why.
fn vote(table: &RoleTable, row: &[BTreeSet<Vote>]) -> (usize, String) {
    let best = row.iter().map(BTreeSet::len).max().unwrap_or(0);
    let winners: Vec<usize> = (0..row.len()).filter(|&r| row[r].len() == best && best > 0).collect();
    match winners[..] {
        [role] => {
            let names: Vec<String> = row[role]
                .iter()
                .map(|&(_, name, indexed)| if indexed { format!("{name}[idx]") } else { name.to_string() })
                .collect();
            let mut text = format!("registers:{}", names[..names.len().min(MAX_LISTED)].join(","));
            if names.len() > MAX_LISTED {
                text.push_str(&format!(",+{}", names.len() - MAX_LISTED));
            }
            (role, text)
        }
        _ => {
            let counts: Vec<String> = (0..row.len())
                .filter(|&r| !row[r].is_empty())
                .map(|r| format!("{}={}", table.roles[r].name, row[r].len()))
                .collect();
            (table.roles.len(), format!("mixed:{}", counts.join(",")))
        }
    }
}

/// The registers whose reading waits for the display: the raster position and the interrupt
/// requests (the frame's end is one of them).
const WAIT_REGISTERS: [&str; 3] = ["VPOSR", "VHPOSR", "INTREQR"];

/// The library functions whose call waits, with the library the `.fd` file of the call names: the
/// end of a frame, the beam position, a message, a number of ticks.
const WAIT_CALLS: [(&str, &str); 6] = [
    ("graphics.library", "WaitTOF"),
    ("graphics.library", "WaitBOVP"),
    ("graphics.library", "VBeamPos"),
    ("exec.library", "Wait"),
    ("exec.library", "WaitPort"),
    ("dos.library", "Delay"),
];

/// The engine's roots: the entry of the image (`entry`) and the first function a loop calls
/// (`main-loop`). The loop is the outermost backward jump of a function, its body the blocks
/// between the target and the jump. Where the caller says the program waits for a frame
/// (`sites`), the loops that hold or call such a place are the program's. Without them, or when
/// none holds one, the loop of the entry comes first; when the entry has none (the entry of a run
/// that stopped far from the top of the program), the loops that wait for the display are the
/// program's (not a ROM's): those that hold or call a read of `WAIT_REGISTERS` or a call of
/// `WAIT_CALLS` (`waiters`). Of these loops the outermost count.
fn engine_roots(session: &Session, waiters: &[u64], sites: &[u64]) -> Vec<(u64, &'static str)> {
    let program = session.program();
    let mut roots = Vec::new();
    let Some(entry) = session.image().entry().and_then(|e| program.function_at(Va(e))) else {
        return roots;
    };
    let entry_va = program.function(entry).entry().0;
    roots.push((entry_va, "entry"));
    let (mut builder, mut graph) = (FuncGraphBuilder::new(), FuncGraph::new());
    let found = named_by_sites(session, sites, &mut builder, &mut graph);
    if !found.is_empty() {
        roots.extend(found.into_iter().map(|va| (va, "main-loop")));
        return roots;
    }
    let calls = loop_calls(session, entry, &mut builder, &mut graph).calls;
    if let Some(callee) = calls.first().and_then(|&target| program.function_at(target)) {
        let callee_va = program.function(callee).entry().0;
        if callee_va != entry_va {
            roots.push((callee_va, "main-loop"));
        }
        return roots;
    }
    // Firmware has no main loop: what waits in a ROM is its boot and its libraries.
    if session.image().format() == Format::AmigaRom {
        return roots;
    }
    let readers: BTreeSet<FuncId> = waiters.iter().filter_map(|&w| program.function_at(Va(w))).collect();
    roots.extend(
        wait_loops(session, &readers, &[], &mut builder, &mut graph).into_iter().map(|va| (va, "main-loop")),
    );
    roots
}

/// What the addresses given for the waits reach (`RoleTable::wait_sites`), to read a result that
/// names nothing: how many distinct addresses there are, how many fall in a function, how many in
/// the loop of a function, and how many main loops they name. Then the functions that wait (hold
/// an address or reach one through calls) by what they come to: those with a loop, those whose loop
/// calls another function, the candidates (their loop holds an address or calls what waits); the
/// loops named are the outermost of the candidates: those that no other candidate reaches, and
/// those that reach each other when no other does. `root_groups` is the size of each such group,
/// the largest first.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WaitSiteReport {
    pub given: usize,
    pub in_function: usize,
    pub in_loop: usize,
    pub named: usize,
    pub waiting: usize,
    pub with_loop: usize,
    pub with_call: usize,
    pub candidates: usize,
    pub root_groups: Vec<usize>,
}

/// The report of `sites` on this program.
pub fn wait_site_report(session: &Session, sites: &[u64]) -> WaitSiteReport {
    let sites: Vec<u64> = sites.iter().copied().collect::<BTreeSet<u64>>().into_iter().collect();
    let (mut builder, mut graph) = (FuncGraphBuilder::new(), FuncGraph::new());
    let mut report = WaitSiteReport { given: sites.len(), ..WaitSiteReport::default() };
    for &site in &sites {
        let holding = functions_holding(session, &[site]);
        if holding.is_empty() {
            continue;
        }
        report.in_function += 1;
        let in_loop = holding.iter().any(|&f| {
            let found = loop_calls(session, f, &mut builder, &mut graph);
            found.start.0 <= site && site < found.end.0
        });
        report.in_loop += usize::from(in_loop);
    }
    let (named, counts) = named_by_sites_counted(session, &sites, &mut builder, &mut graph);
    report.named = named.len();
    report.waiting = counts.waiting;
    report.with_loop = counts.with_loop;
    report.with_call = counts.with_call;
    report.candidates = counts.candidates;
    report.root_groups = counts.root_groups;
    report
}

/// The first function the loop calls, for each outermost loop that holds one of the addresses or
/// calls a function that does (`wait_loops`); none without addresses.
fn named_by_sites(
    session: &Session,
    sites: &[u64],
    builder: &mut FuncGraphBuilder,
    graph: &mut FuncGraph,
) -> Vec<u64> {
    named_by_sites_counted(session, sites, builder, graph).0
}

/// `named_by_sites`, with the counts of what falls out at each step.
fn named_by_sites_counted(
    session: &Session,
    sites: &[u64],
    builder: &mut FuncGraphBuilder,
    graph: &mut FuncGraph,
) -> (Vec<u64>, WaitCounts) {
    if sites.is_empty() {
        return (Vec::new(), WaitCounts::default());
    }
    let holders = functions_holding(session, sites);
    wait_loops_counted(session, &holders, sites, builder, graph)
}

/// The functions that hold one of the addresses (inside one of their blocks).
fn functions_holding(session: &Session, sites: &[u64]) -> BTreeSet<FuncId> {
    session
        .program()
        .functions()
        .filter(|f| f.block_ranges().any(|(start, end)| sites.iter().any(|&s| start.0 <= s && s < end.0)))
        .map(|f| f.id())
        .collect()
}

/// The first function the loop calls, for each outermost loop of the program that waits: one of
/// `holders` (functions that hold a wait: a read of a register, or an address given) is called
/// inside the loop, or is the function itself and holds it inside the loop when addresses are
/// given (`sites`). Only the outermost of these loops count: none of the others calls its function,
/// except those that call each other (they are the outermost together).
fn wait_loops(
    session: &Session,
    holders: &BTreeSet<FuncId>,
    sites: &[u64],
    builder: &mut FuncGraphBuilder,
    graph: &mut FuncGraph,
) -> Vec<u64> {
    wait_loops_counted(session, holders, sites, builder, graph).0
}

/// How the functions that wait come to the loops `wait_loops` names: each count includes the next.
#[derive(Default)]
struct WaitCounts {
    waiting: usize,
    with_loop: usize,
    with_call: usize,
    candidates: usize,
    root_groups: Vec<usize>,
}

/// `wait_loops`, with the counts of what falls out at each step.
fn wait_loops_counted(
    session: &Session,
    holders: &BTreeSet<FuncId>,
    sites: &[u64],
    builder: &mut FuncGraphBuilder,
    graph: &mut FuncGraph,
) -> (Vec<u64>, WaitCounts) {
    let program = session.program();
    // The functions that hold a wait, and the ones that reach one through calls.
    let mut waiting = vec![false; program.num_functions()];
    let mut work: Vec<FuncId> = holders.iter().copied().collect();
    while let Some(f) = work.pop() {
        if !std::mem::replace(&mut waiting[f.index()], true) {
            work.extend(program.callers(f).iter().map(|e| e.function()));
        }
    }
    // The functions whose loop calls what waits: with the first function the loop calls.
    let mut candidates: Vec<(FuncId, FuncId)> = Vec::new();
    let mut counts = WaitCounts::default();
    for f in program.functions().map(|f| f.id()).filter(|f| waiting[f.index()]) {
        counts.waiting += 1;
        let found = loop_calls(session, f, builder, graph);
        counts.with_loop += usize::from(found.end.0 > found.start.0);
        let calls: Vec<FuncId> = found.calls.iter().filter_map(|&t| program.function_at(t)).collect();
        let inside = if sites.is_empty() {
            holders.contains(&f)
        } else {
            sites.iter().any(|&s| found.start.0 <= s && s < found.end.0)
        };
        if let Some(&first) = calls.iter().find(|&&c| c != f) {
            counts.with_call += 1;
            if inside || calls.iter().any(|c| waiting[c.index()]) {
                candidates.push((f, first));
            }
        }
    }
    counts.candidates = candidates.len();
    // The outermost: no other loop reaches it, but the ones that reach each other (they call one
    // another from their loops) are the outermost together, a group, if nothing else reaches them.
    let reach: Vec<BTreeSet<FuncId>> = candidates.iter().map(|&(f, _)| reachable(session, f)).collect();
    let together =
        |i: usize, j: usize| reach[i].contains(&candidates[j].0) && reach[j].contains(&candidates[i].0);
    let mut out = Vec::new();
    for (i, &(f, first)) in candidates.iter().enumerate() {
        if (0..candidates.len()).all(|j| j == i || !reach[j].contains(&f) || together(i, j)) {
            out.push(program.function(first).entry().0);
            if !(0..i).any(|j| together(i, j)) {
                counts.root_groups.push((0..candidates.len()).filter(|&j| j == i || together(i, j)).count());
            }
        }
    }
    counts.root_groups.sort_by(|a, b| b.cmp(a));
    (out, counts)
}

/// The outermost loop of a function (from the lowest top jumped back to, to the last jump back to
/// it): where its body is, and the direct calls inside it, by
/// address (the targets; a call that is not direct has none). `calls` is empty (and the body
/// empty) when the function has no loop.
struct LoopCalls {
    start: Va,
    end: Va,
    calls: Vec<Va>,
}

fn loop_calls(
    session: &Session,
    function: FuncId,
    builder: &mut FuncGraphBuilder,
    graph: &mut FuncGraph,
) -> LoopCalls {
    let none = LoopCalls { start: Va(0), end: Va(0), calls: Vec::new() };
    if session.program().function(function).graph(builder, graph).is_err() {
        return none;
    }
    let mut loop_body: Option<(Va, Va)> = None;
    for (block, data) in graph.blocks().iter_enumerated() {
        for edge in graph.succs(block) {
            let target = graph.block(edge.target);
            if target.start > data.start {
                continue;
            }
            // The top is the lowest one jumped back to, the end the last jump back to it.
            loop_body = match loop_body {
                Some((start, end)) if target.start == start => Some((start, end.max(data.end))),
                Some((start, _)) if target.start > start => loop_body,
                _ => Some((target.start, data.end)),
            };
        }
    }
    let Some((start, end)) = loop_body else { return none };
    let mut sites: Vec<(Va, Va)> = graph
        .all_calls()
        .iter()
        .filter(|c| c.va >= start && c.va < end)
        .filter_map(|c| c.target.map(|t| (c.va, t)))
        .collect();
    sites.sort();
    LoopCalls { start, end, calls: sites.into_iter().map(|(_, target)| target).collect() }
}

/// The functions `function` reaches through direct calls and tail jumps, itself included.
fn reachable(session: &Session, function: FuncId) -> BTreeSet<FuncId> {
    let program = session.program();
    let mut seen = BTreeSet::new();
    let mut work = vec![function];
    while let Some(f) = work.pop() {
        if seen.insert(f) {
            work.extend(program.callees(f).iter().map(|e| e.function()));
        }
    }
    seen
}

/// The file of the roles of an export: what [`RoleSink`] writes next to `index.tsv`.
pub const GROUPS_FILE: &str = "groups.tsv";

/// The files an earlier role export wrote that a new export of the directory replaces: the role
/// files `groups.tsv` lists, and `groups.tsv`. A directory export's `functions/` tree is the
/// caller's.
pub fn remove_role_files(root: &Path) -> io::Result<()> {
    let groups = root.join(GROUPS_FILE);
    let Ok(text) = fs::read_to_string(&groups) else { return Ok(()) };
    for file in text.lines().skip(1).filter_map(|l| l.split('\t').nth(3)) {
        // A file name of the table, never a path that leaves the directory.
        if !file.is_empty() && !file.contains(['/', '\\']) && file != ".." && file != "." {
            let _ = fs::remove_file(root.join(file));
        }
    }
    fs::remove_file(groups)
}

/// A directory export whose functions are grouped by role: one `.c` file per role (`screen.c`,
/// `joystick.c`, `drive.c`, `maincore.c`), each function's text as the directory export has it,
/// the structures declared once in `types.h`; `index.tsv` says which file each function is in and
/// `groups.tsv` its role and why. Holds the texts in memory: an Amiga program is small.
pub struct RoleSink {
    root: PathBuf,
    table: RoleTable,
    texts: Vec<Mutex<Option<String>>>,
    annotations: Vec<(FuncId, String)>,
    bytes: u64,
}

impl RoleSink {
    pub fn new(root: impl Into<PathBuf>, table: RoleTable) -> RoleSink {
        RoleSink { root: root.into(), table, texts: Vec::new(), annotations: Vec::new(), bytes: 0 }
    }

    fn set(&self, entry: &Entry<'_>, text: &str) {
        *self.texts[entry.id.index()].lock().unwrap_or_else(|e| e.into_inner()) = Some(text.to_string());
    }
}

impl Sink for RoleSink {
    fn start(&mut self, session: &Session, _: &[FuncId], _: usize) -> io::Result<()> {
        fs::create_dir_all(&self.root)?;
        self.texts = (0..session.program().num_functions()).map(|_| Mutex::new(None)).collect();
        Ok(())
    }

    fn function(&self, _: usize, entry: &Entry<'_>, text: &str) -> io::Result<()> {
        self.set(entry, text);
        Ok(())
    }

    fn replace(&self, _: usize, entry: &Entry<'_>, text: &str, _: u64) -> io::Result<()> {
        self.set(entry, text);
        Ok(())
    }

    fn inline_declarations(&self) -> bool {
        false
    }

    fn annotate(&mut self, _: &Session, entry: &Entry<'_>, lines: &str) -> io::Result<()> {
        self.annotations.push((entry.id, lines.to_string()));
        Ok(())
    }

    fn structures(&mut self, _: &Session, index: &str) -> io::Result<()> {
        fs::write(self.root.join(STRUCTS_FILE), index)?;
        self.bytes += index.len() as u64;
        Ok(())
    }

    fn data(&mut self, session: &Session, index: &fd_data::DataIndex) -> io::Result<u64> {
        let written = crate::data::write_files(&self.root, session, index)?;
        self.bytes += written;
        Ok(written)
    }

    fn types(&mut self, _: &Session, declarations: &str) -> io::Result<()> {
        let mut text = String::from("#pragma once\n#include \"fd_prelude.h\"\n\n");
        text.push_str(declarations);
        fs::write(self.root.join(TYPES_FILE), &text)?;
        self.bytes += text.len() as u64;
        Ok(())
    }

    fn finish(
        &mut self,
        session: &Session,
        functions: &[Entry<'_>],
        diagnostics: &[(FuncId, Diagnostic)],
    ) -> io::Result<u64> {
        let roles = classify_roles(session, &self.table);
        let role_of = |entry: u64| roles.binary_search_by_key(&entry, |r| r.entry).ok().map(|i| &roles[i]);
        let core = self.table.roles.len();
        let def = |role: usize| self.table.roles.get(role).unwrap_or(&self.table.core);
        let file_of = |f: &Entry<'_>| def(role_of(f.entry.0).map_or(core, |r| r.role)).file.clone();
        crate::sink::write_index(&self.root, session, functions, file_of)?;
        // The prelude and what the texts include.
        fs::write(self.root.join(PRELUDE_FILE), fd_emit::PRELUDE)?;
        let mut includes = format!("#include \"{PRELUDE_FILE}\"\n");
        for header in [TYPES_FILE, GLOBALS_FILE] {
            if self.root.join(header).is_file() {
                includes.push_str(&format!("#include \"{header}\"\n"));
            }
        }
        self.annotations.sort_unstable_by_key(|a| a.0);
        let mut files: Vec<String> = vec![String::new(); core + 1];
        let mut counts = vec![0usize; core + 1];
        let mut groups = String::from("address\tname\trole\tfile\tevidence\tconfidence\n");
        for f in functions {
            let Some(text) = self.texts[f.id.index()].get_mut().unwrap_or_else(|e| e.into_inner()).take()
            else {
                continue;
            };
            let text = match self.annotations.binary_search_by_key(&f.id, |a| a.0) {
                Ok(i) => with_header_lines(&text, &self.annotations[i].1),
                Err(_) => text,
            };
            let (role, evidence) =
                role_of(f.entry.0).map_or((core, "none"), |r| (r.role, r.evidence.as_str()));
            files[role].push_str(&text);
            files[role].push('\n');
            counts[role] += 1;
            groups.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\tlikely\n",
                f.entry,
                tsv(&f.c_name().to_string()),
                def(role).name,
                def(role).file,
                evidence
            ));
        }
        let mut written = self.bytes;
        for role in 0..=core {
            if counts[role] == 0 {
                continue;
            }
            let head = format!(
                "/* fast-decomp: the {} functions of role {} of a {:?} {:?} image, in address order; the roles\n * are likely (groups.tsv) */\n{includes}\n",
                counts[role],
                def(role).name,
                session.image().format(),
                session.image().arch()
            );
            let mut out = fs::File::create(self.root.join(&def(role).file))?;
            out.write_all(head.as_bytes())?;
            out.write_all(files[role].as_bytes())?;
            written += (head.len() + files[role].len()) as u64;
        }
        fs::write(self.root.join(GROUPS_FILE), &groups)?;
        let mut diag = io::BufWriter::new(fs::File::create(self.root.join("diagnostics.tsv"))?);
        crate::sink::write_diagnostics(&mut diag, session, diagnostics)?;
        diag.flush()?;
        Ok(written + groups.len() as u64)
    }
}
