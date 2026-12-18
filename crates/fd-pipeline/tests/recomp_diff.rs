//! Differential test of the C backend, function by function.
//!
//! For each function of a program, the register-form IR that `fd-recomp` turns into C is also run
//! by the IR interpreter (`fd_ir::Interp`, the specification of the IR), on the same seeded
//! pseudo-random machine states and the same memory. The emitted C is compiled with the host `cc`
//! and run natively over the same states; the final registers (flags included), the way the run
//! ended (return, trap and its kind, jump out of the function and its target) and every store, in
//! order, are compared.
//!
//! Memory is the same on both sides without a table: a byte nobody wrote reads as the hash of the
//! run's seed and its address (`fd_ir::Memory::background`, re-implemented in the C harness), a
//! byte written reads back what was written. The address registers of a state mostly point into
//! a small window, aligned or not, often overlapping each other, so that loads see stores.
//!
//! Functions are skipped (and counted by reason) when their IR cannot be compared one for one:
//! calls and unknown effects (what they do is the host's), tail calls into another function of
//! the file (they continue in C), operations the emitter does not translate. A run that goes on
//! for more than `BUDGET` basic blocks in C is not compared (a loop on a random counter), unless
//! the interpreter ended it in fewer IR instructions than that, which the C must then have done too.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use fd_ir::{
    Effect, EventKind, Function, Interp, IsaDesc, Memory, Op, Oracle, RegClass, RegId, RegState, Trace, Ty,
    UndefReason, Va, Value,
};
use fd_pipeline::{Options, Session};
use fd_testkit::Rng;

/// Basic blocks the C may run before a run is given up as a loop.
const BUDGET: u64 = 4000;
/// Instructions the interpreter may run: far more than `BUDGET` blocks can hold.
const STEP_LIMIT: u64 = 4_000_000;

/// The IR's `undef` is a value the evaluator chooses; the emitter chooses 0 for it. Everything
/// else an oracle answers (calls, unknown effects, intrinsics) never happens in a compared function.
struct ZeroOracle;

impl Oracle for ZeroOracle {
    fn begin_effect(&mut self, _effect: &Effect<'_>, _memory: &mut Memory) {}
    fn reg_after(&mut self, _effect: &Effect<'_>, _reg: RegId, ty: Ty) -> Value {
        Value::zero(ty)
    }
    fn intrinsic(&mut self, _isa: &IsaDesc, _id: u32, _index: u64, _args: &[Value], results: &mut [Value]) {
        for result in results {
            *result = Value::zero(result.ty());
        }
    }
    fn undef(&mut self, _va: Va, _reason: UndefReason, ty: Ty) -> Value {
        Value::zero(ty)
    }
}

/// Written before the generated C: the budget, in the form of the `FD_TICK` hook (emitted once
/// per basic block).
const PRE: &str = r#"
#include <stdint.h>
#include <setjmp.h>
#define FD_BUDGET 4000ull
static uint64_t fd_ticks;
static void fd_abort(int kind) __attribute__((noreturn));
#define FD_TICK(va, cost) do { if (++fd_ticks > FD_BUDGET) fd_abort(R_BUDGET); } while (0)
enum { R_RETURN, R_TRAP, R_JUMP, R_STEPLIMIT, R_OTHER, R_BUDGET, R_HOST };
"#;

/// Written after the generated C: memory, the hooks, and the loop over the records of the input
/// file (see `Writer::record`), which compares and prints what differs.
const DRIVER: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static jmp_buf escape;
static int end_kind;
static char end_trap[16];
static uint64_t end_target;
static char host_what[64];
static void fd_abort(int kind) { end_kind = kind; longjmp(escape, 1); }

static uint64_t seed_now;
static uint32_t generation;
static uint64_t mix(uint64_t x) {
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
    return x ^ (x >> 31);
}
static uint8_t background(uint64_t addr) { return (uint8_t)(mix(seed_now ^ mix(addr >> 3)) >> (addr % 8 * 8)); }

#define OV_BITS 20
typedef struct { uint64_t addr; uint32_t gen; uint8_t val; } ov_t;
static ov_t ov[1u << OV_BITS];
static unsigned ov_used;
static ov_t *ov_find(uint64_t addr) {
    unsigned h = (unsigned)mix(addr) & ((1u << OV_BITS) - 1);
    while (ov[h].gen == generation && ov[h].addr != addr) h = (h + 1) & ((1u << OV_BITS) - 1);
    return &ov[h];
}

typedef struct { uint64_t addr, bytes, value; } store_t;
#define MAX_STORES (1u << 17)
static store_t stores[MAX_STORES];
static unsigned nstores;

uint64_t fd_load(fd_state *s, uint64_t addr, unsigned n) {
    uint64_t v = 0;
    for (unsigned i = 0; i < n; i++) {
        uint64_t a = addr + i;
        ov_t *o = ov_find(a);
        v = (v << 8) | (o->gen == generation ? o->val : background(a));
    }
    return v;
}
void fd_store(fd_state *s, uint64_t addr, unsigned n, uint64_t value) {
    if (nstores == MAX_STORES) fd_abort(R_BUDGET);
    stores[nstores++] = (store_t){addr, n, value};
    for (unsigned i = 0; i < n; i++) {
        ov_t *o = ov_find(addr + i);
        if (o->gen != generation) {
            if (++ov_used > (1u << (OV_BITS - 1))) fd_abort(R_BUDGET);
            o->gen = generation;
            o->addr = addr + i;
        }
        o->val = (uint8_t)(value >> (8 * (n - 1 - i)));
    }
}
void fd_unknown(fd_state *s, uint64_t va, const char *what) {
    snprintf(host_what, sizeof host_what, "fd_unknown(%s) at %llx", what, (unsigned long long)va);
    fd_abort(R_HOST);
}
void fd_system(fd_state *s, uint64_t va, uint64_t next, unsigned kind, uint64_t operand) {
    snprintf(host_what, sizeof host_what, "fd_system(%u) at %llx", kind, (unsigned long long)va);
    fd_abort(R_HOST);
}
void fd_trap(fd_state *s, uint64_t va, const char *kind) {
    /* The emitter names a division by zero `divide`, the IR's trap kind is `de`. */
    snprintf(end_trap, sizeof end_trap, "%s", strcmp(kind, "divide") == 0 ? "de" : kind);
    fd_abort(R_TRAP);
}
void fd_unresolved(fd_state *s, uint64_t va, uint64_t target) {
    end_target = target;
    fd_abort(R_JUMP);
}

static const char *kind_name(int k) {
    static const char *names[] = {"return", "trap", "jump", "step limit", "other", "budget", "host hook"};
    return k >= 0 && k < 7 ? names[k] : "?";
}

static void must(int ok, const char *what) {
    if (!ok) { fprintf(stderr, "bad input: %s\n", what); exit(9); }
}

int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    must(f != NULL, "open");
    uint32_t nregs;
    must(fread(&nregs, 4, 1, f) == 1 && nregs == FD_NREGS, "register count");
    static char names[FD_NREGS][8];
    static uint64_t cmp[FD_NREGS];
    for (unsigned i = 0; i < FD_NREGS; i++) must(fread(names[i], 8, 1, f) == 1 && fread(&cmp[i], 8, 1, f) == 1, "header");
    static fd_state st;
    static uint64_t in[FD_NREGS], out[FD_NREGS];
    store_t *want = NULL;
    size_t want_cap = 0;
    unsigned long records = 0, compared = 0, inconclusive = 0, continued = 0, mismatches = 0, printed = 0;
    for (;; records++) {
        uint64_t head[2];
        if (fread(head, 8, 2, f) != 2) break;
        uint64_t va = head[0], seed = head[1];
        must(fread(in, 8, FD_NREGS, f) == FD_NREGS, "state");
        struct { uint32_t kind, must_finish; char trap[16]; uint64_t target, steps; uint32_t nst, pad; } tail;
        must(fread(&tail, sizeof tail, 1, f) == 1, "expectation");
        must(fread(out, 8, FD_NREGS, f) == FD_NREGS, "registers");
        if (tail.nst > want_cap) { want_cap = tail.nst; want = realloc(want, want_cap * sizeof *want); }
        must(tail.nst == 0 || fread(want, sizeof *want, tail.nst, f) == tail.nst, "stores");

        /* The run ends by a jump into another function of the file: the interpreter stops there, the C goes on. */
        if (tail.kind == 7) { continued++; continue; }
        memset(&st, 0, sizeof st);
        memcpy(st.r, in, sizeof st.r);
        seed_now = seed;
        generation++;
        ov_used = 0;
        nstores = 0;
        fd_ticks = 0;
        end_trap[0] = 0;
        end_target = 0;
        if (setjmp(escape) == 0) {
            fd_dispatch(&st, va);
            end_kind = R_RETURN;
        }

        char why[400];
        why[0] = 0;
        size_t n = 0;
#define FAIL(...) do { if (n < sizeof why) n += snprintf(why + n, sizeof why - n, __VA_ARGS__); } while (0)
        if (end_kind == R_BUDGET) {
            if (tail.must_finish) FAIL("C ran more than %llu blocks, the interpreter finished in %llu steps; ", (unsigned long long)FD_BUDGET, (unsigned long long)tail.steps);
            else { inconclusive++; continue; }
        } else if (end_kind == R_HOST) {
            FAIL("%s; ", host_what);
        } else {
            if (end_kind != (int)tail.kind) FAIL("ends with %s, the interpreter with %s; ", kind_name(end_kind), kind_name((int)tail.kind));
            else if (end_kind == R_TRAP && strcmp(end_trap, tail.trap) != 0) FAIL("trap %s, the interpreter %s; ", end_trap, tail.trap);
            else if (end_kind == R_JUMP && end_target != tail.target) FAIL("jumps to %llx, the interpreter to %llx; ", (unsigned long long)end_target, (unsigned long long)tail.target);
            for (unsigned i = 0; i < FD_NREGS; i++)
                if (cmp[i] && st.r[i] != out[i]) FAIL("%.8s C=%llx interp=%llx; ", names[i], (unsigned long long)st.r[i], (unsigned long long)out[i]);
            if (nstores != tail.nst) FAIL("%u stores, the interpreter %u; ", nstores, tail.nst);
            else for (unsigned i = 0; i < nstores; i++)
                if (stores[i].addr != want[i].addr || stores[i].bytes != want[i].bytes || stores[i].value != want[i].value) {
                    FAIL("store %u: C %llu bytes %llx at %llx, the interpreter %llu bytes %llx at %llx; ", i,
                         (unsigned long long)stores[i].bytes, (unsigned long long)stores[i].value, (unsigned long long)stores[i].addr,
                         (unsigned long long)want[i].bytes, (unsigned long long)want[i].value, (unsigned long long)want[i].addr);
                    break;
                }
        }
        compared++;
        if (n) {
            mismatches++;
            if (printed++ < 40) {
                printf("MISMATCH va=%llx seed=%llx record=%lu in:", (unsigned long long)va, (unsigned long long)seed, records);
                for (unsigned i = 0; i < FD_NREGS; i++) if (cmp[i] && in[i]) printf(" %.8s=%llx", names[i], (unsigned long long)in[i]);
                printf(" => %s\n", why);
            }
        }
    }
    printf("DONE records=%lu compared=%lu inconclusive=%lu continued=%lu mismatches=%lu\n", records, compared, inconclusive, continued, mismatches);
    return 0;
}
"#;

/// What a state makes of one register, by the register's class and name (m68k: `d0`-`d7` data,
/// `a0`-`a6` and `sp` addresses).
fn random_state(isa: &IsaDesc, rng: &mut Rng, k: usize) -> Vec<u64> {
    const EDGE: [u64; 14] = [
        0,
        1,
        0xffff_ffff,
        0x7fff_ffff,
        0x8000_0000,
        0xff,
        0x80,
        0x7f,
        0xffff,
        0x8000,
        0x7fff,
        0xff00,
        0x1_0000,
        0xffff_fffe,
    ];
    let mut values = vec![0u64; isa.regs.len()];
    let address_regs: Vec<usize> = isa
        .regs
        .iter()
        .enumerate()
        .filter(|(_, d)| d.class == RegClass::Gpr && (d.name.starts_with('a') || d.name == "sp"))
        .map(|(i, _)| i)
        .collect();
    for (i, desc) in isa.regs.iter().enumerate() {
        if desc.bits > 64 {
            continue;
        }
        let mask = if desc.bits == 64 { u64::MAX } else { (1u64 << desc.bits) - 1 };
        let raw = match desc.class {
            RegClass::Flag => match k {
                0 => 0,
                1 => 1,
                _ => rng.below(2),
            },
            RegClass::Gpr if address_regs.contains(&i) => match (k, rng.below(10)) {
                (_, 0..=5) => 0x0010_0000 + rng.below(0x40),
                (_, 6) => rng.below(16),
                (_, 7) => 0x0010_0000 + rng.below(0x40) + 0xffff_ff00,
                _ => u64::from(rng.next_u32()),
            },
            RegClass::Gpr => match (k, rng.below(8)) {
                (0, _) => 0,
                (1, _) => mask,
                (_, 0) => rng.below(16),
                (_, 1) => rng.pick(&EDGE),
                (_, 2) => 0u64.wrapping_sub(rng.range(1, 16)),
                (_, 3) => rng.below(0x1_0000),
                (_, 4) => u64::from(rng.next_u32() & 0xff),
                _ => u64::from(rng.next_u32()),
            },
            _ => rng.next_u64(),
        };
        values[i] = raw & mask;
    }
    // Pointers that alias: `move.l (a0)+,(a1)` with a0 == a1 and neighbours one access apart.
    if k > 1 {
        for &i in &address_regs {
            if rng.chance(1, 4) {
                let other = values[rng.pick(&address_regs)];
                values[i] =
                    other.wrapping_add(rng.pick(&[0, 0, 1, 2, 4, 8, u64::MAX, u64::MAX - 1, u64::MAX - 3]))
                        & 0xffff_ffff;
            }
        }
    }
    values
}

/// The input file: a header (register count, then each register's name and the mask of the bits
/// that are compared: 0 for a register wider than 64 bits), then one record per run.
struct Writer {
    out: std::io::BufWriter<std::fs::File>,
}

impl Writer {
    fn header(&mut self, isa: &IsaDesc) {
        self.out.write_all(&(isa.regs.len() as u32).to_le_bytes()).unwrap();
        for desc in isa.regs {
            let mut name = [0u8; 8];
            name[..desc.name.len().min(8)].copy_from_slice(&desc.name.as_bytes()[..desc.name.len().min(8)]);
            let mask = match desc.bits {
                0..=63 => (1u64 << desc.bits) - 1,
                64 => u64::MAX,
                _ => 0,
            };
            self.out.write_all(&name).unwrap();
            self.out.write_all(&mask.to_le_bytes()).unwrap();
        }
    }

    /// `va seed in[] | kind must_finish trap[16] target steps nst pad | out[] | stores[]`
    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        va: u64,
        seed: u64,
        input: &[u64],
        (kind, must_finish, trap, target, steps): (u32, bool, &str, u64, u64),
        output: &[u64],
        stores: &[(u64, u64, u64)],
    ) {
        let w = &mut self.out;
        w.write_all(&va.to_le_bytes()).unwrap();
        w.write_all(&seed.to_le_bytes()).unwrap();
        for v in input {
            w.write_all(&v.to_le_bytes()).unwrap();
        }
        w.write_all(&kind.to_le_bytes()).unwrap();
        w.write_all(&u32::from(must_finish).to_le_bytes()).unwrap();
        let mut name = [0u8; 16];
        name[..trap.len()].copy_from_slice(trap.as_bytes());
        w.write_all(&name).unwrap();
        w.write_all(&target.to_le_bytes()).unwrap();
        w.write_all(&steps.to_le_bytes()).unwrap();
        w.write_all(&(stores.len() as u32).to_le_bytes()).unwrap();
        w.write_all(&0u32.to_le_bytes()).unwrap();
        for v in output {
            w.write_all(&v.to_le_bytes()).unwrap();
        }
        for &(addr, bytes, value) in stores {
            for v in [addr, bytes, value] {
                w.write_all(&v.to_le_bytes()).unwrap();
            }
        }
    }
}

/// Why the IR of a function cannot be compared with its C one for one, if so.
fn not_comparable(func: &Function, unsupported: &HashSet<u64>) -> Option<&'static str> {
    let mut reason = None;
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            let data = func.inst(inst);
            let found = match data.op {
                _ if unsupported.contains(&func.inst_va(inst).0) => {
                    "operations the emitter does not translate"
                }
                Op::Call => "calls",
                Op::Unknown => "unknown effects (the host's)",
                Op::Intrinsic => "intrinsics",
                _ => continue,
            };
            // A function that has several of them is counted under the first it meets.
            reason.get_or_insert(found);
        }
    }
    reason
}

#[derive(Default, Debug, Clone)]
struct Outcome {
    functions: usize,
    skipped: BTreeMap<&'static str, usize>,
    states: usize,
    records: u64,
    compared: u64,
    inconclusive: u64,
    /// Runs that end by a jump into another function of the file.
    continued: u64,
    mismatches: u64,
    /// The first mismatches, as the harness printed them.
    lines: Vec<String>,
    /// How the interpreter's runs ended: `return`, `trap`, `jump` out of the function, `jump into another function`.
    ends: BTreeMap<&'static str, u64>,
    /// The IR operations the compared functions contain.
    ops: std::collections::BTreeSet<&'static str>,
}

impl Outcome {
    fn add(&mut self, other: Outcome) {
        self.functions += other.functions;
        for (reason, n) in other.skipped {
            *self.skipped.entry(reason).or_default() += n;
        }
        self.records += other.records;
        self.compared += other.compared;
        self.inconclusive += other.inconclusive;
        self.continued += other.continued;
        self.mismatches += other.mismatches;
        self.lines.extend(other.lines);
        self.ops.extend(other.ops);
        for (end, n) in other.ends {
            *self.ends.entry(end).or_default() += n;
        }
    }

    fn skipped_total(&self) -> usize {
        self.skipped.values().sum()
    }

    fn summary(&self, label: &str) -> String {
        let skipped: Vec<String> = self.skipped.iter().map(|(r, n)| format!("{n} with {r}")).collect();
        format!(
            "{label}: {} functions compared ({} skipped: {}), {} states each, {} runs compared \
             ({} given up as loops, {} ended by a jump into another function), {} mismatches",
            self.functions,
            self.skipped_total(),
            skipped.join(", "),
            self.states,
            self.compared,
            self.inconclusive,
            self.continued,
            self.mismatches
        )
    }
}

/// The side of the comparison that needs no C: the states and what the interpreter does with
/// them, written to a file, and the C to build.
struct Prepared {
    label: String,
    input_path: std::path::PathBuf,
    c: String,
    outcome: Outcome,
}

impl Drop for Prepared {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.input_path);
    }
}

/// Runs the interpreter over `states` states of every comparable function of `session`.
fn prepare(session: &Session, label: &str, states: usize) -> Prepared {
    let recompiled = session.recompile().expect("recompile");
    let unsupported: HashSet<u64> = recompiled.unsupported.iter().map(|(va, _)| *va).collect();
    let entries: HashSet<u64> = session.program().functions().map(|f| f.entry().0).collect();

    let dir = fd_testkit::cc::scratch_dir();
    std::fs::create_dir_all(&dir).expect("scratch");
    let input_path = dir.join(format!("recomp-diff-{}-{label}.bin", std::process::id()));
    let mut writer =
        Writer { out: std::io::BufWriter::new(std::fs::File::create(&input_path).expect("input file")) };

    let mut outcome = Outcome { states, ..Outcome::default() };
    let mut interp = Interp::new();
    let mut trace = Trace::new();
    let mut memory = Memory::new(0);
    let mut header_written = false;
    session
        .for_each_lifted(|va, func| {
            if let Some(reason) = not_comparable(func, &unsupported) {
                *outcome.skipped.entry(reason).or_default() += 1;
                return;
            }
            let isa = func.isa();
            if !header_written {
                writer.header(isa);
                header_written = true;
            }
            outcome.functions += 1;
            for block in func.blocks() {
                for inst in func.block_insts(block) {
                    outcome.ops.insert(func.inst(inst).op.name());
                }
            }
            for k in 0..states {
                let mut rng = Rng::stream(0xd1ff_5eed ^ va, k as u64);
                let input = random_state(isa, &mut rng, k);
                let seed = rng.next_u64();
                let mut regs = RegState::zeroed(isa);
                for (i, &v) in input.iter().enumerate() {
                    regs.set_u64(RegId(i as u16), v);
                }
                memory.reset(seed);
                let stats = interp.run(func, &regs, &mut memory, &mut ZeroOracle, STEP_LIMIT, &mut trace);
                let end = trace.end().copied();
                let (kind, trap, target) = match end {
                    Some(EventKind::Return { .. }) => (0, "", 0),
                    Some(EventKind::Trap(t)) => (1, t.name(), 0),
                    Some(EventKind::Unreachable) => (1, "unreachable", 0),
                    // The C goes on in that function: nothing to compare the end with.
                    Some(EventKind::TailCall { target, .. } | EventKind::IndirectJump { target, .. })
                        if entries.contains(&target) =>
                    {
                        (7, "", target)
                    }
                    Some(EventKind::TailCall { target, .. } | EventKind::IndirectJump { target, .. }) => {
                        (2, "", target)
                    }
                    Some(EventKind::StepLimit) => (3, "", 0),
                    _ => (4, "", 0),
                };
                let end_name = match kind {
                    0 => "return",
                    1 => "trap",
                    2 => "jump out",
                    7 => "jump into another function",
                    _ => "step limit",
                };
                *outcome.ends.entry(end_name).or_default() += 1;
                let must_finish = kind != 3 && stats.steps <= BUDGET;
                let output: Vec<u64> = interp
                    .regs()
                    .iter()
                    .zip(isa.regs)
                    .map(|(v, d)| if d.bits > 64 { 0 } else { v.low_u64() })
                    .collect();
                let stores: Vec<(u64, u64, u64)> = trace
                    .events
                    .iter()
                    .filter_map(|e| match e.kind {
                        EventKind::Store { addr, value } => {
                            Some((addr, u64::from(value.bits() / 8), value.low_u64()))
                        }
                        _ => None,
                    })
                    .collect();
                writer.record(
                    va,
                    seed,
                    &input,
                    (kind, must_finish, trap, target, stats.steps),
                    &output,
                    &stores,
                );
            }
        })
        .expect("lift");
    writer.out.flush().expect("flush");
    drop(writer);
    assert!(header_written, "{label}: no function to compare");
    Prepared { label: label.to_string(), input_path, c: recompiled.c, outcome }
}

/// Builds the C (`mutate` changes it first: the negative controls) with `cc` and `flags`, runs it
/// over the prepared states and returns the outcome; `describe` names an address in a mismatch.
fn execute(
    prepared: &Prepared,
    mutate: &dyn Fn(&str) -> String,
    flags: &[&str],
    describe: &dyn Fn(u64) -> String,
) -> Outcome {
    let label = &prepared.label;
    let source = format!("{PRE}\n{}\n{DRIVER}", mutate(&prepared.c));
    let exe = fd_testkit::cc::compile_c(&source, flags).unwrap_or_else(|e| panic!("{label}: {e}"));
    let run = Command::new(exe).arg(&prepared.input_path).output().expect("run the harness");
    let text = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(
        run.status.success(),
        "{label}: the harness ended with {:?}\n{}\n{text}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    let done = text
        .lines()
        .find(|l| l.starts_with("DONE "))
        .unwrap_or_else(|| panic!("{label}: no DONE line:\n{text}"));
    let field = |name: &str| -> u64 {
        let key = format!("{name}=");
        done.split(' ').find_map(|p| p.strip_prefix(key.as_str())).and_then(|v| v.parse().ok()).expect(name)
    };
    let mut outcome = prepared.outcome.clone();
    outcome.records = field("records");
    outcome.compared = field("compared");
    outcome.inconclusive = field("inconclusive");
    outcome.continued = field("continued");
    outcome.mismatches = field("mismatches");
    for line in text.lines().filter(|l| l.starts_with("MISMATCH ")) {
        let va = line
            .split("va=")
            .nth(1)
            .and_then(|r| r.split(' ').next())
            .and_then(|h| u64::from_str_radix(h, 16).ok());
        let mut shown = line.to_string();
        if let Some(va) = va {
            let _ = write!(shown, "\n    function {va:#x}: {}", describe(va));
        }
        outcome.lines.push(shown);
    }
    outcome
}

/// [`prepare`] and [`execute`] with the C as emitted.
fn check(session: &Session, label: &str, states: usize, describe: &dyn Fn(u64) -> String) -> Outcome {
    execute(&prepare(session, label, states), &|c| c.to_string(), &["-O1", "-w"], describe)
}

/// The operations the emitter translates that no compared function contains, by name.
fn ops_not_covered(outcome: &Outcome) -> Vec<&'static str> {
    const TRANSLATED: &[Op] = &[
        Op::Const,
        Op::Undef,
        Op::GetReg,
        Op::SetReg,
        Op::Add,
        Op::Sub,
        Op::Mul,
        Op::MulHiU,
        Op::MulHiS,
        Op::UDiv,
        Op::URem,
        Op::SDiv,
        Op::SRem,
        Op::And,
        Op::Or,
        Op::Xor,
        Op::Shl,
        Op::LShr,
        Op::AShr,
        Op::Rol,
        Op::Ror,
        Op::UMin,
        Op::UMax,
        Op::SMin,
        Op::SMax,
        Op::Not,
        Op::Neg,
        Op::Clz,
        Op::Ctz,
        Op::Popcnt,
        Op::Bswap,
        Op::Parity,
        Op::AddCarry,
        Op::SubBorrow,
        Op::AddOverflow,
        Op::SubOverflow,
        Op::ICmp,
        Op::ZExt,
        Op::SExt,
        Op::Trunc,
        Op::Extract,
        Op::Insert,
        Op::Concat,
        Op::Select,
        Op::Load,
        Op::Store,
        Op::TrapIf,
        Op::Jump,
        Op::Branch,
        Op::Switch,
        Op::Return,
        Op::Trap,
        Op::Unreachable,
        Op::TailCall,
        Op::IndirectJump,
    ];
    TRANSLATED.iter().map(|op| op.name()).filter(|name| !outcome.ops.contains(name)).collect()
}

fn report(outcome: &Outcome, label: &str) {
    eprintln!("{}", outcome.summary(label));
    eprintln!("  how the interpreter's runs ended: {:?}", outcome.ends);
    eprintln!(
        "  IR operations compared: {}; translated but not in any compared function: {:?}",
        outcome.ops.len(),
        ops_not_covered(outcome)
    );
    for line in outcome.lines.iter().take(12) {
        eprintln!("  {line}");
    }
}

// ---- the Amiga fixtures ---------------------------------------------------------------------

fn fixtures_dir() -> String {
    format!("{}/../fd-image/tests/fixtures/amiga", env!("CARGO_MANIFEST_DIR"))
}

fn open(name: &str) -> Option<Session> {
    let path = format!("{}/{name}", fixtures_dir());
    fd_pipeline::open(Path::new(&path), &Options { jobs: 2, ..Options::default() }).ok()
}

/// The names of the Hunk programs of the fixtures directory (every file with no extension).
fn fixture_names() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(fixtures_dir())
        .expect("fixtures")
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file() && e.path().extension().is_none())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

/// The C of every function of the Amiga fixtures that has no call, run over many states on both
/// sides: registers, flags, the way each run ends, and every store are the same.
#[test]
fn fixture_functions_run_in_c_as_the_interpreter_runs_the_ir() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let mut total = Outcome::default();
    let mut programs = 0;
    let mut unopened = Vec::new();
    for name in fixture_names() {
        let Some(session) = open(&name) else {
            unopened.push(name);
            continue;
        };
        // A program none of whose functions is comparable has nothing to build.
        let probe = {
            let unsupported: HashSet<u64> =
                session.recompile().expect("recompile").unsupported.iter().map(|(va, _)| *va).collect();
            let mut any = false;
            session.for_each_lifted(|_, f| any |= not_comparable(f, &unsupported).is_none()).expect("lift");
            any
        };
        if !probe {
            unopened.push(format!("{name} (no comparable function)"));
            continue;
        }
        let outcome = check(&session, &format!("fixture-{name}"), 96, &|va| format!("{name} @ {va:#x}"));
        programs += 1;
        total.states = 96;
        total.add(outcome);
    }
    report(&total, &format!("{programs} Amiga fixtures (not used: {})", unopened.join(", ")));
    assert_eq!(total.mismatches, 0, "{}", total.lines.join("\n"));
    assert!(total.functions >= 50, "{}", total.summary("fixtures"));
    assert!(total.compared > 20 * total.inconclusive, "{}", total.summary("fixtures"));
}

/// The images that the environment variable `FD_DIFF_IMAGES` names (paths separated by `:`; none
/// by default, so nothing is read from outside the repository): the same comparison on the
/// functions of a real program or ROM, 16 states each. Only counts are printed, and the address
/// of a mismatching function if there is one.
#[test]
fn the_images_named_by_the_environment_run_in_c_as_the_interpreter_runs_the_ir() {
    let Ok(list) = std::env::var("FD_DIFF_IMAGES") else {
        eprintln!("skipped: FD_DIFF_IMAGES names no image");
        return;
    };
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let mut total = Outcome::default();
    for (n, path) in list.split(':').filter(|p| !p.is_empty()).enumerate() {
        let session = fd_pipeline::open(Path::new(path), &Options { jobs: 4, ..Options::default() })
            .unwrap_or_else(|e| panic!("{path}: {e}"));
        let outcome = check(&session, &format!("env-{n}"), 16, &|va| format!("image {n} @ {va:#x}"));
        eprintln!("{}", outcome.summary(&format!("image {n}")));
        total.states = 16;
        total.add(outcome);
    }
    report(&total, "the images of FD_DIFF_IMAGES");
    assert_eq!(total.mismatches, 0, "{}", total.lines.join("\n"));
}

/// What the emitter writes before its functions: the runtime header, which the negative controls
/// leave alone (they break what the functions call).
fn functions_of(c: &str) -> (&str, &str) {
    let at = c.find("static void f_").expect("a function");
    c.split_at(at)
}

/// A harness that cannot fail proves nothing: the same comparison on C whose additions are
/// turned into subtractions must report mismatches.
#[test]
fn the_harness_sees_a_wrong_c() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let session = open("calc").expect("calc");
    let broken = |c: &str| {
        let (header, body) = functions_of(c);
        assert!(body.contains(" + "), "an addition to break");
        format!("{header}{}", body.replace(" + ", " - "))
    };
    let prepared = prepare(&session, "negative-control", 32);
    let outcome = execute(&prepared, &broken, &["-O1", "-w"], &|va| format!("calc @ {va:#x}"));
    assert!(outcome.mismatches > 0, "{}", outcome.summary("negative control"));
}

// ---- single instructions --------------------------------------------------------------------

/// A memory snapshot (`fd-image`, `amigamem.rs`) of one run of bytes, opened.
fn snapshot(name: &str, base: u32, code: &[u8], entries: &[u32]) -> Session {
    let mut file = b"FDMEM68K".to_vec();
    for word in [1, 1, entries.len() as u32, 0, base, code.len() as u32] {
        file.extend_from_slice(&word.to_be_bytes());
    }
    for entry in entries {
        file.extend_from_slice(&entry.to_be_bytes());
    }
    file.extend_from_slice(code);
    let dir = fd_testkit::cc::scratch_dir();
    std::fs::create_dir_all(&dir).expect("scratch");
    let path = dir.join(format!("recomp-diff-{name}-{}.fdmem", std::process::id()));
    std::fs::write(&path, file).expect("write");
    let session = fd_pipeline::open(&path, &Options { jobs: 2, ..Options::default() }).expect("open");
    let _ = std::fs::remove_file(&path);
    session
}

/// The disassembly of an instruction with its registers renamed by order of appearance and its
/// hexadecimal numbers dropped: two instructions with the same shape and the same register
/// aliasing (`move.l (a0)+,(a0)` and `move.l (a3)+,(a3)`) have the same shape.
fn shape(text: &str) -> String {
    let bytes = text.as_bytes();
    let (mut out, mut seen) = (String::new(), Vec::<String>::new());
    let mut i = 0;
    while i < bytes.len() {
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let register = |len: usize| {
            let digit = bytes.get(i + len - 1).is_some_and(|d| (b'0'..=b'7').contains(d));
            digit && !bytes.get(i + len).is_some_and(u8::is_ascii_alphanumeric)
        };
        if bytes[i] == b'$' {
            out.push_str("$N");
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
        } else if boundary && (bytes[i] == b'd' || bytes[i] == b'a') && register(2) {
            let name = text[i..i + 2].to_string();
            let n = seen.iter().position(|x| *x == name).unwrap_or_else(|| {
                seen.push(name.clone());
                seen.len() - 1
            });
            let _ = write!(out, "{}#{n}", &name[..1]);
            i += 2;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// One instruction, as laid out for a test function.
struct Candidate {
    /// The instruction's bytes. A branch is followed by what it skips (`moveq #7,d0`) and a `nop`
    /// that is the place both of its ways go on at, so whatever follows is its target.
    bytes: Vec<u8>,
    text: String,
    /// Control goes on to the next instruction, whichever way it goes.
    straight: bool,
}

/// For each of the 65,536 operation words, the instruction it decodes to (with extension words
/// of two kinds: random and small); `bra`, `bcc` (three sizes) and `dbcc` are laid out so that
/// both of their ways go on after the instruction. One instruction of each shape is kept.
fn candidates(keep: &dyn Fn(u16) -> bool) -> Vec<Candidate> {
    const BASE: u32 = 0x20_0000;
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let words = |w: &[u16]| w.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>();
    for opword in (0..=0xffffu16).filter(|w| keep(*w)) {
        for variant in 0..2u64 {
            let mut rng = Rng::stream(0x1157_0000 + variant, u64::from(opword));
            let mut ext: Vec<u16> = (0..14)
                .map(|_| if variant == 0 { rng.next_u32() as u16 } else { rng.below(16) as u16 })
                .collect();
            let branch = opword >> 12 == 6;
            if branch {
                // `bra` and `bcc` (not `bsr`): short, word and long forms.
                if opword >> 8 == 0x61 || variant == 1 {
                    continue;
                }
                let tail = [0x7007, 0x4e71];
                ext = match opword & 0xff {
                    4 => tail.to_vec(),
                    0 => [&[6u16][..], &tail].concat(),
                    0xff => [&[0u16, 8][..], &tail].concat(),
                    _ => continue,
                };
            } else if opword >> 12 == 5 && opword & 0xf8 == 0xc8 {
                // `dbcc dn,*`: a loop on itself, left when the condition holds or the counter wraps.
                ext[0] = 0xfffe;
            }
            let mut bytes = words(&[opword]);
            bytes.extend(words(&ext));
            bytes.resize(32, 0);
            let Ok(insn) = fd_m68k::decode(&bytes, BASE) else { continue };
            let mut text = String::new();
            fd_m68k::write_insn(&mut text, &insn);
            let len = if branch { bytes.len().min(2 + 2 * ext.len()) } else { insn.len as usize };
            if len > 30 || !seen.insert((shape(&text), variant, branch.then_some(opword))) {
                continue;
            }
            bytes.truncate(len);
            let text = format!("{opword:04x}: {text}  [{}]", hexbytes(&bytes));
            let straight =
                branch || insn.flow == fd_m68k::Flow::Next || (opword >> 12 == 5 && opword & 0xf8 == 0xc8);
            found.push(Candidate { bytes, text, straight });
        }
    }
    found
}

/// Functions `step` bytes apart, each made of some bytes and an `rts`; the map gives each its text.
fn functions_session(
    name: &str,
    functions: &[(Vec<u8>, String)],
    step: usize,
) -> (Session, HashMap<u64, String>) {
    const BASE: u32 = 0x20_0000;
    let (mut code, mut entries, mut texts) = (Vec::new(), Vec::new(), HashMap::new());
    for (bytes, text) in functions {
        assert!(bytes.len() + 2 <= step, "{text}");
        let va = BASE + code.len() as u32;
        entries.push(va);
        texts.insert(u64::from(va), text.clone());
        code.extend(bytes);
        code.extend(0x4e75u16.to_be_bytes());
        code.resize((va - BASE) as usize + step, 0);
    }
    (snapshot(name, BASE, &code, &entries), texts)
}

/// One function per candidate instruction.
fn instruction_session(keep: &dyn Fn(u16) -> bool) -> (Session, HashMap<u64, String>) {
    let functions: Vec<(Vec<u8>, String)> = candidates(keep).into_iter().map(|c| (c.bytes, c.text)).collect();
    functions_session("instructions", &functions, 32)
}

/// `count` functions of two to six instructions drawn at random from the candidates: what an
/// instruction leaves in a register or a flag and the next one reads is the emitter's business
/// (dead writes, values read once), and a lone instruction does not show it.
fn sequence_session(count: usize) -> (Session, HashMap<u64, String>) {
    let pool: Vec<Candidate> = candidates(&|_| true).into_iter().filter(|c| c.straight).collect();
    let mut rng = Rng::new(0x5e90_ec7e);
    let functions: Vec<(Vec<u8>, String)> = (0..count)
        .map(|_| {
            let picked: Vec<&Candidate> =
                (0..2 + rng.below(5)).map(|_| &pool[rng.below(pool.len() as u64) as usize]).collect();
            let bytes = picked.iter().flat_map(|c| c.bytes.iter().copied()).collect();
            (bytes, picked.iter().map(|c| c.text.as_str()).collect::<Vec<_>>().join("\n      "))
        })
        .collect();
    functions_session("sequences", &functions, 192)
}

fn hexbytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

/// Every instruction shape the decoder knows, alone in a function of its own with an `rts`,
/// run on many states: the C and the IR agree on registers, flags, stores and traps.
#[test]
fn single_instructions_run_in_c_as_the_interpreter_runs_the_ir() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let (session, texts) = instruction_session(&|_| true);
    let outcome = check(&session, "instructions", 32, &|va| texts.get(&va).cloned().unwrap_or_default());
    report(&outcome, "single instructions");
    assert_eq!(outcome.mismatches, 0, "{}", outcome.lines.join("\n"));
    assert!(outcome.functions >= 1000, "{}", outcome.summary("instructions"));
}

/// The same for the operations a wrong C would get wrong: each mutation of the emitted C (a
/// helper replaced by its neighbour) must be seen on the instructions that use it.
#[test]
fn the_harness_sees_each_operation_go_wrong() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    // Shifts and rotates, add, sub, cmp, and, or, the long multiply and divide, and word and long moves.
    let keep = |w: u16| matches!(w >> 12, 0x2 | 0x8 | 0x9 | 0xb | 0xc | 0xd | 0xe) || (w & 0xff80) == 0x4c00;
    let (session, texts) = instruction_session(&keep);
    let prepared = prepare(&session, "mutations", 24);
    let mutations: [(&str, &str, &str); 8] = [
        ("rotate left done as right", "fd_rol(", "fd_ror("),
        ("arithmetic shift done as logical", "fd_ashr(", "fd_lshr("),
        ("multiply done as add", " * ", " + "),
        ("overflow of add done as that of sub", "fd_addoverflow(", "fd_suboverflow("),
        ("borrow inverted", "fd_subborrow(", "!fd_subborrow("),
        ("carry of add inverted", "fd_addcarry(", "!fd_addcarry("),
        ("leading zeros done as trailing", "fd_clz(", "fd_ctz("),
        ("store one byte too far", "fd_store(s, ", "fd_store(s, 1 + "),
    ];
    let describe = |va: u64| texts.get(&va).cloned().unwrap_or_default();
    std::thread::scope(|scope| {
        let jobs: Vec<_> = mutations
            .iter()
            .map(|&(name, from, to)| {
                let (prepared, describe) = (&prepared, &describe);
                scope.spawn(move || {
                    let broken = |c: &str| {
                        let (header, body) = functions_of(c);
                        assert!(body.contains(from), "{name}: nothing to mutate");
                        format!("{header}{}", body.replace(from, to))
                    };
                    let outcome = execute(prepared, &broken, &["-O0", "-w"], describe);
                    (name, outcome.mismatches)
                })
            })
            .collect();
        for job in jobs {
            let (name, mismatches) = job.join().expect("mutation run");
            eprintln!("mutation `{name}`: {mismatches} mismatching runs");
            assert!(mismatches > 0, "the harness did not see: {name}");
        }
    });
}

/// Two to six instructions in a row (none of them a call, a jump out or a return), then `rts`.
#[test]
fn instruction_sequences_run_in_c_as_the_interpreter_runs_the_ir() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let (session, texts) = sequence_session(6000);
    let outcome = check(&session, "sequences", 24, &|va| texts.get(&va).cloned().unwrap_or_default());
    report(&outcome, "instruction sequences");
    assert_eq!(outcome.mismatches, 0, "{}", outcome.lines.join("\n"));
    assert!(outcome.functions >= 1000, "{}", outcome.summary("sequences"));
}
