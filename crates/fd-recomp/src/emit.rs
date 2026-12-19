//! IR to C. See the crate documentation.

use std::fmt::Write;

use fd_core::Va;
use fd_ir::{Block, Function, Inst, IntCC, Op, RegId};

/// What an emission could not translate: each is a call of `fd_unknown` in the C, which stops the
/// program that reaches it.
#[derive(Default, Debug)]
pub struct Report {
    /// `(address of the instruction, what it was)`.
    pub unsupported: Vec<(Va, String)>,
}

/// A machine instruction the IR keeps as an unknown effect and the host of the emitted code
/// performs: a change of the processor's mode, a trap, a return from an exception. It is emitted
/// as a call of `fd_system` with the address of the instruction and of the one after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemOp {
    /// The runtime header's name of the operation (`FD_SYS_STATUS_SET`).
    pub kind: &'static str,
    pub operand: SystemOperand,
    /// Execution goes on at the next instruction when the host returns there. False for an
    /// operation that always leaves the function (a return from an exception).
    pub falls_through: bool,
}

/// The value a [`SystemOp`] hands to the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemOperand {
    None,
    Const(u64),
    /// The low `bits` of a register.
    Reg {
        reg: RegId,
        bits: u32,
    },
    /// `bytes` loaded at `base + disp`. The base register moves by `step` bytes: before the load
    /// when negative, after it when positive.
    Mem {
        base: Option<RegId>,
        disp: i64,
        bytes: u32,
        step: i64,
    },
}

/// The C name of the function starting at `va`.
pub fn function_name(va: u64) -> String {
    format!("f_{va:x}")
}

fn mask(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }
}

/// The C text of a named library call, the names as string literals.
fn lib_call((library, name, lvo): &(String, String, u32)) -> String {
    format!("fd_lib_call(s, {}, {}, {lvo});", c_string(library), c_string(name))
}

fn c_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            _ => {
                let _ = write!(out, "\\{:03o}", u32::from(c) & 0xff);
            }
        }
    }
    out.push('"');
    out
}

fn lit(x: u64) -> String {
    format!("0x{x:x}ull")
}

/// The bits of a value of `bits` bits (at most 128).
fn mask128(bits: u32) -> u128 {
    if bits >= 128 { u128::MAX } else { (1u128 << bits) - 1 }
}

/// A 65 to 128-bit constant, from its two halves (a C literal has at most 64 bits).
fn wlit(x: u128) -> String {
    format!("FD_W(0x{:x}ull, 0x{:x}ull)", (x >> 64) as u64, x as u64)
}

/// The mask of a value of `bits` bits as C text, of the type the value has.
fn mask_text(bits: u32) -> String {
    if bits > 64 { wlit(mask128(bits)) } else { lit(mask(bits)) }
}

fn v(inst: Inst) -> String {
    format!("v{}", inst.index())
}

fn label(block: Block) -> String {
    format!("b{}", block.index())
}

/// What the emission knows of the program around the function.
pub struct Context<'a> {
    /// The stack pointer register.
    pub sp: RegId,
    /// The length of the machine instruction at an address, to compute a call's return address.
    pub insn_len: &'a dyn Fn(u64) -> Option<u32>,
    /// Whether a function was emitted for an address: a direct call of one is a C call, any
    /// other goes through `fd_dispatch`.
    pub has_function: &'a dyn Fn(u64) -> bool,
    /// Whether the function at an address returns a second time, into the code after the call,
    /// when its caller's callees `longjmp` (`setjmp`).
    pub returns_twice: &'a dyn Fn(u64) -> bool,
    /// The library, function and vector of the library call at an instruction, when `.fd` files
    /// name it: it is emitted as a call of the host's `fd_lib_call`.
    pub library_call: &'a dyn Fn(u64) -> Option<(String, String, u32)>,
    /// What the machine instruction that starts at an address costs, in the unit the host counts
    /// time in; `None` for an address no instruction starts at. The costs of a block's
    /// instructions are the second argument of its `FD_TICK`.
    pub insn_cost: &'a dyn Fn(u64) -> Option<u32>,
    /// The host operation the instruction at an address is, for one the IR has as an unknown
    /// effect ([`SystemOp`]).
    pub system_op: &'a dyn Fn(u64) -> Option<SystemOp>,
    /// Whether the host stands for the function at an address: it is emitted as a call of
    /// `fd_hook` and nothing else.
    pub hooked: &'a dyn Fn(u64) -> bool,
}

struct Emitter<'a> {
    func: &'a Function,
    /// The address the function starts at.
    va: u64,
    ctx: &'a Context<'a>,
    /// The return addresses of the calls of `returns_twice` functions in the function, in order.
    resumes: Vec<u64>,
    out: &'a mut String,
    report: &'a mut Report,
    /// Per IR instruction: not emitted (a register write overwritten later in its block with
    /// nothing in between that can see it, a pure value nothing reads).
    skip: Vec<bool>,
    /// Per IR instruction: its value is the C expression in `text` where it is read, not a local.
    inline: Vec<bool>,
    /// The C expression of each inlined value, parenthesized unless it is a single token.
    text: std::collections::HashMap<Inst, String>,
}

/// Appends the C function `name` for `func`, which starts at `va` and must be in register form.
pub fn emit_function(
    func: &Function,
    va: u64,
    name: &str,
    ctx: &Context<'_>,
    out: &mut String,
    report: &mut Report,
) {
    let mut e = Emitter {
        func,
        va,
        ctx,
        resumes: Vec::new(),
        out,
        report,
        skip: Vec::new(),
        inline: Vec::new(),
        text: std::collections::HashMap::new(),
    };
    e.function(name);
}

/// Appends the declarations of the functions, which every function may call.
pub fn emit_prototypes(entries: &[(u64, String)], out: &mut String) {
    for (_, name) in entries {
        let _ = writeln!(out, "static void {name}(fd_state *s);");
    }
    out.push('\n');
}

/// Appends `fd_dispatch`: runs the function that starts at an address, or reports it.
pub fn emit_dispatch(entries: &[(u64, String)], out: &mut String) {
    out.push_str("void fd_dispatch(fd_state *s, uint64_t addr)\n{\n    switch (addr) {\n");
    for (va, name) in entries {
        let _ = writeln!(out, "    case 0x{va:x}ull: {name}(s); return;");
    }
    out.push_str("    default: fd_unresolved(s, 0, addr);\n    }\n}\n");
}

impl Emitter<'_> {
    fn function(&mut self, name: &str) {
        let func = self.func;
        let _ = writeln!(self.out, "static void {name}(fd_state *s)\n{{");
        if (self.ctx.hooked)(self.va) {
            let _ = writeln!(self.out, "    FD_ENTER({0});\n    fd_hook(s, {0});\n}}\n", lit(self.va));
            return;
        }
        self.plan();
        let mut decls: Vec<String> = Vec::new();
        let mut wide_decls: Vec<String> = Vec::new();
        for block in func.blocks() {
            for inst in func.block_insts(block) {
                if let Some(ret) = self.resume_point(inst) {
                    self.resumes.push(ret);
                }
                if self.skip[inst.index()] || self.inline[inst.index()] {
                    continue;
                }
                if func.inst(inst).ty.bits() > 64 {
                    wide_decls.push(v(inst));
                } else if !func.inst(inst).ty.is_void()
                    || matches!(func.inst(inst).op, Op::Call | Op::Unknown)
                {
                    decls.push(v(inst));
                }
            }
        }
        for chunk in decls.chunks(16) {
            let _ = writeln!(self.out, "    uint64_t {};", chunk.join(", "));
        }
        for chunk in wide_decls.chunks(16) {
            let _ = writeln!(self.out, "    fd_u128 {};", chunk.join(", "));
        }
        for k in 0..self.resumes.len() {
            let _ = writeln!(self.out, "    uint64_t sp{k};");
        }
        let _ = writeln!(self.out, "    FD_ENTER({});", lit(self.va));
        let first = func.blocks().next();
        if let Some(entry) = func.entry().expand()
            && Some(entry) != first
        {
            let _ = writeln!(self.out, "    goto {};", label(entry));
        }
        let mut charged = std::collections::HashSet::new();
        for block in func.blocks() {
            let _ = writeln!(self.out, "{}:;", label(block));
            let tick = self.tick(block, &mut charged);
            for inst in func.block_insts(block) {
                if let Some((at, va, cost)) = tick
                    && at == inst
                {
                    let _ = writeln!(self.out, "    FD_TICK({}, {cost});", lit(va));
                }
                self.inst(inst);
            }
        }
        self.out.push_str("}\n\n");
    }

    /// Why the emission of `inst` gives up on it (`fd_unknown`), if it does: a lane-wise operation,
    /// a value wider than 128 bits, an operation that is not translated on values wider than 64
    /// bits (division and remainder: the compiler's `__udivti3` and `__umodti3` are runtime
    /// routines a freestanding link may lack; loads and stores: the lifter splits them), or a load
    /// or store that is not a whole number of bytes.
    fn unsupported_reason(&self, inst: Inst) -> Option<String> {
        let func = self.func;
        let data = func.inst(inst);
        let op = data.op;
        if matches!(op, Op::Call | Op::Return | Op::TailCall | Op::IndirectJump | Op::Unknown) {
            return None;
        }
        let args = func.args(inst);
        let bits = data.ty.bits();
        let widest = args.iter().map(|&x| func.ty(x).bits()).fold(bits, u32::max);
        if !data.lane().is_scalar() || widest > 128 {
            return Some(format!("{} wider than 128 bits or lane-wise", op.name()));
        }
        if widest > 64 && !Self::translated_wide(op) {
            return Some(format!("{} wider than 64 bits", op.name()));
        }
        let stored = args.get(1).map_or(0, |&x| func.ty(x).bits());
        match op {
            Op::Load if !bits.is_multiple_of(8) => Some(format!("load of {bits} bits")),
            Op::Store if !stored.is_multiple_of(8) => Some(format!("store of {stored} bits")),
            _ => None,
        }
    }

    /// Whether `gives_up` is true for `inst`: see [`Self::unsupported_reason`].
    fn gives_up(&self, inst: Inst) -> bool {
        self.unsupported_reason(inst).is_some()
    }

    /// The operations translated on values of 65 to 128 bits.
    fn translated_wide(op: Op) -> bool {
        matches!(
            op,
            Op::Const
                | Op::ConstWide
                | Op::Undef
                | Op::GetReg
                | Op::SetReg
                | Op::Add
                | Op::Sub
                | Op::Mul
                | Op::MulHiU
                | Op::MulHiS
                | Op::And
                | Op::Or
                | Op::Xor
                | Op::Shl
                | Op::LShr
                | Op::AShr
                | Op::Rol
                | Op::Ror
                | Op::UMin
                | Op::UMax
                | Op::SMin
                | Op::SMax
                | Op::Not
                | Op::Neg
                | Op::Clz
                | Op::Ctz
                | Op::Popcnt
                | Op::Bswap
                | Op::Parity
                | Op::AddCarry
                | Op::SubBorrow
                | Op::AddOverflow
                | Op::SubOverflow
                | Op::ICmp
                | Op::ZExt
                | Op::SExt
                | Op::Trunc
                | Op::Extract
                | Op::Insert
                | Op::Concat
                | Op::Select
                | Op::FExt
        )
    }

    /// Whether `inst` computes a value from its operands and nothing else: it reads no register
    /// or memory, has no effect, and cannot trap, so it may be evaluated where its value is used,
    /// or not at all when nothing uses it.
    fn is_pure(&self, inst: Inst) -> bool {
        matches!(
            self.func.inst(inst).op,
            Op::Const
                | Op::ConstWide
                | Op::Undef
                | Op::Add
                | Op::Sub
                | Op::Mul
                | Op::MulHiU
                | Op::MulHiS
                | Op::And
                | Op::Or
                | Op::Xor
                | Op::Shl
                | Op::LShr
                | Op::AShr
                | Op::Rol
                | Op::Ror
                | Op::UMin
                | Op::UMax
                | Op::SMin
                | Op::SMax
                | Op::Not
                | Op::Neg
                | Op::Clz
                | Op::Ctz
                | Op::Popcnt
                | Op::Bswap
                | Op::Parity
                | Op::AddCarry
                | Op::SubBorrow
                | Op::AddOverflow
                | Op::SubOverflow
                | Op::ICmp
                | Op::ZExt
                | Op::SExt
                | Op::Trunc
                | Op::Extract
                | Op::Insert
                | Op::Concat
                | Op::Select
                | Op::FExt
        ) && !self.gives_up(inst)
    }

    /// Whether the C text of `inst` mentions each of its operands once, so that an operand may be
    /// an expression: the minimum, maximum, division and remainder repeat theirs.
    fn reads_operands_once(&self, inst: Inst) -> bool {
        !matches!(
            self.func.inst(inst).op,
            Op::UMin | Op::UMax | Op::SMin | Op::SMax | Op::UDiv | Op::URem | Op::SDiv | Op::SRem
        )
    }

    /// What a block's instructions do to the registers in the state (`s->r`): nothing but reads
    /// and writes by `GetReg` and `SetReg`, for what is not a call, a trap, a return, a host
    /// operation or a division (which traps). The host sees the registers at the others.
    fn leaves_registers_alone(&self, inst: Inst) -> bool {
        self.is_pure(inst)
            || (matches!(self.func.inst(inst).op, Op::GetReg | Op::SetReg) && !self.gives_up(inst))
            || (matches!(self.func.inst(inst).op, Op::Load | Op::Store) && !self.gives_up(inst))
    }

    /// Decides what is not emitted and what is written where it is used.
    ///
    /// A write of a register (`SetReg`) is dropped when a later write of the same register in the
    /// same block overwrites it with no read of it, call, trap, return or host operation in
    /// between: nothing can have seen it. Values nothing reads are dropped when they are pure or
    /// the read of a register. A constant is written where it is used. A pure value that is read
    /// once, in its own block by an instruction that does not repeat its operands, and a register
    /// read that is used once with no write of that register or call between, are written there
    /// too. Every other value is a local.
    fn plan(&mut self) {
        let func = self.func;
        let blocks: Vec<Block> = func.blocks().collect();
        let insts: Vec<Vec<Inst>> = blocks.iter().map(|&b| func.block_insts(b).collect()).collect();
        let size = insts.iter().flatten().map(|i| i.index() + 1).max().unwrap_or(0);
        self.skip = vec![false; size];
        self.inline = vec![false; size];
        // Where each instruction is: its block and its place in it.
        let mut place = vec![(usize::MAX, 0usize); size];
        for (b, list) in insts.iter().enumerate() {
            for (k, &i) in list.iter().enumerate() {
                place[i.index()] = (b, k);
            }
        }
        // Register writes overwritten before anyone can see them, going backwards through a block.
        for list in &insts {
            let mut overwritten: std::collections::HashSet<u16> = std::collections::HashSet::new();
            for &i in list.iter().rev() {
                let data = func.inst(i);
                match data.op {
                    Op::SetReg => {
                        if !overwritten.insert(data.reg().0) {
                            self.skip[i.index()] = true;
                        }
                    }
                    Op::GetReg => {
                        overwritten.remove(&data.reg().0);
                    }
                    _ if self.leaves_registers_alone(i) => {}
                    _ => overwritten.clear(),
                }
            }
        }
        // How often each value is read, by the instructions that are emitted, and by whom.
        let mut uses = vec![0u32; size];
        let mut reader = vec![None::<Inst>; size];
        for list in &insts {
            for &i in list {
                if self.skip[i.index()] {
                    continue;
                }
                for &a in func.args(i) {
                    uses[a.index()] += 1;
                    reader[a.index()] = Some(i);
                }
            }
        }
        // A value nothing reads is dropped when that has no effect; what it read goes with it.
        let droppable =
            |this: &Self, i: Inst| this.is_pure(i) || (func.inst(i).op == Op::GetReg && !this.gives_up(i));
        let mut work: Vec<Inst> = insts
            .iter()
            .flatten()
            .copied()
            .filter(|&i| !self.skip[i.index()] && uses[i.index()] == 0 && droppable(self, i))
            .collect();
        while let Some(i) = work.pop() {
            if self.skip[i.index()] {
                continue;
            }
            self.skip[i.index()] = true;
            for &a in func.args(i) {
                uses[a.index()] -= 1;
                if uses[a.index()] == 0 && !self.skip[a.index()] && droppable(self, a) {
                    work.push(a);
                }
            }
        }
        // What is written where it is read: constants, then pure values read once.
        for (b, list) in insts.iter().enumerate() {
            for &i in list {
                if self.skip[i.index()] {
                    continue;
                }
                if matches!(func.inst(i).op, Op::Const | Op::ConstWide | Op::Undef) && self.is_pure(i) {
                    self.inline[i.index()] = true;
                    continue;
                }
                let Some(user) = reader[i.index()].filter(|_| self.is_pure(i) && uses[i.index()] == 1) else {
                    continue;
                };
                if place[user.index()].0 == b && !self.skip[user.index()] && self.reads_operands_once(user) {
                    self.inline[i.index()] = true;
                }
            }
        }
        // Then the reads of a register read once. The read happens where its value is finally used,
        // at the end of the chain of expressions it is part of: the register must be the same there,
        // with no write of it and no call between.
        for (b, list) in insts.iter().enumerate() {
            for (k, &i) in list.iter().enumerate() {
                if self.skip[i.index()] || func.inst(i).op != Op::GetReg || self.gives_up(i) {
                    continue;
                }
                let Some(user) = reader[i.index()].filter(|_| uses[i.index()] == 1) else { continue };
                if place[user.index()].0 != b || self.skip[user.index()] || !self.reads_operands_once(user) {
                    continue;
                }
                let mut last = user;
                while self.inline[last.index()] {
                    let Some(next) = reader[last.index()] else { break };
                    last = next;
                }
                let end = place[last.index()].1;
                let reg = func.inst(i).reg().0;
                let changed = list[k + 1..end].iter().any(|&m| {
                    !self.skip[m.index()]
                        && (func.inst(m).op == Op::SetReg && func.inst(m).reg().0 == reg
                            || !self.leaves_registers_alone(m))
                });
                if end - k <= 48 && !changed {
                    self.inline[i.index()] = true;
                }
            }
        }
    }

    /// The C text of a value where it is read.
    fn val(&self, inst: Inst) -> String {
        self.text.get(&inst).cloned().unwrap_or_else(|| v(inst))
    }

    /// Where the block's `FD_TICK` goes and what it says: before the first IR instruction of the
    /// first machine instruction that starts in the block, with that instruction's address and
    /// the cost of every machine instruction that starts in the block. A machine instruction
    /// starts in the first block (in layout order) that holds one of its IR instructions, so a
    /// block that continues an instruction begun in another does not count it again, and the
    /// tick is always between two machine instructions: the host may run an interrupt there.
    fn tick(&self, block: Block, charged: &mut std::collections::HashSet<u64>) -> Option<(Inst, u64, u64)> {
        let mut first = None;
        let mut total = 0u64;
        for inst in self.func.block_insts(block) {
            let va = self.func.inst_va(inst).0;
            if charged.contains(&va) {
                continue;
            }
            let Some(cost) = (self.ctx.insn_cost)(va) else { continue };
            charged.insert(va);
            total += u64::from(cost);
            first.get_or_insert((inst, va));
        }
        first.map(|(inst, va)| (inst, va, total))
    }

    /// A machine instruction the host performs: `fd_system`, which says where execution goes on
    /// by the address it leaves in `s->ra`, as a callee does.
    fn system(&mut self, inst: Inst, va: u64, sys: SystemOp) {
        let Some(next) = (self.ctx.insn_len)(va).map(|len| va + u64::from(len)) else {
            self.unsupported(inst, "host operation whose instruction length is unknown".to_string());
            return;
        };
        let m = lit(mask(u32::from(self.func.isa().ptr_bits)));
        let call =
            |operand: &str| format!("fd_system(s, {}, {}, {}, {operand});", lit(va), lit(next), sys.kind);
        match sys.operand {
            SystemOperand::None => {
                let _ = writeln!(self.out, "    {}", call("0"));
            }
            SystemOperand::Const(c) => {
                let _ = writeln!(self.out, "    {}", call(&lit(c)));
            }
            SystemOperand::Reg { reg, bits } => {
                let _ = writeln!(self.out, "    {}", call(&format!("s->r[{}] & {}", reg.0, lit(mask(bits)))));
            }
            SystemOperand::Mem { base, disp, bytes, step } => {
                // Two's complement: adding the displacement modulo 2^64, then the mask.
                let disp = lit(disp as u64);
                let moved = |r: RegId| format!("s->r[{0}] = (s->r[{0}] + {1}) & {m};", r.0, lit(step as u64));
                self.out.push_str("    {\n");
                if let Some(r) = base.filter(|_| step < 0) {
                    let _ = writeln!(self.out, "        {}", moved(r));
                }
                let address = match base {
                    Some(r) => format!("(s->r[{}] + {disp}) & {m}", r.0),
                    None => format!("{disp} & {m}"),
                };
                let _ = writeln!(self.out, "        uint64_t fd_operand = fd_load(s, {address}, {bytes});");
                if let Some(r) = base.filter(|_| step > 0) {
                    let _ = writeln!(self.out, "        {}", moved(r));
                }
                let _ = writeln!(self.out, "        {}\n    }}", call("fd_operand"));
            }
        }
        if sys.falls_through {
            let _ = writeln!(self.out, "    if (s->ra != {0}) return;\n    FD_RETURNED({0});", lit(next));
        } else {
            self.out.push_str("    return;\n");
        }
    }

    /// The return address of `inst` when it calls a function that returns twice.
    fn resume_point(&self, inst: Inst) -> Option<u64> {
        let data = self.func.inst(inst);
        if data.op != Op::Call {
            return None;
        }
        let target = self.func.site(data.site()).target?;
        if !(self.ctx.returns_twice)(target.0) {
            return None;
        }
        let va = self.func.inst_va(inst).0;
        (self.ctx.insn_len)(va).map(|len| va + u64::from(len))
    }

    fn unsupported(&mut self, inst: Inst, what: String) {
        let va = self.func.inst_va(inst);
        let _ = writeln!(self.out, "    fd_unknown(s, {}, \"{what}\");", lit(va.0));
        self.report.unsupported.push((va, what));
    }

    fn inst(&mut self, inst: Inst) {
        if self.skip[inst.index()] {
            return;
        }
        let func = self.func;
        let data = func.inst(inst);
        let op = data.op;
        let args = func.args(inst);
        let va = func.inst_va(inst).0;
        let bits = data.ty.bits();
        let a = args.first().map(|&x| self.val(x)).unwrap_or_default();
        let b = args.get(1).map(|&x| self.val(x)).unwrap_or_default();
        let c = args.get(2).map(|&x| self.val(x)).unwrap_or_default();
        let ta = args.first().map_or(0, |&x| func.ty(x).bits());
        let tb = args.get(1).map_or(0, |&x| func.ty(x).bits());
        if let Some(why) = self.unsupported_reason(inst) {
            self.unsupported(inst, why);
            return;
        }
        let wide = (bits > 64 || ta > 64 || tb > 64)
            && !matches!(op, Op::Call | Op::Return | Op::TailCall | Op::IndirectJump | Op::Unknown);
        let m = lit(mask(bits));
        let dst = v(inst);
        if wide {
            if op == Op::SetReg {
                let _ = writeln!(self.out, "    s->w[{}] = {a};", data.reg().0);
            } else if let Some(expr) = self.wide_expr(inst) {
                self.finish(inst, expr);
            } else {
                self.unsupported(inst, format!("{} wider than 64 bits", op.name()));
            }
            return;
        }
        let expr: String = match op {
            Op::Const => lit(func.const_u64(inst).unwrap_or(0)),
            Op::Undef => "0".to_string(),
            Op::GetReg => format!("s->r[{}]", data.reg().0),
            Op::SetReg => {
                let _ = writeln!(self.out, "    s->r[{}] = {a};", data.reg().0);
                return;
            }
            Op::Add => format!("({a} + {b}) & {m}"),
            Op::Sub => format!("({a} - {b}) & {m}"),
            Op::Mul => format!("({a} * {b}) & {m}"),
            Op::MulHiU => format!("fd_mulhiu({a}, {b}, {bits})"),
            Op::MulHiS => format!("fd_mulhis({a}, {b}, {bits})"),
            Op::UDiv | Op::URem => {
                let _ = writeln!(self.out, "    if ({b} == 0) fd_trap(s, {}, \"divide\");", lit(va));
                let sym = if op == Op::UDiv { '/' } else { '%' };
                format!("{a} {sym} {b}")
            }
            Op::SDiv | Op::SRem => {
                let min = lit(1u64 << (bits - 1));
                let _ = writeln!(
                    self.out,
                    "    if ({b} == 0 || ({b} == {m} && {a} == {min})) fd_trap(s, {}, \"divide\");",
                    lit(va)
                );
                let sym = if op == Op::SDiv { '/' } else { '%' };
                format!("(uint64_t)(fd_sx({a}, {bits}) {sym} fd_sx({b}, {bits})) & {m}")
            }
            Op::And => format!("{a} & {b}"),
            Op::Or => format!("{a} | {b}"),
            Op::Xor => format!("{a} ^ {b}"),
            Op::Shl => format!("fd_shl({a}, {b}, {bits})"),
            Op::LShr => format!("fd_lshr({a}, {b}, {bits})"),
            Op::AShr => format!("fd_ashr({a}, {b}, {bits})"),
            Op::Rol => format!("fd_rol({a}, {b}, {bits})"),
            Op::Ror => format!("fd_ror({a}, {b}, {bits})"),
            Op::UMin => format!("{a} < {b} ? {a} : {b}"),
            Op::UMax => format!("{a} > {b} ? {a} : {b}"),
            Op::SMin => format!("fd_sx({a}, {bits}) < fd_sx({b}, {bits}) ? {a} : {b}"),
            Op::SMax => format!("fd_sx({a}, {bits}) > fd_sx({b}, {bits}) ? {a} : {b}"),
            Op::Not => format!("~{a} & {m}"),
            Op::Neg => format!("(0 - {a}) & {m}"),
            Op::Clz => format!("fd_clz({a}, {bits})"),
            Op::Ctz => format!("fd_ctz({a}, {bits})"),
            Op::Popcnt => format!("__builtin_popcountll({a})"),
            Op::Bswap => format!("__builtin_bswap64({a}) >> {}", 64 - bits),
            Op::Parity => format!("__builtin_popcount({a} & 0xff) % 2 == 0"),
            Op::AddCarry => format!("fd_addcarry({a}, {b}, {c}, {ta})"),
            Op::SubBorrow => format!("fd_subborrow({a}, {b}, {c})"),
            Op::AddOverflow => format!("fd_addoverflow({a}, {b}, {c}, {ta})"),
            Op::SubOverflow => format!("fd_suboverflow({a}, {b}, {c}, {ta})"),
            Op::ICmp => {
                let signed = |sym: &str| format!("fd_sx({a}, {ta}) {sym} fd_sx({b}, {ta})");
                match data.int_cc() {
                    IntCC::Eq => format!("{a} == {b}"),
                    IntCC::Ne => format!("{a} != {b}"),
                    IntCC::Ult => format!("{a} < {b}"),
                    IntCC::Ule => format!("{a} <= {b}"),
                    IntCC::Ugt => format!("{a} > {b}"),
                    IntCC::Uge => format!("{a} >= {b}"),
                    IntCC::Slt => signed("<"),
                    IntCC::Sle => signed("<="),
                    IntCC::Sgt => signed(">"),
                    IntCC::Sge => signed(">="),
                }
            }
            Op::ZExt => a,
            Op::SExt => format!("(uint64_t)fd_sx({a}, {ta}) & {m}"),
            Op::Trunc => format!("{a} & {m}"),
            Op::Extract => {
                if data.aux() >= 64 {
                    "0".to_string()
                } else {
                    format!("({a} >> {}) & {m}", data.aux())
                }
            }
            Op::Insert => {
                let shift = data.aux();
                if shift >= 64 {
                    a
                } else {
                    let field = lit(mask(tb) << shift);
                    format!("({a} & ~{field}) | (({b} << {shift}) & {field})")
                }
            }
            Op::Concat => {
                if tb >= 64 {
                    b
                } else {
                    format!("({a} << {tb}) | {b}")
                }
            }
            Op::Select => format!("({a} & 1) ? {b} : {c}"),
            Op::Load => format!("fd_load(s, {a}, {})", bits / 8),
            Op::Store => {
                let _ = writeln!(self.out, "    fd_store(s, {a}, {}, {b});", tb / 8);
                return;
            }
            Op::TrapIf => {
                let _ = writeln!(
                    self.out,
                    "    if ({a} & 1) fd_trap(s, {}, \"{}\");",
                    lit(va),
                    data.trap_kind().name()
                );
                return;
            }
            Op::Jump | Op::Branch | Op::Switch => {
                self.branch(inst);
                return;
            }
            Op::Return => {
                let sp = self.ctx.sp.0;
                let bytes = u32::from(func.isa().ptr_bits) / 8;
                let m = lit(mask(u32::from(func.isa().ptr_bits)));
                let _ = writeln!(
                    self.out,
                    "    s->ra = fd_load(s, (s->r[{sp}] - {bytes}) & {m}, {bytes});\n    return;"
                );
                return;
            }
            Op::Trap => {
                let _ = writeln!(self.out, "    fd_trap(s, {}, \"{}\");", lit(va), data.trap_kind().name());
                return;
            }
            Op::Unreachable => {
                let _ = writeln!(self.out, "    fd_trap(s, {}, \"unreachable\");", lit(va));
                return;
            }
            Op::Call => {
                self.call(inst);
                return;
            }
            Op::TailCall | Op::IndirectJump => {
                let site = func.site(data.site());
                if let Some(call) = (self.ctx.library_call)(va) {
                    let _ = writeln!(self.out, "    {}\n    return;", lib_call(&call));
                    return;
                }
                match site.target {
                    Some(t) if op == Op::TailCall && (self.ctx.has_function)(t.0) => {
                        // A jump where the compiler can be told so: a loop of the program may
                        // run through two functions.
                        let _ = writeln!(self.out, "    FD_TAIL({}(s));", function_name(t.0));
                    }
                    _ => {
                        let _ = writeln!(self.out, "    fd_dispatch(s, {a});\n    return;");
                    }
                }
                return;
            }
            Op::Unknown if (self.ctx.system_op)(va).is_some() => {
                if let Some(sys) = (self.ctx.system_op)(va) {
                    self.system(inst, va, sys);
                }
                return;
            }
            _ => {
                self.unsupported(inst, op.name().to_string());
                if !data.ty.is_void() {
                    let _ = writeln!(self.out, "    {dst} = 0;");
                }
                return;
            }
        };
        self.finish(inst, expr);
    }

    /// Writes the value `inst` computes: where it is read when it is inlined, else a statement.
    fn finish(&mut self, inst: Inst, expr: String) {
        if self.inline[inst.index()] {
            let atom = expr.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                || ((expr.starts_with("s->r[") || expr.starts_with("s->w["))
                    && expr[5..].trim_end_matches(']').chars().all(|c| c.is_ascii_digit()));
            let text = if atom { expr } else { format!("({expr})") };
            self.text.insert(inst, text);
            return;
        }
        let _ = writeln!(self.out, "    {} = {expr};", v(inst));
    }

    /// The C text of the value of `inst` when it or an operand is 65 to 128 bits wide: an
    /// `fd_u128` for a wide result, a `uint64_t` for a narrow one. Operands of the other width are
    /// widened or narrowed in the text. `None` for what is not translated.
    fn wide_expr(&self, inst: Inst) -> Option<String> {
        let func = self.func;
        let data = func.inst(inst);
        let op = data.op;
        let args = func.args(inst);
        let text = |i: usize| args.get(i).map(|&x| self.val(x)).unwrap_or_default();
        let (a, b, c) = (text(0), text(1), text(2));
        let width = |i: usize| args.get(i).map_or(0, |&x| func.ty(x).bits());
        let (ta, tb) = (width(0), width(1));
        let bits = data.ty.bits();
        let m = mask_text(bits);
        let widen = |t: &str| format!("(fd_u128){t}");
        Some(match op {
            Op::Const | Op::ConstWide => wlit(func.const_value(inst)?.low_u128()),
            Op::Undef => "((fd_u128)0)".to_string(),
            Op::GetReg => format!("s->w[{}]", data.reg().0),
            Op::Add => format!("({a} + {b}) & {m}"),
            Op::Sub => format!("({a} - {b}) & {m}"),
            Op::Mul => format!("fd_mul_w({a}, {b}, {bits})"),
            Op::MulHiU => format!("fd_mulhiu_w({a}, {b}, {bits})"),
            Op::MulHiS => format!("fd_mulhis_w({a}, {b}, {bits})"),
            Op::And => format!("{a} & {b}"),
            Op::Or => format!("{a} | {b}"),
            Op::Xor => format!("{a} ^ {b}"),
            Op::Shl | Op::LShr | Op::AShr | Op::Rol | Op::Ror => {
                let rotate = matches!(op, Op::Rol | Op::Ror);
                // The count may be of any width: past 64 bits it is saturated (a shift) or
                // reduced modulo the width (a rotate).
                let count = match (tb > 64, rotate) {
                    (false, _) => b,
                    (true, false) => format!("fd_cnt({b})"),
                    (true, true) => format!("fd_cntmod({b}, {ta})"),
                };
                let name = match op {
                    Op::Shl => "shl",
                    Op::LShr => "lshr",
                    Op::AShr => "ashr",
                    Op::Rol => "rol",
                    _ => "ror",
                };
                let suffix = if ta > 64 { "_w" } else { "" };
                format!("fd_{name}{suffix}({a}, {count}, {bits})")
            }
            Op::UMin => format!("{a} < {b} ? {a} : {b}"),
            Op::UMax => format!("{a} > {b} ? {a} : {b}"),
            Op::SMin | Op::SMax => {
                let sign = wlit(1u128 << (bits - 1));
                let sym = if op == Op::SMin { '<' } else { '>' };
                format!("({a} ^ {sign}) {sym} ({b} ^ {sign}) ? {a} : {b}")
            }
            Op::Not => format!("~{a} & {m}"),
            Op::Neg => format!("(0 - {a}) & {m}"),
            Op::Clz => format!("{}fd_clz_w({a}, {bits})", widen("")),
            Op::Ctz => format!("{}fd_ctz_w({a}, {bits})", widen("")),
            Op::Popcnt => format!("{}fd_popcnt_w({a})", widen("")),
            Op::Bswap => format!("fd_bswap_w({a}, {bits})"),
            Op::Parity => format!("__builtin_popcount((unsigned)({a} & 0xff)) % 2 == 0"),
            Op::AddCarry => format!("fd_addcarry_w({a}, {b}, {c}, {ta})"),
            Op::SubBorrow => format!("fd_subborrow_w({a}, {b}, {c})"),
            Op::AddOverflow => format!("fd_addoverflow_w({a}, {b}, {c}, {ta})"),
            Op::SubOverflow => format!("fd_suboverflow_w({a}, {b}, {c}, {ta})"),
            Op::ICmp => {
                // A signed comparison is the unsigned one with the sign bits flipped.
                let sign = wlit(1u128 << (ta - 1));
                let signed = |sym: &str| format!("({a} ^ {sign}) {sym} ({b} ^ {sign})");
                match data.int_cc() {
                    IntCC::Eq => format!("{a} == {b}"),
                    IntCC::Ne => format!("{a} != {b}"),
                    IntCC::Ult => format!("{a} < {b}"),
                    IntCC::Ule => format!("{a} <= {b}"),
                    IntCC::Ugt => format!("{a} > {b}"),
                    IntCC::Uge => format!("{a} >= {b}"),
                    IntCC::Slt => signed("<"),
                    IntCC::Sle => signed("<="),
                    IntCC::Sgt => signed(">"),
                    IntCC::Sge => signed(">="),
                }
            }
            Op::ZExt => widen(&a),
            Op::SExt if ta > 64 => format!("fd_sx_w({a}, {ta}) & {m}"),
            Op::SExt => format!("(fd_u128)(fd_i128)fd_sx({a}, {ta}) & {m}"),
            Op::Trunc if bits > 64 => format!("{a} & {m}"),
            Op::Trunc => format!("(uint64_t)({a}) & {m}"),
            Op::Extract => {
                let shifted = if data.aux() == 0 { a } else { format!("({a} >> {})", data.aux()) };
                if bits > 64 { format!("{shifted} & {m}") } else { format!("(uint64_t)({shifted}) & {m}") }
            }
            Op::Insert => {
                let field = wlit(mask128(tb) << data.aux());
                let put =
                    if data.aux() == 0 { widen(&b) } else { format!("({} << {})", widen(&b), data.aux()) };
                format!("({a} & ~{field}) | ({put} & {field})")
            }
            Op::Concat => format!("({} << {tb}) | {}", widen(&a), widen(&b)),
            Op::Select => format!("({a} & 1) ? {b} : {c}"),
            // The helper gives `value | exception byte << value bits`; a result of 64 bits or fewer
            // (`cmp`, `toi8` to `toi32`, `tof32`) is the low half of it.
            Op::FExt => {
                let call = format!("fd_fx_{}({a}, {b}, {c})", data.fx_fn().name());
                if bits > 64 { call } else { format!("(uint64_t){call}") }
            }
            _ => return None,
        })
    }

    fn branch(&mut self, inst: Inst) {
        let func = self.func;
        let data = func.inst(inst);
        let edges: Vec<_> = func.succ_edges(inst).collect();
        let target = |e| label(func.edge_target(e));
        match data.op {
            Op::Jump => {
                let _ = writeln!(self.out, "    goto {};", target(edges[0]));
            }
            Op::Branch => {
                let cond = self.val(func.args(inst)[0]);
                let _ = writeln!(
                    self.out,
                    "    if ({cond} & 1) goto {}; else goto {};",
                    target(edges[0]),
                    target(edges[1])
                );
            }
            _ => {
                let sel = self.val(func.args(inst)[0]);
                let _ = writeln!(self.out, "    switch ({sel}) {{");
                let last = edges.len() - 1;
                for (i, &e) in edges.iter().enumerate() {
                    if i == last {
                        let _ = writeln!(self.out, "    default: goto {};", target(e));
                    } else {
                        let _ =
                            writeln!(self.out, "    case {}: goto {};", lit(func.edge(e).case), target(e));
                    }
                }
                self.out.push_str("    }\n");
            }
        }
    }

    /// A call: the return address is pushed as the instruction would, the callee pops it.
    fn call(&mut self, inst: Inst) {
        let func = self.func;
        let data = func.inst(inst);
        let site = func.site(data.site());
        let va = func.inst_va(inst).0;
        let sp = self.ctx.sp.0;
        let ptr_bits = func.isa().ptr_bits;
        let bytes = u32::from(ptr_bits) / 8;
        let ret = match (self.ctx.insn_len)(va) {
            Some(len) => va + u64::from(len),
            None => {
                self.report.unsupported.push((Va(va), "call whose instruction length is unknown".into()));
                0
            }
        };
        let library = (self.ctx.library_call)(va);
        let m = lit(mask(u32::from(ptr_bits)));
        let resume = self.resume_point(inst).and_then(|r| self.resumes.iter().position(|&x| x == r));
        if let Some(k) = resume {
            let _ = writeln!(self.out, "    sp{k} = s->r[{sp}];");
        }
        let _ = writeln!(self.out, "    s->r[{sp}] = (s->r[{sp}] - {bytes}) & {m};");
        let _ = writeln!(self.out, "    fd_store(s, s->r[{sp}], {bytes}, {});", lit(ret));
        match (library, site.target) {
            (Some(call), _) => {
                let _ = writeln!(self.out, "    {}", lib_call(&call));
            }
            (None, Some(t)) if (self.ctx.has_function)(t.0) => {
                let _ = writeln!(self.out, "    {}(s);", function_name(t.0));
            }
            (None, Some(t)) => {
                let _ = writeln!(self.out, "    fd_dispatch(s, {});", lit(t.0));
            }
            (None, None) => {
                let target = self.val(func.args(inst)[0]);
                let _ = writeln!(self.out, "    fd_dispatch(s, {target});");
            }
        }
        if ret != 0 && self.resumes.is_empty() {
            let _ = writeln!(self.out, "    if (s->ra != {}) return;", lit(ret));
        } else if ret != 0 {
            // A `longjmp` below came back to a `setjmp` of this activation (its stack pointer is
            // the one the call left): the code after that call runs again.
            let _ = writeln!(self.out, "    if (s->ra != {}) {{", lit(ret));
            for (k, r) in self.resumes.iter().enumerate() {
                let _ = writeln!(
                    self.out,
                    "        if (s->ra == {} && s->r[{sp}] == sp{k}) goto r{r:x};",
                    lit(*r)
                );
            }
            self.out.push_str("        return;\n    }\n");
        }
        if let Some(k) = resume {
            let _ = writeln!(self.out, "r{:x}:;", self.resumes[k]);
        }
        if ret != 0 {
            let _ = writeln!(self.out, "    FD_RETURNED({});", lit(ret));
        }
    }
}
