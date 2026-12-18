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
    let mut e = Emitter { func, va, ctx, resumes: Vec::new(), out, report };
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
        let mut decls: Vec<String> = Vec::new();
        for block in func.blocks() {
            for inst in func.block_insts(block) {
                if let Some(ret) = self.resume_point(inst) {
                    self.resumes.push(ret);
                }
                if !func.inst(inst).ty.is_void() || matches!(func.inst(inst).op, Op::Call | Op::Unknown) {
                    decls.push(v(inst));
                }
            }
        }
        for chunk in decls.chunks(16) {
            let _ = writeln!(self.out, "    uint64_t {};", chunk.join(", "));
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
        let func = self.func;
        let data = func.inst(inst);
        let op = data.op;
        let args = func.args(inst);
        let va = func.inst_va(inst).0;
        let bits = data.ty.bits();
        let a = args.first().map(|&x| v(x)).unwrap_or_default();
        let b = args.get(1).map(|&x| v(x)).unwrap_or_default();
        let c = args.get(2).map(|&x| v(x)).unwrap_or_default();
        let ta = args.first().map_or(0, |&x| func.ty(x).bits());
        let tb = args.get(1).map_or(0, |&x| func.ty(x).bits());
        let wide = bits > 64 || ta > 64 || tb > 64 || !data.lane().is_scalar();
        if wide && !matches!(op, Op::Call | Op::Return | Op::TailCall | Op::IndirectJump | Op::Unknown) {
            self.unsupported(inst, format!("{} wider than 64 bits or lane-wise", op.name()));
            return;
        }
        let m = lit(mask(bits));
        let dst = v(inst);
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
            Op::Load => {
                if !bits.is_multiple_of(8) {
                    self.unsupported(inst, format!("load of {bits} bits"));
                    return;
                }
                format!("fd_load(s, {a}, {})", bits / 8)
            }
            Op::Store => {
                if !tb.is_multiple_of(8) {
                    self.unsupported(inst, format!("store of {tb} bits"));
                    return;
                }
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
                        let _ = writeln!(self.out, "    {}(s);\n    return;", function_name(t.0));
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
        let _ = writeln!(self.out, "    {dst} = {expr};");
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
                let cond = v(func.args(inst)[0]);
                let _ = writeln!(
                    self.out,
                    "    if ({cond} & 1) goto {}; else goto {};",
                    target(edges[0]),
                    target(edges[1])
                );
            }
            _ => {
                let sel = v(func.args(inst)[0]);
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
                let target = v(func.args(inst)[0]);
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
