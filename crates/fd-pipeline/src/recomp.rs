//! The C backend's driver: every function of the program lifted and emitted (`fd-recomp`).

use fd_discover::FuncId;

use crate::session::Session;

/// The C of a program.
pub struct Recompiled {
    /// The whole C file: the runtime, the functions, the dispatcher.
    pub c: String,
    /// Functions emitted.
    pub functions: usize,
    /// Machine instructions and IR operations the backend did not translate, by address; each is
    /// a call of `fd_unknown` in the C.
    pub unsupported: Vec<(u64, String)>,
}

/// What [`Session::recompile_opts`] emits besides the functions and the dispatcher.
#[derive(Clone, Copy, Default)]
pub struct RecompOptions<'a> {
    /// The image's initial memory (relocations applied): `fd_segments`, `fd_num_segments` and the
    /// entry point `fd_entry`, so that a program needs no file at run time.
    pub embed_image: bool,
    /// The functions that start at these addresses are emitted as a call of the host's `fd_hook`
    /// in place of their code.
    pub hooks: &'a [u64],
    /// `fd_functions` and `fd_code_ranges`: for each function the bytes it was translated from
    /// and their hash, for a host whose memory holds code that changes.
    pub function_table: bool,
}

impl Session {
    /// Calls `visit` with the entry address and the register-form IR of each function, in the
    /// order [`Session::recompile`] emits them and as it hands them to the emitter. For checks
    /// that run that IR themselves (`tests/recomp_diff.rs` compares it with the emitted C).
    pub fn for_each_lifted(&self, mut visit: impl FnMut(u64, &fd_ir::Function)) -> Result<(), String> {
        let mut worker = self.new_worker();
        for f in self.program().functions() {
            visit(f.entry().0, worker.lifted(self, f.id())?);
        }
        Ok(())
    }

    /// Recompiles every function of the image to C. Only the m68k is implemented.
    pub fn recompile(&self) -> Result<Recompiled, String> {
        self.recompile_with(false)
    }

    /// [`Session::recompile`]; with `embed_image` the C also holds the image's initial memory
    /// (relocations applied): `fd_segments`, `fd_num_segments` and the entry point `fd_entry`,
    /// so that a program needs no file at run time.
    pub fn recompile_with(&self, embed_image: bool) -> Result<Recompiled, String> {
        self.recompile_opts(&RecompOptions { embed_image, ..RecompOptions::default() })
    }

    /// [`Session::recompile`] with [`RecompOptions`]. A hooked address no function starts at is an
    /// error: the host would wait for a call that cannot come.
    pub fn recompile_opts(&self, options: &RecompOptions<'_>) -> Result<Recompiled, String> {
        let RecompOptions { embed_image, hooks, function_table } = *options;
        let image = self.image();
        if image.arch() != fd_image::Arch::M68k {
            return Err(format!(
                "recompilation to C is implemented for m68k only, the image is {:?}",
                image.arch()
            ));
        }
        let abi = self.abi();
        let entries: Vec<(u64, String)> = self
            .program()
            .functions()
            .map(|f| (f.entry().0, fd_recomp::function_name(f.entry().0)))
            .collect();
        let known: std::collections::HashSet<u64> = entries.iter().map(|e| e.0).collect();
        if let Some(missing) = hooks.iter().find(|va| !known.contains(va)) {
            return Err(format!("no function starts at the hooked address {missing:#x}"));
        }
        let hooks: std::collections::HashSet<u64> = hooks.iter().copied().collect();
        let hooked = |va: u64| hooks.contains(&va);
        let model = self.cpu_model();
        let decode = |va: u64| {
            // An instruction starts at an even address.
            let bytes = image.bytes_from(va).filter(|_| va & 1 == 0)?;
            fd_m68k::decode_for(model, bytes, va as u32).ok()
        };
        // Four clock cycles for each word of the instruction: what the 68000 spends fetching it.
        // The data accesses are the host's to count, in its memory hooks.
        let insn_cost = |va: u64| match decode(va) {
            Some(i) => Some(2 * u32::from(i.len)),
            // A word the model takes an exception at (an instruction it lacks, line A, line F) is
            // fetched like any other (one word); the exception that follows is the host's.
            None => image
                .bytes_from(va)
                .filter(|bytes| va & 1 == 0 && fd_m68k::fault(model, bytes, va as u32).is_some())
                .map(|_| 4),
        };
        let system_op = |va: u64| decode(va).and_then(|i| system_op(&i));
        let insn_len = |va: u64| {
            let bytes = image.bytes_from(va)?;
            fd_m68k::decode_for(model, bytes, va as u32).ok().map(|i| u32::from(i.len))
        };
        let has_function = |va: u64| known.contains(&va);
        // libnix and libc name their `setjmp` like this: the call returns again when a `longjmp` comes
        // back to it.
        let setjmps: std::collections::HashSet<u64> = image
            .symbols()
            .filter(|s| {
                matches!(s.name, "setjmp" | "_setjmp" | "__setjmp" | "___setjmp" | "sigsetjmp" | "_sigsetjmp")
            })
            .map(|s| s.va)
            .collect();
        let returns_twice = |va: u64| setjmps.contains(&va);
        let library_call = |va: u64| {
            let (library, name, lvo) = self.imports.library_call_at(fd_core::Va(va))?;
            Some((library.to_string(), name.to_string(), lvo))
        };
        let ctx = fd_recomp::Context {
            sp: abi.sp,
            insn_len: &insn_len,
            has_function: &has_function,
            returns_twice: &returns_twice,
            library_call: &library_call,
            insn_cost: &insn_cost,
            system_op: &system_op,
            hooked: &hooked,
        };
        let mut c = fd_recomp::file_prologue(
            abi.isa.regs.len(),
            abi.sp.0 as usize,
            usize::from(abi.isa.ptr_bits / 8),
        );
        fd_recomp::emit_prototypes(&entries, &mut c);
        let mut report = fd_recomp::Report::default();
        let mut worker = self.new_worker();
        let mut functions = 0;
        for f in self.program().functions() {
            let id: FuncId = f.id();
            let func = worker.lifted(self, id)?;
            let va = f.entry().0;
            fd_recomp::emit_function(func, va, &fd_recomp::function_name(va), &ctx, &mut c, &mut report);
            functions += 1;
        }
        fd_recomp::emit_dispatch(&entries, &mut c);
        let (dynamic, leftover) = dynamic_spans(self);
        report.unsupported.extend(leftover.into_iter().map(|va| {
            (
                fd_core::Va(va),
                "the program rewrites this instruction, outside an operand that is read when it runs"
                    .to_string(),
            )
        }));
        if function_table {
            function_table_c(self, &dynamic, &mut c);
        }
        if embed_image {
            embed_segments(image, &mut c);
        }
        let unsupported = report.unsupported.into_iter().map(|(va, what)| (va.0, what)).collect();
        Ok(Recompiled { c, functions, unsupported })
    }
}

/// The operand bytes the lifted code reads from memory because the image says the program
/// rewrites them (`fd_m68k::dynamic_fields`), as sorted `(start, end)`, and the instructions that
/// have a volatile byte the lift cannot read that way: their translation is the snapshot's
/// instruction, which is not what runs.
fn dynamic_spans(session: &Session) -> (Vec<(u64, u64)>, Vec<u64>) {
    let image = session.image();
    let model = session.cpu_model();
    let volatile = image.volatile();
    let (mut spans, mut leftover) = (Vec::new(), Vec::new());
    if volatile.is_empty() {
        return (spans, leftover);
    }
    for f in session.program().functions() {
        for (start, end) in f.block_ranges() {
            if !fd_m68k::is_volatile(volatile, start.0, end.0) {
                continue;
            }
            let mut va = start.0;
            while va < end.0 {
                let Some(insn) =
                    image.bytes_from(va).and_then(|b| fd_m68k::decode_for(model, b, va as u32).ok())
                else {
                    break;
                };
                let (fields, left) = fd_m68k::dynamic_fields(&insn, volatile);
                for field in fields.iter().flatten() {
                    let at = va + u64::from(field.offset);
                    spans.push((at, at + u64::from(field.len)));
                }
                if left {
                    leftover.push(va);
                }
                va += u64::from(insn.len);
            }
        }
    }
    // Blocks of two functions may hold the same instruction.
    spans.sort_unstable();
    spans.dedup();
    leftover.sort_unstable();
    leftover.dedup();
    (spans, leftover)
}

/// `[start, end)` without the `spans` (sorted, not overlapping): the pieces that remain.
fn without(start: u64, end: u64, spans: &[(u64, u64)], out: &mut Vec<(u64, u64)>) {
    let mut at = start;
    let first = spans.partition_point(|&(_, span_end)| span_end <= start);
    for &(span_start, span_end) in &spans[first..] {
        if span_start >= end {
            break;
        }
        if span_start > at {
            out.push((at, span_start));
        }
        at = at.max(span_end);
    }
    if at < end {
        out.push((at, end));
    }
}

/// Appends `fd_code_ranges` and `fd_functions`: the runs of bytes each function's blocks cover, in
/// address order, and the FNV-1a hash (64 bits) of those bytes in that order. A host whose memory
/// is the program's own (code a loader wrote, or writes again) compares the hash with its memory
/// before it runs the function. The `dynamic` operand bytes are not among them: the function
/// reads those when it runs, whatever they hold.
fn function_table_c(session: &Session, dynamic: &[(u64, u64)], c: &mut String) {
    use std::fmt::Write;
    let image = session.image();
    let mut ranges_c = String::new();
    let mut functions_c = String::new();
    let mut num_ranges = 0u32;
    let mut num_functions = 0u32;
    for f in session.program().functions() {
        let mut blocks: Vec<(u64, u64)> = f.block_ranges().map(|(start, end)| (start.0, end.0)).collect();
        blocks.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in blocks {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        let mut runs: Vec<(u64, u64)> = Vec::new();
        for (start, end) in merged {
            without(start, end, dynamic, &mut runs);
        }
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for &(start, end) in &runs {
            let bytes = image.bytes_from(start).and_then(|b| b.get(..(end - start) as usize)).unwrap_or(&[]);
            for &byte in bytes {
                hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
            }
            let _ = writeln!(ranges_c, "    {{{start:#x}ull, {}}},", end - start);
        }
        let _ = writeln!(
            functions_c,
            "    {{{:#x}ull, {hash:#x}ull, {num_ranges}, {}}},",
            f.entry().0,
            runs.len()
        );
        num_ranges += runs.len() as u32;
        num_functions += 1;
    }
    c.push_str("\ntypedef struct { uint64_t va, size; } fd_code_range;\n");
    c.push_str("typedef struct { uint64_t va, hash; uint32_t first_range, num_ranges; } fd_function;\n");
    // An array of no element is not C.
    if num_ranges == 0 {
        ranges_c.push_str("    {0, 0},\n");
    }
    if num_functions == 0 {
        functions_c.push_str("    {0, 0, 0, 0},\n");
    }
    let _ = write!(c, "const fd_code_range fd_code_ranges[] = {{\n{ranges_c}}};\n");
    let _ = write!(c, "const fd_function fd_functions[] = {{\n{functions_c}}};\n");
    let _ = writeln!(c, "const unsigned fd_num_functions = {num_functions};");
}

/// The m68k instructions a host performs: the writes of the status register, `stop`, `reset`,
/// `trap #n`, `rte` and the moves of the user stack pointer. The lifter keeps each as one unknown
/// effect (the IR has no supervisor mode and no exception frame).
fn system_op(insn: &fd_m68k::Insn) -> Option<fd_recomp::SystemOp> {
    use fd_m68k::{Ea, Op, Operand};
    use fd_recomp::{SystemOp, SystemOperand};
    let gpr = |r: u8| fd_ir::RegId(u16::from(r & 15));
    // A word operand, for the modes the emitter can read without the lifter.
    let word = |ea: Ea| {
        let at = |base, disp: i64, step| SystemOperand::Mem { base, disp, bytes: 2, step };
        Some(match ea {
            Ea::Imm(imm) => SystemOperand::Const(imm.value as u64 & 0xffff),
            Ea::D(r) => SystemOperand::Reg { reg: gpr(r), bits: 16 },
            Ea::Ind(r) => at(Some(gpr(r)), 0, 0),
            Ea::PostInc(r) => at(Some(gpr(r)), 0, 2),
            Ea::PreDec(r) => at(Some(gpr(r)), 0, -2),
            Ea::Disp(r, d) => at(Some(gpr(r)), i64::from(d), 0),
            Ea::AbsW(a) | Ea::AbsL(a) | Ea::PcDisp(a) => at(None, i64::from(a), 0),
            _ => return None,
        })
    };
    let op = |kind, operand| Some(SystemOp { kind, operand, falls_through: true });
    match (insn.op, insn.ops[0], insn.ops[1]) {
        (Op::Move, Operand::Ea(src), Operand::Sr) => op("FD_SYS_STATUS_SET", word(src)?),
        (Op::Andi, Operand::Ea(src @ Ea::Imm(_)), Operand::Sr) => op("FD_SYS_STATUS_AND", word(src)?),
        (Op::Ori, Operand::Ea(src @ Ea::Imm(_)), Operand::Sr) => op("FD_SYS_STATUS_OR", word(src)?),
        (Op::Eori, Operand::Ea(src @ Ea::Imm(_)), Operand::Sr) => op("FD_SYS_STATUS_XOR", word(src)?),
        (Op::Stop, Operand::Quick(sr), _) => op("FD_SYS_STOP", SystemOperand::Const(sr as u64 & 0xffff)),
        (Op::Reset, ..) => op("FD_SYS_RESET", SystemOperand::None),
        (Op::Trap, Operand::Quick(n), _) => {
            op("FD_SYS_EXCEPTION", SystemOperand::Const(32 + (n as u64 & 15)))
        }
        (Op::Rte, ..) => Some(SystemOp {
            kind: "FD_SYS_EXCEPTION_RETURN",
            operand: SystemOperand::None,
            falls_through: false,
        }),
        _ => None,
    }
}

/// Appends the image's initial memory to the C: one array per mapping, the table of them and the
/// entry point.
fn embed_segments(image: &fd_image::Image, c: &mut String) {
    use std::fmt::Write;
    c.push_str("\ntypedef struct { uint64_t va, size, bytes_len; const uint8_t *bytes; } fd_segment;\n");
    let mappings = image.mappings();
    for (i, m) in mappings.iter().enumerate() {
        let bytes = image.bytes_from(m.va).and_then(|b| b.get(..m.file_size as usize)).unwrap_or(&[]);
        let _ = write!(c, "static const uint8_t fd_seg{i}[] = {{");
        if bytes.is_empty() {
            c.push('0');
        }
        for (k, b) in bytes.iter().enumerate() {
            if k % 24 == 0 {
                c.push_str("\n ");
            }
            let _ = write!(c, "{b},");
        }
        c.push_str("};\n");
    }
    c.push_str("const fd_segment fd_segments[] = {\n");
    for (i, m) in mappings.iter().enumerate() {
        let len = image.bytes_from(m.va).and_then(|b| b.get(..m.file_size as usize)).map_or(0, <[u8]>::len);
        let _ = writeln!(c, "    {{{:#x}ull, {}, {len}, fd_seg{i}}},", m.va, m.mem_size);
    }
    let _ = writeln!(c, "}};\nconst unsigned fd_num_segments = {};", mappings.len());
    let _ = writeln!(c, "const uint64_t fd_entry = {:#x}ull;", image.entry().unwrap_or(0));
}
