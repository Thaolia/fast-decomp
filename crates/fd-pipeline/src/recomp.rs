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

impl Session {
    /// Recompiles every function of the image to C. Only the m68k is implemented.
    pub fn recompile(&self) -> Result<Recompiled, String> {
        self.recompile_with(false)
    }

    /// [`Session::recompile`]; with `embed_image` the C also holds the image's initial memory
    /// (relocations applied): `fd_segments`, `fd_num_segments` and the entry point `fd_entry`,
    /// so that a program needs no file at run time.
    pub fn recompile_with(&self, embed_image: bool) -> Result<Recompiled, String> {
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
        let insn_len = |va: u64| {
            let bytes = image.bytes_from(va)?;
            fd_m68k::decode(bytes, va as u32).ok().map(|i| u32::from(i.len))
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
            fd_recomp::emit_function(func, &fd_recomp::function_name(f.entry().0), &ctx, &mut c, &mut report);
            functions += 1;
        }
        fd_recomp::emit_dispatch(&entries, &mut c);
        if embed_image {
            embed_segments(image, &mut c);
        }
        let unsupported = report.unsupported.into_iter().map(|(va, what)| (va.0, what)).collect();
        Ok(Recompiled { c, functions, unsupported })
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
