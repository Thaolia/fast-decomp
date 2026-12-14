//! The instruction sets the pipeline decompiles, and everything it asks of one: the IR
//! descriptor, the conventions, the lifter and its scratch state, the registers some
//! conventions give a special role. The rest of the crate is ISA-neutral and reaches an ISA
//! crate only through this module.

use fd_core::{Diagnostic, FuncGraph, Va};
use fd_image::Abi;
use fd_ir::{AbiDesc, CallResolver, CodeSource, Function, IsaDesc, LiftStats, RegId, RegSet};

/// A runtime helper with its own register convention, by import name: (name, reads, clobbers
/// besides the status flags, noreturn). Everything else is preserved and nothing is written.
pub(crate) type Helper = (&'static str, &'static [RegId], &'static [RegId], bool);

/// The x86-64 helpers.
const X86_HELPERS: &[Helper] = {
    use fd_x86::regs::{R10, R11, RAX, RCX};
    &[
        // Stack probes: the size in `rax`; MSVC's uses `r10` and `r11`, mingw's saves what it uses.
        ("__chkstk", &[RAX], &[R10, R11], false),
        ("___chkstk_ms", &[RAX], &[R10, R11], false),
        ("__chkstk_ms", &[RAX], &[R10, R11], false),
        ("_alloca_probe", &[RAX], &[R10, R11], false),
        ("__alloca_probe", &[RAX], &[R10, R11], false),
        // MSVC's cookie check: the cookie in `rcx`, which it rotates; it fails into a noreturn
        // report.
        ("__security_check_cookie", &[RCX], &[RCX], false),
        ("__stack_chk_fail", &[], &[], true),
    ]
};

/// An instruction set the pipeline can lift.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Cpu {
    X86_64,
}

impl Cpu {
    /// Every supported instruction set.
    pub(crate) const ALL: [Cpu; 1] = [Cpu::X86_64];

    /// The instruction set a convention is written for; every convention the pipeline uses
    /// comes from [`Cpu::abi`].
    pub(crate) fn of(abi: &AbiDesc) -> Cpu {
        Cpu::ALL
            .into_iter()
            .find(|cpu| std::ptr::eq(cpu.isa(), abi.isa))
            .expect("the convention of a supported instruction set")
    }

    pub(crate) fn isa(self) -> &'static IsaDesc {
        match self {
            Cpu::X86_64 => &fd_x86::ISA,
        }
    }

    /// The calling convention of an image's platform. An image of an architecture without a
    /// lifter (Mach-O arm64) is refused by discovery; until then it is read with System V.
    pub(crate) fn abi(abi: Abi) -> &'static AbiDesc {
        match abi {
            Abi::Win64 => &fd_x86::WIN64,
            Abi::SysV | Abi::Darwin => &fd_x86::SYSV,
        }
    }

    /// The write and clobber sets of a call to a callee nothing is known about.
    pub(crate) fn call_sets(self, abi: &AbiDesc) -> (RegSet, RegSet) {
        match self {
            Cpu::X86_64 => fd_x86::call_sets(abi),
        }
    }

    /// Runtime helpers whose imports get their own convention instead of a prototype.
    pub(crate) fn helpers(self) -> &'static [Helper] {
        match self {
            Cpu::X86_64 => X86_HELPERS,
        }
    }

    /// The status flags, which every call clobbers.
    pub(crate) fn status_flags(self) -> RegSet {
        match self {
            Cpu::X86_64 => fd_x86::regs::STATUS_FLAG_SET,
        }
    }

    /// The register holding the base of the thread's control block, where System V keeps the
    /// stack-protector canary.
    pub(crate) fn thread_base(self) -> Option<RegId> {
        match self {
            Cpu::X86_64 => Some(fd_x86::regs::FS_BASE),
        }
    }

    /// The register a variadic call reads beyond the argument registers in a convention whose
    /// integer and vector arguments are counted apart (System V: `al`, the number of vector
    /// registers used, in `rax`).
    pub(crate) fn variadic_count(self) -> Option<RegId> {
        match self {
            Cpu::X86_64 => Some(fd_x86::regs::RAX),
        }
    }

    /// The name, in lower case, of the instruction `code` counted by [`LiftScratch::unlifted`].
    pub(crate) fn op_name(self, code: u32) -> String {
        match self {
            Cpu::X86_64 => fd_x86::Mnemonic::try_from(code as usize)
                .map_or_else(|_| format!("op{code}"), |m| format!("{m:?}").to_lowercase()),
        }
    }
}

/// The reusable state of every lifter, one per worker.
pub(crate) struct LiftScratch {
    x86: fd_x86::LiftScratch,
}

impl LiftScratch {
    pub(crate) fn new() -> LiftScratch {
        LiftScratch { x86: fd_x86::LiftScratch::new() }
    }

    /// Diagnostics of the last lift.
    pub(crate) fn diagnostics(&self) -> &[Diagnostic] {
        &self.x86.diagnostics
    }

    /// Appends the instructions that became `Unknown` since the last
    /// [`clear_unlifted`](Self::clear_unlifted), as `(code, count)`; [`Cpu::op_name`] names a
    /// code.
    pub(crate) fn unlifted(&self, out: &mut Vec<(u32, u32)>) {
        out.extend(self.x86.unlifted().iter().map(|&(m, n)| (m as u32, n)));
    }

    pub(crate) fn clear_unlifted(&mut self) {
        self.x86.clear_unlifted();
    }
}

/// What the pipeline passes to every lift besides the function.
pub(crate) struct LiftInput<'a> {
    pub abi: &'a AbiDesc,
    pub resolver: &'a dyn CallResolver,
    /// x86-64: sorted entries of functions whose whole code is `jmp rax`.
    pub through_rax: &'a [Va],
}

/// Lifts `graph` to register-form IR in `out` with the lifter of the convention's instruction set.
pub(crate) fn lift<'c>(
    graph: &FuncGraph,
    code: &impl CodeSource<'c>,
    input: &LiftInput<'_>,
    out: &mut Function,
    scratch: &mut LiftScratch,
) -> LiftStats {
    match Cpu::of(input.abi) {
        Cpu::X86_64 => {
            let options = fd_x86::LiftOptions {
                all_flags: false,
                resolver: Some(input.resolver),
                through_rax: input.through_rax,
            };
            fd_x86::lift_with(graph, code, input.abi, &options, out, &mut scratch.x86)
        }
    }
}
