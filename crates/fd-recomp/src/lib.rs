//! A C backend: the register-form IR of a function, as C that does what the reference interpreter
//! does (`fd_ir::eval_small` is the specification of every operation), plus a dispatcher over the
//! functions emitted and a small runtime header ([`RUNTIME_HEADER`]).
//!
//! The emitted code is mechanical, not readable: one C function per IR function, one `uint64_t`
//! per IR value (an `unsigned __int128` for the values of 65 to 128 bits), `goto` for control
//! flow, the machine registers in `fd_state::r` (`fd_state::w` for those wider than 64 bits). Memory, traps,
//! operations the backend does not translate and jumps to unknown addresses go through hooks the
//! embedder defines (`runtime/fd_recomp.h`). `docs/internals/RECOMP.md` is the description.

mod emit;

pub use emit::{
    Context, Report, SystemOp, SystemOperand, emit_dispatch, emit_function, emit_prototypes, function_name,
};

/// The runtime every emitted file includes: the state, the hooks, the operations C lacks.
pub const RUNTIME_HEADER: &str = include_str!("../runtime/fd_recomp.h");

/// The text a file starts with: the number of registers, the stack pointer's number and the size of
/// a pointer in bytes, then the runtime header.
pub fn file_prologue(num_regs: usize, sp: usize, ptr_bytes: usize) -> String {
    format!(
        "#define FD_NREGS {num_regs}\n#define FD_SP {sp}\n#define FD_PTR_BYTES {ptr_bytes}\n{RUNTIME_HEADER}\n"
    )
}
