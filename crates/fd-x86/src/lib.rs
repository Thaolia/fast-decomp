//! The x86-64 lifter of fast-decomp: the register model, the two calling conventions, and
//! `lift`, which turns a `FuncGraph` and its code bytes into register-form IR.
//! See `docs/internals/X86.md`.

mod abi;
mod cx;
mod flags;
pub mod intrinsics;
mod lift;
pub mod regs;
mod sem_int;
mod sem_str;
mod sem_vec;

pub use abi::{SYSV, WIN64, call_sets};
pub use fd_ir::lift::{CallResolver, CallSpec, CodeSlice, CodeSource, LiftStats};
/// The mnemonics [`LiftScratch::unlifted`] counts by.
pub use iced_x86::Mnemonic;
pub use lift::{LiftOptions, LiftScratch, lift, lift_with};
pub use regs::ISA;
