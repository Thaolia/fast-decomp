//! The Motorola 68000 family for fast-decomp: a decoder for the 68000 to 68040 integer unit,
//! the 68881/68882 and 68040 FPU, and the 68030/68040 MMU and cache instructions, with the
//! text of an instruction in Motorola syntax. See `docs/internals/M68K.md`.

mod decode;
mod fmt;
mod insn;

pub use decode::{Error, ctrl_name, decode};
pub use fmt::write_insn;
pub use insn::*;
