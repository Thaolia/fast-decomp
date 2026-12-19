//! The Motorola 68000 family for fast-decomp: a decoder for the 68000 to 68040 integer unit,
//! the 68881/68882 and 68040 FPU, and the 68030/68040 MMU and cache instructions, with the
//! text of an instruction in Motorola syntax; the register model, the AmigaOS convention and the
//! lifter to the IR. See `docs/internals/M68K.md`.

mod abi;
mod decode;
mod fields;
mod fmt;
mod fpu;
mod idiom;
mod insn;
mod lift;
mod model;
pub mod regs;
mod sem;

pub use abi::{AMIGAOS, call_sets};
pub use decode::{Error, ctrl_name, decode, decode_for, lacks};
pub use fd_ir::lift::{CallResolver, CallSpec, CodeSlice, CodeSource, LiftStats};
pub use fields::{Field, dynamic_fields, is_volatile, operand_fields};
pub use fmt::{op_name, write_insn};
pub use idiom::{ReturnCall, return_call};
pub use insn::*;
pub use lift::{LiftOptions, LiftScratch, lift};
pub use model::{Fault, Model, UnknownModel, fault};
pub use regs::ISA;
