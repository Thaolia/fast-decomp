//! The fast-decomp IR: data model, builder, text form, verifier, evaluation function and
//! interpreter. `docs/internals/IR.md` is the normative description; this crate implements it.

mod builder;
mod cfg;
mod eval;
mod function;
mod interp;
mod isa;
pub mod lift;
mod ops;
pub mod softx80;
mod text;
mod types;
mod uses;
mod value;
mod verify;

pub use builder::Builder;
pub use cfg::{Cfg, DomTree};
pub use eval::{eval, eval_small};
pub use function::{
    Block, Edge, EdgeData, Form, Function, Inst, InstData, InstIter, SYNTHETIC, Site, SiteData,
};
pub use interp::{
    Access, Effect, EffectKind, Event, EventKind, HashOracle, Interp, Memory, Oracle, RegState, RunStats,
    Trace, TraceCompare,
};
pub use isa::{AbiDesc, Endian, IntrinsicDesc, IsaDesc, RegClass, RegDesc, RegId, RegSet, test_isa};
pub use lift::{CallResolver, CallSpec, CodeSlice, CodeSource, LiftStats};
pub use ops::{
    FToIMode, FloatCC, FxFn, IntCC, MemEffect, MinMaxKind, Op, RoundMode, Shape, SubKind, TrapKind,
    UndefReason, UnknownReason,
};
pub use text::{ParseError, parse, parse_into, print, print_canonical};
pub use types::{Lane, Sub, Ty};
pub use uses::Uses;
pub use value::Value;
pub use verify::{Rule, Verifier, Violation, check_inst, verify};

pub use fd_core::Va;
