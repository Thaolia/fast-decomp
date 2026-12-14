//! The interface between a lifter and its caller, shared by every ISA crate: where the code
//! bytes come from, and what the caller knows about each call site.

use fd_core::Va;

use crate::{RegId, RegSet};

/// Where the lifter reads code bytes from.
pub trait CodeSource<'c> {
    /// The `len` bytes at `va`, or `None` when they are not all available.
    fn code(&self, va: Va, len: usize) -> Option<&'c [u8]>;
}

impl<'c, F: Fn(Va, usize) -> Option<&'c [u8]>> CodeSource<'c> for F {
    fn code(&self, va: Va, len: usize) -> Option<&'c [u8]> {
        self(va, len)
    }
}

/// A contiguous piece of code at a known address.
#[derive(Clone, Copy, Debug)]
pub struct CodeSlice<'a> {
    pub base: Va,
    pub bytes: &'a [u8],
}

impl<'c> CodeSource<'c> for CodeSlice<'c> {
    fn code(&self, va: Va, len: usize) -> Option<&'c [u8]> {
        let start = usize::try_from(va.checked_offset_from(self.base)?).ok()?;
        self.bytes.get(start..start.checked_add(len)?)
    }
}

/// What is known about one call or tail call, replacing the ABI's defaults (see
/// [`CallResolver`]).
#[derive(Clone, Copy, Debug)]
pub struct CallSpec<'a> {
    /// The registers the callee may read, in snapshot order. The stack pointer is added at the
    /// end when it is missing; a tail call also lists the callee-saved registers.
    pub reads: &'a [RegId],
    /// Registers the callee gives a meaningful value (its results).
    pub writes: RegSet,
    /// Registers the callee may change without leaving anything meaningful in them. A register
    /// in neither set is preserved across the call. The status flags are always clobbered (no
    /// convention preserves them, and flag liveness assumes it).
    pub clobbers: RegSet,
    /// The callee does not return.
    pub noreturn: bool,
}

/// Supplies better facts than the ABI for the calls of a function, for instance from the
/// summaries of callees processed earlier (ARCHITECTURE.md lesson 5: compilers keep values in
/// caller-saved registers across calls to local functions that do not touch them).
pub trait CallResolver {
    /// Asked once per `call` and per tail call: `site` is the address of the instruction that
    /// calls or leaves the function (for a fall-through into the next function, the block's
    /// last instruction), `target` the static callee when known, `tail` whether it is a tail
    /// call. `None` keeps the ABI's defaults.
    fn resolve(&self, site: Va, target: Option<Va>, tail: bool) -> Option<CallSpec<'_>>;
}

/// What one call of an ISA crate's `lift` did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LiftStats {
    /// Machine instructions decoded and lifted.
    pub machine_insts: u32,
    /// Of those: lifted to exact IR.
    pub exact: u32,
    /// Lifted with a named intrinsic.
    pub intrinsic: u32,
    /// Became an `Unknown` effect.
    pub unknown: u32,
    /// IR instructions emitted.
    pub ir_insts: u32,
    /// IR blocks (graph blocks plus synthetic ones).
    pub ir_blocks: u32,
}

impl LiftStats {
    pub fn add(&mut self, other: &LiftStats) {
        self.machine_insts += other.machine_insts;
        self.exact += other.exact;
        self.intrinsic += other.intrinsic;
        self.unknown += other.unknown;
        self.ir_insts += other.ir_insts;
        self.ir_blocks += other.ir_blocks;
    }
}
