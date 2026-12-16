//! The AmigaOS register convention as plain data over the register roots.
//!
//! Every Amiga library function names its own argument registers (the `.fd` files); what all of
//! them share is the split of the registers: `d0 d1 a0 a1` (and `fp0 fp1`) are scratch,
//! `d2`-`d7` and `a2`-`a6` are preserved, the result is in `d0`. The argument list here is that
//! scratch set, the registers a callee nothing is known about may read beyond the stack; a call
//! resolver gives a library function its own list.

use fd_ir::{AbiDesc, RegSet};

use crate::regs::*;

pub static AMIGAOS: AbiDesc = AbiDesc {
    name: "amigaos",
    isa: &ISA,
    int_args: &[D0, D1, A0, A1],
    vec_args: &[],
    args_share_positions: false,
    stack_follows_registers: false,
    int_results: &[D0, D1],
    vec_results: &[],
    callee_saved: RegSet::from_regs(&[D2, D3, D4, D5, D6, D7, A2, A3, A4, A5, A6]),
    sp: SP,
    shadow_space: 0,
    red_zone: 0,
    call_clobbers: RegSet::from_regs(&[D0, D1, A0, A1, FP0, FP1, FPSR]).union(CCR_SET),
    stack_align: 2,
    return_address_bytes: 4,
    signed_index_reaches_saves: true,
    second_result_out: true,
    link: None,
    entry_values: &[],
};

/// The write and clobber sets of a call to a callee nothing is known about: it writes the result
/// registers and clobbers the rest of the scratch state (premise P1).
pub const fn call_sets(abi: &AbiDesc) -> (RegSet, RegSet) {
    let writes = abi.call_results().intersection(abi.call_clobbers);
    (writes, abi.call_clobbers.difference(writes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_and_preserved_are_disjoint() {
        assert!(AMIGAOS.call_clobbers.intersection(AMIGAOS.callee_saved).is_empty());
        assert!(!AMIGAOS.call_clobbers.contains(SP) && !AMIGAOS.callee_saved.contains(SP));
        let (writes, clobbers) = call_sets(&AMIGAOS);
        assert!(writes.contains(D0) && !clobbers.contains(D0) && clobbers.contains(A1));
    }
}
