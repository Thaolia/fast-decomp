//! Sequences of instructions that mean more than the instructions do.

use crate::insn::{Base, Ea, Insn, Op, Operand, Size};

/// The stack pointer in the decoder's numbering (`An` is `8 + n`).
const SP: u8 = 15;

/// A call made by pushing the address to return to and the address to call, then `rts`
/// (`pea cont(pc)`, `move.l callee,-(a7)`, `rts`): `rts` enters the callee, which returns to
/// `cont`. The same as `jsr callee` followed by a jump to `cont`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReturnCall {
    /// Where the call returns to.
    pub continuation: u32,
    /// The pushed operand: the address of the callee is its value.
    pub callee: Ea,
}

/// Whether `pea`, `push` and `rts` (adjacent, in this order) are a [`ReturnCall`].
pub fn return_call(pea: &Insn, push: &Insn, rts: &Insn) -> Option<ReturnCall> {
    let Operand::Ea(Ea::PcDisp(continuation) | Ea::AbsL(continuation) | Ea::AbsW(continuation)) = pea.ops[0]
    else {
        return None;
    };
    let (Operand::Ea(callee), Operand::Ea(Ea::PreDec(SP))) = (push.ops[0], push.ops[1]) else { return None };
    let adjacent = pea.pc.wrapping_add(u32::from(pea.len)) == push.pc
        && push.pc.wrapping_add(u32::from(push.len)) == rts.pc;
    (pea.op == Op::Pea
        && matches!(push.op, Op::Move | Op::Movea)
        && push.size == Size::Long
        && rts.op == Op::Rts
        && adjacent
        && continuation % 2 == 0
        && !uses_stack_pointer(callee))
    .then_some(ReturnCall { continuation, callee })
}

/// An operand that reads or moves the stack pointer: pushing it does not push what it was.
fn uses_stack_pointer(ea: Ea) -> bool {
    match ea {
        Ea::A(r) | Ea::Ind(r) | Ea::PostInc(r) | Ea::PreDec(r) | Ea::Disp(r, _) => r == SP,
        Ea::Indexed(x) => x.base == Base::A(SP) || x.index.is_some_and(|i| i.reg == SP),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode;

    fn insns(bytes: &[u8], mut pc: u32) -> Vec<Insn> {
        let mut at = 0;
        let mut out = Vec::new();
        while at < bytes.len() {
            let insn = decode(&bytes[at..], pc).unwrap();
            at += usize::from(insn.len);
            pc += u32::from(insn.len);
            out.push(insn);
        }
        out
    }

    fn call(bytes: &[u8]) -> Option<ReturnCall> {
        let i = insns(bytes, 0x1000);
        return_call(&i[0], &i[1], &i[2])
    }

    #[test]
    fn a_pushed_return_address_and_callee_then_rts_is_a_call() {
        // pea $1010(pc) ; move.l d0,-(a7) ; rts
        let found = call(&[0x48, 0x7a, 0x00, 0x0e, 0x2f, 0x00, 0x4e, 0x75]);
        assert_eq!(found, Some(ReturnCall { continuation: 0x1010, callee: Ea::D(0) }));
        // pea $1010(pc) ; move.l a0,-(a7) ; rts
        assert!(call(&[0x48, 0x7a, 0x00, 0x0e, 0x2f, 0x08, 0x4e, 0x75]).is_some());
    }

    #[test]
    fn other_sequences_are_not() {
        // The pushed value is the stack pointer's: move.l (a7),-(a7)
        assert_eq!(call(&[0x48, 0x7a, 0x00, 0x0e, 0x2f, 0x17, 0x4e, 0x75]), None);
        // A byte push is no address: move.b d0,-(a7)
        assert_eq!(call(&[0x48, 0x7a, 0x00, 0x0e, 0x1f, 0x00, 0x4e, 0x75]), None);
        // `rtd`, not `rts`: rtd #4
        assert_eq!(call(&[0x48, 0x7a, 0x00, 0x0e, 0x2f, 0x00, 0x4e, 0x74, 0x00, 0x04]), None);
        // The first instruction pushes no address: move.l d1,-(a7) ; move.l d0,-(a7) ; rts
        assert_eq!(call(&[0x2f, 0x01, 0x2f, 0x00, 0x4e, 0x75]), None);
    }
}
