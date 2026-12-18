//! Where an instruction keeps the extension words of its operands, and which of them a lift
//! reads from memory because the program rewrites them.
//!
//! Hand-written 68000 code stores into its own operands: `move.w d1,patch+2` ahead of
//! `patch: move.w #0,d3`. The bytes a memory snapshot holds there are one value among those the
//! program writes. A snapshot names such bytes (*volatile*), and an operand whose extension words
//! hold one is lifted as a load of those words when the instruction runs, not as the constant of
//! the snapshot.

use crate::insn::{Ea, Flow, Insn, Op, Operand, Size};

/// The extension words of one operand: their offset from the operation word and their length,
/// in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    pub offset: u8,
    pub len: u8,
}

/// The bytes of extension words the effective address takes in an instruction of `size`; `None`
/// for a mode whose length the 68020 full format makes variable.
fn extension_len(ea: Ea, size: Size) -> Option<u8> {
    Some(match ea {
        Ea::D(_) | Ea::A(_) | Ea::Ind(_) | Ea::PostInc(_) | Ea::PreDec(_) => 0,
        Ea::Disp(..) | Ea::AbsW(_) | Ea::PcDisp(_) => 2,
        Ea::AbsL(_) => 4,
        Ea::Indexed(x) if !x.full && x.mem.is_none() => 2,
        Ea::Indexed(_) => return None,
        // A byte immediate is the low byte of a word.
        Ea::Imm(_) => match size {
            Size::Byte | Size::Word => 2,
            Size::Long => 4,
            _ => return None,
        },
    })
}

/// The extension words of the first two operands, for an instruction whose only extension words
/// are those of its operands' effective addresses, the source's first (`move`, `lea`, the
/// arithmetic and logic operations and their immediate forms). `None` for any other: one with a
/// word of its own before them (`movem`'s mask, a static bit number, a branch displacement) or
/// in a 68020 form.
pub fn operand_fields(insn: &Insn) -> Option<[Option<Field>; 2]> {
    let mut fields = [None, None];
    let mut offset = 2u8;
    for (k, op) in insn.ops.iter().enumerate() {
        let len = match *op {
            Operand::Ea(ea) if k < 2 => extension_len(ea, insn.size)?,
            Operand::Ea(_) => return None,
            _ => 0,
        };
        if len != 0 {
            fields[k] = Some(Field { offset, len });
            offset += len;
        }
    }
    (offset == insn.len).then_some(fields)
}

/// `[start, end)` holds one of the `volatile` ranges' bytes (`(address, size)`, sorted).
pub fn is_volatile(volatile: &[(u64, u64)], start: u64, end: u64) -> bool {
    let at = volatile.partition_point(|&(va, size)| va + size <= start);
    volatile.get(at).is_some_and(|&(va, _)| va < end)
}

/// The operands of `insn` a lift reads from memory when it runs, given the `volatile` bytes of the
/// image, and whether a volatile byte of the instruction is in none of them (then the snapshot's
/// bytes are not what runs, and nothing the lift produces says so: the caller must refuse the
/// instruction). An operand is read from memory when it is an immediate, an absolute address or
/// a displacement from a register or from the PC; an indexed mode, an instruction that
/// transfers control and two operands that are the same are not. The data of a `moveq`, the low
/// byte of its operation word, is read from memory too.
pub fn dynamic_fields(insn: &Insn, volatile: &[(u64, u64)]) -> ([Option<Field>; 2], bool) {
    let pc = u64::from(insn.pc);
    if !is_volatile(volatile, pc, pc + u64::from(insn.len)) {
        return ([None, None], false);
    }
    let mut dynamic = [None, None];
    let supported = insn.flow == Flow::Next && insn.ops[0] != insn.ops[1];
    let fields = if insn.op == Op::Moveq {
        Some([Some(Field { offset: 1, len: 1 }), None])
    } else {
        operand_fields(insn)
    };
    if let (true, Some(fields)) = (supported, fields) {
        for k in 0..2 {
            let Some(field) = fields[k] else { continue };
            let start = pc + u64::from(field.offset);
            let indexed = matches!(insn.ops[k], Operand::Ea(Ea::Indexed(_)));
            if indexed || !is_volatile(volatile, start, start + u64::from(field.len)) {
                continue;
            }
            dynamic[k] = Some(field);
        }
    }
    // Every volatile byte of the instruction is in a dynamic field, or one is left over.
    let mut volatile_bytes = 0u64;
    for &(va, size) in volatile {
        let (start, end) = (va.max(pc), (va + size).min(pc + u64::from(insn.len)));
        volatile_bytes += end.saturating_sub(start);
    }
    let mut in_fields = 0u64;
    for field in dynamic.iter().flatten() {
        let start = pc + u64::from(field.offset);
        for &(va, size) in volatile {
            let (a, b) = (va.max(start), (va + size).min(start + u64::from(field.len)));
            in_fields += b.saturating_sub(a);
        }
    }
    (dynamic, in_fields != volatile_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(bytes: &[u8]) -> Insn {
        crate::decode(bytes, 0x1000).expect("decodes")
    }

    #[test]
    fn the_source_words_come_before_the_destination_words() {
        // move.w #$1234,$00005678.l
        let insn = decode(&[0x33, 0xfc, 0x12, 0x34, 0x00, 0x00, 0x56, 0x78]);
        assert_eq!(
            operand_fields(&insn),
            Some([Some(Field { offset: 2, len: 2 }), Some(Field { offset: 4, len: 4 })])
        );
        // move.w #0,d3: one field; moveq #1,d0 and rts: none.
        assert_eq!(
            operand_fields(&decode(&[0x36, 0x3c, 0, 0])),
            Some([Some(Field { offset: 2, len: 2 }), None])
        );
        assert_eq!(operand_fields(&decode(&[0x70, 0x01])), Some([None, None]));
        // addi.l #$10000,d0: a long immediate.
        assert_eq!(
            operand_fields(&decode(&[0x06, 0x80, 0x00, 0x01, 0x00, 0x00])),
            Some([Some(Field { offset: 2, len: 4 }), None])
        );
    }

    #[test]
    fn an_instruction_with_a_word_of_its_own_has_no_operand_fields() {
        // movem.l d0-d7/a0-a6,-(a7): the mask. btst #6,$bfe001.l: the bit number. bne.w: the displacement.
        assert_eq!(operand_fields(&decode(&[0x48, 0xe7, 0xff, 0xfe])), None);
        assert_eq!(operand_fields(&decode(&[0x08, 0x39, 0x00, 0x06, 0x00, 0xbf, 0xe0, 0x01])), None);
        assert_eq!(operand_fields(&decode(&[0x66, 0x00, 0x00, 0x10])), None);
    }

    #[test]
    fn an_operand_that_holds_a_volatile_byte_is_dynamic() {
        // 1000: move.w #$1234,$00005678.l
        let insn = decode(&[0x33, 0xfc, 0x12, 0x34, 0x00, 0x00, 0x56, 0x78]);
        let (imm, abs) = (Some(Field { offset: 2, len: 2 }), Some(Field { offset: 4, len: 4 }));
        assert_eq!(dynamic_fields(&insn, &[]), ([None, None], false));
        assert_eq!(dynamic_fields(&insn, &[(0x1008, 2)]), ([None, None], false), "the next instruction's");
        assert_eq!(dynamic_fields(&insn, &[(0x1002, 2)]), ([imm, None], false));
        assert_eq!(dynamic_fields(&insn, &[(0x1003, 1)]), ([imm, None], false), "one byte of the word");
        assert_eq!(dynamic_fields(&insn, &[(0x1002, 2), (0x1006, 2)]), ([imm, abs], false));
        // The operation word cannot be read at run time.
        assert_eq!(dynamic_fields(&insn, &[(0x1000, 2)]), ([None, None], true));
        assert_eq!(dynamic_fields(&insn, &[(0x1000, 4)]), ([imm, None], true));
    }

    #[test]
    fn the_data_byte_of_a_moveq_is_dynamic() {
        // 1000: moveq #$51,d0. The data is the low byte of the operation word.
        let insn = decode(&[0x70, 0x51]);
        let data = Some(Field { offset: 1, len: 1 });
        assert_eq!(dynamic_fields(&insn, &[]), ([None, None], false));
        assert_eq!(dynamic_fields(&insn, &[(0x1001, 1)]), ([data, None], false));
        // The operation and the register are in the other byte, which cannot be read at run time.
        assert_eq!(dynamic_fields(&insn, &[(0x1000, 1)]), ([None, None], true));
        assert_eq!(dynamic_fields(&insn, &[(0x1000, 2)]), ([data, None], true));
    }

    #[test]
    fn what_cannot_be_read_at_run_time_is_left_over() {
        // jmp $00002000.l: where control goes is discovery's, not the lift's.
        let jump = decode(&[0x4e, 0xf9, 0x00, 0x00, 0x20, 0x00]);
        assert_eq!(dynamic_fields(&jump, &[(0x1002, 4)]), ([None, None], true));
        // movem.w (a7)+,d0-d1: the mask.
        let movem = decode(&[0x4c, 0x9f, 0x00, 0x03]);
        assert_eq!(dynamic_fields(&movem, &[(0x1002, 2)]), ([None, None], true));
        // move.w $2000.w,$2000.w: which of the two a use means is not told apart.
        let same = decode(&[0x31, 0xf8, 0x20, 0x00, 0x20, 0x00]);
        assert_eq!(dynamic_fields(&same, &[(0x1002, 2)]), ([None, None], true));
    }
}
