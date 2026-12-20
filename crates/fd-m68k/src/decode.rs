//! The decoder: one instruction of the 68000 family (68000 to 68040 integer unit, 68881/68882
//! and 68040 FPU, 68030 and 68040 MMU and cache instructions) from big-endian bytes.
//!
//! The encoding follows the M68000 Family Programmer's Reference Manual. The decoder accepts
//! the union of the family (an instruction a 68000 does not have decodes as its 68020+
//! meaning) and refuses every encoding the manual reserves or that names an effective address
//! the instruction does not allow, so that data is not taken for code.

use crate::insn::*;
use crate::model::{Model, lacks_before_68020};

/// Why bytes do not decode.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// The bytes end inside the instruction.
    Truncated,
    /// No instruction has this encoding (or it names a mode the instruction does not allow).
    Invalid,
}

// Effective-address categories as masks over the twelve mode classes below.
const M_D: u16 = 1 << 0;
const M_A: u16 = 1 << 1;
const M_IND: u16 = 1 << 2;
const M_POST: u16 = 1 << 3;
const M_PRE: u16 = 1 << 4;
const M_DISP: u16 = 1 << 5;
const M_IDX: u16 = 1 << 6;
const M_ABSW: u16 = 1 << 7;
const M_ABSL: u16 = 1 << 8;
const M_PCD: u16 = 1 << 9;
const M_PCX: u16 = 1 << 10;
const M_IMM: u16 = 1 << 11;

const ALL: u16 = 0xfff;
const DATA: u16 = ALL & !M_A;
const MEM: u16 = ALL & !(M_D | M_A);
const CTRL: u16 = M_IND | M_DISP | M_IDX | M_ABSW | M_ABSL | M_PCD | M_PCX;
const ALT: u16 = M_D | M_A | M_IND | M_POST | M_PRE | M_DISP | M_IDX | M_ABSW | M_ABSL;
const DALT: u16 = ALT & !M_A;
const MALT: u16 = ALT & !(M_D | M_A);
const CALT: u16 = CTRL & ALT;

/// The class of a mode/register field pair, as a bit of the masks above.
const fn class(mode: u16, reg: u16) -> u16 {
    match mode {
        0 => M_D,
        1 => M_A,
        2 => M_IND,
        3 => M_POST,
        4 => M_PRE,
        5 => M_DISP,
        6 => M_IDX,
        _ => match reg {
            0 => M_ABSW,
            1 => M_ABSL,
            2 => M_PCD,
            3 => M_PCX,
            4 => M_IMM,
            _ => 0,
        },
    }
}

type R<T> = Result<T, Error>;

/// Decodes the instruction at the start of `bytes`, whose first byte is at address `pc`, with
/// the union of the family ([`Model::M68020Plus`]).
pub fn decode(bytes: &[u8], pc: u32) -> Result<Insn, Error> {
    decode_for(Model::M68020Plus, bytes, pc)
}

/// [`decode`] for CPU `model`. With [`Model::M68000`] or [`Model::M68010`] a word the CPU lacks is
/// `Err(Error::Invalid)`, and what it reads differently from the family is read its way: an
/// index extension word is always the brief format (the 68000 and 68010 ignore bit 8 and the
/// scale), and a branch whose 8-bit displacement is `$FF` has the displacement -1. A 68010
/// `bkpt` does not go on ([`Flow::Undefined`]).
pub fn decode_for(model: Model, bytes: &[u8], pc: u32) -> Result<Insn, Error> {
    let mut d = Decoder { bytes, pc, pos: 0, model };
    let word = d.word()?;
    let mut insn = Insn {
        pc,
        len: 0,
        op: Op::Nop,
        size: Size::None,
        cond: Cond::T,
        fcond: 0,
        ops: [Operand::None; 4],
        flow: Flow::Next,
    };
    d.instruction(word, &mut insn)?;
    insn.len = d.pos as u8;
    if model.before_68020() && lacks_before_68020(model, &insn, word) {
        return Err(Error::Invalid);
    }
    // A 68010 that has no breakpoint hardware takes the illegal-instruction exception at `bkpt`
    // (the acknowledge cycle gets no instruction word): nothing after it runs, as at a word the
    // 68000 lacks, and the lifter makes it a trap of kind `bp`.
    if model == Model::M68010 && insn.op == Op::Bkpt {
        insn.flow = Flow::Undefined;
    }
    Ok(insn)
}

/// Whether `model` lacks the instruction at the start of `bytes` (at address `pc`): the union of
/// the family decodes it and the model does not. For [`Model::M68000`], a word a 68000 takes its
/// illegal-instruction exception on, which the lifter turns into a trap of kind `illegal`; it
/// is never so for the default model. A word invalid in the family too is not "lacked": it is
/// not an instruction on any model.
pub fn lacks(model: Model, bytes: &[u8], pc: u32) -> bool {
    model != Model::M68020Plus && decode(bytes, pc).is_ok() && decode_for(model, bytes, pc).is_err()
}

struct Decoder<'a> {
    bytes: &'a [u8],
    pc: u32,
    pos: usize,
    model: Model,
}

const fn size2(bits: u16) -> Option<Size> {
    match bits & 3 {
        0 => Some(Size::Byte),
        1 => Some(Size::Word),
        2 => Some(Size::Long),
        _ => None,
    }
}

impl Decoder<'_> {
    fn word(&mut self) -> R<u16> {
        let b = self.bytes.get(self.pos..self.pos + 2).ok_or(Error::Truncated)?;
        self.pos += 2;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn long(&mut self) -> R<u32> {
        let hi = self.word()?;
        let lo = self.word()?;
        Ok(u32::from(hi) << 16 | u32::from(lo))
    }

    /// The address of the next unread byte.
    fn here(&self) -> u32 {
        self.pc.wrapping_add(self.pos as u32)
    }

    /// The effective address of `mode`/`reg` (the low six bits of `field`: mode in 5..3, register
    /// in 2..0), if its class is in `allowed`; reads its extension words. `size` is the size of
    /// an immediate.
    fn ea(&mut self, field: u16, allowed: u16, size: Size) -> R<Ea> {
        let (mode, reg) = ((field >> 3) & 7, field & 7);
        let c = class(mode, reg);
        if c & allowed == 0 {
            return Err(Error::Invalid);
        }
        let r = reg as u8;
        Ok(match c {
            M_D => Ea::D(r),
            M_A => Ea::A(r + 8),
            M_IND => Ea::Ind(r + 8),
            M_POST => Ea::PostInc(r + 8),
            M_PRE => Ea::PreDec(r + 8),
            M_DISP => Ea::Disp(r + 8, self.word()? as i16),
            M_IDX => Ea::Indexed(self.indexed(Base::A(r + 8))?),
            M_ABSW => Ea::AbsW(self.word()? as i16 as i32 as u32),
            M_ABSL => Ea::AbsL(self.long()?),
            M_PCD => {
                let at = self.here();
                Ea::PcDisp(at.wrapping_add(self.word()? as i16 as i32 as u32))
            }
            M_PCX => {
                let at = self.here();
                Ea::Indexed(self.indexed(Base::Pc(at))?)
            }
            _ => Ea::Imm(self.imm(size)?),
        })
    }

    fn imm(&mut self, size: Size) -> R<Imm> {
        let value = match size {
            Size::Byte | Size::Word => u128::from(self.word()?),
            Size::Long | Size::Single => u128::from(self.long()?),
            Size::Double => u128::from(self.long()?) << 32 | u128::from(self.long()?),
            Size::Extended | Size::Packed => {
                let a = u128::from(self.long()?);
                let b = u128::from(self.long()?);
                let c = u128::from(self.long()?);
                a << 64 | b << 32 | c
            }
            Size::None => return Err(Error::Invalid),
        };
        Ok(Imm { value })
    }

    /// The extension of an indexed mode with base `base` (the brief format, or the 68020 full
    /// format with its base and outer displacements).
    fn indexed(&mut self, base: Base) -> R<Indexed> {
        let ext = self.word()?;
        let index_reg = ((ext >> 12) & 15) as u8;
        let brief_only = self.model.before_68020();
        let scale = if brief_only { 1 } else { 1 << ((ext >> 9) & 3) };
        let index = Index { reg: index_reg, long: ext & 0x0800 != 0, scale };
        if ext & 0x0100 == 0 || brief_only {
            return Ok(Indexed {
                base,
                index: Some(index),
                disp: i32::from(ext as u8 as i8),
                mem: None,
                full: false,
            });
        }
        if ext & 0x0008 != 0 {
            return Err(Error::Invalid);
        }
        let base = match (ext & 0x0080 != 0, base) {
            (false, base) => base,
            (true, Base::Pc(_)) => Base::ZPc,
            (true, _) => Base::None,
        };
        let index_suppressed = ext & 0x0040 != 0;
        let disp = match (ext >> 4) & 3 {
            0 => return Err(Error::Invalid),
            1 => 0,
            2 => i32::from(self.word()? as i16),
            _ => self.long()? as i32,
        };
        let iis = ext & 7;
        let (indirect, post, outer_size) = match (index_suppressed, iis) {
            (_, 0) => (false, false, 0),
            (false, 1..=3) => (true, false, iis),
            (false, 5..=7) => (true, true, iis - 4),
            (true, 1..=3) => (true, false, iis),
            _ => return Err(Error::Invalid),
        };
        let mem = if indirect {
            let outer = match outer_size {
                1 => 0,
                2 => i32::from(self.word()? as i16),
                _ => self.long()? as i32,
            };
            Some(MemIndirect { post_index: post, outer })
        } else {
            None
        };
        Ok(Indexed { base, index: (!index_suppressed).then_some(index), disp, mem, full: true })
    }

    fn instruction(&mut self, w: u16, i: &mut Insn) -> R<()> {
        match w >> 12 {
            0x0 => self.line0(w, i),
            0x1..=0x3 => self.mov(w, i),
            0x4 => self.line4(w, i),
            0x5 => self.line5(w, i),
            0x6 => self.branch(w, i),
            0x7 => {
                if w & 0x0100 != 0 {
                    return Err(Error::Invalid);
                }
                let ops = [
                    Operand::Quick(i32::from(w as u8 as i8)),
                    Operand::Ea(Ea::D(((w >> 9) & 7) as u8)),
                    Operand::None,
                ];
                Self::set(i, Op::Moveq, Size::Long, ops);
                Ok(())
            }
            0x8 => self.line8(w, i),
            0x9 | 0xd => self.add_sub(w, i),
            0xa => {
                i.op = Op::Illegal;
                i.flow = Flow::Undefined;
                Err(Error::Invalid)
            }
            0xb => self.line_b(w, i),
            0xc => self.line_c(w, i),
            0xe => self.line_e(w, i),
            _ => self.line_f(w, i),
        }
    }

    fn set(i: &mut Insn, op: Op, size: Size, ops: [Operand; 3]) {
        i.op = op;
        i.size = size;
        i.ops = [ops[0], ops[1], ops[2], Operand::None];
    }

    // ---- line 0: immediates, bit operations, movep, moves, cas, chk2/cmp2 ----

    fn line0(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let ea = w & 0x3f;
        if w & 0x0100 != 0 {
            // Dynamic bit operations and movep.
            let dn = ((w >> 9) & 7) as u8;
            if (w >> 3) & 7 == 1 {
                let opmode = (w >> 6) & 7;
                let size = if opmode & 1 == 0 { Size::Word } else { Size::Long };
                let mem = Operand::Ea(Ea::Disp((w & 7) as u8 + 8, self.word()? as i16));
                let ops = if opmode & 2 == 0 {
                    [mem, Operand::Ea(Ea::D(dn)), Operand::None]
                } else {
                    [Operand::Ea(Ea::D(dn)), mem, Operand::None]
                };
                Self::set(i, Op::Movep, size, ops);
                return Ok(());
            }
            let kind = (w >> 6) & 3;
            let op = [Op::Btst, Op::Bchg, Op::Bclr, Op::Bset][kind as usize];
            let allowed = if kind == 0 { DATA } else { DALT };
            let target = self.ea(ea, allowed, Size::Byte)?;
            let size = if matches!(target, Ea::D(_)) { Size::Long } else { Size::Byte };
            Self::set(i, op, size, [Operand::Ea(Ea::D(dn)), Operand::Ea(target), Operand::None]);
            return Ok(());
        }
        let group = (w >> 9) & 7;
        let sz = (w >> 6) & 3;
        if group == 4 {
            // Static bit operations: the bit number in an extension word.
            let kind = sz;
            let op = [Op::Btst, Op::Bchg, Op::Bclr, Op::Bset][kind as usize];
            let bit = self.word()?;
            if bit & 0xff00 != 0 {
                return Err(Error::Invalid);
            }
            let allowed = if kind == 0 { DATA & !M_IMM } else { DALT };
            let target = self.ea(ea, allowed, Size::Byte)?;
            let size = if matches!(target, Ea::D(_)) { Size::Long } else { Size::Byte };
            Self::set(i, op, size, [Operand::Quick(i32::from(bit)), Operand::Ea(target), Operand::None]);
            return Ok(());
        }
        if sz == 3 {
            return match group {
                0..=2 => {
                    // chk2/cmp2
                    let size = size2(group).ok_or(Error::Invalid)?;
                    let ext = self.word()?;
                    if ext & 0x07ff != 0 {
                        return Err(Error::Invalid);
                    }
                    let target = self.ea(ea, CTRL, size)?;
                    let op = if ext & 0x0800 != 0 { Op::Chk2 } else { Op::Cmp2 };
                    let reg = (ext >> 12) as u8;
                    Self::set(i, op, size, [Operand::Ea(target), Operand::Ea(reg_ea(reg)), Operand::None]);
                    Ok(())
                }
                5..=7 => self.cas(w, i),
                _ => Err(Error::Invalid),
            };
        }
        let op = match group {
            0 => Op::Ori,
            1 => Op::Andi,
            2 => Op::Subi,
            3 => Op::Addi,
            5 => Op::Eori,
            6 => Op::Cmpi,
            _ => return self.moves(w, i),
        };
        let size = size2(sz).ok_or(Error::Invalid)?;
        // To CCR and to SR.
        if ea == 0x3c && matches!(op, Op::Ori | Op::Andi | Op::Eori) {
            let special = match size {
                Size::Byte => Operand::Ccr,
                Size::Word => Operand::Sr,
                _ => return Err(Error::Invalid),
            };
            let imm = self.imm(size)?;
            // The byte of a CCR immediate is the low byte of its word; the high byte is zero.
            if size == Size::Byte && imm.value > 0xff {
                return Err(Error::Invalid);
            }
            Self::set(i, op, size, [Operand::Ea(Ea::Imm(imm)), special, Operand::None]);
            return Ok(());
        }
        let imm = self.imm(size)?;
        // cmpi accepts PC-relative destinations from the 68020 on.
        let allowed = if op == Op::Cmpi { DATA & !M_IMM } else { DALT };
        let target = self.ea(ea, allowed, size)?;
        Self::set(i, op, size, [Operand::Ea(Ea::Imm(imm)), Operand::Ea(target), Operand::None]);
        Ok(())
    }

    fn moves(&mut self, w: u16, i: &mut Insn) -> R<()> {
        if (w >> 8) & 0xf != 0xe {
            return Err(Error::Invalid);
        }
        let size = size2(w >> 6).ok_or(Error::Invalid)?;
        let ext = self.word()?;
        if ext & 0x07ff != 0 {
            return Err(Error::Invalid);
        }
        let target = self.ea(w & 0x3f, MALT, size)?;
        let reg = Operand::Ea(reg_ea((ext >> 12) as u8));
        let ops = if ext & 0x0800 != 0 {
            [reg, Operand::Ea(target), Operand::None]
        } else {
            [Operand::Ea(target), reg, Operand::None]
        };
        Self::set(i, Op::Moves, size, ops);
        Ok(())
    }

    fn cas(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let size = match (w >> 9) & 3 {
            1 => Size::Byte,
            2 => Size::Word,
            3 => Size::Long,
            _ => return Err(Error::Invalid),
        };
        if w & 0x3f == 0x3c {
            // cas2 (word and long only).
            if size == Size::Byte {
                return Err(Error::Invalid);
            }
            let e1 = self.word()?;
            let e2 = self.word()?;
            if e1 & 0x0e38 != 0 || e2 & 0x0e38 != 0 {
                return Err(Error::Invalid);
            }
            let dc = Operand::Pair((e1 & 7) as u8, (e2 & 7) as u8);
            let du = Operand::Pair(((e1 >> 6) & 7) as u8, ((e2 >> 6) & 7) as u8);
            let rn = Operand::IndPair((e1 >> 12) as u8, (e2 >> 12) as u8);
            Self::set(i, Op::Cas2, size, [dc, du, rn]);
            return Ok(());
        }
        let ext = self.word()?;
        if ext & 0xfe38 != 0 {
            return Err(Error::Invalid);
        }
        let target = self.ea(w & 0x3f, MALT, size)?;
        Self::set(
            i,
            Op::Cas,
            size,
            [
                Operand::Ea(Ea::D((ext & 7) as u8)),
                Operand::Ea(Ea::D(((ext >> 6) & 7) as u8)),
                Operand::Ea(target),
            ],
        );
        Ok(())
    }

    // ---- lines 1 to 3: move ----

    fn mov(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let size = match w >> 12 {
            1 => Size::Byte,
            2 => Size::Long,
            _ => Size::Word,
        };
        let dst_mode = (w >> 6) & 7;
        let dst_field = dst_mode << 3 | (w >> 9) & 7;
        let allowed_src = if size == Size::Byte { ALL & !M_A } else { ALL };
        let src = self.ea(w & 0x3f, allowed_src, size)?;
        if dst_mode == 1 {
            if size == Size::Byte {
                return Err(Error::Invalid);
            }
            let dst = self.ea(dst_field, M_A, size)?;
            Self::set(i, Op::Movea, size, [Operand::Ea(src), Operand::Ea(dst), Operand::None]);
            return Ok(());
        }
        let dst = self.ea(dst_field, DALT, size)?;
        Self::set(i, Op::Move, size, [Operand::Ea(src), Operand::Ea(dst), Operand::None]);
        Ok(())
    }

    // ---- line 4: miscellaneous ----

    fn line4(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let ea = w & 0x3f;
        if w & 0x0100 != 0 {
            let an = ((w >> 9) & 7) as u8;
            return match (w >> 6) & 3 {
                3 => {
                    if w & 0x0e38 == 0x0800 {
                        // extb.l
                        Self::set(
                            i,
                            Op::Extb,
                            Size::Long,
                            [Operand::Ea(Ea::D((w & 7) as u8)), Operand::None, Operand::None],
                        );
                        return Ok(());
                    }
                    let src = self.ea(ea, CTRL, Size::Long)?;
                    Self::set(
                        i,
                        Op::Lea,
                        Size::Long,
                        [Operand::Ea(src), Operand::Ea(Ea::A(an + 8)), Operand::None],
                    );
                    Ok(())
                }
                2 | 0 => {
                    let size = if (w >> 6) & 3 == 2 { Size::Word } else { Size::Long };
                    let src = self.ea(ea, DATA, size)?;
                    Self::set(i, Op::Chk, size, [Operand::Ea(src), Operand::Ea(Ea::D(an)), Operand::None]);
                    Ok(())
                }
                _ => Err(Error::Invalid),
            };
        }
        let sz = (w >> 6) & 3;
        match (w >> 9) & 7 {
            0..=3 if sz != 3 => {
                let op = [Op::Negx, Op::Clr, Op::Neg, Op::Not][((w >> 9) & 3) as usize];
                let size = size2(sz).ok_or(Error::Invalid)?;
                let target = self.ea(ea, DALT, size)?;
                Self::set(i, op, size, [Operand::Ea(target), Operand::None, Operand::None]);
                Ok(())
            }
            0 => {
                let target = self.ea(ea, DALT, Size::Word)?;
                Self::set(i, Op::Move, Size::Word, [Operand::Sr, Operand::Ea(target), Operand::None]);
                Ok(())
            }
            1 => {
                let target = self.ea(ea, DALT, Size::Word)?;
                Self::set(i, Op::Move, Size::Word, [Operand::Ccr, Operand::Ea(target), Operand::None]);
                Ok(())
            }
            2 => {
                let src = self.ea(ea, DATA, Size::Word)?;
                Self::set(i, Op::Move, Size::Word, [Operand::Ea(src), Operand::Ccr, Operand::None]);
                Ok(())
            }
            3 => {
                let src = self.ea(ea, DATA, Size::Word)?;
                Self::set(i, Op::Move, Size::Word, [Operand::Ea(src), Operand::Sr, Operand::None]);
                Ok(())
            }
            4 => self.line4_group4(w, i),
            5 => self.line4_group5(w, i),
            6 => self.line4_group6(w, i),
            _ => self.line4_group7(w, i),
        }
    }

    /// `nbcd`, `link.l`, `swap`, `bkpt`, `pea`, `ext`, `movem` to memory.
    fn line4_group4(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let ea = w & 0x3f;
        let mode = (w >> 3) & 7;
        let reg = (w & 7) as u8;
        match (w >> 6) & 3 {
            0 => {
                if mode == 1 {
                    let disp = self.long()? as i32;
                    Self::set(
                        i,
                        Op::Link,
                        Size::Long,
                        [Operand::Ea(Ea::A(reg + 8)), Operand::Quick(disp), Operand::None],
                    );
                    return Ok(());
                }
                let target = self.ea(ea, DALT, Size::Byte)?;
                Self::set(i, Op::Nbcd, Size::Byte, [Operand::Ea(target), Operand::None, Operand::None]);
                Ok(())
            }
            1 => match mode {
                0 => {
                    Self::set(
                        i,
                        Op::Swap,
                        Size::Word,
                        [Operand::Ea(Ea::D(reg)), Operand::None, Operand::None],
                    );
                    Ok(())
                }
                1 => {
                    Self::set(
                        i,
                        Op::Bkpt,
                        Size::None,
                        [Operand::Quick(i32::from(reg)), Operand::None, Operand::None],
                    );
                    Ok(())
                }
                _ => {
                    let target = self.ea(ea, CTRL, Size::Long)?;
                    Self::set(i, Op::Pea, Size::Long, [Operand::Ea(target), Operand::None, Operand::None]);
                    Ok(())
                }
            },
            sz => {
                let size = if sz == 2 { Size::Word } else { Size::Long };
                if mode == 0 {
                    Self::set(i, Op::Ext, size, [Operand::Ea(Ea::D(reg)), Operand::None, Operand::None]);
                    return Ok(());
                }
                let mask = self.word()?;
                let target = self.ea(ea, CALT | M_PRE, size)?;
                let list = if matches!(target, Ea::PreDec(_)) { mask.reverse_bits() } else { mask };
                Self::set(i, Op::Movem, size, [Operand::RegList(list), Operand::Ea(target), Operand::None]);
                Ok(())
            }
        }
    }

    /// `tst`, `tas`, `illegal`.
    fn line4_group5(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let ea = w & 0x3f;
        if w == 0x4afc {
            i.op = Op::Illegal;
            i.flow = Flow::Undefined;
            return Ok(());
        }
        let sz = (w >> 6) & 3;
        if sz == 3 {
            let target = self.ea(ea, DALT, Size::Byte)?;
            Self::set(i, Op::Tas, Size::Byte, [Operand::Ea(target), Operand::None, Operand::None]);
            return Ok(());
        }
        let size = size2(sz).ok_or(Error::Invalid)?;
        // From the 68020 on, `tst` takes any mode (an address register at word and long size).
        let allowed = if size == Size::Byte { ALL & !M_A } else { ALL };
        let target = self.ea(ea, allowed, size)?;
        Self::set(i, Op::Tst, size, [Operand::Ea(target), Operand::None, Operand::None]);
        Ok(())
    }

    /// `mul*.l`, `div*.l`, `movem` from memory.
    fn line4_group6(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let ea = w & 0x3f;
        match (w >> 6) & 3 {
            0 => {
                let ext = self.word()?;
                if ext & 0x83f8 != 0 {
                    return Err(Error::Invalid);
                }
                let signed = ext & 0x0800 != 0;
                let dl = ((ext >> 12) & 7) as u8;
                let dh = (ext & 7) as u8;
                let src = self.ea(ea, DATA, Size::Long)?;
                let op = if signed { Op::Muls } else { Op::Mulu };
                let dst = if ext & 0x0400 != 0 { Operand::Pair(dh, dl) } else { Operand::Ea(Ea::D(dl)) };
                Self::set(i, op, Size::Long, [Operand::Ea(src), dst, Operand::None]);
                Ok(())
            }
            1 => {
                let ext = self.word()?;
                if ext & 0x83f8 != 0 {
                    return Err(Error::Invalid);
                }
                let signed = ext & 0x0800 != 0;
                let dq = ((ext >> 12) & 7) as u8;
                let dr = (ext & 7) as u8;
                let src = self.ea(ea, DATA, Size::Long)?;
                let (op, dst) = match (ext & 0x0400 != 0, dr == dq) {
                    (true, _) => (if signed { Op::Divs } else { Op::Divu }, Operand::Pair(dr, dq)),
                    (false, true) => (if signed { Op::Divs } else { Op::Divu }, Operand::Ea(Ea::D(dq))),
                    (false, false) => (if signed { Op::Divsl } else { Op::Divul }, Operand::Pair(dr, dq)),
                };
                Self::set(i, op, Size::Long, [Operand::Ea(src), dst, Operand::None]);
                Ok(())
            }
            sz => {
                let size = if sz == 2 { Size::Word } else { Size::Long };
                let mask = self.word()?;
                let src = self.ea(ea, CTRL | M_POST, size)?;
                Self::set(i, Op::Movem, size, [Operand::Ea(src), Operand::RegList(mask), Operand::None]);
                Ok(())
            }
        }
    }

    /// `trap`, `link`, `unlk`, `move usp`, the control operations, `movec`, `jsr`, `jmp`.
    fn line4_group7(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let ea = w & 0x3f;
        let reg = (w & 7) as u8;
        match (w >> 6) & 3 {
            1 => match (w >> 3) & 7 {
                0 | 1 => {
                    i.op = Op::Trap;
                    i.ops[0] = Operand::Quick(i32::from(w & 15));
                    Ok(())
                }
                2 => {
                    let disp = self.word()? as i16;
                    Self::set(
                        i,
                        Op::Link,
                        Size::Word,
                        [Operand::Ea(Ea::A(reg + 8)), Operand::Quick(i32::from(disp)), Operand::None],
                    );
                    Ok(())
                }
                3 => {
                    Self::set(
                        i,
                        Op::Unlk,
                        Size::None,
                        [Operand::Ea(Ea::A(reg + 8)), Operand::None, Operand::None],
                    );
                    Ok(())
                }
                4 => {
                    Self::set(
                        i,
                        Op::Move,
                        Size::Long,
                        [Operand::Ea(Ea::A(reg + 8)), Operand::Usp, Operand::None],
                    );
                    Ok(())
                }
                5 => {
                    Self::set(
                        i,
                        Op::Move,
                        Size::Long,
                        [Operand::Usp, Operand::Ea(Ea::A(reg + 8)), Operand::None],
                    );
                    Ok(())
                }
                6 => {
                    match reg {
                        0 => i.op = Op::Reset,
                        1 => i.op = Op::Nop,
                        2 => {
                            i.op = Op::Stop;
                            i.ops[0] = Operand::Quick(i32::from(self.word()?));
                        }
                        3 => {
                            i.op = Op::Rte;
                            i.flow = Flow::ExceptionReturn;
                        }
                        4 => {
                            i.op = Op::Rtd;
                            i.ops[0] = Operand::Quick(i32::from(self.word()? as i16));
                            i.flow = Flow::Return;
                        }
                        5 => {
                            i.op = Op::Rts;
                            i.flow = Flow::Return;
                        }
                        6 => i.op = Op::Trapv,
                        _ => {
                            i.op = Op::Rtr;
                            i.flow = Flow::Return;
                        }
                    }
                    Ok(())
                }
                _ => {
                    // movec: $4e7a control register to Rn, $4e7b Rn to control register.
                    if reg != 2 && reg != 3 {
                        return Err(Error::Invalid);
                    }
                    let ext = self.word()?;
                    let code = ext & 0x0fff;
                    if ctrl_name(code).is_none() {
                        return Err(Error::Invalid);
                    }
                    let r = Operand::Ea(reg_ea((ext >> 12) as u8));
                    let ops = if reg == 2 {
                        [Operand::Ctrl(code), r, Operand::None]
                    } else {
                        [r, Operand::Ctrl(code), Operand::None]
                    };
                    Self::set(i, Op::Movec, Size::Long, ops);
                    Ok(())
                }
            },
            2 => {
                let target = self.ea(ea, CTRL, Size::Long)?;
                i.op = Op::Jsr;
                i.ops[0] = Operand::Ea(target);
                i.flow = match direct_target(target) {
                    Some(t) => Flow::Call(t),
                    None => Flow::CallIndirect,
                };
                Ok(())
            }
            3 => {
                let target = self.ea(ea, CTRL, Size::Long)?;
                i.op = Op::Jmp;
                i.ops[0] = Operand::Ea(target);
                i.flow = match direct_target(target) {
                    Some(t) => Flow::Jump(t),
                    None => Flow::JumpIndirect,
                };
                Ok(())
            }
            _ => Err(Error::Invalid),
        }
    }

    // ---- line 5: addq, subq, scc, dbcc, trapcc ----

    fn line5(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let ea = w & 0x3f;
        if let Some(size) = size2(w >> 6) {
            let data = match (w >> 9) & 7 {
                0 => 8,
                n => i32::from(n),
            };
            let op = if w & 0x0100 != 0 { Op::Subq } else { Op::Addq };
            let allowed = if size == Size::Byte { ALT & !M_A } else { ALT };
            let target = self.ea(ea, allowed, size)?;
            Self::set(i, op, size, [Operand::Quick(data), Operand::Ea(target), Operand::None]);
            return Ok(());
        }
        i.cond = Cond::from_bits(w >> 8);
        match (w >> 3) & 7 {
            1 => {
                let at = self.here();
                let target = at.wrapping_add(self.word()? as i16 as i32 as u32);
                Self::set(
                    i,
                    Op::Dbcc,
                    Size::Word,
                    [Operand::Ea(Ea::D((w & 7) as u8)), Operand::Target(target), Operand::None],
                );
                i.flow = Flow::CondJump(target);
                Ok(())
            }
            7 if (2..=4).contains(&(w & 7)) => {
                i.op = Op::Trapcc;
                match w & 7 {
                    2 => {
                        i.size = Size::Word;
                        i.ops[0] = Operand::Ea(Ea::Imm(self.imm(Size::Word)?));
                    }
                    3 => {
                        i.size = Size::Long;
                        i.ops[0] = Operand::Ea(Ea::Imm(self.imm(Size::Long)?));
                    }
                    _ => {}
                }
                Ok(())
            }
            _ => {
                let target = self.ea(ea, DALT, Size::Byte)?;
                Self::set(i, Op::Scc, Size::Byte, [Operand::Ea(target), Operand::None, Operand::None]);
                Ok(())
            }
        }
    }

    // ---- line 6: bra, bsr, bcc ----

    fn branch(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let base = self.here();
        let (disp, size) = match w as u8 {
            0x00 => (i32::from(self.word()? as i16), Size::Word),
            0xff if self.model == Model::M68020Plus => (self.long()? as i32, Size::Long),
            d => (i32::from(d as i8), Size::Byte),
        };
        let target = base.wrapping_add(disp as u32);
        let cond = Cond::from_bits(w >> 8);
        i.size = size;
        i.ops[0] = Operand::Target(target);
        // The 68000 takes an address error when it branches to an odd address: control does not
        // go there. `bra` and `bsr` never continue (`Undefined`); `bcc` goes on with the next
        // instruction when its condition fails and faults when it holds, which the lifter says
        // with a conditional trap (`Next`: the graph has no edge to the odd target).
        let faults = self.model.before_68020() && target & 1 != 0;
        match cond {
            Cond::T => {
                i.op = Op::Bra;
                i.flow = if faults { Flow::Undefined } else { Flow::Jump(target) };
            }
            Cond::F => {
                i.op = Op::Bsr;
                i.flow = if faults { Flow::Undefined } else { Flow::Call(target) };
            }
            _ => {
                i.op = Op::Bcc;
                i.cond = cond;
                i.flow = if faults { Flow::Next } else { Flow::CondJump(target) };
            }
        }
        Ok(())
    }

    // ---- line 8: or, divu.w, divs.w, sbcd, pack, unpk ----

    fn line8(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let ea = w & 0x3f;
        let dn = ((w >> 9) & 7) as u8;
        let opmode = (w >> 6) & 7;
        match opmode {
            3 | 7 => {
                let src = self.ea(ea, DATA, Size::Word)?;
                let op = if opmode == 3 { Op::Divu } else { Op::Divs };
                Self::set(i, op, Size::Word, [Operand::Ea(src), Operand::Ea(Ea::D(dn)), Operand::None]);
                Ok(())
            }
            4..=6 if (w >> 4) & 3 == 0 => {
                let rx = (w & 7) as u8;
                let memory = w & 8 != 0;
                let (src, dst) =
                    if memory { (Ea::PreDec(rx + 8), Ea::PreDec(dn + 8)) } else { (Ea::D(rx), Ea::D(dn)) };
                match opmode {
                    4 => Self::set(
                        i,
                        Op::Sbcd,
                        Size::Byte,
                        [Operand::Ea(src), Operand::Ea(dst), Operand::None],
                    ),
                    _ => {
                        let adj = self.word()?;
                        let op = if opmode == 5 { Op::Pack } else { Op::Unpk };
                        Self::set(
                            i,
                            op,
                            Size::None,
                            [Operand::Ea(src), Operand::Ea(dst), Operand::Quick(i32::from(adj))],
                        );
                    }
                }
                Ok(())
            }
            _ => self.logic(w, i, Op::Or),
        }
    }

    /// `or`/`and`: to a data register from any data mode, or from a data register to a
    /// memory-alterable destination.
    fn logic(&mut self, w: u16, i: &mut Insn, op: Op) -> R<()> {
        let dn = Operand::Ea(Ea::D(((w >> 9) & 7) as u8));
        let size = size2(w >> 6).ok_or(Error::Invalid)?;
        if w & 0x0100 == 0 {
            let src = self.ea(w & 0x3f, DATA, size)?;
            Self::set(i, op, size, [Operand::Ea(src), dn, Operand::None]);
        } else {
            let dst = self.ea(w & 0x3f, MALT, size)?;
            Self::set(i, op, size, [dn, Operand::Ea(dst), Operand::None]);
        }
        Ok(())
    }

    // ---- lines 9 and D: sub, add and their a/x forms ----

    fn add_sub(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let add = w >> 12 == 0xd;
        let reg = ((w >> 9) & 7) as u8;
        let opmode = (w >> 6) & 7;
        if opmode == 3 || opmode == 7 {
            let size = if opmode == 3 { Size::Word } else { Size::Long };
            let src = self.ea(w & 0x3f, ALL, size)?;
            let op = if add { Op::Adda } else { Op::Suba };
            Self::set(i, op, size, [Operand::Ea(src), Operand::Ea(Ea::A(reg + 8)), Operand::None]);
            return Ok(());
        }
        let size = size2(opmode).ok_or(Error::Invalid)?;
        if opmode >= 4 && (w >> 4) & 3 == 0 {
            let rx = (w & 7) as u8;
            let (src, dst) =
                if w & 8 != 0 { (Ea::PreDec(rx + 8), Ea::PreDec(reg + 8)) } else { (Ea::D(rx), Ea::D(reg)) };
            let op = if add { Op::Addx } else { Op::Subx };
            Self::set(i, op, size, [Operand::Ea(src), Operand::Ea(dst), Operand::None]);
            return Ok(());
        }
        let op = if add { Op::Add } else { Op::Sub };
        let dn = Operand::Ea(Ea::D(reg));
        if opmode < 4 {
            let allowed = if size == Size::Byte { ALL & !M_A } else { ALL };
            let src = self.ea(w & 0x3f, allowed, size)?;
            Self::set(i, op, size, [Operand::Ea(src), dn, Operand::None]);
        } else {
            let dst = self.ea(w & 0x3f, MALT, size)?;
            Self::set(i, op, size, [dn, Operand::Ea(dst), Operand::None]);
        }
        Ok(())
    }

    // ---- line B: cmp, cmpa, cmpm, eor ----

    fn line_b(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let reg = ((w >> 9) & 7) as u8;
        let opmode = (w >> 6) & 7;
        if opmode == 3 || opmode == 7 {
            let size = if opmode == 3 { Size::Word } else { Size::Long };
            let src = self.ea(w & 0x3f, ALL, size)?;
            Self::set(i, Op::Cmpa, size, [Operand::Ea(src), Operand::Ea(Ea::A(reg + 8)), Operand::None]);
            return Ok(());
        }
        let size = size2(opmode).ok_or(Error::Invalid)?;
        if opmode < 4 {
            let allowed = if size == Size::Byte { ALL & !M_A } else { ALL };
            let src = self.ea(w & 0x3f, allowed, size)?;
            Self::set(i, Op::Cmp, size, [Operand::Ea(src), Operand::Ea(Ea::D(reg)), Operand::None]);
            return Ok(());
        }
        if (w >> 3) & 7 == 1 {
            let ay = (w & 7) as u8 + 8;
            Self::set(
                i,
                Op::Cmpm,
                size,
                [Operand::Ea(Ea::PostInc(ay)), Operand::Ea(Ea::PostInc(reg + 8)), Operand::None],
            );
            return Ok(());
        }
        let dst = self.ea(w & 0x3f, DALT, size)?;
        Self::set(i, Op::Eor, size, [Operand::Ea(Ea::D(reg)), Operand::Ea(dst), Operand::None]);
        Ok(())
    }

    // ---- line C: and, mulu.w, muls.w, abcd, exg ----

    fn line_c(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let rx = ((w >> 9) & 7) as u8;
        let ry = (w & 7) as u8;
        let opmode = (w >> 6) & 7;
        match opmode {
            3 | 7 => {
                let src = self.ea(w & 0x3f, DATA, Size::Word)?;
                let op = if opmode == 3 { Op::Mulu } else { Op::Muls };
                Self::set(i, op, Size::Word, [Operand::Ea(src), Operand::Ea(Ea::D(rx)), Operand::None]);
                Ok(())
            }
            4 if (w >> 4) & 3 == 0 => {
                let (src, dst) = if w & 8 != 0 {
                    (Ea::PreDec(ry + 8), Ea::PreDec(rx + 8))
                } else {
                    (Ea::D(ry), Ea::D(rx))
                };
                Self::set(i, Op::Abcd, Size::Byte, [Operand::Ea(src), Operand::Ea(dst), Operand::None]);
                Ok(())
            }
            5 | 6 if (w >> 4) & 3 == 0 => {
                let (a, b) = match (opmode, (w >> 3) & 1) {
                    (5, 0) => (Ea::D(rx), Ea::D(ry)),
                    (5, _) => (Ea::A(rx + 8), Ea::A(ry + 8)),
                    (6, 1) => (Ea::D(rx), Ea::A(ry + 8)),
                    _ => return Err(Error::Invalid),
                };
                Self::set(i, Op::Exg, Size::Long, [Operand::Ea(a), Operand::Ea(b), Operand::None]);
                Ok(())
            }
            _ => self.logic(w, i, Op::And),
        }
    }

    // ---- line E: shifts, rotates, bit fields ----

    fn line_e(&mut self, w: u16, i: &mut Insn) -> R<()> {
        const OPS: [[Op; 2]; 4] =
            [[Op::Asr, Op::Asl], [Op::Lsr, Op::Lsl], [Op::Roxr, Op::Roxl], [Op::Ror, Op::Rol]];
        let left = (w >> 8) & 1 == 1;
        if let Some(size) = size2(w >> 6) {
            let op = OPS[((w >> 3) & 3) as usize][usize::from(left)];
            let count = (w >> 9) & 7;
            let first = if w & 0x0020 != 0 {
                Operand::Ea(Ea::D(count as u8))
            } else {
                Operand::Quick(if count == 0 { 8 } else { i32::from(count) })
            };
            Self::set(i, op, size, [first, Operand::Ea(Ea::D((w & 7) as u8)), Operand::None]);
            return Ok(());
        }
        if w & 0x0800 == 0 {
            // Memory shift by one, of a word.
            let op = OPS[((w >> 9) & 3) as usize][usize::from(left)];
            let target = self.ea(w & 0x3f, MALT, Size::Word)?;
            Self::set(i, op, Size::Word, [Operand::Ea(target), Operand::None, Operand::None]);
            return Ok(());
        }
        // Bit fields.
        let kind = (w >> 8) & 7;
        let op = [Op::Bftst, Op::Bfextu, Op::Bfchg, Op::Bfexts, Op::Bfclr, Op::Bfffo, Op::Bfset, Op::Bfins]
            [kind as usize];
        let ext = self.word()?;
        let uses_reg = matches!(op, Op::Bfextu | Op::Bfexts | Op::Bfffo | Op::Bfins);
        if ext & 0x8000 != 0 || (!uses_reg && ext & 0x7000 != 0) {
            return Err(Error::Invalid);
        }
        let allowed = match op {
            Op::Bftst | Op::Bfextu | Op::Bfexts | Op::Bfffo => M_D | CTRL,
            _ => M_D | CALT,
        };
        let target = self.ea(w & 0x3f, allowed, Size::None)?;
        let offset = if ext & 0x0800 != 0 {
            // A register offset is in bits 8..6; bits 10 and 9 are zero.
            if ext & 0x0600 != 0 {
                return Err(Error::Invalid);
            }
            BfValue::D(((ext >> 6) & 7) as u8)
        } else {
            BfValue::Imm(((ext >> 6) & 31) as u8)
        };
        let width = if ext & 0x0020 != 0 {
            if ext & 0x0018 != 0 {
                return Err(Error::Invalid);
            }
            BfValue::D((ext & 7) as u8)
        } else {
            BfValue::Imm(match ext & 31 {
                0 => 32,
                n => n as u8,
            })
        };
        let field = Operand::BitField { offset, width };
        let reg = Operand::Ea(Ea::D(((ext >> 12) & 7) as u8));
        let ops = match op {
            Op::Bfins => [reg, Operand::Ea(target), field],
            _ if uses_reg => [Operand::Ea(target), field, reg],
            _ => [Operand::Ea(target), field, Operand::None],
        };
        Self::set(i, op, Size::None, ops);
        Ok(())
    }

    // ---- line F: FPU, MMU, caches, move16 ----

    fn line_f(&mut self, w: u16, i: &mut Insn) -> R<()> {
        match (w >> 9) & 7 {
            0 => self.mmu030(w, i),
            1 => self.fpu(w, i),
            2 => self.line_f_040(w, i),
            3 => self.move16(w, i),
            _ => Err(Error::Invalid),
        }
    }

    /// The 68030 MMU instructions (coprocessor id 0, general type): a command word after the
    /// operation word (PRM section 10 and the MC68030 user's manual).
    fn mmu030(&mut self, w: u16, i: &mut Insn) -> R<()> {
        if (w >> 6) & 7 != 0 {
            return Err(Error::Invalid);
        }
        let cmd = self.word()?;
        let field = w & 0x3f;
        let read = cmd & 0x0200 != 0;
        // pmove: `read` set moves the MMU register to memory.
        let pmove = |reg: u8, d: &mut Self, i: &mut Insn| -> R<()> {
            let ea = Operand::Ea(d.ea(field, if read { CALT } else { CTRL }, Size::Long)?);
            let mmu = Operand::MmuReg(reg);
            let ops = if read { [mmu, ea, Operand::None] } else { [ea, mmu, Operand::None] };
            Self::set(i, Op::Pmove(cmd & 0x0100 != 0), Size::None, ops);
            Ok(())
        };
        match cmd >> 13 {
            // Format 2: TT0, TT1.
            0b000 if cmd & 0x00ff == 0 => match (cmd >> 10) & 7 {
                2 => pmove(mmureg::TT0, self, i),
                3 => pmove(mmureg::TT1, self, i),
                _ => Err(Error::Invalid),
            },
            // Format 1: TC, SRP, CRP.
            0b010 if cmd & 0x00ff == 0 => match (cmd >> 10) & 7 {
                0 => pmove(mmureg::TC, self, i),
                2 => pmove(mmureg::SRP, self, i),
                3 => pmove(mmureg::CRP, self, i),
                _ => Err(Error::Invalid),
            },
            // Format 3: MMUSR (no FD bit).
            0b011 if cmd & 0x1dff == 0 => pmove(mmureg::MMUSR, self, i),
            0b001 => match (cmd >> 10) & 7 {
                0 if cmd & 0x01e0 == 0 => {
                    let fc = fc_field(cmd)?;
                    let ea = self.ea(field, CALT, Size::Long)?;
                    Self::set(
                        i,
                        Op::Pload(read),
                        Size::None,
                        [Operand::Fc(fc), Operand::Ea(ea), Operand::None],
                    );
                    Ok(())
                }
                1 if cmd & 0x03ff == 0 && field == 0 => {
                    i.op = Op::Pflusha;
                    Ok(())
                }
                mode @ (4 | 6) if !read => {
                    let fc = fc_field(cmd)?;
                    let mask = Operand::Quick(i32::from((cmd >> 5) & 15));
                    let ea = if mode == 6 {
                        Operand::Ea(self.ea(field, CALT, Size::Long)?)
                    } else if field == 0 {
                        Operand::None
                    } else {
                        return Err(Error::Invalid);
                    };
                    Self::set(i, Op::Pflush, Size::None, [Operand::Fc(fc), mask, ea]);
                    Ok(())
                }
                _ => Err(Error::Invalid),
            },
            0b100 => {
                // ptest: level in bits 12-10, an address register in bits 7-5 when bit 8 is set.
                let fc = fc_field(cmd)?;
                let level = (cmd >> 10) & 7;
                if cmd & 0x0100 == 0 && cmd & 0x00e0 != 0 || level == 0 && cmd & 0x0100 != 0 {
                    return Err(Error::Invalid);
                }
                let ea = self.ea(field, CALT, Size::Long)?;
                let an = if cmd & 0x0100 != 0 {
                    Operand::Ea(Ea::A(((cmd >> 5) & 7) as u8 + 8))
                } else {
                    Operand::None
                };
                i.ops = [Operand::Fc(fc), Operand::Ea(ea), Operand::Quick(i32::from(level)), an];
                i.op = Op::Ptest(read);
                Ok(())
            }
            _ => Err(Error::Invalid),
        }
    }

    fn line_f_040(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let an = (w & 7) as u8 + 8;
        if w & 0x0100 == 0 {
            // cinv / cpush
            // A cache field of 0 selects no cache: the instruction does nothing.
            let caches = ((w >> 6) & 3) as u8;
            let scope = (w >> 3) & 3;
            if scope == 0 {
                return Err(Error::Invalid);
            }
            let op = if w & 0x0020 != 0 { Op::Cpush } else { Op::Cinv };
            let target = match scope {
                3 => Operand::None,
                _ => Operand::Ea(Ea::Ind(an)),
            };
            // The scope (line, page, all) is in the size field: Word line, Long page, None all.
            let size = match scope {
                1 => Size::Word,
                2 => Size::Long,
                _ => Size::None,
            };
            Self::set(i, op, size, [Operand::Caches(caches), target, Operand::None]);
            return Ok(());
        }
        match (w >> 5) & 7 {
            0 => {
                let kind = ((w >> 3) & 3) as u8;
                let target = if kind < 2 { Operand::Ea(Ea::Ind(an)) } else { Operand::None };
                Self::set(i, Op::Pflush040(kind), Size::None, [target, Operand::None, Operand::None]);
                Ok(())
            }
            2 | 3 if (w >> 3) & 3 == 1 => {
                let read = w & 0x0020 != 0;
                Self::set(
                    i,
                    Op::Ptest040(read),
                    Size::None,
                    [Operand::Ea(Ea::Ind(an)), Operand::None, Operand::None],
                );
                Ok(())
            }
            _ => Err(Error::Invalid),
        }
    }

    fn move16(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let ay = (w & 7) as u8 + 8;
        if w & 0x01f8 == 0x0020 {
            let ext = self.word()?;
            if ext & 0x8fff != 0x8000 {
                return Err(Error::Invalid);
            }
            let ax = ((ext >> 12) & 7) as u8 + 8;
            Self::set(
                i,
                Op::Move16,
                Size::None,
                [Operand::Ea(Ea::PostInc(ay)), Operand::Ea(Ea::PostInc(ax)), Operand::None],
            );
            return Ok(());
        }
        if w & 0x01e0 != 0 {
            return Err(Error::Invalid);
        }
        let abs = Operand::Ea(Ea::AbsL(self.long()?));
        let ops = match (w >> 3) & 3 {
            0 => [Operand::Ea(Ea::PostInc(ay)), abs, Operand::None],
            1 => [abs, Operand::Ea(Ea::PostInc(ay)), Operand::None],
            2 => [Operand::Ea(Ea::Ind(ay)), abs, Operand::None],
            _ => [abs, Operand::Ea(Ea::Ind(ay)), Operand::None],
        };
        Self::set(i, Op::Move16, Size::None, ops);
        Ok(())
    }

    fn fpu(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let field = w & 0x3f;
        match (w >> 6) & 7 {
            0 => self.fpu_general(w, i),
            1 => {
                let pred = self.word()?;
                // Predicates 32 to 63 are undefined.
                if pred & 0xffe0 != 0 {
                    return Err(Error::Invalid);
                }
                i.fcond = pred as u8;
                match (field >> 3, field & 7) {
                    (1, reg) => {
                        let at = self.here();
                        let target = at.wrapping_add(self.word()? as i16 as i32 as u32);
                        Self::set(
                            i,
                            Op::Fdbcc,
                            Size::None,
                            [Operand::Ea(Ea::D(reg as u8)), Operand::Target(target), Operand::None],
                        );
                        i.flow = Flow::CondJump(target);
                    }
                    (7, 2..=4) => {
                        i.op = Op::Ftrapcc;
                        match field & 7 {
                            2 => {
                                i.size = Size::Word;
                                i.ops[0] = Operand::Ea(Ea::Imm(self.imm(Size::Word)?));
                            }
                            3 => {
                                i.size = Size::Long;
                                i.ops[0] = Operand::Ea(Ea::Imm(self.imm(Size::Long)?));
                            }
                            _ => {}
                        }
                    }
                    _ => {
                        let target = self.ea(field, DALT, Size::Byte)?;
                        Self::set(
                            i,
                            Op::Fscc,
                            Size::Byte,
                            [Operand::Ea(target), Operand::None, Operand::None],
                        );
                    }
                }
                Ok(())
            }
            2 | 3 => {
                if w & 0x0020 != 0 {
                    return Err(Error::Invalid);
                }
                let base = self.here();
                let long = (w >> 6) & 1 == 1;
                let disp = if long { self.long()? as i32 } else { i32::from(self.word()? as i16) };
                let pred = (w & 0x1f) as u8;
                if !long && pred == 0 && disp == 0 {
                    i.op = Op::Fnop;
                    return Ok(());
                }
                let target = base.wrapping_add(disp as u32);
                i.op = Op::Fbcc;
                i.fcond = pred;
                i.size = if long { Size::Long } else { Size::Word };
                i.ops[0] = Operand::Target(target);
                i.flow = match pred {
                    0x0f => Flow::Jump(target),
                    0x00 => Flow::Next,
                    _ => Flow::CondJump(target),
                };
                Ok(())
            }
            4 => {
                let target = self.ea(field, CALT | M_PRE, Size::None)?;
                Self::set(i, Op::Fsave, Size::None, [Operand::Ea(target), Operand::None, Operand::None]);
                Ok(())
            }
            5 => {
                let target = self.ea(field, CTRL | M_POST, Size::None)?;
                Self::set(i, Op::Frestore, Size::None, [Operand::Ea(target), Operand::None, Operand::None]);
                Ok(())
            }
            _ => Err(Error::Invalid),
        }
    }

    /// The general FPU instruction: a command word after the operation word.
    fn fpu_general(&mut self, w: u16, i: &mut Insn) -> R<()> {
        let field = w & 0x3f;
        let cmd = self.word()?;
        let class = cmd >> 13;
        let rx = ((cmd >> 10) & 7) as u8;
        let ry = ((cmd >> 7) & 7) as u8;
        let opmode = (cmd & 0x7f) as u8;
        match class {
            0 => {
                // fp register to fp register; the effective address field is not used.
                if field != 0 || fpu_op_name(opmode).is_none() {
                    return Err(Error::Invalid);
                }
                let ops = fpu_reg_ops(opmode, Operand::Fp(rx), ry);
                Self::set(i, Op::Fop(opmode), Size::Extended, ops);
                Ok(())
            }
            2 => {
                if rx == 7 {
                    // fmovecr #rom, fpn
                    if field != 0 || opmode & 0x80 != 0 {
                        return Err(Error::Invalid);
                    }
                    Self::set(
                        i,
                        Op::Fmovecr,
                        Size::Extended,
                        [Operand::Quick(i32::from(opmode)), Operand::Fp(ry), Operand::None],
                    );
                    return Ok(());
                }
                if fpu_op_name(opmode).is_none() {
                    return Err(Error::Invalid);
                }
                let size = fpu_format(rx);
                let allowed = if matches!(size, Size::Long | Size::Single | Size::Word | Size::Byte) {
                    DATA
                } else {
                    MEM
                };
                let src = self.ea(field, allowed, size)?;
                let ops = fpu_reg_ops(opmode, Operand::Ea(src), ry);
                Self::set(i, Op::Fop(opmode), size, ops);
                Ok(())
            }
            3 => {
                // fmove fpn, <ea> (with a k-factor for packed decimal).
                let size = fpu_format(rx);
                let allowed = if matches!(size, Size::Long | Size::Single | Size::Word | Size::Byte) {
                    DALT
                } else {
                    MALT
                };
                let dst = self.ea(field, allowed, size)?;
                let k = match rx {
                    3 => Operand::Quick(i32::from(((opmode << 1) as i8) >> 1)),
                    7 => {
                        if opmode & 0x0f != 0 {
                            return Err(Error::Invalid);
                        }
                        Operand::Ea(Ea::D(opmode >> 4))
                    }
                    _ => {
                        if opmode != 0 {
                            return Err(Error::Invalid);
                        }
                        Operand::None
                    }
                };
                Self::set(i, Op::Fop(0), size, [Operand::Fp(ry), Operand::Ea(dst), k]);
                Ok(())
            }
            4 | 5 => {
                // fmove/fmovem of control registers.
                if cmd & 0x03ff != 0 {
                    return Err(Error::Invalid);
                }
                let regs = ((cmd >> 10) & 7) as u8;
                let to_mem = class == 5;
                let single = regs.count_ones() == 1;
                let allowed = match (single, to_mem) {
                    (true, false) => ALL & if regs == fpctl::FPIAR { ALL } else { !M_A },
                    (true, true) => ALT & if regs == fpctl::FPIAR { ALT } else { !M_A },
                    (false, false) => MEM,
                    (false, true) => MALT,
                };
                if regs == 0 {
                    return Err(Error::Invalid);
                }
                let ea = self.ea(field, allowed, Size::Long)?;
                let op = if single { Op::FmoveCtl } else { Op::Fmovem };
                let ops = if to_mem {
                    [Operand::FpCtl(regs), Operand::Ea(ea), Operand::None]
                } else {
                    [Operand::Ea(ea), Operand::FpCtl(regs), Operand::None]
                };
                Self::set(i, op, Size::Long, ops);
                Ok(())
            }
            6 | 7 => {
                if cmd & 0x0700 != 0 {
                    return Err(Error::Invalid);
                }
                let to_mem = class == 7;
                let mode = (cmd >> 11) & 3;
                let dynamic = mode & 1 == 1;
                if dynamic && cmd & 0x008f != 0 {
                    return Err(Error::Invalid);
                }
                let predec = mode & 2 == 0;
                let allowed = match (to_mem, predec) {
                    (true, true) => M_PRE,
                    (true, false) => CALT,
                    (false, false) => CTRL | M_POST,
                    (false, true) => return Err(Error::Invalid),
                };
                let ea = self.ea(field, allowed, Size::Extended)?;
                let list = if dynamic {
                    Operand::Ea(Ea::D(((cmd >> 4) & 7) as u8))
                } else {
                    // The predecrement list names fp7 by bit 0.
                    let mask = cmd as u8;
                    Operand::FpList(if predec { mask } else { mask.reverse_bits() })
                };
                let ops = if to_mem {
                    [list, Operand::Ea(ea), Operand::None]
                } else {
                    [Operand::Ea(ea), list, Operand::None]
                };
                Self::set(i, Op::Fmovem, Size::Extended, ops);
                Ok(())
            }
            _ => Err(Error::Invalid),
        }
    }
}

/// The operands of an FPU operation of `opmode` from `src` into `fp{ry}`: `ftst` has no
/// destination, `fsincos` a second one (`fpc:fps`).
fn fpu_reg_ops(opmode: u8, src: Operand, ry: u8) -> [Operand; 3] {
    match opmode {
        0x3a => [src, Operand::None, Operand::None],
        0x30..=0x37 => [src, Operand::Fp(opmode & 7), Operand::Fp(ry)],
        _ => [src, Operand::Fp(ry), Operand::None],
    }
}

/// The source or destination format of an FPU command word.
const fn fpu_format(bits: u8) -> Size {
    match bits {
        0 => Size::Long,
        1 => Size::Single,
        2 => Size::Extended,
        3 | 7 => Size::Packed,
        4 => Size::Word,
        5 => Size::Double,
        _ => Size::Byte,
    }
}

/// The function code field (bits 4-0) of a 68030 MMU command word.
fn fc_field(cmd: u16) -> Result<Fc, Error> {
    let fc = cmd & 0x1f;
    match fc {
        0 => Ok(Fc::Sfc),
        1 => Ok(Fc::Dfc),
        0x08..=0x0f => Ok(Fc::D((fc & 7) as u8)),
        0x10..=0x17 => Ok(Fc::Imm((fc & 7) as u8)),
        _ => Err(Error::Invalid),
    }
}

/// The register `reg` (`0..16`) as an effective address.
const fn reg_ea(reg: u8) -> Ea {
    if reg < 8 { Ea::D(reg) } else { Ea::A(reg) }
}

/// The address an absolute or PC-relative control operand of `jmp`/`jsr` designates.
fn direct_target(ea: Ea) -> Option<u32> {
    match ea {
        Ea::AbsW(a) | Ea::AbsL(a) | Ea::PcDisp(a) => Some(a),
        _ => None,
    }
}

/// The name of a `movec` control register, `None` for a code no 680x0 defines.
pub const fn ctrl_name(code: u16) -> Option<&'static str> {
    Some(match code {
        0x000 => "sfc",
        0x001 => "dfc",
        0x002 => "cacr",
        0x003 => "tc",
        0x004 => "itt0",
        0x005 => "itt1",
        0x006 => "dtt0",
        0x007 => "dtt1",
        0x008 => "buscr",
        0x800 => "usp",
        0x801 => "vbr",
        0x802 => "caar",
        0x803 => "msp",
        0x804 => "isp",
        0x805 => "mmusr",
        0x806 => "urp",
        0x807 => "srp",
        0x808 => "pcr",
        _ => return None,
    })
}
