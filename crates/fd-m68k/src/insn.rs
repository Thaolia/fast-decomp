//! The decoded form of one instruction of the 68000 family: operation, size, operands, length,
//! and what it does to control flow. Plain `Copy` data; the decoder (`decode.rs`) fills it.

/// The operation size, or the floating-point format of an FPU operand.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Size {
    /// No size (branches, `lea`, `exg`, ...).
    None,
    Byte,
    Word,
    Long,
    /// FPU formats: single, double, extended, packed decimal.
    Single,
    Double,
    Extended,
    Packed,
}

impl Size {
    /// Bytes of an operand of this size in memory (0 for [`Size::None`]).
    pub const fn bytes(self) -> u32 {
        match self {
            Size::None => 0,
            Size::Byte => 1,
            Size::Word => 2,
            Size::Long | Size::Single => 4,
            Size::Double => 8,
            Size::Extended | Size::Packed => 12,
        }
    }

    /// The suffix of the mnemonic (`b`, `w`, `l`, `s`, `d`, `x`, `p`), empty for none.
    pub const fn suffix(self) -> &'static str {
        match self {
            Size::None => "",
            Size::Byte => "b",
            Size::Word => "w",
            Size::Long => "l",
            Size::Single => "s",
            Size::Double => "d",
            Size::Extended => "x",
            Size::Packed => "p",
        }
    }
}

/// An integer condition code (the four bits of `Bcc`, `Scc`, `DBcc`, `TRAPcc`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Cond {
    T,
    F,
    Hi,
    Ls,
    Cc,
    Cs,
    Ne,
    Eq,
    Vc,
    Vs,
    Pl,
    Mi,
    Ge,
    Lt,
    Gt,
    Le,
}

impl Cond {
    pub const ALL: [Cond; 16] = [
        Cond::T,
        Cond::F,
        Cond::Hi,
        Cond::Ls,
        Cond::Cc,
        Cond::Cs,
        Cond::Ne,
        Cond::Eq,
        Cond::Vc,
        Cond::Vs,
        Cond::Pl,
        Cond::Mi,
        Cond::Ge,
        Cond::Lt,
        Cond::Gt,
        Cond::Le,
    ];

    pub const fn from_bits(bits: u16) -> Cond {
        Cond::ALL[(bits & 15) as usize]
    }

    pub const fn name(self) -> &'static str {
        match self {
            Cond::T => "t",
            Cond::F => "f",
            Cond::Hi => "hi",
            Cond::Ls => "ls",
            Cond::Cc => "cc",
            Cond::Cs => "cs",
            Cond::Ne => "ne",
            Cond::Eq => "eq",
            Cond::Vc => "vc",
            Cond::Vs => "vs",
            Cond::Pl => "pl",
            Cond::Mi => "mi",
            Cond::Ge => "ge",
            Cond::Lt => "lt",
            Cond::Gt => "gt",
            Cond::Le => "le",
        }
    }

    /// The condition code bits it reads (see [`ccr`]).
    pub const fn reads(self) -> u8 {
        match self {
            Cond::T | Cond::F => 0,
            Cond::Hi | Cond::Ls => ccr::C | ccr::Z,
            Cond::Cc | Cond::Cs => ccr::C,
            Cond::Ne | Cond::Eq => ccr::Z,
            Cond::Vc | Cond::Vs => ccr::V,
            Cond::Pl | Cond::Mi => ccr::N,
            Cond::Ge | Cond::Lt => ccr::N | ccr::V,
            Cond::Gt | Cond::Le => ccr::N | ccr::V | ccr::Z,
        }
    }
}

/// Bits of the condition code register, as masks.
pub mod ccr {
    pub const C: u8 = 1;
    pub const V: u8 = 2;
    pub const Z: u8 = 4;
    pub const N: u8 = 8;
    pub const X: u8 = 16;
    pub const NZVC: u8 = N | Z | V | C;
    pub const ALL: u8 = X | NZVC;
}

/// A register of the integer unit: `0..8` are `d0`-`d7`, `8..16` are `a0`-`a7` (`a7` is the
/// active stack pointer).
pub type Reg = u8;

pub const fn reg_name(reg: Reg) -> &'static str {
    const NAMES: [&str; 16] =
        ["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"];
    NAMES[(reg & 15) as usize]
}

/// The index register of an indexed mode.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Index {
    pub reg: Reg,
    /// `.l`; otherwise the low word is sign-extended.
    pub long: bool,
    /// 1, 2, 4 or 8.
    pub scale: u8,
}

/// The base of an indexed mode.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Base {
    /// An address register.
    A(Reg),
    /// The program counter: the address of the first extension word of the mode.
    Pc(u32),
    /// Suppressed (68020 full format: a zero base, `ZAn` / `ZPC`).
    None,
    /// The program counter, suppressed (`ZPC`): a zero base that is still PC-relative in
    /// the assembler's view. Same value as [`Base::None`].
    ZPc,
}

/// Memory indirection of the 68020 full extension format.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct MemIndirect {
    /// The index is added after the indirection (`([bd,An],Xn,od)`), not before it.
    pub post_index: bool,
    pub outer: i32,
}

/// An indexed mode: `d8(An,Xn)` and the 68020 forms `(bd,An,Xn)`, `([bd,An],Xn,od)`,
/// `([bd,An,Xn],od)`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Indexed {
    pub base: Base,
    pub index: Option<Index>,
    pub disp: i32,
    pub mem: Option<MemIndirect>,
    /// Written with the 68020 full extension word (affects the text only).
    pub full: bool,
}

/// An immediate operand: up to 96 bits (an extended or packed FPU constant).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Imm {
    /// The value, right-aligned: the low `size.bytes() * 8` bits (16 for a byte, which is
    /// stored in a word whose high byte is ignored).
    pub value: u128,
}

/// An effective address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Ea {
    /// `Dn` (a register number `0..8`).
    D(Reg),
    /// `An` (a register number `8..16`).
    A(Reg),
    /// `(An)`.
    Ind(Reg),
    /// `(An)+`.
    PostInc(Reg),
    /// `-(An)`.
    PreDec(Reg),
    /// `d16(An)`.
    Disp(Reg, i16),
    Indexed(Indexed),
    /// `(xxx).w`: the sign-extended address.
    AbsW(u32),
    /// `(xxx).l`.
    AbsL(u32),
    /// `d16(PC)`: the address it designates.
    PcDisp(u32),
    Imm(Imm),
}

/// The value of a bit field's offset or width: a constant or a data register.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BfValue {
    Imm(u8),
    D(Reg),
}

/// An FPU control register mask: FPCR, FPSR, FPIAR.
pub mod fpctl {
    pub const FPIAR: u8 = 1;
    pub const FPSR: u8 = 2;
    pub const FPCR: u8 = 4;
}

/// One operand.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Operand {
    None,
    Ea(Ea),
    /// A small constant that is part of the operation word or an extension word (quick data,
    /// shift count, trap vector, `stop`/`rtd`/`link` data, bit number of a static bit
    /// operation, `pack` adjustment).
    Quick(i32),
    /// `movem` register mask in canonical order: bit `i` is register `i` (`d0`..`a7`).
    RegList(u16),
    Ccr,
    Sr,
    Usp,
    /// A control register of `movec` (its 12-bit code).
    Ctrl(u16),
    /// A branch target.
    Target(u32),
    /// The `{offset:width}` of a bit field, after the field's effective address.
    BitField {
        offset: BfValue,
        width: BfValue,
    },
    /// `Dh:Dl` of a 64-bit multiply or divide, `Dr:Dq`, or the pairs of `cas2`.
    Pair(Reg, Reg),
    /// `(Rn1):(Rn2)` of `cas2`.
    IndPair(Reg, Reg),
    /// `fp0`..`fp7`.
    Fp(u8),
    /// A set of FPU control registers ([`fpctl`]).
    FpCtl(u8),
    /// An `fmovem` register list: bit `i` is `fp{i}`.
    FpList(u8),
    /// The caches of `cinv`/`cpush`: 1 data, 2 instruction, 3 both.
    Caches(u8),
    /// A 68030 MMU register of `pmove` ([`mmureg`]).
    MmuReg(u8),
    /// The function code operand of a 68030 MMU instruction.
    Fc(Fc),
}

/// The 68030 MMU registers `pmove` names.
pub mod mmureg {
    pub const TC: u8 = 0;
    pub const SRP: u8 = 1;
    pub const CRP: u8 = 2;
    pub const TT0: u8 = 3;
    pub const TT1: u8 = 4;
    pub const MMUSR: u8 = 5;
    pub const NAMES: [&str; 6] = ["tc", "srp", "crp", "tt0", "tt1", "mmusr"];
}

/// A function code operand: the SFC or DFC register, a data register's low three bits, or a
/// constant.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Fc {
    Sfc,
    Dfc,
    D(Reg),
    Imm(u8),
}

/// An operation. Size and condition are fields of [`Insn`], not of the mnemonic.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Op {
    Ori,
    Andi,
    Subi,
    Addi,
    Eori,
    Cmpi,
    Btst,
    Bchg,
    Bclr,
    Bset,
    Movep,
    Moves,
    Chk2,
    Cmp2,
    Cas,
    Cas2,
    Move,
    Movea,
    Negx,
    Clr,
    Neg,
    Not,
    Nbcd,
    Link,
    Swap,
    Bkpt,
    Pea,
    Ext,
    Extb,
    Movem,
    Illegal,
    Tas,
    Tst,
    Mulu,
    Muls,
    Divu,
    Divs,
    /// `divul.l`/`divsl.l`: 32-bit dividend, 32-bit quotient and remainder in two registers.
    Divul,
    Divsl,
    Trap,
    Unlk,
    Reset,
    Nop,
    Stop,
    Rte,
    Rtd,
    Rts,
    Trapv,
    Rtr,
    Movec,
    Jsr,
    Jmp,
    Chk,
    Lea,
    Addq,
    Subq,
    Scc,
    Dbcc,
    Trapcc,
    Bra,
    Bsr,
    Bcc,
    Moveq,
    Or,
    Sbcd,
    Pack,
    Unpk,
    Sub,
    Suba,
    Subx,
    Cmp,
    Cmpa,
    Cmpm,
    Eor,
    And,
    Abcd,
    Exg,
    Add,
    Adda,
    Addx,
    Asl,
    Asr,
    Lsl,
    Lsr,
    Roxl,
    Roxr,
    Rol,
    Ror,
    Bftst,
    Bfextu,
    Bfchg,
    Bfexts,
    Bfclr,
    Bfffo,
    Bfset,
    Bfins,
    /// An FPU arithmetic or move operation: its 7-bit opmode ([`fpu_op_name`]).
    Fop(u8),
    Fmovecr,
    Fmovem,
    /// `fmove` of FPU control registers.
    FmoveCtl,
    Fscc,
    Fdbcc,
    Ftrapcc,
    Fbcc,
    Fnop,
    Fsave,
    Frestore,
    /// 68030 MMU: `pmove` (`pmovefd` when `true`: the ATC is not flushed).
    Pmove(bool),
    Pflusha,
    /// `pflush fc,#mask` and `pflush fc,#mask,<ea>`.
    Pflush,
    /// `ploadr` (true) or `ploadw` (false).
    Pload(bool),
    /// `ptestr` (true) or `ptestw` (false), 68030 form.
    Ptest(bool),
    Cinv,
    Cpush,
    /// 68040 `pflush` family: 0 `pflushn (An)`, 1 `pflush (An)`, 2 `pflushan`, 3 `pflusha`.
    Pflush040(u8),
    /// 68040 `ptestw` (false) or `ptestr` (true).
    Ptest040(bool),
    Move16,
}

/// The name of an FPU opmode, `None` for an undefined one.
pub const fn fpu_op_name(opmode: u8) -> Option<&'static str> {
    Some(match opmode {
        0x00 => "fmove",
        0x01 => "fint",
        0x02 => "fsinh",
        0x03 => "fintrz",
        0x04 => "fsqrt",
        0x06 => "flognp1",
        0x08 => "fetoxm1",
        0x09 => "ftanh",
        0x0a => "fatan",
        0x0c => "fasin",
        0x0d => "fatanh",
        0x0e => "fsin",
        0x0f => "ftan",
        0x10 => "fetox",
        0x11 => "ftwotox",
        0x12 => "ftentox",
        0x14 => "flogn",
        0x15 => "flog10",
        0x16 => "flog2",
        0x18 => "fabs",
        0x19 => "fcosh",
        0x1a => "fneg",
        0x1c => "facos",
        0x1d => "fcos",
        0x1e => "fgetexp",
        0x1f => "fgetman",
        0x20 => "fdiv",
        0x21 => "fmod",
        0x22 => "fadd",
        0x23 => "fmul",
        0x24 => "fsgldiv",
        0x25 => "frem",
        0x26 => "fscale",
        0x27 => "fsglmul",
        0x28 => "fsub",
        0x30..=0x37 => "fsincos",
        0x38 => "fcmp",
        0x3a => "ftst",
        0x40 => "fsmove",
        0x41 => "fssqrt",
        0x44 => "fdmove",
        0x45 => "fdsqrt",
        0x58 => "fsabs",
        0x5a => "fsneg",
        0x5c => "fdabs",
        0x5e => "fdneg",
        0x60 => "fsdiv",
        0x62 => "fsadd",
        0x63 => "fsmul",
        0x64 => "fddiv",
        0x66 => "fdadd",
        0x67 => "fdmul",
        0x68 => "fssub",
        0x6c => "fdsub",
        _ => return None,
    })
}

/// What an instruction does to control flow.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Flow {
    /// Continues with the next instruction (exceptions it may raise return there or to it).
    Next,
    /// Unconditional jump to the address.
    Jump(u32),
    /// Conditional jump; the other successor is the next instruction.
    CondJump(u32),
    /// Call of the address (`bsr`, `jsr` of an absolute or PC-relative address).
    Call(u32),
    CallIndirect,
    JumpIndirect,
    /// `rts`, `rtd`, `rtr`.
    Return,
    /// `rte`: control leaves in a way discovery does not follow.
    ExceptionReturn,
    /// `illegal`, or an operation word reserved for emulation (line A, line F without an FPU or
    /// MMU meaning): it traps, and the handler does not resume after it.
    Undefined,
}

/// One decoded instruction.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Insn {
    /// Address of the operation word.
    pub pc: u32,
    /// Length in bytes, 2 to 22.
    pub len: u8,
    pub op: Op,
    pub size: Size,
    /// The condition of `Bcc`, `Scc`, `DBcc`, `TRAPcc` ([`Cond::T`] otherwise).
    pub cond: Cond,
    /// The FPU predicate of `FBcc`, `FScc`, `FDBcc`, `FTRAPcc` (6 bits).
    pub fcond: u8,
    /// The operands, then [`Operand::None`]; only `ptest` has four.
    pub ops: [Operand; 4],
    pub flow: Flow,
}

impl Insn {
    /// The operands present, in order.
    pub fn operands(&self) -> impl Iterator<Item = &Operand> {
        self.ops.iter().take_while(|o| !matches!(o, Operand::None))
    }
}
