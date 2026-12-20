//! The CPU model the decoder and the lifter follow: the union of the 68000 family (the default),
//! the 68000 alone, or the 68010. See `docs/internals/M68K.md`, "The 68000 model" and "The 68010
//! model".

use std::fmt;
use std::str::FromStr;

use crate::decode::lacks;
use crate::insn::{Ea, Insn, Op, Operand, Size};

/// Which CPU's instruction set the decoder accepts.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum Model {
    /// The union of the 68000 to 68040 family: a word a 68000 lacks decodes with its 68020+
    /// meaning.
    #[default]
    M68020Plus,
    /// The 68000: a word it lacks is not an instruction ([`Error::Invalid`](crate::Error)) and
    /// the lifter turns it into an illegal-instruction trap; the bits it ignores are ignored.
    M68000,
    /// The 68010: the 68000 and `movec` (the vector base, the function codes and the user stack
    /// pointer), `moves`, `rtd`, `bkpt` and `move from CCR`; what the 68020 added is lacking, as on
    /// the 68000, and an index extension word is read as the 68000 reads it.
    M68010,
}

impl Model {
    /// Every model, the default first.
    pub const ALL: [Model; 3] = [Model::M68020Plus, Model::M68000, Model::M68010];

    /// The spelling `--cpu` and [`FromStr`] take for it, and what [`fmt::Display`] prints.
    pub const fn name(self) -> &'static str {
        match self {
            Model::M68020Plus => "68020",
            Model::M68000 => "68000",
            Model::M68010 => "68010",
        }
    }

    /// Whether the CPU is one of the 68000 and the 68010, which read what the 68020 extended the
    /// 68000's way: an index extension word is the brief format, a branch displacement of `$FF` is
    /// -1, and an odd branch target is an address error.
    pub const fn before_68020(self) -> bool {
        matches!(self, Model::M68000 | Model::M68010)
    }
}

impl fmt::Display for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A CPU model name no [`Model`] has.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UnknownModel(pub String);

impl fmt::Display for UnknownModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown CPU model `{}`: use 68000, 68010, or 68020 (the family union, the default; also \
             written 68020+, family, 68030, 68040)",
            self.0
        )
    }
}

impl std::error::Error for UnknownModel {}

impl FromStr for Model {
    type Err = UnknownModel;

    fn from_str(text: &str) -> Result<Model, UnknownModel> {
        match text.to_ascii_lowercase().as_str() {
            "68000" => Ok(Model::M68000),
            "68010" => Ok(Model::M68010),
            "68020" | "68020+" | "family" | "68030" | "68040" => Ok(Model::M68020Plus),
            _ => Err(UnknownModel(text.to_string())),
        }
    }
}

/// The exception a CPU takes at an operation word it does not run, and so the kind of the trap the
/// lifter puts there (`fd_ir::TrapKind`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Fault {
    /// An instruction the CPU does not have (vector 4): kind `illegal`.
    Illegal,
    /// A line A word, `$Axxx` (vector 10): kind `line_a`.
    LineA,
    /// A line F word, `$Fxxx` (vector 11): kind `line_f`.
    LineF,
}

/// What `model` does at the operation word at the start of `bytes` (address `pc`) when it does not
/// run it as an instruction, decided from the first word alone as a 68000 does: every line A word
/// is [`Fault::LineA`] and every line F word [`Fault::LineF`] (whatever follows it, and
/// whether or not the family decodes it), and an instruction of the family the model lacks
/// ([`lacks`]) is [`Fault::Illegal`]. `None` for every word the model runs, for a word invalid on
/// every model that is neither line A nor line F (a reserved encoding: it has no exception here),
/// and for every word of the default model, which keeps the union of the family (line A is
/// invalid there, line F is decoded as the coprocessor and cache words it has).
pub fn fault(model: Model, bytes: &[u8], pc: u32) -> Option<Fault> {
    if !model.before_68020() {
        return None;
    }
    match bytes.first()? >> 4 {
        0xa if bytes.len() >= 2 => Some(Fault::LineA),
        0xf if bytes.len() >= 2 => Some(Fault::LineF),
        _ => lacks(model, bytes, pc).then_some(Fault::Illegal),
    }
}

/// Whether `model` (the 68000 or the 68010) lacks the instruction the union decoder read from
/// operation word `word`: a later instruction (the 68010's for the 68000, the 68020's for both), a
/// coprocessor, MMU or cache word (line F), or an addressing mode the instruction only has from
/// the 68020 on.
///
/// What the model reads differently without lacking the instruction is not here: it is decoded
/// as the 68000 and the 68010 read it (`Decoder::indexed`, `Decoder::branch`).
pub(crate) fn lacks_before_68020(model: Model, insn: &Insn, word: u16) -> bool {
    if word >> 12 == 0xf {
        return true;
    }
    let m68010 = model == Model::M68010;
    let later = match insn.op {
        Op::Extb
        | Op::Chk2
        | Op::Cmp2
        | Op::Cas
        | Op::Cas2
        | Op::Divul
        | Op::Divsl
        | Op::Trapcc
        | Op::Pack
        | Op::Unpk
        | Op::Bftst
        | Op::Bfextu
        | Op::Bfchg
        | Op::Bfexts
        | Op::Bfclr
        | Op::Bfffo
        | Op::Bfset
        | Op::Bfins => true,
        // What the 68010 added to the 68000.
        Op::Rtd | Op::Bkpt | Op::Moves => !m68010,
        Op::Movec => {
            !m68010 || !insn.ops.iter().any(|op| matches!(op, Operand::Ctrl(code) if m68010_control(*code)))
        }
        Op::Link | Op::Chk | Op::Mulu | Op::Muls | Op::Divu | Op::Divs => insn.size == Size::Long,
        // `move from CCR` is a 68010 instruction.
        Op::Move => !m68010 && matches!(insn.ops[0], Operand::Ccr),
        _ => false,
    };
    if later {
        return true;
    }
    // The 68000 and the 68010 compare with and test only data-alterable operands.
    match (insn.op, insn.ops) {
        (Op::Cmpi, [_, Operand::Ea(ea), ..]) | (Op::Tst, [Operand::Ea(ea), ..]) => {
            matches!(ea, Ea::A(_) | Ea::PcDisp(_) | Ea::Imm(_))
                || matches!(ea, Ea::Indexed(x) if matches!(x.base, crate::insn::Base::Pc(_)))
        }
        _ => false,
    }
}

/// The `movec` control registers of the 68010: the function codes (`$000`, `$001`), the user stack
/// pointer (`$800`) and the vector base (`$801`). The cache, MMU and stack-pointer registers
/// of the 68020 and later are not.
const fn m68010_control(code: u16) -> bool {
    matches!(code, 0x000 | 0x001 | 0x800 | 0x801)
}
