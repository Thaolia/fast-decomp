//! The CPU model the decoder and the lifter follow: the union of the 68000 family (the default),
//! or the 68000 alone. See `docs/internals/M68K.md`, "The 68000 model".

use std::fmt;
use std::str::FromStr;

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
}

impl Model {
    /// Every model, the default first.
    pub const ALL: [Model; 2] = [Model::M68020Plus, Model::M68000];

    /// The spelling `--cpu` and [`FromStr`] take for it, and what [`fmt::Display`] prints.
    pub const fn name(self) -> &'static str {
        match self {
            Model::M68020Plus => "68020",
            Model::M68000 => "68000",
        }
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
            "unknown CPU model `{}`: use 68000, or 68020 (the family union, the default; also written \
             68020+, family, 68030, 68040)",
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
            "68020" | "68020+" | "family" | "68030" | "68040" => Ok(Model::M68020Plus),
            _ => Err(UnknownModel(text.to_string())),
        }
    }
}

/// Whether a 68000 lacks the instruction the union decoder read from operation word `word`: a
/// 68010 or later instruction, a coprocessor, MMU or cache word (line F), or an addressing mode
/// the instruction only has from the 68020 on.
///
/// What the 68000 reads differently without lacking the instruction is not here: it is decoded
/// as the 68000 reads it (`Decoder::indexed`, `Decoder::branch`).
pub(crate) fn lacks_68000(insn: &Insn, word: u16) -> bool {
    if word >> 12 == 0xf {
        return true;
    }
    let later = match insn.op {
        Op::Extb
        | Op::Chk2
        | Op::Cmp2
        | Op::Cas
        | Op::Cas2
        | Op::Divul
        | Op::Divsl
        | Op::Trapcc
        | Op::Rtd
        | Op::Bkpt
        | Op::Movec
        | Op::Moves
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
        Op::Link | Op::Chk | Op::Mulu | Op::Muls | Op::Divu | Op::Divs => insn.size == Size::Long,
        // `move from CCR` is a 68010 instruction.
        Op::Move => matches!(insn.ops[0], Operand::Ccr),
        _ => false,
    };
    if later {
        return true;
    }
    // The 68000 compares with and tests only data-alterable operands.
    match (insn.op, insn.ops) {
        (Op::Cmpi, [_, Operand::Ea(ea), ..]) | (Op::Tst, [Operand::Ea(ea), ..]) => {
            matches!(ea, Ea::A(_) | Ea::PcDisp(_) | Ea::Imm(_))
                || matches!(ea, Ea::Indexed(x) if matches!(x.base, crate::insn::Base::Pc(_)))
        }
        _ => false,
    }
}
