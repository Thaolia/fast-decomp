//! The text of an instruction in Motorola syntax: `move.l $1012(pc), d0`, `movem.l d2-d7/a2-a6,
//! -(a7)`, `jsr -$228(a6)`. PC-relative operands show the address they designate.

use core::fmt::Write;

use crate::decode::ctrl_name;
use crate::insn::*;

/// Writes the mnemonic and operands of `insn` to `out`.
pub fn write_insn(out: &mut String, insn: &Insn) {
    write_mnemonic(out, insn);
    let mut first = true;
    for op in insn.operands() {
        // A bit field's `{offset:width}` follows its effective address directly.
        if !matches!(op, Operand::BitField { .. }) {
            out.push_str(if first { " " } else { ", " });
        }
        first = false;
        write_operand(out, insn, op);
    }
}

fn write_mnemonic(out: &mut String, insn: &Insn) {
    if write_conditional(out, insn) {
        return;
    }
    out.push_str(op_name(insn.op));
    match insn.op {
        // Sizes the syntax does not write.
        Op::Lea
        | Op::Pea
        | Op::Jsr
        | Op::Jmp
        | Op::Exg
        | Op::Moveq
        | Op::Swap
        | Op::Link
        | Op::Unlk
        | Op::Movec => {}
        Op::Cinv | Op::Cpush => out.push_str(match insn.size {
            Size::Word => "l",
            Size::Long => "p",
            _ => "a",
        }),
        Op::Fop(_) if matches!(insn.ops[0], Operand::Fp(_)) && insn.size == Size::Extended => {}
        _ => push_size(out, insn),
    }
}

/// Writes the mnemonic of a conditional operation (condition in the name); false for another.
fn write_conditional(out: &mut String, insn: &Insn) -> bool {
    match insn.op {
        Op::Scc | Op::Dbcc | Op::Trapcc | Op::Bra | Op::Bsr | Op::Bcc => {
            let (prefix, cond) = match insn.op {
                Op::Scc => ("s", insn.cond.name()),
                Op::Dbcc => ("db", if insn.cond == Cond::F { "ra" } else { insn.cond.name() }),
                Op::Trapcc => ("trap", insn.cond.name()),
                Op::Bra => ("bra", ""),
                Op::Bsr => ("bsr", ""),
                _ => ("b", insn.cond.name()),
            };
            out.push_str(prefix);
            out.push_str(cond);
            // dbcc has no size in the syntax (it counts a word).
            if insn.op != Op::Dbcc {
                push_size(out, insn);
            }
            true
        }
        Op::Fscc | Op::Fdbcc | Op::Ftrapcc | Op::Fbcc => {
            out.push_str(match insn.op {
                Op::Fscc => "fs",
                Op::Fdbcc => "fdb",
                Op::Ftrapcc => "ftrap",
                _ => "fb",
            });
            out.push_str(fpu_cond_name(insn.fcond));
            push_size(out, insn);
            true
        }
        _ => false,
    }
}

/// The name of an operation without its size or condition (`move`, `scc`, `fbcc`, `fadd`).
pub fn op_name(op: Op) -> &'static str {
    match op {
        Op::Ori => "ori",
        Op::Andi => "andi",
        Op::Subi => "subi",
        Op::Addi => "addi",
        Op::Eori => "eori",
        Op::Cmpi => "cmpi",
        Op::Btst => "btst",
        Op::Bchg => "bchg",
        Op::Bclr => "bclr",
        Op::Bset => "bset",
        Op::Movep => "movep",
        Op::Moves => "moves",
        Op::Chk2 => "chk2",
        Op::Cmp2 => "cmp2",
        Op::Cas => "cas",
        Op::Cas2 => "cas2",
        Op::Move => "move",
        Op::Movea => "movea",
        Op::Negx => "negx",
        Op::Clr => "clr",
        Op::Neg => "neg",
        Op::Not => "not",
        Op::Nbcd => "nbcd",
        Op::Link => "link",
        Op::Swap => "swap",
        Op::Bkpt => "bkpt",
        Op::Pea => "pea",
        Op::Ext => "ext",
        Op::Extb => "extb",
        Op::Movem => "movem",
        Op::Illegal => "illegal",
        Op::Tas => "tas",
        Op::Tst => "tst",
        Op::Mulu => "mulu",
        Op::Muls => "muls",
        Op::Divu => "divu",
        Op::Divs => "divs",
        Op::Divul => "divul",
        Op::Divsl => "divsl",
        Op::Trap => "trap",
        Op::Unlk => "unlk",
        Op::Reset => "reset",
        Op::Nop => "nop",
        Op::Stop => "stop",
        Op::Rte => "rte",
        Op::Rtd => "rtd",
        Op::Rts => "rts",
        Op::Trapv => "trapv",
        Op::Rtr => "rtr",
        Op::Movec => "movec",
        Op::Jsr => "jsr",
        Op::Jmp => "jmp",
        Op::Chk => "chk",
        Op::Lea => "lea",
        Op::Addq => "addq",
        Op::Subq => "subq",
        Op::Moveq => "moveq",
        Op::Or => "or",
        Op::Sbcd => "sbcd",
        Op::Pack => "pack",
        Op::Unpk => "unpk",
        Op::Sub => "sub",
        Op::Suba => "suba",
        Op::Subx => "subx",
        Op::Cmp => "cmp",
        Op::Cmpa => "cmpa",
        Op::Cmpm => "cmpm",
        Op::Eor => "eor",
        Op::And => "and",
        Op::Abcd => "abcd",
        Op::Exg => "exg",
        Op::Add => "add",
        Op::Adda => "adda",
        Op::Addx => "addx",
        Op::Asl => "asl",
        Op::Asr => "asr",
        Op::Lsl => "lsl",
        Op::Lsr => "lsr",
        Op::Roxl => "roxl",
        Op::Roxr => "roxr",
        Op::Rol => "rol",
        Op::Ror => "ror",
        Op::Bftst => "bftst",
        Op::Bfextu => "bfextu",
        Op::Bfchg => "bfchg",
        Op::Bfexts => "bfexts",
        Op::Bfclr => "bfclr",
        Op::Bfffo => "bfffo",
        Op::Bfset => "bfset",
        Op::Bfins => "bfins",
        Op::Fop(opmode) => fpu_op_name(opmode).unwrap_or("f?"),
        Op::Fmovecr => "fmovecr",
        Op::Fmovem => "fmovem",
        Op::FmoveCtl => "fmove",
        Op::Fnop => "fnop",
        Op::Fsave => "fsave",
        Op::Frestore => "frestore",
        Op::Pmove(fd) => {
            if fd {
                "pmovefd"
            } else {
                "pmove"
            }
        }
        Op::Pflusha => "pflusha",
        Op::Pflush => "pflush",
        Op::Pload(read) => {
            if read {
                "ploadr"
            } else {
                "ploadw"
            }
        }
        Op::Ptest(read) => {
            if read {
                "ptestr"
            } else {
                "ptestw"
            }
        }
        Op::Cinv => "cinv",
        Op::Cpush => "cpush",
        Op::Pflush040(kind) => ["pflushn", "pflush", "pflushan", "pflusha"][usize::from(kind & 3)],
        Op::Ptest040(read) => {
            if read {
                "ptestr"
            } else {
                "ptestw"
            }
        }
        Op::Move16 => "move16",
        Op::Scc => "scc",
        Op::Dbcc => "dbcc",
        Op::Trapcc => "trapcc",
        Op::Bra => "bra",
        Op::Bsr => "bsr",
        Op::Bcc => "bcc",
        Op::Fscc => "fscc",
        Op::Fdbcc => "fdbcc",
        Op::Ftrapcc => "ftrapcc",
        Op::Fbcc => "fbcc",
    }
}

fn push_size(out: &mut String, insn: &Insn) {
    if insn.size != Size::None {
        out.push('.');
        out.push_str(insn.size.suffix());
    }
}

/// The name of an FPU conditional predicate.
pub fn fpu_cond_name(pred: u8) -> &'static str {
    const NAMES: [&str; 32] = [
        "f", "eq", "ogt", "oge", "olt", "ole", "ogl", "or", "un", "ueq", "ugt", "uge", "ult", "ule", "ne",
        "t", "sf", "seq", "gt", "ge", "lt", "le", "gl", "gle", "ngle", "ngl", "nle", "nlt", "nge", "ngt",
        "sne", "st",
    ];
    NAMES.get(usize::from(pred)).copied().unwrap_or("?")
}

fn hex(out: &mut String, value: i64) {
    if value < 0 {
        let _ = write!(out, "-${:x}", value.unsigned_abs());
    } else {
        let _ = write!(out, "${value:x}");
    }
}

fn write_operand(out: &mut String, insn: &Insn, op: &Operand) {
    match *op {
        Operand::None => {}
        Operand::Ea(ea) => write_ea(out, insn, ea),
        Operand::Quick(v) => {
            out.push('#');
            hex(out, i64::from(v));
        }
        Operand::RegList(mask) => write_reglist(out, mask),
        Operand::Ccr => out.push_str("ccr"),
        Operand::Sr => out.push_str("sr"),
        Operand::Usp => out.push_str("usp"),
        Operand::Ctrl(code) => out.push_str(ctrl_name(code).unwrap_or("?")),
        Operand::Target(t) => {
            let _ = write!(out, "${t:x}");
        }
        Operand::BitField { offset, width } => {
            out.push('{');
            write_bf(out, offset);
            out.push(':');
            write_bf(out, width);
            out.push('}');
        }
        Operand::Pair(a, b) => {
            let _ = write!(out, "{}:{}", reg_name(a), reg_name(b));
        }
        Operand::IndPair(a, b) => {
            let _ = write!(out, "({}):({})", reg_name(a), reg_name(b));
        }
        Operand::Fp(n) => {
            let _ = write!(out, "fp{n}");
        }
        Operand::FpCtl(mask) => {
            let mut first = true;
            for (bit, name) in [(fpctl::FPCR, "fpcr"), (fpctl::FPSR, "fpsr"), (fpctl::FPIAR, "fpiar")] {
                if mask & bit != 0 {
                    if !first {
                        out.push('/');
                    }
                    first = false;
                    out.push_str(name);
                }
            }
        }
        Operand::FpList(mask) => write_ranges(out, u16::from(mask), |out, i| {
            let _ = write!(out, "fp{i}");
        }),
        Operand::Caches(c) => out.push_str(["nc", "dc", "ic", "bc"][usize::from(c & 3)]),
        Operand::MmuReg(r) => out.push_str(mmureg::NAMES.get(usize::from(r)).copied().unwrap_or("?")),
        Operand::Fc(fc) => match fc {
            Fc::Sfc => out.push_str("sfc"),
            Fc::Dfc => out.push_str("dfc"),
            Fc::D(r) => out.push_str(reg_name(r)),
            Fc::Imm(n) => {
                let _ = write!(out, "#{n}");
            }
        },
    }
}

fn write_bf(out: &mut String, v: BfValue) {
    match v {
        BfValue::Imm(n) => {
            let _ = write!(out, "{n}");
        }
        BfValue::D(r) => out.push_str(reg_name(r)),
    }
}

fn write_reglist(out: &mut String, mask: u16) {
    if mask == 0 {
        out.push('0');
        return;
    }
    // Ranges do not cross from the data to the address registers.
    let mut first = true;
    for (part, base) in [(mask & 0xff, 0u8), (mask >> 8, 8u8)] {
        if part == 0 {
            continue;
        }
        if !first {
            out.push('/');
        }
        first = false;
        write_ranges(out, part, |out, i| out.push_str(reg_name(base + i)));
    }
}

/// Writes the set bits of `mask` as `a-b/c` ranges, naming bit `i` with `name`.
fn write_ranges(out: &mut String, mask: u16, name: impl Fn(&mut String, u8)) {
    let mut i = 0u8;
    let mut first = true;
    while i < 16 {
        if mask & (1 << i) == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i + 1 < 16 && mask & (1 << (i + 1)) != 0 {
            i += 1;
        }
        if !first {
            out.push('/');
        }
        first = false;
        name(out, start);
        if i > start {
            out.push('-');
            name(out, i);
        }
        i += 1;
    }
}

fn write_ea(out: &mut String, insn: &Insn, ea: Ea) {
    match ea {
        Ea::D(r) | Ea::A(r) => out.push_str(reg_name(r)),
        Ea::Ind(r) => {
            let _ = write!(out, "({})", reg_name(r));
        }
        Ea::PostInc(r) => {
            let _ = write!(out, "({})+", reg_name(r));
        }
        Ea::PreDec(r) => {
            let _ = write!(out, "-({})", reg_name(r));
        }
        Ea::Disp(r, d) => {
            hex(out, i64::from(d));
            let _ = write!(out, "({})", reg_name(r));
        }
        Ea::AbsW(a) => {
            hex(out, i64::from(a as i32));
            out.push_str(".w");
        }
        Ea::AbsL(a) => {
            let _ = write!(out, "${a:x}.l");
        }
        Ea::PcDisp(a) => {
            let _ = write!(out, "${a:x}(pc)");
        }
        Ea::Imm(imm) => {
            out.push('#');
            let bits = match insn.size {
                Size::Byte => 8,
                s => s.bytes().max(4) * 8,
            };
            let mask = if bits >= 128 { u128::MAX } else { (1u128 << bits) - 1 };
            let _ = write!(out, "${:x}", imm.value & mask);
        }
        Ea::Indexed(x) => write_indexed(out, x),
    }
}

fn write_index(out: &mut String, index: Index) {
    let _ = write!(out, "{}.{}", reg_name(index.reg), if index.long { 'l' } else { 'w' });
    if index.scale != 1 {
        let _ = write!(out, "*{}", index.scale);
    }
}

fn write_indexed(out: &mut String, x: Indexed) {
    let base = |out: &mut String| match x.base {
        Base::A(r) => out.push_str(reg_name(r)),
        Base::Pc(_) => out.push_str("pc"),
        Base::None => {}
        Base::ZPc => out.push_str("zpc"),
    };
    // The displacement of a PC-relative mode is shown as the address it reaches.
    let disp = |out: &mut String| match x.base {
        Base::Pc(at) => {
            let _ = write!(out, "${:x}", at.wrapping_add(x.disp as u32));
        }
        _ => hex(out, i64::from(x.disp)),
    };
    let Some(mem) = x.mem else {
        if !x.full {
            disp(out);
            out.push('(');
            base(out);
            if let Some(index) = x.index {
                out.push_str(", ");
                write_index(out, index);
            }
            out.push(')');
            return;
        }
        out.push('(');
        disp(out);
        if !matches!(x.base, Base::None) {
            out.push_str(", ");
            base(out);
        }
        if let Some(index) = x.index {
            out.push_str(", ");
            write_index(out, index);
        }
        out.push(')');
        return;
    };
    out.push_str("([");
    disp(out);
    if !matches!(x.base, Base::None) {
        out.push_str(", ");
        base(out);
    }
    if let (Some(index), false) = (x.index, mem.post_index) {
        out.push_str(", ");
        write_index(out, index);
    }
    out.push(']');
    if let (Some(index), true) = (x.index, mem.post_index) {
        out.push_str(", ");
        write_index(out, index);
    }
    out.push_str(", ");
    hex(out, i64::from(mem.outer));
    out.push(')');
}
