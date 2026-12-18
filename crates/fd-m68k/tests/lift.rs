//! The lifter driver on hand-built graphs: what V1 (one instruction at a time) does not cover.

use fd_core::{BlockEnd, EdgeKind, FuncGraph, FuncGraphBuilder, Va};
use fd_ir::Function;
use fd_m68k::{AMIGAOS, CodeSlice, ISA, LiftOptions, LiftScratch, lift};

/// A loop whose entry is not its lowest block: `nop` at $1000, then `bra.s $1000` at $1002, with
/// the function entered at $1002. The IR must start where the graph does.
#[test]
fn entry_is_the_graph_entry_not_the_lowest_block() {
    let bytes = [0x4e, 0x71, 0x60, 0xfc];
    let mut builder = FuncGraphBuilder::new();
    builder.begin(Va(0x1002));
    let nop = builder.block(Va(0x1000), Va(0x1002), BlockEnd::Fallthrough);
    builder.edge(nop, EdgeKind::Fallthrough, Va(0x1002));
    let bra = builder.block(Va(0x1002), Va(0x1004), BlockEnd::Jump);
    builder.edge(bra, EdgeKind::Jump, Va(0x1000));
    let mut graph = FuncGraph::new();
    builder.finish(&mut graph).expect("a valid graph");

    let mut func = Function::new(&ISA);
    let mut scratch = LiftScratch::new();
    let code = CodeSlice { base: Va(0x1000), bytes: &bytes };
    lift(&graph, &code, &AMIGAOS, &LiftOptions::default(), &mut func, &mut scratch);
    fd_ir::verify(&func).expect("the lifted IR verifies");

    let first = func.first_inst(func.entry()).expect("the entry block has instructions");
    assert_eq!(func.inst_va(first), Va(0x1002));
}

// ---- 68020 forms: V1 runs a 68000, so these are checked against values worked out by hand
// from the PRM ----

use fd_ir::{EventKind, HashOracle, Interp, Memory, RegId, RegState, Trace, TrapKind};

const D0: RegId = RegId(0);
const D1: RegId = RegId(1);
const A0: RegId = RegId(8);
const A1: RegId = RegId(9);
const A6: RegId = RegId(14);
const SP: RegId = RegId(15);
const NF: RegId = RegId(17);
const ZF: RegId = RegId(18);
const VF: RegId = RegId(19);
const CF: RegId = RegId(20);
const D2: RegId = RegId(2);
const D3: RegId = RegId(3);

/// Lifts the one instruction `bytes` at $10000 (followed by `illegal`), runs it from `regs` over
/// `mem`, and returns the registers, the memory, and how the run ended.
fn run_one(bytes: &[u8], regs: &[(RegId, u32)], mem: &[(u32, u32)]) -> (RegState, Memory, EventKind) {
    let mem: Vec<(u32, Vec<u8>)> = mem.iter().map(|&(at, v)| (at, v.to_be_bytes().to_vec())).collect();
    run_with(
        bytes,
        |state| {
            for &(reg, value) in regs {
                state.set_u64(reg, u64::from(value));
            }
        },
        &mem,
    )
}

/// As `run_one`, with the registers set by `prepare` (any width) and the memory given as bytes.
fn run_with(
    bytes: &[u8],
    prepare: impl FnOnce(&mut RegState),
    mem: &[(u32, Vec<u8>)],
) -> (RegState, Memory, EventKind) {
    let pc = 0x10000u32;
    let insn = fd_m68k::decode(bytes, pc).expect("the instruction decodes");
    assert_eq!(usize::from(insn.len), bytes.len(), "the whole encoding is one instruction");
    let end = pc + u32::from(insn.len);
    let mut code = bytes.to_vec();
    code.extend([0x4a, 0xfc]);
    let mut builder = FuncGraphBuilder::new();
    builder.begin(Va(u64::from(pc)));
    let block = builder.block(Va(u64::from(pc)), Va(u64::from(end)), BlockEnd::Fallthrough);
    builder.edge(block, EdgeKind::Fallthrough, Va(u64::from(end)));
    builder.block(Va(u64::from(end)), Va(u64::from(end) + 2), BlockEnd::Trap);
    let mut graph = FuncGraph::new();
    builder.finish(&mut graph).expect("a valid graph");
    let mut func = Function::new(&ISA);
    let mut scratch = LiftScratch::new();
    let code = CodeSlice { base: Va(u64::from(pc)), bytes: &code };
    lift(&graph, &code, &AMIGAOS, &LiftOptions::default(), &mut func, &mut scratch);
    fd_ir::verify(&func).expect("the lifted IR verifies");
    assert!(scratch.unlifted().is_empty(), "lifted exactly: {:?}", scratch.unlifted());

    let mut state = RegState::zeroed(&ISA);
    prepare(&mut state);
    let mut memory = Memory::new(1);
    for (at, value) in mem {
        memory.write(u64::from(*at), value);
    }
    let mut interp = Interp::new();
    let mut trace = Trace::new();
    interp.run(&func, &state, &mut memory, &mut HashOracle::new(1), 100, &mut trace);
    let end_kind = *trace.end().expect("the run ended");
    let mut out = RegState::zeroed(&ISA);
    for (i, value) in interp.regs().iter().enumerate() {
        out.set(RegId(i as u16), *value);
    }
    (out, memory, end_kind)
}

fn reg(state: &RegState, reg: RegId) -> u64 {
    state.get(reg).low_u64()
}

fn long_at(memory: &mut Memory, at: u32) -> u32 {
    let mut bytes = [0u8; 4];
    memory.read(u64::from(at), &mut bytes);
    u32::from_be_bytes(bytes)
}

/// `move.l (8,a0,d1.l*4),d0`: a brief extension word with a scale.
#[test]
fn scaled_index() {
    let (out, _, end) =
        run_one(&[0x20, 0x30, 0x1c, 0x08], &[(A0, 0x1000), (D1, 3)], &[(0x1000 + 8 + 12, 0xdead_beef)]);
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
    assert_eq!(reg(&out, D0), 0xdead_beef);
}

/// `move.l ([4,a0,d1.l*2],8),d0`: memory indirect, preindexed: the pointer is read at
/// a0 + 4 + d1 * 2, the operand at pointer + 8.
#[test]
fn memory_indirect_preindexed() {
    let (out, _, _) = run_one(
        &[0x20, 0x30, 0x1b, 0x22, 0x00, 0x04, 0x00, 0x08],
        &[(A0, 0x1000), (D1, 2)],
        &[(0x1008, 0x2000), (0x2008, 0x1122_3344)],
    );
    assert_eq!(reg(&out, D0), 0x1122_3344);
}

/// `move.l ([4,a0],d1.l*2,8),d0`: memory indirect, postindexed: the pointer is read at a0 + 4,
/// the operand at pointer + d1 * 2 + 8.
#[test]
fn memory_indirect_postindexed() {
    let (out, _, _) = run_one(
        &[0x20, 0x30, 0x1b, 0x26, 0x00, 0x04, 0x00, 0x08],
        &[(A0, 0x1000), (D1, 2)],
        &[(0x1004, 0x3000), (0x300c, 0x5566_7788)],
    );
    assert_eq!(reg(&out, D0), 0x5566_7788);
}

/// `extb.l d0`: the low byte sign-extended to the long.
#[test]
fn extb() {
    let (out, _, _) = run_one(&[0x49, 0xc0], &[(D0, 0x1234_5680)], &[]);
    assert_eq!(reg(&out, D0), 0xffff_ff80);
    assert_eq!((reg(&out, NF), reg(&out, ZF)), (1, 0));
}

/// `link.l a6,#-$10000`: a long displacement.
#[test]
fn link_long() {
    let (out, mut memory, _) =
        run_one(&[0x48, 0x0e, 0xff, 0xff, 0x00, 0x00], &[(A6, 0xaaaa), (SP, 0x8000)], &[]);
    assert_eq!(reg(&out, A6), 0x7ffc);
    assert_eq!(reg(&out, SP), 0xffff_7ffc);
    assert_eq!(long_at(&mut memory, 0x7ffc), 0xaaaa);
}

/// `chk.l d1,d0`: traps below zero and above the bound, as signed longs.
#[test]
fn chk_long() {
    let (_, _, end) = run_one(&[0x41, 0x01], &[(D0, 0x8000_0000), (D1, 10)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::BoundRange));
    let (_, _, end) = run_one(&[0x41, 0x01], &[(D0, 0x7fff_ffff), (D1, 0x7fff_ffff)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode), "in bounds: runs on to the next instruction");
    let (_, _, end) = run_one(&[0x41, 0x01], &[(D0, 0x1_0000), (D1, 0xffff)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::BoundRange));
}

/// `tst.l a0`: an address register operand.
#[test]
fn tst_address_register() {
    let (out, _, _) = run_one(&[0x4a, 0x88], &[(A0, 0)], &[]);
    assert_eq!((reg(&out, NF), reg(&out, ZF)), (0, 1));
}

const FPCR: RegId = RegId(38);
const FPSR: RegId = RegId(39);

/// `fmove.l #$a0,fpcr` and `fmove.l fpcr,d0`: the floating-point control registers move like any
/// other register (a SAS/C startup initialises FPCR this way, so that the code that follows is
/// exact).
#[test]
fn fmove_of_a_control_register() {
    let (out, _, _) = run_one(&[0xf2, 0x3c, 0x90, 0x00, 0x00, 0x00, 0x00, 0xa0], &[(FPCR, 0xffff)], &[]);
    assert_eq!(reg(&out, FPCR), 0xa0);
    let (out, _, _) = run_one(&[0xf2, 0x00, 0xb0, 0x00], &[(FPCR, 0x1234), (D0, 7)], &[]);
    assert_eq!(reg(&out, D0), 0x1234);
    // fmove.l d1,fpsr (command word $8800): only FPSR changes.
    let (out, _, _) = run_one(&[0xf2, 0x01, 0x88, 0x00], &[(D1, 0x58), (FPCR, 9)], &[]);
    assert_eq!((reg(&out, FPSR), reg(&out, FPCR)), (0x58, 9));
}

/// FPCR has bits 15 to 4 only and FPSR bits 27 to 3 (MC68881/MC68882 UM 1.5.1 and 1.5.2, MC68040 UM
/// 9.2): the other bits read back as zero whatever was loaded; FPIAR keeps all 32. Found by the
/// 68020 oracle of `v1_020.rs`: the lifter kept the reserved bits.
#[test]
fn fmove_into_fpcr_and_fpsr_drops_the_reserved_bits() {
    let ones = &[(D1, 0xffff_ffff)];
    let (out, _, _) = run_one(&[0xf2, 0x01, 0x90, 0x00], ones, &[]);
    assert_eq!(reg(&out, FPCR), 0x0000_fff0, "fmove.l d1,fpcr");
    let (out, _, _) = run_one(&[0xf2, 0x01, 0x88, 0x00], ones, &[]);
    assert_eq!(reg(&out, FPSR), 0x0fff_fff8, "fmove.l d1,fpsr");
    let (out, _, _) = run_one(&[0xf2, 0x01, 0x84, 0x00], ones, &[]);
    assert_eq!(reg(&out, FPIAR), 0xffff_ffff, "fmove.l d1,fpiar");
    let (out, _, _) = run_one(&[0xf2, 0x3c, 0x90, 0x00, 0xff, 0xff, 0xff, 0xff], &[], &[]);
    assert_eq!(reg(&out, FPCR), 0x0000_fff0, "fmove.l #-1,fpcr");
    let (out, _, _) =
        run_with(&[0xf2, 0x10, 0x9c, 0x00], |state| state.set_u64(A0, 0x1000), &[(0x1000, vec![0xff; 12])]);
    assert_eq!(
        (reg(&out, FPCR), reg(&out, FPSR), reg(&out, FPIAR)),
        (0x0000_fff0, 0x0fff_fff8, 0xffff_ffff),
        "fmovem.l (a0),fpcr/fpsr/fpiar"
    );
}

/// `mulu.l d1,d0` and `muls.l d1,d0`: the low 32 bits of the product in `d0`; V is set when the
/// product does not fit the type (unsigned: 32 bits; signed: a signed long), C is cleared.
#[test]
fn multiply_long_to_32_bits() {
    let mulu = [0x4c, 0x01, 0x00, 0x00];
    let muls = [0x4c, 0x01, 0x08, 0x00];
    let (out, _, _) = run_one(&mulu, &[(D0, 3), (D1, 5)], &[]);
    assert_eq!(reg(&out, D0), 15);
    assert_eq!((reg(&out, NF), reg(&out, ZF), reg(&out, VF), reg(&out, CF)), (0, 0, 0, 0));
    // 0x10000 * 0x10001 = 0x1_0001_0000: the low half is kept, V says the rest was lost.
    let (out, _, _) = run_one(&mulu, &[(D0, 0x1_0000), (D1, 0x1_0001)], &[]);
    assert_eq!(reg(&out, D0), 0x1_0000);
    assert_eq!((reg(&out, NF), reg(&out, ZF), reg(&out, VF)), (0, 0, 1));
    // Signed: -3 * 5 = -15.
    let (out, _, _) = run_one(&muls, &[(D0, 0xffff_fffd), (D1, 5)], &[]);
    assert_eq!(reg(&out, D0), 0xffff_fff1);
    assert_eq!((reg(&out, NF), reg(&out, ZF), reg(&out, VF)), (1, 0, 0));
    // 0x7fffffff * 2 fits 32 bits unsigned but not a signed long; 2^16 * 2^16 is 2^32: zero, V.
    let (out, _, _) = run_one(&muls, &[(D0, 0x7fff_ffff), (D1, 2)], &[]);
    assert_eq!((reg(&out, D0), reg(&out, VF)), (0xffff_fffe, 1));
    let (out, _, _) = run_one(&muls, &[(D0, 0x1_0000), (D1, 0x1_0000)], &[]);
    assert_eq!((reg(&out, D0), reg(&out, ZF), reg(&out, VF)), (0, 1, 1));
    let (out, _, _) = run_one(&mulu, &[(D0, 0x7fff_ffff), (D1, 2)], &[]);
    assert_eq!((reg(&out, D0), reg(&out, VF)), (0xffff_fffe, 0));
}

/// `mulu.l d1,d2:d3` and `muls.l d1,d2:d3`: the 64-bit product in `d2` (high) and `d3` (low), the
/// multiplicand being `d3`; N and Z are those of the 64 bits, V and C are cleared.
#[test]
fn multiply_long_to_64_bits() {
    let mulu = [0x4c, 0x01, 0x34, 0x02];
    let muls = [0x4c, 0x01, 0x3c, 0x02];
    // 0xffffffff * 0xffffffff = 0xfffffffe_00000001.
    let (out, _, _) = run_one(&mulu, &[(D3, 0xffff_ffff), (D1, 0xffff_ffff)], &[]);
    assert_eq!((reg(&out, D2), reg(&out, D3)), (0xffff_fffe, 1));
    assert_eq!((reg(&out, NF), reg(&out, ZF), reg(&out, VF), reg(&out, CF)), (1, 0, 0, 0));
    // -2 * 3 = -6 = 0xffffffff_fffffffa.
    let (out, _, _) = run_one(&muls, &[(D3, 0xffff_fffe), (D1, 3)], &[]);
    assert_eq!((reg(&out, D2), reg(&out, D3)), (0xffff_ffff, 0xffff_fffa));
    assert_eq!((reg(&out, NF), reg(&out, ZF), reg(&out, VF)), (1, 0, 0));
    // Zero: Z set.
    let (out, _, _) = run_one(&mulu, &[(D3, 0), (D1, 7), (D2, 9)], &[]);
    assert_eq!((reg(&out, D2), reg(&out, D3), reg(&out, ZF), reg(&out, NF)), (0, 0, 1, 0));
}

/// `divu.l d1,d0` and `divs.l d1,d0`: a 32-bit quotient replaces the dividend; the remainder is
/// dropped. N and Z are those of the quotient, V and C cleared.
#[test]
fn divide_long_to_a_32_bit_quotient() {
    let divu = [0x4c, 0x41, 0x00, 0x00];
    let divs = [0x4c, 0x41, 0x08, 0x00];
    let (out, _, _) = run_one(&divu, &[(D0, 100), (D1, 7)], &[]);
    assert_eq!(reg(&out, D0), 14);
    assert_eq!((reg(&out, NF), reg(&out, ZF), reg(&out, VF), reg(&out, CF)), (0, 0, 0, 0));
    let (out, _, _) = run_one(&divu, &[(D0, 5), (D1, 7)], &[]);
    assert_eq!((reg(&out, D0), reg(&out, ZF)), (0, 1));
    // Unsigned: 0xfffffff0 / 16 = 0x0fffffff; signed: -16 / 16 = -1.
    let (out, _, _) = run_one(&divu, &[(D0, 0xffff_fff0), (D1, 16)], &[]);
    assert_eq!(reg(&out, D0), 0x0fff_ffff);
    let (out, _, _) = run_one(&divs, &[(D0, 0xffff_ff9c), (D1, 7)], &[]);
    assert_eq!(reg(&out, D0), 0xffff_fff2, "-100 / 7 = -14");
    assert_eq!((reg(&out, NF), reg(&out, VF)), (1, 0));
    // -2^31 / -1 does not fit: V set, the dividend stays.
    let (out, _, end) = run_one(&divs, &[(D0, 0x8000_0000), (D1, 0xffff_ffff)], &[]);
    assert_eq!((reg(&out, D0), reg(&out, VF), reg(&out, CF)), (0x8000_0000, 1, 0));
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode), "no divide trap: runs on");
}

/// `divul.l d1,d2:d0` and `divsl.l d1,d2:d0`: a 32-bit dividend in `d0`; the quotient goes to
/// `d0` and the remainder to `d2`, with the sign of the dividend.
#[test]
fn divide_long_with_a_remainder() {
    let divul = [0x4c, 0x41, 0x00, 0x02];
    let divsl = [0x4c, 0x41, 0x08, 0x02];
    let (out, _, _) = run_one(&divul, &[(D0, 100), (D1, 7), (D2, 0x1234)], &[]);
    assert_eq!((reg(&out, D0), reg(&out, D2)), (14, 2));
    let (out, _, _) = run_one(&divsl, &[(D0, 0xffff_ff9c), (D1, 7)], &[]);
    assert_eq!((reg(&out, D0), reg(&out, D2)), (0xffff_fff2, 0xffff_fffe), "-100 / 7 = -14 rem -2");
    assert_eq!(reg(&out, NF), 1);
}

/// `divu.l d1,d2:d3` and `divs.l d1,d2:d3`: a 64-bit dividend `d2:d3`, a 32-bit quotient in `d3`
/// and the remainder in `d2`; a quotient that does not fit sets V and leaves both alone.
#[test]
fn divide_a_64_bit_dividend() {
    let divu = [0x4c, 0x41, 0x34, 0x02];
    let divs = [0x4c, 0x41, 0x3c, 0x02];
    // 2^32 / 2 = 2^31.
    let (out, _, _) = run_one(&divu, &[(D2, 1), (D3, 0), (D1, 2)], &[]);
    assert_eq!((reg(&out, D3), reg(&out, D2), reg(&out, VF)), (0x8000_0000, 0, 0));
    // 2^33 / 2 = 2^32 does not fit.
    let (out, _, _) = run_one(&divu, &[(D2, 2), (D3, 7), (D1, 2)], &[]);
    assert_eq!((reg(&out, D3), reg(&out, D2), reg(&out, VF)), (7, 2, 1));
    // -7 / 2 = -3 remainder -1.
    let (out, _, _) = run_one(&divs, &[(D2, 0xffff_ffff), (D3, 0xffff_fff9), (D1, 2)], &[]);
    assert_eq!((reg(&out, D3), reg(&out, D2), reg(&out, NF)), (0xffff_fffd, 0xffff_ffff, 1));
    // -2^63 / -1 overflows without a divide trap.
    let (out, _, end) = run_one(&divs, &[(D2, 0x8000_0000), (D3, 0), (D1, 0xffff_ffff)], &[]);
    assert_eq!((reg(&out, D2), reg(&out, D3), reg(&out, VF)), (0x8000_0000, 0, 1));
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
}

#[test]
fn divide_long_by_zero_traps() {
    let (_, _, end) = run_one(&[0x4c, 0x41, 0x00, 0x00], &[(D0, 1), (D1, 0)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::DivideError));
    let (_, _, end) = run_one(&[0x4c, 0x41, 0x34, 0x02], &[(D1, 0)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::DivideError));
}

const A0_: u32 = 0x2000;

/// The bit fields of a data register: the field is counted from bit 31 and wraps around the
/// register. `bfextu`/`bfexts` load it zero- or sign-extended, N and Z are those of the field.
#[test]
fn bit_field_extract_from_a_register() {
    let value = 0x1234_5678;
    // bfextu d0{4:8},d1: the byte after the first nibble.
    let (out, _, _) = run_one(&[0xe9, 0xc0, 0x11, 0x08], &[(D0, value)], &[]);
    assert_eq!((reg(&out, D1), reg(&out, NF), reg(&out, ZF)), (0x23, 0, 0));
    // bfextu d0{28:8},d1: the field wraps around the register: the last nibble (8), then the first (1).
    let (out, _, _) = run_one(&[0xe9, 0xc0, 0x17, 0x08], &[(D0, value)], &[]);
    assert_eq!((reg(&out, D1), reg(&out, NF)), (0x81, 1));
    // bfexts: the same field sign-extended.
    let (out, _, _) = run_one(&[0xeb, 0xc0, 0x17, 0x08], &[(D0, value)], &[]);
    assert_eq!((reg(&out, D1), reg(&out, NF)), (0xffff_ff81, 1));
    // A width of 0 is 32.
    let (out, _, _) = run_one(&[0xe9, 0xc0, 0x10, 0x00], &[(D0, value)], &[]);
    assert_eq!(reg(&out, D1), u64::from(value));
    // bfextu d0{d2:d3},d1: offset and width from registers; a width register of 0 is 32.
    let (out, _, _) = run_one(&[0xe9, 0xc0, 0x18, 0xa3], &[(D0, value), (D2, 4), (D3, 8)], &[]);
    assert_eq!(reg(&out, D1), 0x23);
    let (out, _, _) = run_one(&[0xe9, 0xc0, 0x18, 0xa3], &[(D0, value), (D2, 0), (D3, 0)], &[]);
    assert_eq!(reg(&out, D1), u64::from(value));
    // A field of zero sets Z.
    let (out, _, _) = run_one(&[0xe9, 0xc0, 0x11, 0x08], &[(D0, 0x1004_5678)], &[]);
    assert_eq!((reg(&out, D1), reg(&out, ZF)), (0, 1));
}

/// `bfchg`, `bfclr`, `bfset` and `bfins` on a register: the other bits stay, flags are those of
/// the old field (`bfins`: of the inserted one).
#[test]
fn bit_field_changes_in_a_register() {
    let value = 0x1234_5678;
    let (out, _, _) = run_one(&[0xea, 0xc0, 0x02, 0x08], &[(D0, value)], &[]);
    assert_eq!((reg(&out, D0), reg(&out, NF), reg(&out, ZF)), (0x12cb_5678, 0, 0));
    let (out, _, _) = run_one(&[0xec, 0xc0, 0x02, 0x08], &[(D0, value)], &[]);
    assert_eq!(reg(&out, D0), 0x1200_5678);
    let (out, _, _) = run_one(&[0xee, 0xc0, 0x02, 0x08], &[(D0, value)], &[]);
    assert_eq!(reg(&out, D0), 0x12ff_5678);
    // bfins d1,d0{8:8}: the low byte of d1 goes in; N from the inserted byte.
    let (out, _, _) = run_one(&[0xef, 0xc0, 0x12, 0x08], &[(D0, value), (D1, 0xffff_ffab)], &[]);
    assert_eq!((reg(&out, D0), reg(&out, NF), reg(&out, ZF)), (0x12ab_5678, 1, 0));
    // bfins d1,d0{28:8}: the field wraps: 0x12345678 with its wrapped byte replaced.
    let (out, _, _) = run_one(&[0xef, 0xc0, 0x17, 0x08], &[(D0, value), (D1, 0xab)], &[]);
    assert_eq!(reg(&out, D0), 0xb234_567a);
}

/// `bfffo d0{4:8},d1`: the offset plus the number of zero bits before the first one in the field
/// (the offset plus the width when the field is zero).
#[test]
fn bit_field_find_first_one() {
    // The field is 0x23 = 0010 0011: two zeros.
    let (out, _, _) = run_one(&[0xed, 0xc0, 0x11, 0x08], &[(D0, 0x1234_5678)], &[]);
    assert_eq!(reg(&out, D1), 6);
    let (out, _, _) = run_one(&[0xed, 0xc0, 0x10, 0x00], &[(D0, 0x0001_0000)], &[]);
    assert_eq!(reg(&out, D1), 15);
    let (out, _, _) = run_one(&[0xed, 0xc0, 0x10, 0x00], &[(D0, 0)], &[]);
    assert_eq!((reg(&out, D1), reg(&out, ZF)), (32, 1));
}

/// A bit field in memory starts at the byte `offset >> 3` from the address (a register offset is
/// a signed bit count) and may run into the next bytes; only the bits of the field change.
#[test]
fn bit_fields_in_memory() {
    let mem = [(A0_, 0x1234_5678), (A0_ + 4, 0xdead_beef)];
    // bfextu (a0){4:8},d1.
    let (out, _, _) = run_one(&[0xe9, 0xd0, 0x11, 0x08], &[(A0, A0_)], &mem);
    assert_eq!(reg(&out, D1), 0x23);
    // bfextu (a0){d2:8},d1 with a0 at the second long and d2 = -4: it starts in the last byte of the
    // first one (0x78) at bit 4: its low nibble, then the high nibble of 0xde: 0x8d.
    let (out, _, _) = run_one(&[0xe9, 0xd0, 0x18, 0x88], &[(A0, A0_ + 4), (D2, 0xffff_fffc)], &mem);
    assert_eq!(reg(&out, D1), 0x8d);
    // bfins d1,(a0){4:8}: 0xff over the low nibble of byte 0 and the high nibble of byte 1.
    let (out, mut memory, _) = run_one(&[0xef, 0xd0, 0x11, 0x08], &[(A0, A0_), (D1, 0xff)], &mem);
    let _ = out;
    assert_eq!(long_at(&mut memory, A0_), 0x1ff4_5678);
    assert_eq!(long_at(&mut memory, A0_ + 4), 0xdead_beef, "the bytes after the field are intact");
    // bfffo (a0){d2:8},d1 with d2 = 8: the byte 0x34 = 0011 0100, offset 8 + 2 zeros.
    let (out, _, _) = run_one(&[0xed, 0xd0, 0x18, 0x88], &[(A0, A0_), (D2, 8)], &mem);
    assert_eq!(reg(&out, D1), 10);
}

/// `move16` copies one 16-byte line; both addresses are cut down to a multiple of 16, and a
/// postincremented register moves on by 16.
#[test]
fn move16_copies_an_aligned_line() {
    let line = [(0x2000, 0x1111_1111), (0x2004, 0x2222_2222), (0x2008, 0x3333_3333), (0x200c, 0x4444_4444)];
    // move16 (a0)+,(a1)+ with both registers inside their lines.
    let (out, mut memory, _) = run_one(&[0xf6, 0x20, 0x90, 0x00], &[(A0, 0x2008), (A1, 0x3004)], &line);
    assert_eq!((reg(&out, A0), reg(&out, A1)), (0x2018, 0x3014));
    for (k, (_, value)) in line.iter().enumerate() {
        assert_eq!(long_at(&mut memory, 0x3000 + 4 * k as u32), *value);
    }
    // move16 (a0),$4000.l: no postincrement.
    let (out, mut memory, _) = run_one(&[0xf6, 0x10, 0x00, 0x00, 0x40, 0x00], &[(A0, 0x200d)], &line);
    assert_eq!(reg(&out, A0), 0x200d);
    assert_eq!(long_at(&mut memory, 0x400c), 0x4444_4444);
    // move16 $2000.l,(a0)+: into the line of a0, which then moves by 16.
    let (out, mut memory, _) = run_one(&[0xf6, 0x08, 0x00, 0x00, 0x20, 0x00], &[(A0, 0x5003)], &line);
    assert_eq!(reg(&out, A0), 0x5013);
    assert_eq!(long_at(&mut memory, 0x5000), 0x1111_1111);
    assert_eq!(long_at(&mut memory, 0x500c), 0x4444_4444);
}

const USP: RegId = RegId(22);
const VBR: RegId = RegId(25);

/// `move.l a0,usp` and `move.l usp,a1`: the user stack pointer is a register of its own.
#[test]
fn move_to_and_from_the_user_stack_pointer() {
    let (out, _, _) = run_one(&[0x4e, 0x60], &[(A0, 0x1234_5670)], &[]);
    assert_eq!(reg(&out, USP), 0x1234_5670);
    let (out, _, _) = run_one(&[0x4e, 0x69], &[(USP, 0x0abc_def0)], &[]);
    assert_eq!(reg(&out, A1), 0x0abc_def0);
}

/// `movec d0,vbr`, `movec vbr,d1` and `movec d2,usp`: the vector base and the user stack pointer
/// move like any other register. The other control registers (cache and MMU ones, whose bits
/// depend on the processor) stay unknown.
#[test]
fn movec_to_and_from_the_vector_base_and_the_user_stack_pointer() {
    let (out, _, _) = run_one(&[0x4e, 0x7b, 0x08, 0x01], &[(D0, 0x0004_0000)], &[]);
    assert_eq!(reg(&out, VBR), 0x0004_0000);
    let (out, _, _) = run_one(&[0x4e, 0x7a, 0x18, 0x01], &[(VBR, 0x00ff_0000)], &[]);
    assert_eq!(reg(&out, D1), 0x00ff_0000);
    let (out, _, _) = run_one(&[0x4e, 0x7b, 0x28, 0x00], &[(D2, 0x7000)], &[]);
    assert_eq!(reg(&out, USP), 0x7000);
}

// ---- fmovem: the FPU's registers and control registers to and from memory, without conversion ----

const FP0: RegId = RegId(30);
const FP1: RegId = RegId(31);
const FP2: RegId = RegId(32);
const FP3: RegId = RegId(33);
const FPIAR: RegId = RegId(40);

/// An extended value: the sign and exponent word on top of the 64-bit mantissa.
fn extended(sign_exponent: u16, mantissa: u64) -> fd_ir::Value {
    let mut bytes = [0u8; 10];
    bytes[..8].copy_from_slice(&mantissa.to_le_bytes());
    bytes[8..].copy_from_slice(&sign_exponent.to_le_bytes());
    fd_ir::Value::from_le_bytes(fd_ir::Ty::new(80).expect("an 80-bit type"), &bytes)
}

/// The 12 bytes of an extended value in memory: the sign and exponent word, a zero word, the mantissa.
fn in_memory(sign_exponent: u16, pad: u16, mantissa: u64) -> Vec<u8> {
    let mut bytes = sign_exponent.to_be_bytes().to_vec();
    bytes.extend(pad.to_be_bytes());
    bytes.extend(mantissa.to_be_bytes());
    bytes
}

fn bytes_at(memory: &mut Memory, at: u32, len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    memory.read(u64::from(at), &mut bytes);
    bytes
}

/// `fmovem.x fp0-fp1,-(sp)`: fp1 is stored first, 12 bytes below the stack pointer, then fp0 12
/// below that, so that memory holds fp0 then fp1; the pad word is zero.
#[test]
fn fmovem_of_registers_to_a_predecrement() {
    let (out, mut memory, end) = run_with(
        &[0xf2, 0x27, 0xe0, 0x03],
        |state| {
            state.set_u64(SP, 0x2000);
            state.set(FP0, extended(0x4000, 0xc000_0000_0000_0000));
            state.set(FP1, extended(0xbfff, 0x8000_0000_0000_0000));
        },
        &[],
    );
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
    assert_eq!(reg(&out, SP), 0x2000 - 24);
    assert_eq!(bytes_at(&mut memory, 0x2000 - 24, 12), in_memory(0x4000, 0, 0xc000_0000_0000_0000));
    assert_eq!(bytes_at(&mut memory, 0x2000 - 12, 12), in_memory(0xbfff, 0, 0x8000_0000_0000_0000));
}

/// `fmovem.x (a0)+,fp2-fp3`: the registers come from memory in order, the pad word is ignored and
/// a0 ends 24 bytes on.
#[test]
fn fmovem_of_registers_from_a_postincrement() {
    let (out, _, end) = run_with(
        &[0xf2, 0x18, 0xd0, 0x30],
        |state| state.set_u64(A0, 0x1000),
        &[
            (0x1000, in_memory(0x3fff, 0xffff, 0x8000_0000_0000_0000)),
            (0x100c, in_memory(0xc001, 0x1234, 0xa000_0000_0000_0001)),
        ],
    );
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
    assert_eq!(reg(&out, A0), 0x1000 + 24);
    assert_eq!(out.get(FP2), extended(0x3fff, 0x8000_0000_0000_0000));
    assert_eq!(out.get(FP3), extended(0xc001, 0xa000_0000_0000_0001));
}

/// `fmovem.l fpcr/fpsr,(a0)` and `fmovem.l (a0),fpcr/fpsr/fpiar`: the control registers go to
/// ascending longs in the order fpcr, fpsr, fpiar.
#[test]
fn fmovem_of_control_registers_is_in_the_order_fpcr_fpsr_fpiar() {
    let (_, mut memory, _) = run_with(
        &[0xf2, 0x10, 0xb8, 0x00],
        |state| {
            state.set_u64(A0, 0x1000);
            state.set_u64(FPCR, 0x0000_0090);
            state.set_u64(FPSR, 0x0800_0000);
            state.set_u64(FPIAR, 0xdead_beef);
        },
        &[(0x1008, vec![0; 4])],
    );
    assert_eq!(long_at(&mut memory, 0x1000), 0x0000_0090);
    assert_eq!(long_at(&mut memory, 0x1004), 0x0800_0000);
    assert_eq!(long_at(&mut memory, 0x1008), 0, "fpiar was not in the list");
    let (out, _, _) = run_with(
        &[0xf2, 0x10, 0x9c, 0x00],
        |state| state.set_u64(A0, 0x1000),
        &[
            (0x1000, 0x10u32.to_be_bytes().to_vec()),
            (0x1004, 0x20u32.to_be_bytes().to_vec()),
            (0x1008, 0x33u32.to_be_bytes().to_vec()),
        ],
    );
    assert_eq!((reg(&out, FPCR), reg(&out, FPSR), reg(&out, FPIAR)), (0x10, 0x20, 0x33));
}
