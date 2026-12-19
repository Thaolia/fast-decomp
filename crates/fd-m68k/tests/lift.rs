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

/// Lifts the one instruction `bytes` at $10000, followed by `illegal`.
fn lift_one(bytes: &[u8]) -> (Function, LiftScratch) {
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
    (func, scratch)
}

/// As `run_one`, with the registers set by `prepare` (any width) and the memory given as bytes.
fn run_with(
    bytes: &[u8],
    prepare: impl FnOnce(&mut RegState),
    mem: &[(u32, Vec<u8>)],
) -> (RegState, Memory, EventKind) {
    let (func, scratch) = lift_one(bytes);
    assert!(scratch.unlifted().is_empty(), "lifted exactly: {:?}", scratch.unlifted());

    let mut state = RegState::zeroed(&ISA);
    prepare(&mut state);
    let mut memory = Memory::new(1);
    for (at, value) in mem {
        memory.write(u64::from(*at), value);
    }
    let mut interp = Interp::new();
    let mut trace = Trace::new();
    interp.run(&func, &state, &mut memory, &mut HashOracle::new(1), 1000, &mut trace);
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

// ---- cmp2, chk2, cas, cas2, pack, unpk, trapcc: worked out by hand from the 68020 User's Manual ----

const XF: RegId = RegId(16);
const D4: RegId = RegId(4);

/// The flags Z and C after a `cmp2` or `chk2` (N and V are undefined).
fn zc(out: &RegState) -> (u64, u64) {
    (reg(out, ZF), reg(out, CF))
}

/// `cmp2.b (a0),d1`: the bounds are the two bytes at the address, lower first. Only the low byte
/// of a data register is compared; Z says the register equals a bound, C that it is outside.
#[test]
fn cmp2_byte_in_a_data_register() {
    let cmp2 = [0x00, 0xd0, 0x10, 0x00];
    let run = |bounds: u32, d1: u32| zc(&run_one(&cmp2, &[(A0, A0_), (D1, d1)], &[(A0_, bounds)]).0);
    // 0x10 to 0x20.
    assert_eq!(run(0x1020_0000, 0x15), (0, 0));
    assert_eq!(run(0x1020_0000, 0x10), (1, 0));
    assert_eq!(run(0x1020_0000, 0x20), (1, 0));
    assert_eq!(run(0x1020_0000, 0x0f), (0, 1));
    assert_eq!(run(0x1020_0000, 0x21), (0, 1));
    assert_eq!(run(0x1020_0000, 0xffff_ff15), (0, 0), "the upper bits of the register do not count");
    // -16 to 16: a negative lower bound.
    assert_eq!(run(0xf010_0000, 0), (0, 0));
    assert_eq!(run(0xf010_0000, 0xf0), (1, 0));
    assert_eq!(run(0xf010_0000, 0x7f), (0, 1));
    assert_eq!(run(0xf010_0000, 0x80), (0, 1));
    // The lower bound above the upper one (0x20, 0x10): the range wraps around, only what lies
    // between the bounds is outside.
    assert_eq!(run(0x2010_0000, 0x18), (0, 1));
    assert_eq!(run(0x2010_0000, 0x30), (0, 0));
    assert_eq!(run(0x2010_0000, 0x05), (0, 0));
    assert_eq!(run(0x2010_0000, 0x20), (1, 0));
    assert_eq!(run(0x2010_0000, 0x10), (1, 0));
}

/// `cmp2.b (a0),a1`: an address register is compared whole, against the bounds sign-extended to 32
/// bits; `cmp2.w`/`cmp2.l (a0),d1` read two words or two longs.
#[test]
fn cmp2_in_an_address_register_and_the_other_sizes() {
    let on_a1 = [0x00, 0xd0, 0x90, 0x00];
    // -128 to 127.
    let bounds = 0x807f_0000;
    let run = |a1: u32| zc(&run_one(&on_a1, &[(A0, A0_), (A1, a1)], &[(A0_, bounds)]).0);
    assert_eq!(run(0xffff_ff85), (0, 0));
    assert_eq!(run(0x0000_0085), (0, 1), "133 is above 127");
    assert_eq!(run(0x7f), (1, 0));
    assert_eq!(run(0xffff_ff80), (1, 0));
    assert_eq!(run(0xffff_ff7f), (0, 1), "-129 is below -128");
    // The same bounds on d1 = 0x85 cover every byte.
    let on_d1 = [0x00, 0xd0, 0x10, 0x00];
    assert_eq!(zc(&run_one(&on_d1, &[(A0, A0_), (D1, 0x85)], &[(A0_, bounds)]).0), (0, 0));
    // cmp2.w (a0),d1: -16 to 16.
    let word = [0x02, 0xd0, 0x10, 0x00];
    let run = |d1: u32| zc(&run_one(&word, &[(A0, A0_), (D1, d1)], &[(A0_, 0xfff0_0010)]).0);
    assert_eq!(run(0xffff_fff8), (0, 0));
    assert_eq!(run(0x0011), (0, 1));
    assert_eq!(run(0x8000), (0, 1));
    assert_eq!(run(0x1_0010), (1, 0));
    // cmp2.l (a0),d1: -16 to 16.
    let long = [0x04, 0xd0, 0x10, 0x00];
    let run = |d1: u32| zc(&run_one(&long, &[(A0, A0_), (D1, d1)], &[(A0_, 0xffff_fff0), (A0_ + 4, 0x10)]).0);
    assert_eq!(run(0), (0, 0));
    assert_eq!(run(0x7fff_ffff), (0, 1));
    assert_eq!(run(0x8000_0000), (0, 1));
    assert_eq!(run(0xffff_fff0), (1, 0));
}

/// `chk2.b (a0),d1` takes the CHK exception (the one of `chk`) when the register is outside the
/// bounds, with C set; inside, it runs on and only sets Z and C.
#[test]
fn chk2_traps_outside_the_bounds() {
    let chk2 = [0x00, 0xd0, 0x18, 0x00];
    let (out, _, end) = run_one(&chk2, &[(A0, A0_), (D1, 0x21)], &[(A0_, 0x1020_0000)]);
    assert_eq!(end, EventKind::Trap(TrapKind::BoundRange));
    assert_eq!(zc(&out), (0, 1));
    let (out, _, end) = run_one(&chk2, &[(A0, A0_), (D1, 0x20)], &[(A0_, 0x1020_0000)]);
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode), "on the bound: runs on");
    assert_eq!(zc(&out), (1, 0));
    let (_, _, end) = run_one(&chk2, &[(A0, A0_), (D1, 0x05)], &[(A0_, 0x1020_0000)]);
    assert_eq!(end, EventKind::Trap(TrapKind::BoundRange));
    // chk2.l (a0),a1 with the bounds 100 and 200.
    let long = [0x04, 0xd0, 0x98, 0x00];
    let bounds = [(A0_, 100), (A0_ + 4, 200)];
    let (_, _, end) = run_one(&long, &[(A0, A0_), (A1, 150)], &bounds);
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
    let (_, _, end) = run_one(&long, &[(A0, A0_), (A1, 201)], &bounds);
    assert_eq!(end, EventKind::Trap(TrapKind::BoundRange));
}

/// `cas.l d1,d2,(a0)`: the operand minus Dc sets the flags as `cmp`; equal, Du goes to memory,
/// else the operand goes to Dc. X is not touched.
#[test]
fn cas_long() {
    let cas = [0x0e, 0xd0, 0x00, 0x81];
    let (out, mut memory, _) = run_one(&cas, &[(A0, A0_), (D1, 5), (D2, 0x1234), (XF, 1)], &[(A0_, 5)]);
    assert_eq!(long_at(&mut memory, A0_), 0x1234);
    assert_eq!(reg(&out, D1), 5);
    assert_eq!((reg(&out, NF), reg(&out, ZF), reg(&out, VF), reg(&out, CF), reg(&out, XF)), (0, 1, 0, 0, 1));
    // 3 - 5 = -2: Dc takes 3, memory stays, N and the borrow are set.
    let (out, mut memory, _) = run_one(&cas, &[(A0, A0_), (D1, 5), (D2, 0x1234)], &[(A0_, 3)]);
    assert_eq!(long_at(&mut memory, A0_), 3);
    assert_eq!(reg(&out, D1), 3);
    assert_eq!(reg(&out, D2), 0x1234);
    assert_eq!((reg(&out, NF), reg(&out, ZF), reg(&out, VF), reg(&out, CF)), (1, 0, 0, 1));
    // 0x80000000 - 1 overflows.
    let (out, _, _) = run_one(&cas, &[(A0, A0_), (D1, 1), (D2, 0)], &[(A0_, 0x8000_0000)]);
    assert_eq!(reg(&out, D1), 0x8000_0000);
    assert_eq!((reg(&out, NF), reg(&out, ZF), reg(&out, VF), reg(&out, CF)), (0, 0, 1, 0));
}

/// `cas.b` and `cas.w` compare and move only the low byte or word of the data registers; with
/// `(a0)+` the register moves on by the size whichever way the compare went.
#[test]
fn cas_byte_and_word() {
    let cas = [0x0a, 0xd0, 0x00, 0x81];
    let regs = [(A0, A0_), (D1, 0xaabb_cc05), (D2, 0x1122_3344)];
    let (out, mut memory, _) = run_one(&cas, &regs, &[(A0_, 0x0506_0708)]);
    assert_eq!(long_at(&mut memory, A0_), 0x4406_0708, "only the byte is written");
    assert_eq!(reg(&out, D1), 0xaabb_cc05);
    assert_eq!(reg(&out, ZF), 1);
    let (out, mut memory, _) = run_one(&cas, &regs, &[(A0_, 0x0f06_0708)]);
    assert_eq!(long_at(&mut memory, A0_), 0x0f06_0708);
    assert_eq!(reg(&out, D1), 0xaabb_cc0f, "only the low byte of Dc is loaded");
    assert_eq!(reg(&out, D2), 0x1122_3344);
    // cas.w d1,d2,(a0)+
    let word = [0x0c, 0xd8, 0x00, 0x81];
    let regs = [(A0, A0_), (D1, 0xaabb_0506), (D2, 0x1122_3344)];
    let (out, mut memory, _) = run_one(&word, &regs, &[(A0_, 0x0506_0708)]);
    assert_eq!((reg(&out, A0), reg(&out, ZF)), (u64::from(A0_ + 2), 1));
    assert_eq!(long_at(&mut memory, A0_), 0x3344_0708);
    let (out, _, _) = run_one(&word, &regs, &[(A0_, 0x0507_0708)]);
    assert_eq!((reg(&out, A0), reg(&out, ZF)), (u64::from(A0_ + 2), 0));
    assert_eq!(reg(&out, D1), 0xaabb_0507);
}

/// `cas2.l d1:d2,d3:d4,(a0):(a1)`: both operands are compared with their Dc; only when both are
/// equal are the Du stored; otherwise both operands go to the Dc. The flags are those of the second
/// compare when the first one was equal, else of the first.
#[test]
fn cas2_long() {
    let cas2 = [0x0e, 0xfc, 0x80, 0xc1, 0x91, 0x02];
    let mem = [(A0_, 0xa), (0x3000, 0xb)];
    let regs = |d1: u32, d2: u32| [(A0, A0_), (A1, 0x3000), (D1, d1), (D2, d2), (D3, 0x111), (D4, 0x222)];
    let flags = |out: &RegState| (reg(out, NF), reg(out, ZF), reg(out, VF), reg(out, CF));
    // Both equal: the updates are stored, the compare registers stay.
    let (out, mut memory, _) = run_one(&cas2, &regs(0xa, 0xb), &mem);
    assert_eq!((long_at(&mut memory, A0_), long_at(&mut memory, 0x3000)), (0x111, 0x222));
    assert_eq!((reg(&out, D1), reg(&out, D2)), (0xa, 0xb));
    assert_eq!(flags(&out), (0, 1, 0, 0));
    // The first differs (0xa - 9 = 1): nothing is stored, both Dc are loaded.
    let (out, mut memory, _) = run_one(&cas2, &regs(9, 0x77), &mem);
    assert_eq!((long_at(&mut memory, A0_), long_at(&mut memory, 0x3000)), (0xa, 0xb));
    assert_eq!((reg(&out, D1), reg(&out, D2)), (0xa, 0xb));
    assert_eq!(flags(&out), (0, 0, 0, 0));
    // The first is equal, the second differs (0xb - 0xc = -1): the flags are the second's.
    let (out, mut memory, _) = run_one(&cas2, &regs(0xa, 0xc), &mem);
    assert_eq!((long_at(&mut memory, A0_), long_at(&mut memory, 0x3000)), (0xa, 0xb));
    assert_eq!((reg(&out, D1), reg(&out, D2)), (0xa, 0xb));
    assert_eq!(flags(&out), (1, 0, 0, 1));
}

/// `cas2.w` works on words and leaves the upper half of the data registers alone; with the same
/// register as both compare registers the order of the two loads decides which value is kept, which
/// the manual leaves open and the two processor generations of the emulator do differently: that
/// form stays `Unknown`.
#[test]
fn cas2_word_and_the_open_case() {
    let cas2 = [0x0c, 0xfc, 0x80, 0xc1, 0x91, 0x02];
    let (out, mut memory, _) = run_one(
        &cas2,
        &[
            (A0, A0_),
            (A1, 0x3000),
            (D1, 0xaaaa_0001),
            (D2, 0xbbbb_0002),
            (D3, 0x1111_1111),
            (D4, 0x2222_2222),
        ],
        &[(A0_, 0x0001_0000), (0x3000, 0x0002_0000)],
    );
    assert_eq!(long_at(&mut memory, A0_), 0x1111_0000);
    assert_eq!(long_at(&mut memory, 0x3000), 0x2222_0000);
    assert_eq!((reg(&out, D1), reg(&out, D2)), (0xaaaa_0001, 0xbbbb_0002));
    // cas2.l d1:d1,d3:d4,(a0):(a1)
    let same = [0x0e, 0xfc, 0x80, 0xc1, 0x91, 0x01];
    let (_, scratch) = lift_one(&same);
    assert_eq!(scratch.unlifted(), [("cas2", 1)]);
}

/// `pack d0,d1,#adj` adds the adjustment to the low word of the source, then packs bits 11 to 8 and
/// 3 to 0 into the low byte of the destination; the condition codes are not touched.
#[test]
fn pack_between_data_registers() {
    let pack = [0x83, 0x40, 0x00, 0x01];
    let (out, _, _) = run_one(&pack, &[(D0, 0x0000_0a0b), (D1, 0xaabb_ccdd), (ZF, 1), (CF, 1)], &[]);
    assert_eq!(reg(&out, D1), 0xaabb_ccac);
    assert_eq!((reg(&out, ZF), reg(&out, CF), reg(&out, NF)), (1, 1, 0));
    // The carry out of bit 15 of the sum and the upper half of the source are ignored.
    let (out, _, _) = run_one(&pack, &[(D0, 0xffff_ffff), (D1, 0xaabb_ccdd)], &[]);
    assert_eq!(reg(&out, D1), 0xaabb_cc00);
    // "35" in ASCII with the adjustment -0x30 (0xffd0): 0x3335 + 0xffd0 wraps to 0x3305 in 16 bits.
    let ascii = [0x83, 0x40, 0xff, 0xd0];
    let (out, _, _) = run_one(&ascii, &[(D0, 0x3335), (D1, 0)], &[]);
    assert_eq!(reg(&out, D1), 0x35);
}

/// `pack -(a0),-(a1),#0` reads a word and writes a byte; a byte written below `a7` steps it by two.
#[test]
fn pack_between_predecrements() {
    let pack = [0x83, 0x48, 0x00, 0x00];
    let (out, mut memory, _) =
        run_one(&pack, &[(A0, A0_ + 2), (A1, 0x3001)], &[(A0_, 0x3335_0000), (0x3000, 0x99aa_bbcc)]);
    assert_eq!((reg(&out, A0), reg(&out, A1)), (u64::from(A0_), 0x3000));
    assert_eq!(long_at(&mut memory, 0x3000), 0x35aa_bbcc);
    // pack -(a0),-(a7),#0
    let to_sp = [0x8f, 0x48, 0x00, 0x00];
    let (out, mut memory, _) =
        run_one(&to_sp, &[(A0, A0_ + 2), (SP, 0x3000)], &[(A0_, 0x3335_0000), (0x2ffc, 0x99aa_bbcc)]);
    assert_eq!(reg(&out, SP), 0x2ffe);
    assert_eq!(long_at(&mut memory, 0x2ffc), 0x99aa_35cc);
}

/// `unpk d0,d1,#adj` spreads the two digits of the low byte of the source into bits 11 to 8 and 3 to
/// 0 of a word, adds the adjustment, and puts the word in the low half of the destination.
#[test]
fn unpk_between_data_registers() {
    let unpk = [0x83, 0x80, 0x30, 0x30];
    let (out, _, _) = run_one(&unpk, &[(D0, 0xffff_ff45), (D1, 0xaabb_ccdd), (ZF, 1)], &[]);
    assert_eq!(reg(&out, D1), 0xaabb_3435);
    assert_eq!(reg(&out, ZF), 1);
    // 0x0f0f + 0xf0f1 wraps in 16 bits to zero.
    let wrap = [0x83, 0x80, 0xf0, 0xf1];
    let (out, _, _) = run_one(&wrap, &[(D0, 0xff), (D1, 0xaabb_ccdd)], &[]);
    assert_eq!(reg(&out, D1), 0xaabb_0000);
}

/// `unpk -(a0),-(a1),#$3030` reads a byte and writes a word; a byte read below `a7` steps it by two.
#[test]
fn unpk_between_predecrements() {
    let unpk = [0x83, 0x88, 0x30, 0x30];
    let (out, mut memory, _) =
        run_one(&unpk, &[(A0, A0_ + 1), (A1, 0x3004)], &[(A0_, 0x4500_0000), (0x3000, 0x1111_2222)]);
    assert_eq!((reg(&out, A0), reg(&out, A1)), (u64::from(A0_), 0x3002));
    assert_eq!(long_at(&mut memory, 0x3000), 0x1111_3435);
    // unpk -(a7),-(a1),#$3030
    let from_sp = [0x83, 0x8f, 0x30, 0x30];
    let (out, mut memory, _) =
        run_one(&from_sp, &[(SP, A0_ + 2), (A1, 0x3004)], &[(A0_, 0x4500_0000), (0x3000, 0x1111_2222)]);
    assert_eq!((reg(&out, SP), reg(&out, A1)), (u64::from(A0_), 0x3002));
    assert_eq!(long_at(&mut memory, 0x3000), 0x1111_3435);
}

/// `trapeq`, `trapne.w #d`, `trapne.l #d`, `trapt`, `trapf`: the exception of `trapv` (vector 7)
/// when the condition holds, else the next instruction; the operand words are skipped.
#[test]
fn trapcc_traps_when_the_condition_holds() {
    let trapeq = [0x57, 0xfc];
    let (_, _, end) = run_one(&trapeq, &[(ZF, 1)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::Overflow));
    let (_, _, end) = run_one(&trapeq, &[(ZF, 0)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
    let trapne_w = [0x56, 0xfa, 0x12, 0x34];
    let (_, _, end) = run_one(&trapne_w, &[(ZF, 0)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::Overflow));
    let (_, _, end) = run_one(&trapne_w, &[(ZF, 1)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
    let trapne_l = [0x56, 0xfb, 0x12, 0x34, 0x56, 0x78];
    let (_, _, end) = run_one(&trapne_l, &[(ZF, 0)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::Overflow));
    let (_, _, end) = run_one(&trapne_l, &[(ZF, 1)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
    // traphi: C and Z both clear.
    let traphi = [0x52, 0xfc];
    let (_, _, end) = run_one(&traphi, &[(CF, 0), (ZF, 0)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::Overflow));
    let (_, _, end) = run_one(&traphi, &[(CF, 1), (ZF, 0)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
    // trapt always, trapf never.
    let (_, _, end) = run_one(&[0x50, 0xfc], &[], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::Overflow));
    let (_, _, end) = run_one(&[0x51, 0xfa, 0x00, 0x01], &[], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
}

/// What stays `Unknown`, and why: `bkpt` runs a breakpoint acknowledge cycle whose outcome the
/// hardware around the processor decides; `bfffo` of a register with a register offset and the
/// 64-bit multiplies and divides with the same register at both ends leave a result the manual
/// does not define.
#[test]
fn what_stays_unknown() {
    // bkpt #1, bfffo d0{d2:8},d1, mulu.l d3,d4:d4, divu.l d3,d4:d4
    for (bytes, name) in [
        (&[0x48, 0x49][..], "bkpt"),
        (&[0xed, 0xc0, 0x18, 0x88][..], "bfffo"),
        (&[0x4c, 0x03, 0x44, 0x04][..], "mulu"),
        (&[0x4c, 0x43, 0x44, 0x04][..], "divu"),
    ] {
        let (_, scratch) = lift_one(bytes);
        assert_eq!(scratch.unlifted(), [(name, 1)], "{name}");
    }
}

// ---- the 68881/68882: values worked out by hand from the MC68881/MC68882 User's Manual ----

const ZERO_FP: u16 = 0;
const FPSR_N: u64 = 0x0800_0000;
const FPSR_Z: u64 = 0x0400_0000;
const FPSR_I: u64 = 0x0200_0000;
const FPSR_NAN: u64 = 0x0100_0000;

/// `fmove.l #5,fp0` is exact; the condition codes come from the result (they are replaced, not
/// ORed), the exception byte is cleared, the accrued byte stays, FPIAR is the address of the
/// instruction.
#[test]
fn fmove_of_a_long_into_a_register() {
    let (out, _, _) = run_with(
        &[0xf2, 0x3c, 0x40, 0x00, 0x00, 0x00, 0x00, 0x05],
        |state| {
            state.set_u64(FPSR, FPSR_N | FPSR_Z | 0x0400 | 0x10);
            state.set(FP0, extended(0x1234, 0xdead_beef_0000_0001));
        },
        &[],
    );
    // 5 = 1.01b * 2^2
    assert_eq!(out.get(FP0), extended(0x4001, 0xa000_0000_0000_0000));
    assert_eq!(reg(&out, FPSR), 0x10, "no condition code for a positive number, EXC cleared, AEXC kept");
    assert_eq!(reg(&out, FPIAR), 0x10000);
    // The same under single precision rounding of a 25-bit integer: $1000001 needs 25 bits.
    let (out, _, _) =
        run_with(&[0xf2, 0x3c, 0x40, 0x00, 0x01, 0x00, 0x00, 0x01], |state| state.set_u64(FPCR, 0x40), &[]);
    // round to nearest even: 2^24 + 1 is a tie between 2^24 and 2^24 + 2: even is 2^24.
    assert_eq!(out.get(FP0), extended(0x3fff + 24, 0x8000_0000_0000_0000));
    assert_eq!(reg(&out, FPSR), 0x0200 | 0x08, "INEX2, accrued INEX");
}

/// `fadd.x fp1,fp0` is exact in the mode FPCR holds: 1 + 2^-64 does not fit 64 bits.
#[test]
fn fadd_rounds_by_the_mode_of_fpcr() {
    let one = extended(0x3fff, 0x8000_0000_0000_0000);
    let tiny = extended(0x3fff - 64, 0x8000_0000_0000_0000);
    for (fpcr, expect) in [
        (0x00u64, extended(0x3fff, 0x8000_0000_0000_0000)),
        (0x10, extended(0x3fff, 0x8000_0000_0000_0000)),
        (0x20, extended(0x3fff, 0x8000_0000_0000_0000)),
        (0x30, extended(0x3fff, 0x8000_0000_0000_0001)),
    ] {
        let (out, _, _) = run_with(
            &[0xf2, 0x00, 0x04, 0x22],
            |state| {
                state.set_u64(FPCR, fpcr);
                state.set(FP0, one);
                state.set(FP1, tiny);
            },
            &[],
        );
        assert_eq!(out.get(FP0), expect, "fpcr {fpcr:#x}");
        assert_eq!(reg(&out, FPSR), 0x0200 | 0x08, "INEX2 and the accrued INEX, fpcr {fpcr:#x}");
    }
}

/// `fdiv fp1,fp0` of 1 by 0: a signed infinity, DZ, and the infinity condition code.
#[test]
fn fdiv_by_zero() {
    let (out, _, _) = run_with(
        &[0xf2, 0x00, 0x04, 0x20],
        |state| {
            state.set(FP0, extended(0x3fff, 0x8000_0000_0000_0000));
            state.set(FP1, extended(ZERO_FP | 0x8000, 0));
        },
        &[],
    );
    assert_eq!(out.get(FP0), extended(0xffff, 0), "1 / -0 is -infinity");
    assert_eq!(reg(&out, FPSR), FPSR_N | FPSR_I | 0x0400 | 0x10, "N and I, DZ, accrued DZ");
}

/// An exception enabled in FPCR stops the instruction before the destination is written (OPERR here,
/// as SNAN and DZ) and FPSR holds it; disabled, the result is the default NaN.
#[test]
fn an_enabled_operand_error_traps_before_the_register_is_written() {
    let minus_one = extended(0xbfff, 0x8000_0000_0000_0000);
    let two = extended(0x4000, 0x8000_0000_0000_0000);
    let (out, _, end) = run_with(
        &[0xf2, 0x00, 0x04, 0x04],
        |state| {
            state.set_u64(FPCR, 0x2000);
            state.set(FP0, two);
            state.set(FP1, minus_one);
        },
        &[],
    );
    assert_eq!(end, EventKind::Trap(TrapKind::Other));
    assert_eq!(out.get(FP0), two);
    assert_eq!(reg(&out, FPSR), FPSR_NAN | 0x2000 | 0x80, "NaN, OPERR, accrued IOP");
    let (out, _, end) = run_with(
        &[0xf2, 0x00, 0x04, 0x04],
        |state| {
            state.set(FP0, two);
            state.set(FP1, minus_one);
        },
        &[],
    );
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode), "no trap: the run goes on to the illegal");
    assert_eq!(out.get(FP0), extended(0x7fff, u64::MAX));
    assert_eq!(reg(&out, FPSR), FPSR_NAN | 0x2000 | 0x80);
    // An enabled inexact exception is taken after the register is written.
    let (out, _, end) = run_with(
        &[0xf2, 0x00, 0x04, 0x22],
        |state| {
            state.set_u64(FPCR, 0x0200);
            state.set(FP0, extended(0x3fff, 0x8000_0000_0000_0000));
            state.set(FP1, extended(0x3fff - 64, 0x8000_0000_0000_0000));
        },
        &[],
    );
    assert_eq!(end, EventKind::Trap(TrapKind::Other));
    assert_eq!(out.get(FP0), extended(0x3fff, 0x8000_0000_0000_0000));
}

/// `fmove.b fp0,d1`: 300 does not fit a byte: the largest byte, OPERR, the other bits of d1 and
/// the condition codes untouched.
#[test]
fn fmove_out_to_an_integer_that_is_too_small() {
    let (out, _, _) = run_with(
        &[0xf2, 0x01, 0x78, 0x00],
        |state| {
            state.set_u64(D1, 0x1122_3344);
            state.set_u64(FPSR, FPSR_N);
            state.set(FP0, extended(0x4007, 0x9600_0000_0000_0000));
        },
        &[],
    );
    assert_eq!(reg(&out, D1), 0x1122_337f);
    assert_eq!(reg(&out, FPSR), FPSR_N | 0x2000 | 0x80);
    // fmove.w of -2.5 rounds to nearest even: -2, inexact.
    let (out, _, _) = run_with(
        &[0xf2, 0x01, 0x70, 0x00],
        |state| {
            state.set_u64(D1, 0x1122_3344);
            state.set(FP0, extended(0xc000, 0xa000_0000_0000_0000));
        },
        &[],
    );
    assert_eq!(reg(&out, D1), 0x1122_fffe);
    assert_eq!(reg(&out, FPSR), 0x0200 | 0x08);
}

/// `fmove.s fp0,(a0)` of 1.5: $3fc00000; the exception byte is replaced, the accrued byte and the
/// condition codes stay.
#[test]
fn fmove_out_single_to_memory() {
    let (out, mut memory, _) = run_with(
        &[0xf2, 0x10, 0x64, 0x00],
        |state| {
            state.set_u64(A0, 0x1000);
            state.set_u64(FPSR, FPSR_N | 0x0400 | 0x10);
            state.set(FP0, extended(0x3fff, 0xc000_0000_0000_0000));
        },
        &[],
    );
    assert_eq!(long_at(&mut memory, 0x1000), 0x3fc0_0000);
    assert_eq!(reg(&out, FPSR), FPSR_N | 0x10);
    assert_eq!(reg(&out, FPIAR), 0x10000);
}

/// `fmove.x fp0,(a0)` stores a signalling NaN quiet with SNAN; `fmove.d` of a double that is out
/// of range overflows.
#[test]
fn fmove_out_extended_and_double() {
    let (out, mut memory, _) = run_with(
        &[0xf2, 0x10, 0x68, 0x00],
        |state| {
            state.set_u64(A0, 0x1000);
            state.set(FP0, extended(0x7fff, 0x9000_0000_0000_0001));
        },
        &[],
    );
    assert_eq!(bytes_at(&mut memory, 0x1000, 12), in_memory(0x7fff, 0, 0xd000_0000_0000_0001));
    assert_eq!(reg(&out, FPSR), 0x4000 | 0x80, "SNAN, accrued IOP");
    // 2^1024 as a double: overflows to infinity (round to nearest), OVFL and INEX2 is not set.
    let (out, mut memory, _) = run_with(
        &[0xf2, 0x10, 0x74, 0x00],
        |state| {
            state.set_u64(A0, 0x1000);
            state.set(FP0, extended(0x3fff + 1024, 0x8000_0000_0000_0000));
        },
        &[],
    );
    assert_eq!(bytes_at(&mut memory, 0x1000, 8), 0x7ff0_0000_0000_0000u64.to_be_bytes());
    assert_eq!(reg(&out, FPSR), 0x1000 | 0x40 | 0x08, "OVFL, accrued OVFL and INEX");
}

/// `ftst fp0` and `fcmp fp1,fp0`: condition codes only, nothing written but FPSR and FPIAR.
#[test]
fn ftst_and_fcmp() {
    let (out, _, _) = run_with(&[0xf2, 0x00, 0x00, 0x3a], |state| state.set(FP0, extended(0x8000, 0)), &[]);
    assert_eq!(reg(&out, FPSR), FPSR_N | FPSR_Z, "-0");
    assert_eq!(out.get(FP0), extended(0x8000, 0));
    let (out, _, _) = run_with(&[0xf2, 0x00, 0x00, 0x3a], |state| state.set(FP0, extended(0xffff, 0)), &[]);
    assert_eq!(reg(&out, FPSR), FPSR_N | FPSR_I, "-infinity: ftst sets I");
    // a signalling NaN: SNAN, the NaN condition code, nothing written.
    let (out, _, _) = run_with(
        &[0xf2, 0x00, 0x00, 0x3a],
        |state| state.set(FP0, extended(0x7fff, 0x8000_0000_0000_0001)),
        &[],
    );
    assert_eq!(reg(&out, FPSR), FPSR_NAN | 0x4000 | 0x80);
    // fcmp: the codes of fp0 - fp1.
    for (dst, src, codes) in [
        (extended(0x3fff, 0x8000_0000_0000_0000), extended(0x4000, 0x8000_0000_0000_0000), FPSR_N),
        (extended(0x4000, 0x8000_0000_0000_0000), extended(0x3fff, 0x8000_0000_0000_0000), 0),
        (extended(0x4000, 0x8000_0000_0000_0000), extended(0x4000, 0x8000_0000_0000_0000), FPSR_Z),
        (extended(0xc000, 0x8000_0000_0000_0000), extended(0xc000, 0x8000_0000_0000_0000), FPSR_Z),
        (extended(0xffff, 0), extended(0xffff, 0), FPSR_N | FPSR_Z),
        (extended(0x3fff, 0x8000_0000_0000_0000), extended(0x7fff, 0xc000_0000_0000_0000), FPSR_NAN),
    ] {
        let (out, _, _) = run_with(
            &[0xf2, 0x00, 0x04, 0x38],
            |state| {
                state.set(FP0, dst);
                state.set(FP1, src);
            },
            &[],
        );
        assert_eq!(reg(&out, FPSR), codes);
        assert_eq!(out.get(FP0), dst);
    }
}

/// `fscc d0` on every one of the 32 predicates and the 16 combinations of N, Z, I and NaN: the
/// predicate's meaning from the manual (table 3-? of the predicates), and BSUN with the accrued IOP
/// for the 16 that are not IEEE-aware when NaN is set.
#[test]
fn fscc_on_every_predicate_and_condition_code() {
    for pred in 0u16..32 {
        for codes in 0u64..16 {
            let (n, z, nan) = (codes & 8 != 0, codes & 4 != 0, codes & 1 != 0);
            let gt = !nan && !z && !n;
            let lt = n && !nan && !z;
            let expected = match pred & 15 {
                0x0 => false,
                0x1 => z,
                0x2 => gt,
                0x3 => gt || z,
                0x4 => lt,
                0x5 => lt || z,
                0x6 => !nan && !z,
                0x7 => !nan,
                0x8 => nan,
                0x9 => nan || z,
                0xa => nan || gt,
                0xb => nan || gt || z,
                0xc => nan || lt,
                0xd => nan || lt || z,
                0xe => !z,
                _ => true,
            };
            let (out, _, end) = run_with(
                &[0xf2, 0x40, 0x00, pred as u8],
                |state| {
                    state.set_u64(D0, 0x1234_5600);
                    state.set_u64(FPSR, codes << 24);
                },
                &[],
            );
            assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
            assert_eq!(
                reg(&out, D0),
                if expected { 0x1234_56ff } else { 0x1234_5600 },
                "pred {pred:#x} codes {codes:#x}"
            );
            let bsun = pred >= 16 && nan;
            assert_eq!(
                reg(&out, FPSR),
                (codes << 24) | if bsun { 0x8080 } else { 0 },
                "pred {pred:#x} codes {codes:#x}"
            );
        }
    }
}

/// A non-IEEE-aware predicate with NaN set and BSUN enabled traps before anything happens; the
/// IEEE-aware twin does not.
#[test]
fn bsun_traps_when_enabled() {
    // fsgt d0: predicate $12.
    let (out, _, end) = run_with(
        &[0xf2, 0x40, 0x00, 0x12],
        |state| {
            state.set_u64(D0, 0);
            state.set_u64(FPCR, 0x8000);
            state.set_u64(FPSR, FPSR_NAN);
        },
        &[],
    );
    assert_eq!(end, EventKind::Trap(TrapKind::Other));
    assert_eq!(reg(&out, D0), 0, "the byte was not written");
    assert_eq!(reg(&out, FPSR), FPSR_NAN | 0x8080);
    // fogt d0 (predicate 2) with the same state: no trap.
    let (_, _, end) = run_with(
        &[0xf2, 0x40, 0x00, 0x02],
        |state| {
            state.set_u64(FPCR, 0x8000);
            state.set_u64(FPSR, FPSR_NAN);
        },
        &[],
    );
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
}

/// `ftrapeq` takes the trap-on-overflow exception when Z is set, and `fnop` does nothing.
#[test]
fn ftrapcc_and_fnop() {
    let (_, _, end) = run_one(&[0xf2, 0x7c, 0x00, 0x01], &[(FPSR, FPSR_Z as u32)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::Overflow));
    let (_, _, end) = run_one(&[0xf2, 0x7c, 0x00, 0x01], &[], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
    let (out, _, end) = run_one(&[0xf2, 0x80, 0x00, 0x00], &[(FPSR, 0x1234_5678 & 0x0fff_fff8)], &[]);
    assert_eq!(end, EventKind::Trap(TrapKind::InvalidOpcode));
    assert_eq!(reg(&out, FPSR), 0x1234_5678 & 0x0fff_fff8);
}

/// What stays `Unknown` of the FPU: the constants ROM, the transcendental functions, the packed
/// decimal format and the remainder and scale functions, `fsave` and `frestore`.
#[test]
fn what_stays_unknown_of_the_fpu() {
    // fmovecr #0,fp0; fsin fp1,fp0; fmove.p fp0,(a0){#3}; frem fp1,fp0; fscale fp1,fp0; fgetexp fp1,fp0;
    // fsave (a0); frestore (a0)
    for (bytes, name) in [
        (&[0xf2, 0x00, 0x5c, 0x00][..], "fmovecr"),
        (&[0xf2, 0x00, 0x04, 0x0e][..], "fsin"),
        (&[0xf2, 0x10, 0x6c, 0x03][..], "fmove"),
        (&[0xf2, 0x00, 0x04, 0x25][..], "frem"),
        (&[0xf2, 0x00, 0x04, 0x26][..], "fscale"),
        (&[0xf2, 0x00, 0x04, 0x1e][..], "fgetexp"),
        (&[0xf3, 0x10][..], "fsave"),
        (&[0xf3, 0x50][..], "frestore"),
    ] {
        let (_, scratch) = lift_one(bytes);
        assert_eq!(scratch.unlifted(), [(name, 1)], "{name}");
    }
}

/// An integer source is sign-extended: `fmove.b #-1,fp0` is -1.0; the operand order of `fsub` is
/// destination minus source.
#[test]
fn integer_sources_are_signed_and_fsub_is_destination_minus_source() {
    // fmove.b #$ff,fp0: command $5800 (byte), the immediate byte is the low byte of a word.
    let (out, _, _) = run_with(&[0xf2, 0x3c, 0x58, 0x00, 0x00, 0xff], |_| {}, &[]);
    assert_eq!(out.get(FP0), extended(0xbfff, 0x8000_0000_0000_0000));
    // fmove.w #$8000,fp0: -32768 = -2^15.
    let (out, _, _) = run_with(&[0xf2, 0x3c, 0x50, 0x00, 0x80, 0x00], |_| {}, &[]);
    assert_eq!(out.get(FP0), extended(0xc00e, 0x8000_0000_0000_0000));
    // fsub fp1,fp0 with fp0 = 3, fp1 = 1: 2.
    let (out, _, _) = run_with(
        &[0xf2, 0x00, 0x04, 0x28],
        |state| {
            state.set(FP0, extended(0x4000, 0xc000_0000_0000_0000));
            state.set(FP1, extended(0x3fff, 0x8000_0000_0000_0000));
        },
        &[],
    );
    assert_eq!(out.get(FP0), extended(0x4000, 0x8000_0000_0000_0000));
}

/// UNFL accrues only with INEX2: 2^-16383 times a half is exact, tiny and so UNFL alone (EXC only);
/// the same with one more mantissa bit loses it in the denormalization: UNFL and INEX2, accrued
/// UNFL and INEX. An enabled DZ stops `fdiv` before it writes the register.
#[test]
fn underflow_accrues_with_inexact_and_a_division_by_zero_can_stop_the_instruction() {
    let half = extended(0x3ffe, 0x8000_0000_0000_0000);
    let (out, _, _) = run_with(
        &[0xf2, 0x00, 0x04, 0x23],
        |state| {
            state.set(FP0, extended(0, 0x8000_0000_0000_0000));
            state.set(FP1, half);
        },
        &[],
    );
    assert_eq!(out.get(FP0), extended(0, 0x4000_0000_0000_0000));
    assert_eq!(reg(&out, FPSR), 0x0800, "UNFL, nothing accrued");
    let (out, _, _) = run_with(
        &[0xf2, 0x00, 0x04, 0x23],
        |state| {
            state.set(FP0, extended(0, 0x8000_0000_0000_0001));
            state.set(FP1, half);
        },
        &[],
    );
    assert_eq!(out.get(FP0), extended(0, 0x4000_0000_0000_0000));
    assert_eq!(reg(&out, FPSR), 0x0a00 | 0x20 | 0x08);
    // fdiv by zero with DZ enabled.
    let one = extended(0x3fff, 0x8000_0000_0000_0000);
    let (out, _, end) = run_with(
        &[0xf2, 0x00, 0x04, 0x20],
        |state| {
            state.set_u64(FPCR, 0x0400);
            state.set(FP0, one);
            state.set(FP1, extended(0, 0));
        },
        &[],
    );
    assert_eq!(end, EventKind::Trap(TrapKind::Other));
    assert_eq!(out.get(FP0), one);
    assert_eq!(reg(&out, FPSR), FPSR_I | 0x0400 | 0x10);
}

/// The 68040's `fsmove` rounds to single whatever FPCR says and `fsabs` rounds its result.
#[test]
fn the_68040_forms_force_the_precision() {
    let tie_up = extended(0x3fff, 0x8000_0000_0000_0000 | 1 << 40 | 1 << 39 | 1);
    // fsmove.x fp1,fp0 (opmode $40), FPCR extended and nearest: 1 + 2^-23 + 2^-24 + tiny rounds up.
    let (out, _, _) = run_with(&[0xf2, 0x00, 0x04, 0x40], |state| state.set(FP1, tie_up), &[]);
    assert_eq!(out.get(FP0), extended(0x3fff, 0x8000_0000_0000_0000 | 2 << 40));
    assert_eq!(reg(&out, FPSR), 0x0200 | 0x08);
    // fdmove (opmode $44) keeps bits 40 and 39: only the lowest bit is below the 53rd.
    let (out, _, _) = run_with(&[0xf2, 0x00, 0x04, 0x44], |state| state.set(FP1, tie_up), &[]);
    assert_eq!(out.get(FP0), extended(0x3fff, 0x8000_0000_0000_0000 | 1 << 40 | 1 << 39 | 0));
    assert_eq!(reg(&out, FPSR), 0x0200 | 0x08, "the lowest bit is dropped, inexact");
    // fsabs fp1,fp0 (opmode $58) of -tie_up rounds as fsmove does; fabs does not round.
    let negative = extended(0xbfff, 0x8000_0000_0000_0000 | 1 << 40 | 1 << 39 | 1);
    let (out, _, _) = run_with(&[0xf2, 0x00, 0x04, 0x58], |state| state.set(FP1, negative), &[]);
    assert_eq!(out.get(FP0), extended(0x3fff, 0x8000_0000_0000_0000 | 2 << 40));
    let (out, _, _) = run_with(&[0xf2, 0x00, 0x04, 0x18], |state| state.set(FP1, negative), &[]);
    assert_eq!(out.get(FP0), tie_up);
    assert_eq!(reg(&out, FPSR), 0);
}
