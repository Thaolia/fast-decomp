//! Decoder cases from the M68000 Family Programmer's Reference Manual, chosen where random
//! differential testing against capstone (`scripts/m68k_oracle.py`) is blind: instructions
//! capstone lacks or gets wrong, and extension words random bytes rarely hit.

use fd_m68k::*;

/// The text and length of the instruction `hex` at 0x1000.
#[track_caller]
fn dis(hex: &str) -> (u8, String) {
    let bytes: Vec<u8> =
        (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    let insn = decode(&bytes, 0x1000).unwrap_or_else(|e| panic!("{hex}: {e:?}"));
    let mut text = String::new();
    write_insn(&mut text, &insn);
    (insn.len, text)
}

#[track_caller]
fn invalid(hex: &str) {
    let bytes: Vec<u8> =
        (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    assert_eq!(decode(&bytes, 0x1000).err(), Some(Error::Invalid), "{hex}");
}

#[test]
fn movec_in_both_directions() {
    assert_eq!(dis("4e7a0801"), (4, "movec vbr, d0".to_string()));
    assert_eq!(dis("4e7b9800"), (4, "movec a1, usp".to_string()));
    assert_eq!(dis("4e7b0002"), (4, "movec d0, cacr".to_string()));
    // An undefined control register, and the neighbouring operation words.
    invalid("4e7b0009");
    invalid("4e780002");
    invalid("4e790002");
}

/// FPU conditional predicates are 0 to 31; 32 to 63 are undefined, in the operation word of
/// FBcc and in the condition word of FScc, FDBcc and FTRAPcc.
#[test]
fn fpu_predicates_above_31_are_undefined() {
    assert_eq!(dis("f2400001"), (4, "fseq.b d0".to_string()));
    assert_eq!(dis("f248000f0010"), (6, "fdbt d0, $1014".to_string()));
    assert_eq!(dis("f27c001f"), (4, "ftrapst".to_string()));
    assert_eq!(dis("f281fffe"), (4, "fbeq.w $1000".to_string()));
    invalid("f2400022");
    invalid("f24800220010");
    invalid("f27c0020");
    invalid("f2a1fffe");
}

/// Flow and target of the instruction `hex` at 0x1000.
#[track_caller]
fn flow(hex: &str) -> Flow {
    let bytes: Vec<u8> =
        (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    decode(&bytes, 0x1000).unwrap().flow
}

/// The 68030 MMU instructions (capstone does not decode them): the command word formats of the
/// MC68030 user's manual.
#[test]
fn mc68030_mmu() {
    // pmove format 1 (TC, SRP, CRP), both directions, and pmovefd.
    assert_eq!(dis("f0104000"), (4, "pmove (a0), tc".to_string()));
    assert_eq!(dis("f0104200"), (4, "pmove tc, (a0)".to_string()));
    assert_eq!(dis("f02848000010"), (6, "pmove $10(a0), srp".to_string()));
    assert_eq!(dis("f0284a000010"), (6, "pmove srp, $10(a0)".to_string()));
    assert_eq!(dis("f0394c0000fc0000"), (8, "pmove $fc0000.l, crp".to_string()));
    assert_eq!(dis("f0104100"), (4, "pmovefd (a0), tc".to_string()));
    // pmove format 2 (TT0, TT1) and format 3 (MMUSR).
    assert_eq!(dis("f0100800"), (4, "pmove (a0), tt0".to_string()));
    assert_eq!(dis("f0100e00"), (4, "pmove tt1, (a0)".to_string()));
    assert_eq!(dis("f0106200"), (4, "pmove mmusr, (a0)".to_string()));
    // pflusha, pflush, pload, ptest.
    assert_eq!(dis("f0002400"), (4, "pflusha".to_string()));
    assert_eq!(dis("f00031f0"), (4, "pflush #0, #$f".to_string()));
    assert_eq!(dis("f01039f1"), (4, "pflush #1, #$f, (a0)".to_string()));
    assert_eq!(dis("f0102208"), (4, "ploadr d0, (a0)".to_string()));
    assert_eq!(dis("f0102000"), (4, "ploadw sfc, (a0)".to_string()));
    assert_eq!(dis("f0109f35"), (4, "ptestr #5, (a0), #$7, a1".to_string()));
    assert_eq!(dis("f0109c15"), (4, "ptestw #5, (a0), #$7".to_string()));
    // Undefined registers and fields, a register-direct operand, pmove to PC-relative memory.
    invalid("f0104400");
    invalid("f0104001");
    invalid("f0006200");
    invalid("f01020ff");
    invalid("f0002401");
    invalid("f0108105");
    invalid("f03a42000010");
}

/// 68040: cinv/cpush (a cache field of 0 is valid: no cache), pflush, ptest, move16.
#[test]
fn mc68040_caches_mmu_and_move16() {
    assert_eq!(dis("f4d8"), (2, "cinva bc".to_string()));
    assert_eq!(dis("f468"), (2, "cpushl dc, (a0)".to_string()));
    assert_eq!(dis("f491"), (2, "cinvp ic, (a1)".to_string()));
    assert_eq!(dis("f4b1"), (2, "cpushp ic, (a1)".to_string()));
    assert_eq!(dis("f418"), (2, "cinva nc".to_string()));
    invalid("f4c0");
    assert_eq!(dis("f518"), (2, "pflusha".to_string()));
    assert_eq!(dis("f508"), (2, "pflush (a0)".to_string()));
    assert_eq!(dis("f548"), (2, "ptestw (a0)".to_string()));
    assert_eq!(dis("f569"), (2, "ptestr (a1)".to_string()));
    assert_eq!(dis("f6209000"), (4, "move16 (a0)+, (a1)+".to_string()));
    assert_eq!(dis("f60800fc0000"), (6, "move16 $fc0000.l, (a0)+".to_string()));
    invalid("f6209001");
}

/// Forms capstone 5 decodes wrongly (scripts/m68k_oracle.py lists them).
#[test]
fn forms_capstone_gets_wrong() {
    assert_eq!(dis("8108"), (2, "sbcd.b -(a0), -(a0)".to_string()));
    assert_eq!(dis("c30f"), (2, "abcd.b -(a7), -(a1)".to_string()));
    assert_eq!(dis("c34f"), (2, "exg a1, a7".to_string()));
    assert_eq!(dis("013c00c4"), (4, "btst.b d0, #$c4".to_string()));
    assert_eq!(dis("4c6a6803063c"), (6, "divsl.l $63c(a2), d3:d6".to_string()));
    assert_eq!(dis("f2194589"), (4, "ftanh.s (a1)+, fp3".to_string()));
    assert_eq!(dis("f21d5b41"), (4, "fssqrt.b (a5)+, fp6".to_string()));
    // fmovem of several FPU control registers needs memory.
    assert_eq!(dis("f2109800"), (4, "fmovem.l (a0), fpcr/fpsr".to_string()));
    invalid("f2009800");
    // (bd,An) with the index suppressed and no indirection (I/IS = 000).
    assert_eq!(dis("01367b7015f273a0"), (8, "btst.b d0, ($15f273a0, a6)".to_string()));
}

/// What an Amiga program and the Kickstart look like.
#[test]
fn amiga_idioms() {
    assert_eq!(dis("2c780004"), (4, "movea.l $4.w, a6".to_string()));
    assert_eq!(dis("4eaefdd8"), (4, "jsr -$228(a6)".to_string()));
    assert_eq!(dis("4eeefe68"), (4, "jmp -$198(a6)".to_string()));
    assert_eq!(dis("48e73f3e"), (4, "movem.l d2-d7/a2-a6, -(a7)".to_string()));
    assert_eq!(dis("4cdf7cfc"), (4, "movem.l (a7)+, d2-d7/a2-a6".to_string()));
    assert_eq!(dis("41fa0010"), (4, "lea $1012(pc), a0".to_string()));
    assert_eq!(dis("33fc020000dff096"), (8, "move.w #$200, $dff096.l".to_string()));
    assert_eq!(dis("08390006 00bfe001".replace(' ', "").as_str()), (8, "btst.b #$6, $bfe001.l".to_string()));
    assert_eq!(dis("4afc"), (2, "illegal".to_string()));
    assert_eq!(dis("51c8fffe"), (4, "dbra d0, $1000".to_string()));
    assert_eq!(dis("7eff"), (2, "moveq #-$1, d7".to_string()));
    assert_eq!(dis("4e7b0801"), (4, "movec d0, vbr".to_string()));
    assert_eq!(dis("46fc2700"), (4, "move.w #$2700, sr".to_string()));
}

#[test]
fn control_flow() {
    assert_eq!(flow("4e75"), Flow::Return);
    assert_eq!(flow("4e73"), Flow::ExceptionReturn);
    assert_eq!(flow("4e740008"), Flow::Return);
    assert_eq!(flow("6000fffe"), Flow::Jump(0x1000));
    assert_eq!(flow("60fe"), Flow::Jump(0x1000));
    assert_eq!(flow("61ff00000010"), Flow::Call(0x1012));
    assert_eq!(flow("6706"), Flow::CondJump(0x1008));
    assert_eq!(flow("4eb900fc0400"), Flow::Call(0xfc0400));
    assert_eq!(flow("4ebafffe"), Flow::Call(0x1000));
    assert_eq!(flow("4eaefdd8"), Flow::CallIndirect);
    assert_eq!(flow("4ed0"), Flow::JumpIndirect);
    assert_eq!(flow("4efb0002"), Flow::JumpIndirect);
    assert_eq!(flow("4afc"), Flow::Undefined);
    assert_eq!(flow("f28f0010"), Flow::Jump(0x1012));
    assert_eq!(flow("f2810010"), Flow::CondJump(0x1012));
    assert_eq!(flow("4e41"), Flow::Next);
}

/// Bytes that end inside an instruction are `Truncated`, not invalid; line A is invalid.
#[test]
fn truncation_and_line_a() {
    for hex in ["", "4e", "4eb9", "4eb900fc", "2c78", "f200", "48e7"] {
        let bytes: Vec<u8> =
            (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        assert_eq!(decode(&bytes, 0).err(), Some(Error::Truncated), "{hex}");
    }
    invalid("a000");
    invalid("affe");
}
