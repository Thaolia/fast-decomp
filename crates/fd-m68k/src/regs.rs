//! The register model of the 68000 family: the IR's root registers and their ids.

use fd_ir::{Endian, IsaDesc, RegClass, RegDesc, RegId, RegSet};

macro_rules! regs {
    ($($id:literal $name:ident $text:literal $bits:literal $class:ident;)*) => {
        $(pub const $name: RegId = RegId($id);)*
        static REGS: &[RegDesc] = &[$(RegDesc::new($text, $bits, RegClass::$class),)*];
    };
}

regs! {
    0 D0 "d0" 32 Gpr; 1 D1 "d1" 32 Gpr; 2 D2 "d2" 32 Gpr; 3 D3 "d3" 32 Gpr;
    4 D4 "d4" 32 Gpr; 5 D5 "d5" 32 Gpr; 6 D6 "d6" 32 Gpr; 7 D7 "d7" 32 Gpr;
    8 A0 "a0" 32 Gpr; 9 A1 "a1" 32 Gpr; 10 A2 "a2" 32 Gpr; 11 A3 "a3" 32 Gpr;
    12 A4 "a4" 32 Gpr; 13 A5 "a5" 32 Gpr; 14 A6 "a6" 32 Gpr; 15 SP "sp" 32 Gpr;
    16 XF "xf" 1 Flag; 17 NF "nf" 1 Flag; 18 ZF "zf" 1 Flag; 19 VF "vf" 1 Flag; 20 CF "cf" 1 Flag;
    21 SR_SYS "sr_sys" 8 Control;
    22 USP "usp" 32 Control; 23 ISP "isp" 32 Control; 24 MSP "msp" 32 Control;
    25 VBR "vbr" 32 Control; 26 CACR "cacr" 32 Control; 27 SFC "sfc" 32 Control; 28 DFC "dfc" 32 Control;
    29 MMU "mmu" 64 Other;
    30 FP0 "fp0" 80 Float; 31 FP1 "fp1" 80 Float; 32 FP2 "fp2" 80 Float; 33 FP3 "fp3" 80 Float;
    34 FP4 "fp4" 80 Float; 35 FP5 "fp5" 80 Float; 36 FP6 "fp6" 80 Float; 37 FP7 "fp7" 80 Float;
    38 FPCR "fpcr" 32 Control; 39 FPSR "fpsr" 32 Control; 40 FPIAR "fpiar" 32 Control;
}

/// The 68000 family as the IR sees it: 32-bit addresses, big-endian memory.
pub static ISA: IsaDesc =
    IsaDesc { name: "m68k", ptr_bits: 32, endian: Endian::Big, regs: REGS, intrinsics: &[] };

/// The integer register of a decoder register number (`0..8` data, `8..16` address; 15 is the
/// active stack pointer).
pub const fn gpr(reg: u8) -> RegId {
    RegId((reg & 15) as u16)
}

/// The five condition codes.
pub const CCR_FLAGS: [RegId; 5] = [XF, NF, ZF, VF, CF];
pub const CCR_SET: RegSet = RegSet::from_regs(&CCR_FLAGS);

/// Every integer register, `d0` to `sp`.
pub const ALL_GPRS: [RegId; 16] = {
    let mut regs = [D0; 16];
    let mut i = 0;
    while i < 16 {
        regs[i] = RegId(i as u16);
        i += 1;
    }
    regs
};
pub const GPR_SET: RegSet = RegSet::from_regs(&ALL_GPRS);

/// The system state an instruction of the supervisor touches: the system byte of SR, the
/// inactive stack pointers, the control registers.
pub const SYSTEM_SET: RegSet = RegSet::from_regs(&[SR_SYS, USP, ISP, MSP, VBR, CACR, SFC, DFC, MMU]);

pub const FPU_SET: RegSet = RegSet::from_regs(&[FP0, FP1, FP2, FP3, FP4, FP5, FP6, FP7, FPCR, FPSR, FPIAR]);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_follow_the_decoder_numbering() {
        for reg in 0..16u8 {
            assert_eq!(ISA.reg_name(gpr(reg)), crate::reg_name(reg).replace("a7", "sp"));
        }
        assert_eq!(ISA.reg_name(FP7), "fp7");
        assert_eq!(ISA.regs.len(), 41);
    }
}
