//! Names of the Amiga's hardware registers (the Hardware Reference Manual's), for the constants the
//! decompiled code uses as addresses. The emitter prints the name as a comment after the address.

/// The custom chip registers, by word offset from `$DFF000`; an empty name is no register.
#[rustfmt::skip]
const CUSTOM: [&str; 256] = [
    "BLTDDAT", "DMACONR", "VPOSR", "VHPOSR",
    "DSKDATR", "JOY0DAT", "JOY1DAT", "CLXDAT",
    "ADKCONR", "POT0DAT", "POT1DAT", "POTGOR",
    "SERDATR", "DSKBYTR", "INTENAR", "INTREQR",
    "DSKPTH", "DSKPTL", "DSKLEN", "DSKDAT",
    "REFPTR", "VPOSW", "VHPOSW", "COPCON",
    "SERDAT", "SERPER", "POTGO", "JOYTEST",
    "STREQU", "STRVBL", "STRHOR", "STRLONG",
    "BLTCON0", "BLTCON1", "BLTAFWM", "BLTALWM",
    "BLTCPTH", "BLTCPTL", "BLTBPTH", "BLTBPTL",
    "BLTAPTH", "BLTAPTL", "BLTDPTH", "BLTDPTL",
    "BLTSIZE", "BLTCON0L", "BLTSIZV", "BLTSIZH",
    "BLTCMOD", "BLTBMOD", "BLTAMOD", "BLTDMOD",
    "", "", "", "",
    "BLTCDAT", "BLTBDAT", "BLTADAT", "",
    "SPRHDAT", "BPLHDAT", "DENISEID", "DSKSYNC",
    "COP1LCH", "COP1LCL", "COP2LCH", "COP2LCL",
    "COPJMP1", "COPJMP2", "COPINS", "DIWSTRT",
    "DIWSTOP", "DDFSTRT", "DDFSTOP", "DMACON",
    "CLXCON", "INTENA", "INTREQ", "ADKCON",
    "AUD0LCH", "AUD0LCL", "AUD0LEN", "AUD0PER",
    "AUD0VOL", "AUD0DAT", "", "",
    "AUD1LCH", "AUD1LCL", "AUD1LEN", "AUD1PER",
    "AUD1VOL", "AUD1DAT", "", "",
    "AUD2LCH", "AUD2LCL", "AUD2LEN", "AUD2PER",
    "AUD2VOL", "AUD2DAT", "", "",
    "AUD3LCH", "AUD3LCL", "AUD3LEN", "AUD3PER",
    "AUD3VOL", "AUD3DAT", "", "",
    "BPL1PTH", "BPL1PTL", "BPL2PTH", "BPL2PTL",
    "BPL3PTH", "BPL3PTL", "BPL4PTH", "BPL4PTL",
    "BPL5PTH", "BPL5PTL", "BPL6PTH", "BPL6PTL",
    "", "", "", "",
    "BPLCON0", "BPLCON1", "BPLCON2", "BPLCON3",
    "BPL1MOD", "BPL2MOD", "BPLCON4", "CLXCON2",
    "BPL1DAT", "BPL2DAT", "BPL3DAT", "BPL4DAT",
    "BPL5DAT", "BPL6DAT", "BPL7DAT", "BPL8DAT",
    "SPR0PTH", "SPR0PTL", "SPR1PTH", "SPR1PTL",
    "SPR2PTH", "SPR2PTL", "SPR3PTH", "SPR3PTL",
    "SPR4PTH", "SPR4PTL", "SPR5PTH", "SPR5PTL",
    "SPR6PTH", "SPR6PTL", "SPR7PTH", "SPR7PTL",
    "SPR0POS", "SPR0CTL", "SPR0DATA", "SPR0DATB",
    "SPR1POS", "SPR1CTL", "SPR1DATA", "SPR1DATB",
    "SPR2POS", "SPR2CTL", "SPR2DATA", "SPR2DATB",
    "SPR3POS", "SPR3CTL", "SPR3DATA", "SPR3DATB",
    "SPR4POS", "SPR4CTL", "SPR4DATA", "SPR4DATB",
    "SPR5POS", "SPR5CTL", "SPR5DATA", "SPR5DATB",
    "SPR6POS", "SPR6CTL", "SPR6DATA", "SPR6DATB",
    "SPR7POS", "SPR7CTL", "SPR7DATA", "SPR7DATB",
    "COLOR00", "COLOR01", "COLOR02", "COLOR03",
    "COLOR04", "COLOR05", "COLOR06", "COLOR07",
    "COLOR08", "COLOR09", "COLOR10", "COLOR11",
    "COLOR12", "COLOR13", "COLOR14", "COLOR15",
    "COLOR16", "COLOR17", "COLOR18", "COLOR19",
    "COLOR20", "COLOR21", "COLOR22", "COLOR23",
    "COLOR24", "COLOR25", "COLOR26", "COLOR27",
    "COLOR28", "COLOR29", "COLOR30", "COLOR31",
    "HTOTAL", "HSSTOP", "HBSTRT", "HBSTOP",
    "VTOTAL", "VSSTOP", "VBSTRT", "VBSTOP",
    "SPRHSTRT", "SPRHSTOP", "BPLHSTRT", "BPLHSTOP",
    "HHPOSW", "HHPOSR", "BEAMCON0", "HSSTRT",
    "VSSTRT", "HCENTER", "DIWHIGH", "",
    "", "", "", "",
    "", "", "", "",
    "", "", "FMODE", "NOOP",
];

/// The registers of CIA-A, by register number.
const CIA_A: [&str; 16] = [
    "CIAA_PRA",
    "CIAA_PRB",
    "CIAA_DDRA",
    "CIAA_DDRB",
    "CIAA_TALO",
    "CIAA_TAHI",
    "CIAA_TBLO",
    "CIAA_TBHI",
    "CIAA_TODLO",
    "CIAA_TODMID",
    "CIAA_TODHI",
    "CIAA_UNUSED",
    "CIAA_SDR",
    "CIAA_ICR",
    "CIAA_CRA",
    "CIAA_CRB",
];

/// The registers of CIA-B, by register number.
const CIA_B: [&str; 16] = [
    "CIAB_PRA",
    "CIAB_PRB",
    "CIAB_DDRA",
    "CIAB_DDRB",
    "CIAB_TALO",
    "CIAB_TAHI",
    "CIAB_TBLO",
    "CIAB_TBHI",
    "CIAB_TODLO",
    "CIAB_TODMID",
    "CIAB_TODHI",
    "CIAB_UNUSED",
    "CIAB_SDR",
    "CIAB_ICR",
    "CIAB_CRA",
    "CIAB_CRB",
];

/// The register at `address`, when it is one: the custom chip's (`$DFF002..$DFF1FF`, a byte access to
/// the odd half names the word), CIA-A's (odd bytes of `$BFE001..$BFEF01`) or CIA-B's (even bytes of
/// `$BFD000..$BFDF00`, one register every `$100`).
pub(crate) fn register(address: u64) -> Option<&'static str> {
    let name = match address {
        // `$DFF000` is the base the code keeps in a register, more often than the dummy register BLTDDAT.
        0xdff002..=0xdff1ff => CUSTOM[((address - 0xdff000) / 2) as usize],
        0xbfe001..=0xbfef01 if address & 0xff == 1 => CIA_A[((address >> 8) & 0xf) as usize],
        0xbfd000..=0xbfdf00 if address & 0xff == 0 => CIA_B[((address >> 8) & 0xf) as usize],
        _ => "",
    };
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::register;

    #[test]
    fn the_registers_the_manual_names_are_named() {
        assert_eq!(register(0xdff09a), Some("INTENA"));
        assert_eq!(register(0xdff09b), Some("INTENA"));
        assert_eq!(register(0xdff096), Some("DMACON"));
        assert_eq!(register(0xdff180), Some("COLOR00"));
        assert_eq!(register(0xdff1be), Some("COLOR31"));
        assert_eq!(register(0xdff0e0), Some("BPL1PTH"));
        assert_eq!(register(0xdff0f6), Some("BPL6PTL"));
        assert_eq!(register(0xdff12a), Some("SPR2PTL"));
        assert_eq!(register(0xdff150), Some("SPR2POS"));
        assert_eq!(register(0xdff0d8), Some("AUD3VOL"));
        assert_eq!(register(0xdff058), Some("BLTSIZE"));
        assert_eq!(register(0xdff1fe), Some("NOOP"));
        assert_eq!(register(0xbfe001), Some("CIAA_PRA"));
        assert_eq!(register(0xbfed01), Some("CIAA_ICR"));
        assert_eq!(register(0xbfd100), Some("CIAB_PRB"));
        assert_eq!(register(0xbfde00), Some("CIAB_CRA"));
    }

    #[test]
    fn what_is_not_a_register_is_not_named() {
        assert_eq!(register(0xdff06a), None); // a gap of the map
        assert_eq!(register(0xdff000), None); // the base the code keeps in a register
        assert_eq!(register(0xdff200), None);
        assert_eq!(register(0xbfe000), None); // CIA-A is on the odd bytes
        assert_eq!(register(0xbfd001), None); // CIA-B on the even ones
        assert_eq!(register(0x100), None);
    }
}
