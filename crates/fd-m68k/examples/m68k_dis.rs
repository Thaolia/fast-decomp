//! Decodes one instruction per input line: `ADDRESS HEXBYTES` (hexadecimal, no prefix); prints
//! `LEN<TAB>TEXT`, or `invalid` / `truncated`. Used by `scripts/m68k_oracle.py`, which compares the
//! family's decoder: the CPU model is the family's unless the first argument is `68000` or `68010`.

use std::io::{BufRead, Write};

fn main() {
    let model: fd_m68k::Model = std::env::args().nth(1).map_or(fd_m68k::Model::default(), |text| {
        text.parse().unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(2);
        })
    });
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut text = String::new();
    for line in stdin.lock().lines() {
        let line = line.expect("stdin");
        let mut parts = line.split_whitespace();
        let (Some(addr), Some(hex)) = (parts.next(), parts.next()) else { continue };
        let pc = u32::from_str_radix(addr, 16).expect("address");
        let bytes: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
            .collect();
        match fd_m68k::decode_for(model, &bytes, pc) {
            Ok(insn) => {
                text.clear();
                fd_m68k::write_insn(&mut text, &insn);
                writeln!(out, "{}\t{}", insn.len, text).expect("stdout");
            }
            Err(fd_m68k::Error::Invalid) => writeln!(out, "invalid").expect("stdout"),
            Err(fd_m68k::Error::Truncated) => writeln!(out, "truncated").expect("stdout"),
        }
    }
}
