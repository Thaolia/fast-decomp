//! `scripts/amiga_disk_image.py`: the memory a trackloader builds, written as a Hunk file, with the
//! pointers the code needs relocated and the lookalikes left alone.

use std::path::{Path, PathBuf};
use std::process::Command;

fn fast_decomp(args: &[&str]) -> String {
    let output =
        Command::new(env!("CARGO_BIN_EXE_fast-decomp")).args(args).output().expect("run fast-decomp");
    assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/amiga_disk_image.py")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fd-amiga-disk-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn words(w: &[u16]) -> Vec<u8> {
    w.iter().flat_map(|w| w.to_be_bytes()).collect()
}

/// A disk of five sectors. Sector 1 is code loaded at $1000: `lea $2000.l,a0` (a pointer),
/// `btst #6,2(a6)` (`082e 0006 0002`, whose last two words read as the address $60002, inside
/// the run loaded at $60000), `bne` back, `jsr $1030.l`, `jsr $1042.l`, `rts`; at $1030
/// `moveq #1,d0; rts`; at $1040 a word of padding and then `movem.l d0-d1,-(sp)`, whose first word
/// (`48e7`) and the padding make the long `$000048e7`, an address of the run loaded at $4800.
/// Sector 2 is data for $2000, sector 3 the run at $60000, sector 4 the run at $4800.
fn disk() -> Vec<u8> {
    let mut disk = vec![0u8; 5 * 512];
    let code = words(&[
        0x41f9, 0x0000, 0x2000, // lea $2000.l,a0
        0x082e, 0x0006, 0x0002, // btst.b #6,2(a6)
        0x66f8, // bne.b back to the btst
        0x4eb9, 0x0000, 0x1030, // jsr $1030.l
        0x4eb9, 0x0000, 0x1042, // jsr $1042.l
        0x4e75, // rts
    ]);
    disk[512..512 + code.len()].copy_from_slice(&code);
    let callee = words(&[0x7001, 0x4e75]); // moveq #1,d0; rts
    disk[512 + 0x30..512 + 0x30 + callee.len()].copy_from_slice(&callee);
    let saver = words(&[0x0000, 0x48e7, 0xc000, 0x4cdf, 0x0003, 0x4e75]); // pad; movem save; movem restore; rts
    disk[512 + 0x40..512 + 0x40 + saver.len()].copy_from_slice(&saver);
    disk[2048..2052].copy_from_slice(&[9, 9, 9, 9]);
    disk[1024..1028].copy_from_slice(&[1, 2, 3, 4]);
    disk[1536..1540].copy_from_slice(&[5, 6, 7, 8]);
    disk
}

#[test]
fn a_trackloaded_memory_becomes_a_hunk_with_the_pointers_the_code_needs() {
    if Command::new("python3").arg("--version").output().is_err() {
        eprintln!("skipped: no python3");
        return;
    }
    let dir = scratch("pointers");
    let (adf, hunk) = (dir.join("disk.adf"), dir.join("memory.hunk"));
    std::fs::write(&adf, disk()).expect("write the disk");
    let done = Command::new("python3")
        .arg("-I")
        .arg(script())
        .args([adf.to_str().unwrap(), hunk.to_str().unwrap(), "--entry", "0x1000"])
        .args(["--load", "0x1000:1:1", "--load", "0x2000:2:1", "--load", "0x60000:3:1"])
        .args(["--load", "0x4800:4:1"])
        .env("FD", env!("CARGO_BIN_EXE_fast-decomp"))
        .output()
        .expect("run the script");
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));

    let h = hunk.to_str().unwrap();
    let info = fast_decomp(&["info", h]);
    assert!(info.contains("AmigaHunk, M68k"), "{info}");
    assert!(info.contains("sections (5)"), "one jump and four runs: {info}");
    let base = |n: usize| -> u64 {
        let line = info.lines().find(|l| l.trim_start().starts_with(&format!("hunk{n} "))).unwrap();
        let at = line.split_whitespace().nth(1).unwrap().trim_start_matches("0x");
        u64::from_str_radix(at, 16).unwrap()
    };
    let (code, data) = (base(1), base(2));

    let functions = fast_decomp(&["functions", h]);
    let callee = code + 0x30;
    assert!(
        functions.lines().any(|l| l.starts_with(&format!("{callee:#x}\t"))),
        "the jsr target is a function: {functions}"
    );

    let saver = format!("{:#x}", code + 0x42);
    let saved = fast_decomp(&["disasm", h, "--address", &saver]);
    assert!(saved.contains("movem.l d0-d1, -(a7)"), "the opcode after padding is not an address: {saved}");

    let main = fast_decomp(&["disasm", h, "--address", &format!("{code:#x}")]);
    assert!(main.contains(&format!("lea ${data:x}.l, a0")), "the lea is relocated: {main}");
    assert!(main.contains("btst.b #$6, $2(a6)"), "the lookalike keeps its operands: {main}");
    assert!(main.contains(&format!("jsr ${callee:x}.l")), "the jsr is relocated: {main}");
}
