//! Prints the hardware registers an Amiga program accesses and how many functions read and write
//! each (`fd_pipeline::hardware_registers`):
//!
//! ```sh
//! cargo run --release -p fd-pipeline --example hardware_registers -- IMAGE [68000|68010|68020]
//! ```
//!
//! One `address name readers writers` line per register, then a summary on standard error.

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: hardware_registers IMAGE [68000|68010|68020]");
        std::process::exit(2);
    });
    // The CPU model of an m68k image, the family's by default (`--cpu` of the command line).
    let cpu_model = std::env::args().nth(2).map_or(fd_pipeline::CpuModel::default(), |text| {
        text.parse().unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(2);
        })
    });
    let session = fd_pipeline::open(&path, &fd_pipeline::Options { cpu_model, ..Default::default() })
        .unwrap_or_else(|e| {
            eprintln!("{path}: {e}");
            std::process::exit(1);
        });
    let registers = fd_pipeline::hardware_registers(&session);
    for r in &registers {
        println!("{:#x} {} {} {}", r.address, r.name, r.readers.len(), r.writers.len());
    }
    eprintln!("{} registers, in {} functions", registers.len(), session.functions().len());
}
