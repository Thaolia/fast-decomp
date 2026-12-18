//! Prints the hardware registers an Amiga program accesses and how many functions read and write
//! each (`fd_pipeline::hardware_registers`):
//!
//! ```sh
//! cargo run --release -p fd-pipeline --example hardware_registers -- IMAGE
//! ```
//!
//! One `address name readers writers` line per register, then a summary on standard error.

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: hardware_registers IMAGE");
        std::process::exit(2);
    });
    let session = fd_pipeline::open(&path, &fd_pipeline::Options::default()).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        std::process::exit(1);
    });
    let registers = fd_pipeline::hardware_registers(&session);
    for r in &registers {
        println!("{:#x} {} {} {}", r.address, r.name, r.readers.len(), r.writers.len());
    }
    eprintln!("{} registers, in {} functions", registers.len(), session.functions().len());
}
