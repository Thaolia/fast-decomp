//! Prints the bytes of its own code that an Amiga program stores to (`fd_pipeline::patched_code`):
//!
//! ```sh
//! cargo run --release -p fd-pipeline --example patched_code -- IMAGE
//! ```
//!
//! One `address size` line per range, then a summary on standard error.

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: patched_code IMAGE");
        std::process::exit(2);
    });
    let session = fd_pipeline::open(&path, &fd_pipeline::Options::default()).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        std::process::exit(1);
    });
    let ranges = fd_pipeline::patched_code(&session);
    for (address, size) in &ranges {
        println!("{address:#x} {size}");
    }
    let bytes: u64 = ranges.iter().map(|&(_, size)| u64::from(size)).sum();
    eprintln!("{} ranges, {bytes} bytes, in {} functions", ranges.len(), session.functions().len());
}
