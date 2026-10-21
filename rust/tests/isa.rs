//! The riscv-tests ISA suite (rv64ui/um/ua/uf/ud/uc/si/mi), on the interpreter and on the JIT.
//! The binaries are built by scripts/build_images; without them the test is skipped.

use std::path::PathBuf;

use rivet::machine::{Machine, MachineOptions, StopReason};

fn isa_dir() -> Option<PathBuf> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("images").join("isa");
    d.is_dir().then_some(d)
}

fn run_suite(jit: bool) {
    let Some(dir) = isa_dir() else {
        eprintln!("images/isa not found: skipped");
        return;
    };
    let mut failures = Vec::new();
    let mut count = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let opt = MachineOptions { ram_size: 64 << 20, deterministic: true, jit, ..Default::default() };
        let mut m = Machine::new(&opt).unwrap();
        m.load_elf(&path.to_string_lossy()).unwrap();
        let r = m.run(100_000_000);
        if !(r == StopReason::ToHost && m.tohost_value == 1) {
            failures.push(format!("{} ({r:?}, tohost {})", path.display(), m.tohost_value));
        }
        count += 1;
    }
    assert!(count > 100, "only {count} test binaries");
    assert!(failures.is_empty(), "failures: {failures:#?}");
}

#[test]
fn interpreter() {
    run_suite(false);
}

#[test]
fn jit() {
    run_suite(true);
}
