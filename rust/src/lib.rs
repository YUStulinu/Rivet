//! Rivet: a RISC-V (RV64GC) virtual machine that boots Linux.
//!
//! One hart with M, S and U modes and the Sv39 MMU; a CLINT, a PLIC, a 16550A UART, a SiFive test device
//! for power-off, and virtio-mmio block and network devices. Instructions run in an interpreter or in an
//! x86-64 dynamic translator, under an optional debugger.

#![allow(clippy::too_many_arguments, clippy::new_without_default)]

pub mod bits;
pub mod bus;
pub mod console;
pub mod cpu;
pub mod debugger;
pub mod decode;
pub mod devices;
pub mod disasm;
pub mod fpu;
pub mod hostmem;
pub mod interp;
pub mod jit;
pub mod machine;
pub mod net;
pub mod virtio;
