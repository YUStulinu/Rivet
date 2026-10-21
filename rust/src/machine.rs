//! The whole virtual computer: one RV64GC hart, RAM, the devices, the boot ROM and the device tree, and
//! the run loop that interleaves instruction execution with interrupts, timers and device polling.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::bits::{le16, le32, le64};
use crate::bus::{Bus, BOOT_ROM_BASE, PLIC_BLK, PLIC_NET, RAM_BASE};
use crate::cpu::{Hart, MEI, MSI, MTI, SEI, STI};
use crate::devices::{build_device_tree, BoardConfig, BootRom, Clint, TestRequest};
use crate::interp::step;
use crate::jit::Jit;
use crate::net::make_user_network;
use crate::virtio::{VirtioBlk, VirtioNet};

#[derive(Clone)]
pub struct MachineOptions {
    pub ram_size: u64,
    /// Loaded at 0x80000000 (e.g. OpenSBI fw_jump.bin).
    pub firmware: String,
    /// Loaded at 0x80200000 (Linux Image).
    pub kernel: String,
    /// The virtio-blk backing file.
    pub disk: String,
    pub bootargs: String,
    pub net: bool,
    /// Time follows instructions, not the wall clock.
    pub deterministic: bool,
    pub jit: bool,
    pub disk_readonly: bool,
}

impl Default for MachineOptions {
    fn default() -> Self {
        MachineOptions {
            ram_size: 512 << 20,
            firmware: String::new(),
            kernel: String::new(),
            disk: String::new(),
            bootargs: "console=ttyS0 root=/dev/vda rw".into(),
            net: false,
            deterministic: false,
            jit: false,
            disk_readonly: false,
        }
    }
}

/// Why `run` returned. Exit: the user quit (Ctrl-A x); Break: the user broke into the debugger (Ctrl-A b).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StopReason {
    None,
    Limit,
    PowerOff,
    Reset,
    Fail,
    ToHost,
    Breakpoint,
    Break,
    Exit,
}

const FIRMWARE_BASE: u64 = RAM_BASE;
const KERNEL_BASE: u64 = RAM_BASE + 0x200000;

pub struct Machine {
    pub hart: Box<Hart>,
    pub jit: Option<Jit>,
    pub opt: MachineOptions,
    /// Symbols of the loaded ELF.
    pub symbols: BTreeMap<String, u64>,
    /// riscv-tests: the test result is written here.
    pub tohost_addr: u64,
    pub tohost_value: u64,
    /// Debugger support: stop before executing at these addresses.
    pub breakpoints: Vec<u64>,
    pub stop_at_breakpoints: bool,
    /// Called with the device polling (e.g. to flush console output).
    pub on_poll: Option<Box<dyn FnMut()>>,
    /// Set from other threads: a quit is final; a break only ends the current run().
    pub quit: Arc<AtomicBool>,
    pub brk: Arc<AtomicBool>,
    pub traps: u64,
    pub interrupts: u64,
    pub idle_ns: u64,
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("cannot open {path}: {e}"))
}

impl Machine {
    pub fn new(opt: &MachineOptions) -> Result<Machine, String> {
        let mut bus = Bus::new(opt.ram_size, opt.deterministic);
        if !opt.disk.is_empty() {
            bus.blk = Some(VirtioBlk::new(PLIC_BLK, &opt.disk, opt.disk_readonly).map_err(|e| format!("cannot open disk image {}: {e}", opt.disk))?);
        }
        if opt.net {
            bus.net = Some(VirtioNet::new(PLIC_NET, make_user_network()));
        }
        // Firmware, kernel and the device tree at the top of RAM.
        if !opt.firmware.is_empty() {
            let fw = read_file(&opt.firmware)?;
            if !bus.ram.write_bytes(FIRMWARE_BASE, &fw) {
                return Err("firmware does not fit in RAM".into());
            }
        }
        if !opt.kernel.is_empty() {
            let k = read_file(&opt.kernel)?;
            if !bus.ram.write_bytes(KERNEL_BASE, &k) {
                return Err("kernel does not fit in RAM".into());
            }
        }
        let dtb = build_device_tree(&BoardConfig { ram_size: opt.ram_size, bootargs: opt.bootargs.clone(), has_disk: !opt.disk.is_empty(), has_net: opt.net });
        let dtb_addr = (RAM_BASE + opt.ram_size - dtb.len() as u64 - 0x1000) & !0xfff;
        bus.ram.write_bytes(dtb_addr, &dtb);
        bus.rom = BootRom::new(FIRMWARE_BASE, dtb_addr);
        let mut hart = Hart::new(bus);
        hart.reset(BOOT_ROM_BASE);
        let jit = if opt.jit { Some(Jit::new()?) } else { None };
        Ok(Machine {
            hart,
            jit,
            opt: opt.clone(),
            symbols: BTreeMap::new(),
            tohost_addr: 0,
            tohost_value: 0,
            breakpoints: Vec::new(),
            stop_at_breakpoints: false,
            on_poll: None,
            quit: Arc::new(AtomicBool::new(false)),
            brk: Arc::new(AtomicBool::new(false)),
            traps: 0,
            interrupts: 0,
            idle_ns: 0,
        })
    }

    pub fn fail_code(&self) -> u32 {
        self.hart.bus.test.code
    }

    /// Loads an ELF (e.g. a riscv-tests binary) at its physical addresses; returns the entry point.
    pub fn load_elf(&mut self, path: &str) -> Result<u64, String> {
        let f = read_file(path)?;
        if f.len() < 64 || &f[0..4] != b"\x7fELF" || f[4] != 2 {
            return Err(format!("{path} is not a 64-bit ELF"));
        }
        let bad = || format!("{path}: truncated ELF");
        let entry = le64(&f, 24);
        let phoff = le64(&f, 32) as usize;
        let shoff = le64(&f, 40) as usize;
        let phnum = le16(&f, 56) as usize;
        let shnum = le16(&f, 60) as usize;
        for i in 0..phnum {
            let ph = phoff + 56 * i;
            if ph + 56 > f.len() {
                return Err(bad());
            }
            if le32(&f, ph) != 1 {
                continue; // PT_LOAD
            }
            let off = le64(&f, ph + 8) as usize;
            let paddr = le64(&f, ph + 24);
            let filesz = le64(&f, ph + 32) as usize;
            let memsz = le64(&f, ph + 40) as usize;
            if off + filesz > f.len() {
                return Err(bad());
            }
            let mut seg = vec![0u8; memsz];
            seg[..filesz].copy_from_slice(&f[off..off + filesz]);
            if !self.hart.bus.ram.write_bytes(paddr, &seg) {
                return Err(format!("{path}: segment outside RAM"));
            }
        }
        // Symbols (for tohost and the debugger).
        for i in 0..shnum {
            let sh = shoff + 64 * i;
            if sh + 64 > f.len() || le32(&f, sh + 4) != 2 {
                continue; // SHT_SYMTAB
            }
            let off = le64(&f, sh + 24) as usize;
            let size = le64(&f, sh + 32) as usize;
            let entsize = (le64(&f, sh + 56) as usize).max(24);
            let link = le32(&f, sh + 40) as usize;
            let strsh = shoff + 64 * link;
            if strsh + 64 > f.len() {
                continue;
            }
            let stroff = le64(&f, strsh + 24) as usize;
            let mut s = 0;
            while s + entsize <= size && off + s + 24 <= f.len() {
                let sym = off + s;
                let name = le32(&f, sym) as usize;
                let value = le64(&f, sym + 8);
                if name != 0 && stroff + name < f.len() {
                    let bytes = &f[stroff + name..];
                    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                    self.symbols.insert(String::from_utf8_lossy(&bytes[..end]).into_owned(), value);
                }
                s += entsize;
            }
        }
        if let Some(&a) = self.symbols.get("tohost") {
            self.tohost_addr = a;
        }
        self.hart.reset(entry);
        Ok(entry)
    }

    fn update_interrupt_lines(&mut self) {
        let h = &mut *self.hart;
        let t = h.bus.clint.mtime(h.instret);
        let mut mip = h.mip;
        let mut set = |b: u64, on: bool| {
            if on {
                mip |= 1 << b;
            } else {
                mip &= !(1 << b);
            }
        };
        set(MTI, t >= h.bus.clint.mtimecmp);
        set(MSI, h.bus.clint.msip);
        set(MEI, h.bus.plic.pending_for(0));
        set(SEI, h.bus.plic.pending_for(1));
        // Sstc: the supervisor timer comes from stimecmp; otherwise STIP is software-managed by the firmware.
        if h.menvcfg >> 63 != 0 {
            set(STI, t >= h.stimecmp);
        }
        h.mip = mip;
    }

    fn poll_devices(&mut self) {
        if let Some(f) = self.on_poll.as_mut() {
            f();
        }
        self.hart.bus.poll();
    }

    /// WFI with nothing pending: waits for the next timer event (or input). false: it would wait forever.
    fn idle(&mut self) -> bool {
        self.update_interrupt_lines();
        if self.hart.mip & self.hart.mie != 0 {
            self.hart.wfi = false;
            return true;
        }
        let h = &mut *self.hart;
        let mut next = h.bus.clint.mtimecmp;
        if h.menvcfg >> 63 != 0 && h.mie & (1 << STI) != 0 {
            next = next.min(h.stimecmp);
        }
        let now = h.bus.clint.mtime(h.instret);
        if self.opt.deterministic {
            if next == u64::MAX {
                return false;
            }
            h.bus.clint.advance_to(next, h.instret);
        } else {
            // Sleep in short slices so that console input and network traffic wake the guest promptly.
            let ticks = next.saturating_sub(now);
            let us = (ticks / (Clint::FREQUENCY / 1_000_000)).min(2000);
            let t0 = Instant::now();
            if us > 0 {
                std::thread::sleep(Duration::from_micros(us));
            }
            self.idle_ns += t0.elapsed().as_nanos() as u64;
        }
        self.poll_devices();
        self.update_interrupt_lines();
        if self.hart.mip & self.hart.mie != 0 {
            self.hart.wfi = false;
        }
        true
    }

    /// Executes exactly one instruction (or takes one interrupt or trap).
    pub fn single_step(&mut self) {
        self.update_interrupt_lines();
        let irq = self.hart.pending_interrupt();
        if irq != 0 {
            self.hart.take_trap(irq, 0);
            self.interrupts += 1;
            return;
        }
        if self.hart.wfi {
            self.idle();
            return;
        }
        let h = &mut *self.hart;
        step(h);
        if h.trap_pending {
            self.traps += 1;
            let (c, t) = (h.trap_cause, h.trap_tval);
            h.take_trap(c, t);
        } else {
            h.instret += 1;
        }
    }

    /// Runs until the guest powers off, `max_instructions` have retired, or a stop request.
    pub fn run(&mut self, max_instructions: u64) -> StopReason {
        self.brk.store(false, Ordering::Relaxed);
        let limit = if max_instructions == u64::MAX { u64::MAX } else { self.hart.instret + max_instructions };
        let mut batches = 0u64;
        let mut first = true;
        loop {
            if self.quit.load(Ordering::Relaxed) {
                return StopReason::Exit;
            }
            if self.brk.load(Ordering::Relaxed) {
                return StopReason::Break;
            }
            if self.hart.instret >= limit {
                return StopReason::Limit;
            }
            let req = self.hart.bus.test.request;
            if req != TestRequest::None {
                self.hart.bus.test.request = TestRequest::None;
                return match req {
                    TestRequest::PowerOff => StopReason::PowerOff,
                    TestRequest::Reset => StopReason::Reset,
                    _ => StopReason::Fail,
                };
            }
            if self.tohost_addr != 0 {
                let instret = self.hart.instret;
                let v = self.hart.bus.read(self.tohost_addr, 8, instret).unwrap_or(0);
                if v != 0 {
                    self.tohost_value = v;
                    return StopReason::ToHost;
                }
            }
            batches += 1;
            if batches & 63 == 0 {
                self.poll_devices();
            }
            self.update_interrupt_lines();
            let irq = self.hart.pending_interrupt();
            if irq != 0 {
                self.hart.take_trap(irq, 0);
                self.interrupts += 1;
            }
            if self.hart.wfi {
                if !self.idle() {
                    return StopReason::Limit;
                }
                continue;
            }
            if !self.stop_at_breakpoints {
                if let Some(jit) = self.jit.as_mut() {
                    let n = (limit - self.hart.instret).min(4096);
                    self.traps += jit.run(&mut self.hart, n);
                    first = false;
                    continue;
                }
            }
            // A batch of instructions; interrupts are re-checked after it (or sooner, after an instruction
            // that can enable one).
            let n = (limit - self.hart.instret).min(1024);
            let h = &mut *self.hart;
            for _ in 0..n {
                if self.stop_at_breakpoints && !self.breakpoints.is_empty() {
                    // The instruction we resume at is not stopped at again.
                    if !first && self.breakpoints.contains(&h.pc) {
                        return StopReason::Breakpoint;
                    }
                }
                first = false;
                let check = step(h);
                if h.trap_pending {
                    self.traps += 1;
                    let (c, t) = (h.trap_cause, h.trap_tval);
                    h.take_trap(c, t);
                    break;
                }
                h.instret += 1;
                if check {
                    break;
                }
            }
        }
    }
}
