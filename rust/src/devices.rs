//! The simple devices: boot ROM, CLINT, PLIC, 16550A UART, the SiFive test (power) device, and the
//! flattened device tree that describes the board.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::bus::{CLINT_BASE, PLIC_BASE, RAM_BASE, TEST_BASE, UART_BASE, VIRTIO_BASE};

// --- boot ROM ------------------------------------------------------------------------------------

/// Read-only memory with the reset code: a0 = hart id, a1 = device tree, jump to the firmware.
pub struct BootRom {
    rom: Vec<u8>,
}

impl BootRom {
    pub fn new(entry: u64, dtb_addr: u64) -> BootRom {
        let code: [u32; 6] = [
            0x00000297, // auipc t0, 0
            0xf1402573, // csrr  a0, mhartid
            0x0202b583, // ld    a1, 32(t0)    device tree
            0x0182b283, // ld    t0, 24(t0)    entry point
            0x00028067, // jr    t0
            0x00000013, // nop (padding)
        ];
        let mut rom = vec![0u8; 4096];
        for (i, w) in code.iter().enumerate() {
            rom[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        rom[24..32].copy_from_slice(&entry.to_le_bytes());
        rom[32..40].copy_from_slice(&dtb_addr.to_le_bytes());
        BootRom { rom }
    }

    pub fn read(&self, off: u64, size: usize) -> Option<u64> {
        let off = off as usize;
        if off + size > self.rom.len() {
            return None;
        }
        let mut b = [0u8; 8];
        b[..size].copy_from_slice(&self.rom[off..off + size]);
        Some(u64::from_le_bytes(b))
    }
}

// --- CLINT ---------------------------------------------------------------------------------------

/// Core-local interruptor: mtime (10 MHz), mtimecmp and msip of hart 0.
pub struct Clint {
    pub mtimecmp: u64,
    pub msip: bool,
    deterministic: bool,
    start: Instant,
    offset: u64,
}

impl Clint {
    pub const FREQUENCY: u64 = 10_000_000;

    /// In deterministic mode time advances with retired instructions (100 per tick: a 1 GHz-ish guest).
    pub fn new(deterministic: bool) -> Clint {
        Clint { mtimecmp: u64::MAX, msip: false, deterministic, start: Instant::now(), offset: 0 }
    }

    pub fn mtime(&self, instret: u64) -> u64 {
        if self.deterministic {
            return instret / 100 + self.offset;
        }
        (self.start.elapsed().as_nanos() as u64) / (1_000_000_000 / Self::FREQUENCY) + self.offset
    }

    /// Skips ahead (WFI with nothing to do): the clock jumps to `t`.
    pub fn advance_to(&mut self, t: u64, instret: u64) {
        let now = self.mtime(instret);
        if t > now {
            self.offset += t - now;
        }
    }

    pub fn read(&self, off: u64, size: usize, instret: u64) -> u64 {
        let v = if off == 0 {
            self.msip as u64
        } else if (0x4000..0x4008).contains(&off) {
            self.mtimecmp >> (8 * (off - 0x4000))
        } else if (0xBFF8..0xC000).contains(&off) {
            self.mtime(instret) >> (8 * (off - 0xBFF8))
        } else {
            0
        };
        if size < 8 {
            v & ((1u64 << (8 * size)) - 1)
        } else {
            v
        }
    }

    pub fn write(&mut self, off: u64, size: usize, v: u64, instret: u64) {
        let merge = |old: u64, at: u64| {
            let shift = 8 * at;
            let mask = (if size == 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 }) << shift;
            (old & !mask) | ((v << shift) & mask)
        };
        if off == 0 {
            self.msip = v & 1 != 0;
        } else if (0x4000..0x4008).contains(&off) {
            self.mtimecmp = merge(self.mtimecmp, off - 0x4000);
        } else if (0xBFF8..0xC000).contains(&off) {
            let now = self.mtime(instret);
            let t = merge(now, off - 0xBFF8);
            self.offset = self.offset.wrapping_add(t.wrapping_sub(now));
        }
    }
}

// --- PLIC ----------------------------------------------------------------------------------------

/// Platform-level interrupt controller (SiFive layout), 31 sources, contexts 0 (M) and 1 (S) of hart 0.
#[derive(Default)]
pub struct Plic {
    priority: [u32; Plic::SOURCES],
    pending: u32,
    level: u32,
    claimed: u32,
    enable: [u32; 2],
    threshold: [u32; 2],
}

impl Plic {
    pub const SOURCES: usize = 32;

    fn best(&self, ctx: usize) -> u32 {
        let cand = self.pending & self.enable[ctx] & !self.claimed;
        let mut id = 0;
        let mut prio = self.threshold[ctx];
        for s in 1..Self::SOURCES {
            if (cand >> s) & 1 != 0 && self.priority[s] > prio {
                prio = self.priority[s];
                id = s as u32;
            }
        }
        id
    }

    /// Whether context 0 (M) / 1 (S) has an interrupt to deliver.
    pub fn pending_for(&self, ctx: usize) -> bool {
        self.best(ctx) != 0
    }

    // Level-triggered gateways: a high line is pending unless it is being serviced.
    fn update(&mut self) {
        self.pending |= self.level & !self.claimed;
    }

    /// The level of an interrupt line, set by devices.
    pub fn set_level(&mut self, source: u32, high: bool) {
        let b = 1u32 << source;
        if high {
            self.level |= b;
        } else {
            self.level &= !b;
            self.pending &= !b;
        }
        self.update();
    }

    pub fn read(&mut self, off: u64) -> u64 {
        if off < 0x1000 {
            if ((off / 4) as usize) < Self::SOURCES {
                return self.priority[(off / 4) as usize] as u64;
            }
        } else if off == 0x1000 {
            return self.pending as u64;
        } else if (0x2000..0x2000 + 0x80 * 2).contains(&off) {
            let ctx = ((off - 0x2000) / 0x80) as usize;
            if (off - 0x2000) % 0x80 == 0 {
                return self.enable[ctx] as u64;
            }
        } else if (0x200000..0x200000 + 0x1000 * 2).contains(&off) {
            let ctx = ((off - 0x200000) / 0x1000) as usize;
            match (off - 0x200000) % 0x1000 {
                0 => return self.threshold[ctx] as u64,
                4 => {
                    // Claim.
                    let id = self.best(ctx);
                    if id != 0 {
                        self.claimed |= 1 << id;
                        self.pending &= !(1 << id);
                        self.update();
                    }
                    return id as u64;
                }
                _ => {}
            }
        }
        0
    }

    pub fn write(&mut self, off: u64, v: u64) {
        if off < 0x1000 {
            if ((off / 4) as usize) < Self::SOURCES {
                self.priority[(off / 4) as usize] = (v & 7) as u32;
            }
        } else if (0x2000..0x2000 + 0x80 * 2).contains(&off) {
            let ctx = ((off - 0x2000) / 0x80) as usize;
            if (off - 0x2000) % 0x80 == 0 {
                self.enable[ctx] = (v as u32) & !1;
            }
        } else if (0x200000..0x200000 + 0x1000 * 2).contains(&off) {
            let ctx = ((off - 0x200000) / 0x1000) as usize;
            match (off - 0x200000) % 0x1000 {
                0 => self.threshold[ctx] = (v & 7) as u32,
                4 if (v as usize) < Self::SOURCES => self.claimed &= !(1u32 << v), // complete
                _ => {}
            }
        }
        self.update();
    }
}

// --- UART ----------------------------------------------------------------------------------------

/// Bytes typed on the host, shared with the console thread.
pub type InputQueue = Arc<Mutex<VecDeque<u8>>>;

/// 16550A UART (byte registers, no shift). Transmit is immediate; receive comes from a host input queue.
pub struct Uart {
    irq: u32,
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    fcr: u8,
    thre_pending: bool,
    rx: VecDeque<u8>,
    incoming: InputQueue,
    /// Where transmitted bytes go.
    pub output: Option<Box<dyn FnMut(u8)>>,
}

impl Uart {
    pub fn new(irq: u32) -> Uart {
        Uart {
            irq,
            ier: 0,
            lcr: 0,
            mcr: 0,
            scr: 0,
            dll: 0,
            dlm: 0,
            fcr: 0,
            thre_pending: true,
            rx: VecDeque::new(),
            incoming: Arc::new(Mutex::new(VecDeque::new())),
            output: None,
        }
    }

    /// The host-side input queue (thread-safe).
    pub fn input(&self) -> InputQueue {
        self.incoming.clone()
    }

    /// Moves queued input in and updates the interrupt line.
    pub fn poll(&mut self, plic: &mut Plic) {
        {
            let mut q = self.incoming.lock().unwrap();
            while self.rx.len() < 256 {
                match q.pop_front() {
                    Some(c) => self.rx.push_back(c),
                    None => break,
                }
            }
        }
        self.update_irq(plic);
    }

    fn update_irq(&self, plic: &mut Plic) {
        let irq = (self.ier & 1 != 0 && !self.rx.is_empty()) || (self.ier & 2 != 0 && self.thre_pending);
        plic.set_level(self.irq, irq);
    }

    pub fn read(&mut self, off: u64, plic: &mut Plic) -> u64 {
        let dlab = self.lcr & 0x80 != 0;
        let v = match off {
            0 => {
                if dlab {
                    self.dll as u64
                } else {
                    self.rx.pop_front().unwrap_or(0) as u64
                }
            }
            1 => (if dlab { self.dlm } else { self.ier }) as u64,
            2 => {
                // IIR: the highest-priority pending interrupt; reading it clears a THRE interrupt.
                let fifo: u64 = if self.fcr & 1 != 0 { 0xC0 } else { 0 };
                if self.ier & 1 != 0 && !self.rx.is_empty() {
                    fifo | 0x04
                } else if self.ier & 2 != 0 && self.thre_pending {
                    self.thre_pending = false;
                    fifo | 0x02
                } else {
                    fifo | 0x01
                }
            }
            3 => self.lcr as u64,
            4 => self.mcr as u64,
            5 => 0x60 | (!self.rx.is_empty()) as u64, // THR empty, transmitter empty, data ready
            6 => 0xB0,                                // CTS, DSR, DCD
            7 => self.scr as u64,
            _ => 0,
        };
        self.update_irq(plic);
        v
    }

    pub fn write(&mut self, off: u64, v: u64, plic: &mut Plic) {
        let dlab = self.lcr & 0x80 != 0;
        let b = v as u8;
        match off {
            0 => {
                if dlab {
                    self.dll = b;
                } else {
                    if let Some(out) = self.output.as_mut() {
                        out(b);
                    }
                    self.thre_pending = true; // sent at once: the holding register is empty again
                }
            }
            1 => {
                if dlab {
                    self.dlm = b;
                } else {
                    // Enabling the THRE interrupt with an empty holding register raises it.
                    if b & 2 != 0 && self.ier & 2 == 0 {
                        self.thre_pending = true;
                    }
                    self.ier = b & 0x0f;
                }
            }
            2 => self.fcr = b,
            3 => self.lcr = b,
            4 => self.mcr = b,
            7 => self.scr = b,
            _ => {}
        }
        self.update_irq(plic);
    }
}

// --- SiFive test ---------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TestRequest {
    None,
    PowerOff,
    Reset,
    Fail,
}

/// The SiFive test device: writing 0x5555 powers off, 0x3333 | code << 16 fails, 0x7777 resets.
pub struct SifiveTest {
    pub request: TestRequest,
    pub code: u32,
}

impl SifiveTest {
    pub fn write(&mut self, off: u64, v: u64) {
        if off != 0 {
            return;
        }
        match v & 0xffff {
            0x5555 => self.request = TestRequest::PowerOff,
            0x7777 => self.request = TestRequest::Reset,
            0x3333 => {
                self.request = TestRequest::Fail;
                self.code = (v as u32) >> 16;
            }
            _ => {}
        }
    }
}

// --- device tree ---------------------------------------------------------------------------------

/// A flattened device tree builder (the binary format Linux and OpenSBI read).
#[derive(Default)]
pub struct Fdt {
    structure: Vec<u8>,
    strings: Vec<u8>,
}

fn put_be32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}
fn pad4(b: &mut Vec<u8>) {
    while b.len() % 4 != 0 {
        b.push(0);
    }
}

impl Fdt {
    fn token(&mut self, t: u32) {
        put_be32(&mut self.structure, t);
    }
    fn string_offset(&mut self, s: &str) -> u32 {
        let mut needle = s.as_bytes().to_vec();
        needle.push(0);
        if let Some(i) = self.strings.windows(needle.len()).position(|w| w == needle.as_slice()) {
            return i as u32;
        }
        let off = self.strings.len() as u32;
        self.strings.extend_from_slice(&needle);
        off
    }
    pub fn begin(&mut self, name: &str) {
        self.token(1);
        self.structure.extend_from_slice(name.as_bytes());
        self.structure.push(0);
        pad4(&mut self.structure);
    }
    pub fn end(&mut self) {
        self.token(2);
    }
    pub fn prop(&mut self, name: &str, data: &[u8]) {
        self.token(3);
        put_be32(&mut self.structure, data.len() as u32);
        let off = self.string_offset(name);
        put_be32(&mut self.structure, off);
        self.structure.extend_from_slice(data);
        pad4(&mut self.structure);
    }
    pub fn prop_u32(&mut self, name: &str, cells: &[u32]) {
        let mut b = Vec::new();
        for &c in cells {
            put_be32(&mut b, c);
        }
        self.prop(name, &b);
    }
    /// 64-bit values as pairs of cells.
    pub fn prop_u64(&mut self, name: &str, cells: &[u64]) {
        let mut b = Vec::new();
        for &c in cells {
            put_be32(&mut b, (c >> 32) as u32);
            put_be32(&mut b, c as u32);
        }
        self.prop(name, &b);
    }
    pub fn prop_str(&mut self, name: &str, s: &str) {
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        self.prop(name, &b);
    }
    pub fn prop_strs(&mut self, name: &str, list: &[&str]) {
        let mut b = Vec::new();
        for s in list {
            b.extend_from_slice(s.as_bytes());
            b.push(0);
        }
        self.prop(name, &b);
    }
    pub fn prop_empty(&mut self, name: &str) {
        self.prop(name, &[]);
    }
    pub fn finish(mut self) -> Vec<u8> {
        self.token(9); // FDT_END
        let header = 40u32;
        let rsvmap = 16u32;
        let off_struct = header + rsvmap;
        let off_strings = off_struct + self.structure.len() as u32;
        let total = off_strings + self.strings.len() as u32;
        let mut out = Vec::new();
        put_be32(&mut out, 0xd00dfeed);
        put_be32(&mut out, total);
        put_be32(&mut out, off_struct);
        put_be32(&mut out, off_strings);
        put_be32(&mut out, header); // off_mem_rsvmap
        put_be32(&mut out, 17); // version
        put_be32(&mut out, 16); // last compatible version
        put_be32(&mut out, 0); // boot cpu
        put_be32(&mut out, self.strings.len() as u32);
        put_be32(&mut out, self.structure.len() as u32);
        out.resize(off_struct as usize, 0); // empty memory reservation map
        out.extend_from_slice(&self.structure);
        out.extend_from_slice(&self.strings);
        out
    }
}

pub struct BoardConfig {
    pub ram_size: u64,
    pub bootargs: String,
    pub has_disk: bool,
    pub has_net: bool,
}

pub fn build_device_tree(cfg: &BoardConfig) -> Vec<u8> {
    const CPU_INTC: u32 = 1;
    const PLIC_PHANDLE: u32 = 2;
    const TEST_PHANDLE: u32 = 3;
    let mut f = Fdt::default();
    f.begin("");
    f.prop_u32("#address-cells", &[2]);
    f.prop_u32("#size-cells", &[2]);
    f.prop_str("compatible", "riscv-virtio");
    f.prop_str("model", "Rivet RISC-V virtual machine");

    f.begin("chosen");
    f.prop_str("bootargs", &cfg.bootargs);
    f.prop_str("stdout-path", "/soc/serial@10000000");
    f.end();

    f.begin("cpus");
    f.prop_u32("#address-cells", &[1]);
    f.prop_u32("#size-cells", &[0]);
    f.prop_u32("timebase-frequency", &[Clint::FREQUENCY as u32]);
    f.begin("cpu@0");
    f.prop_str("device_type", "cpu");
    f.prop_u32("reg", &[0]);
    f.prop_str("status", "okay");
    f.prop_str("compatible", "riscv");
    f.prop_str("riscv,isa", "rv64imafdc_zicntr_zicsr_zifencei_sstc");
    f.prop_str("riscv,isa-base", "rv64i");
    f.prop_strs("riscv,isa-extensions", &["i", "m", "a", "f", "d", "c", "zicntr", "zicsr", "zifencei", "sstc"]);
    f.prop_str("mmu-type", "riscv,sv39");
    f.begin("interrupt-controller");
    f.prop_u32("#interrupt-cells", &[1]);
    f.prop_empty("interrupt-controller");
    f.prop_str("compatible", "riscv,cpu-intc");
    f.prop_u32("phandle", &[CPU_INTC]);
    f.end();
    f.end();
    f.end();

    f.begin("memory@80000000");
    f.prop_str("device_type", "memory");
    f.prop_u64("reg", &[RAM_BASE, cfg.ram_size]);
    f.end();

    f.begin("soc");
    f.prop_u32("#address-cells", &[2]);
    f.prop_u32("#size-cells", &[2]);
    f.prop_str("compatible", "simple-bus");
    f.prop_empty("ranges");

    f.begin("clint@2000000");
    f.prop_strs("compatible", &["sifive,clint0", "riscv,clint0"]);
    f.prop_u64("reg", &[CLINT_BASE, 0x10000]);
    f.prop_u32("interrupts-extended", &[CPU_INTC, 3, CPU_INTC, 7]);
    f.end();

    f.begin("plic@c000000");
    f.prop_strs("compatible", &["sifive,plic-1.0.0", "riscv,plic0"]);
    f.prop_u64("reg", &[PLIC_BASE, 0x4000000]);
    f.prop_empty("interrupt-controller");
    f.prop_u32("#interrupt-cells", &[1]);
    f.prop_u32("#address-cells", &[0]);
    f.prop_u32("riscv,ndev", &[31]);
    f.prop_u32("interrupts-extended", &[CPU_INTC, 11, CPU_INTC, 9]);
    f.prop_u32("phandle", &[PLIC_PHANDLE]);
    f.end();

    f.begin("serial@10000000");
    f.prop_str("compatible", "ns16550a");
    f.prop_u64("reg", &[UART_BASE, 0x100]);
    f.prop_u32("clock-frequency", &[3686400]);
    f.prop_u32("interrupt-parent", &[PLIC_PHANDLE]);
    f.prop_u32("interrupts", &[10]);
    f.end();

    if cfg.has_disk {
        f.begin("virtio_mmio@10001000");
        f.prop_str("compatible", "virtio,mmio");
        f.prop_u64("reg", &[VIRTIO_BASE, 0x1000]);
        f.prop_u32("interrupt-parent", &[PLIC_PHANDLE]);
        f.prop_u32("interrupts", &[1]);
        f.end();
    }
    if cfg.has_net {
        f.begin("virtio_mmio@10002000");
        f.prop_str("compatible", "virtio,mmio");
        f.prop_u64("reg", &[VIRTIO_BASE + 0x1000, 0x1000]);
        f.prop_u32("interrupt-parent", &[PLIC_PHANDLE]);
        f.prop_u32("interrupts", &[2]);
        f.end();
    }

    f.begin("test@100000");
    f.prop_strs("compatible", &["sifive,test1", "sifive,test0", "syscon"]);
    f.prop_u64("reg", &[TEST_BASE, 0x1000]);
    f.prop_u32("phandle", &[TEST_PHANDLE]);
    f.end();
    f.end(); // soc

    f.begin("poweroff");
    f.prop_str("compatible", "syscon-poweroff");
    f.prop_u32("regmap", &[TEST_PHANDLE]);
    f.prop_u32("offset", &[0]);
    f.prop_u32("value", &[0x5555]);
    f.end();
    f.begin("reboot");
    f.prop_str("compatible", "syscon-reboot");
    f.prop_u32("regmap", &[TEST_PHANDLE]);
    f.prop_u32("offset", &[0]);
    f.prop_u32("value", &[0x7777]);
    f.end();

    f.end(); // root
    f.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_tree_header() {
        let dtb = build_device_tree(&BoardConfig { ram_size: 64 << 20, bootargs: "console=ttyS0".into(), has_disk: true, has_net: false });
        assert_eq!(&dtb[0..4], &0xd00dfeedu32.to_be_bytes());
        assert_eq!(u32::from_be_bytes(dtb[4..8].try_into().unwrap()) as usize, dtb.len());
        let text = String::from_utf8_lossy(&dtb);
        assert!(text.contains("rv64imafdc"));
        assert!(text.contains("virtio_mmio@10001000"));
        assert!(!text.contains("virtio_mmio@10002000"));
    }

    #[test]
    fn plic_claim_complete() {
        let mut p = Plic::default();
        p.write(4 * 10, 1); // priority of source 10
        p.write(0x2080, 1 << 10); // enable for context 1
        p.set_level(10, true);
        assert!(p.pending_for(1));
        assert!(!p.pending_for(0));
        assert_eq!(p.read(0x201004), 10); // claim
        assert!(!p.pending_for(1));
        p.write(0x201004, 10); // complete; the line is still high
        assert!(p.pending_for(1));
    }

    #[test]
    fn clint_deterministic() {
        let mut c = Clint::new(true);
        assert_eq!(c.mtime(1000), 10);
        c.advance_to(500, 1000);
        assert_eq!(c.mtime(1000), 500);
    }
}
