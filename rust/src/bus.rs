//! The physical address space: RAM plus memory-mapped devices.
//!
//! ```text
//!   0x0000_1000  boot ROM (reset vector, 4 KB)
//!   0x0010_0000  sifive,test0 (power off / reboot)
//!   0x0200_0000  CLINT (timer, software interrupts)
//!   0x0C00_0000  PLIC (external interrupts)
//!   0x1000_0000  UART (16550A)
//!   0x1000_1000  virtio-mmio block device
//!   0x1000_2000  virtio-mmio network device
//!   0x8000_0000  RAM
//! ```

use crate::devices::{BootRom, Clint, Plic, SifiveTest, TestRequest, Uart};
use crate::hostmem::HostMem;
use crate::virtio::{VirtioBlk, VirtioNet};

pub const BOOT_ROM_BASE: u64 = 0x1000;
pub const TEST_BASE: u64 = 0x100000;
pub const CLINT_BASE: u64 = 0x2000000;
pub const PLIC_BASE: u64 = 0xC000000;
pub const UART_BASE: u64 = 0x10000000;
pub const VIRTIO_BASE: u64 = 0x10001000; // + 0x1000 per device
pub const RAM_BASE: u64 = 0x80000000;

/// Guest RAM, and the bookkeeping the JIT needs about it.
pub struct Ram {
    mem: HostMem,
    size: u64,
    /// Pages holding translated code: a store into one must invalidate it.
    pub code_pages: Vec<u8>,
    /// Code pages written since the JIT last looked (by stores or DMA).
    pub dirty_code: Vec<u64>,
}

impl Ram {
    pub fn new(size: u64) -> Ram {
        let mem = HostMem::new(size as usize, false).expect("cannot allocate guest RAM");
        Ram { mem, size, code_pages: vec![0; (size >> 12) as usize], dirty_code: Vec::new() }
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    #[inline(always)]
    pub fn contains(&self, paddr: u64, n: u64) -> bool {
        paddr >= RAM_BASE && paddr - RAM_BASE + n <= self.size
    }
    /// The host address of a RAM byte (the caller checks `contains`).
    #[inline(always)]
    pub fn ptr(&self, paddr: u64) -> *mut u8 {
        unsafe { self.mem.ptr().add((paddr - RAM_BASE) as usize) }
    }
    pub fn host_base(&self) -> *mut u8 {
        self.mem.ptr()
    }
    pub fn read_bytes(&self, paddr: u64, dst: &mut [u8]) -> bool {
        if !self.contains(paddr, dst.len() as u64) {
            return false;
        }
        let off = (paddr - RAM_BASE) as usize;
        dst.copy_from_slice(&self.mem.as_slice()[off..off + dst.len()]);
        true
    }
    /// A plain write (loading images).
    pub fn write_bytes(&mut self, paddr: u64, src: &[u8]) -> bool {
        if !self.contains(paddr, src.len() as u64) {
            return false;
        }
        let off = (paddr - RAM_BASE) as usize;
        self.mem.as_mut_slice()[off..off + src.len()].copy_from_slice(src);
        true
    }
    /// A device write (DMA): pages holding translated code are reported to the JIT, like stores.
    pub fn dma_write(&mut self, paddr: u64, src: &[u8]) -> bool {
        if !self.write_bytes(paddr, src) {
            return false;
        }
        let mut page = paddr & !0xfff;
        while page < paddr + src.len() as u64 {
            self.note_write(page);
            page += 4096;
        }
        true
    }
    /// Records a write to a page; true if it holds translated code.
    #[inline(always)]
    pub fn note_write(&mut self, paddr: u64) -> bool {
        let i = ((paddr - RAM_BASE) >> 12) as usize;
        if self.code_pages[i] != 0 {
            self.dirty_code.push(paddr & !0xfff);
            true
        } else {
            false
        }
    }
    #[inline(always)]
    pub fn is_code_page(&self, paddr: u64) -> bool {
        self.code_pages[((paddr - RAM_BASE) >> 12) as usize] != 0
    }
}

pub const PLIC_UART: u32 = 10;
pub const PLIC_BLK: u32 = 1;
pub const PLIC_NET: u32 = 2;

pub struct Bus {
    pub ram: Ram,
    pub rom: BootRom,
    pub clint: Clint,
    pub plic: Plic,
    pub uart: Uart,
    pub test: SifiveTest,
    pub blk: Option<VirtioBlk>,
    pub net: Option<VirtioNet>,
}

impl Bus {
    pub fn new(ram_size: u64, deterministic: bool) -> Bus {
        Bus {
            ram: Ram::new(ram_size),
            rom: BootRom::new(RAM_BASE, 0),
            clint: Clint::new(deterministic),
            plic: Plic::default(),
            uart: Uart::new(PLIC_UART),
            test: SifiveTest { request: TestRequest::None, code: 0 },
            blk: None,
            net: None,
        }
    }

    /// A device read (paddr outside RAM); None is an access fault. `instret` drives the deterministic clock.
    pub fn mmio_read(&mut self, paddr: u64, size: usize, instret: u64) -> Option<u64> {
        match paddr {
            BOOT_ROM_BASE..=0x1fff => self.rom.read(paddr - BOOT_ROM_BASE, size),
            TEST_BASE..=0x100fff => Some(0),
            CLINT_BASE..=0x200ffff => Some(self.clint.read(paddr - CLINT_BASE, size, instret)),
            PLIC_BASE..=0xfffffff => Some(self.plic.read(paddr - PLIC_BASE)),
            UART_BASE..=0x100000ff => Some(self.uart.read(paddr - UART_BASE, &mut self.plic)),
            0x10001000..=0x10001fff => self.blk.as_mut().map(|d| d.read(paddr - VIRTIO_BASE, size)),
            0x10002000..=0x10002fff => self.net.as_mut().map(|d| d.read(paddr - VIRTIO_BASE - 0x1000, size)),
            _ => None,
        }
    }

    pub fn mmio_write(&mut self, paddr: u64, size: usize, v: u64, instret: u64) -> bool {
        match paddr {
            TEST_BASE..=0x100fff => self.test.write(paddr - TEST_BASE, v),
            CLINT_BASE..=0x200ffff => self.clint.write(paddr - CLINT_BASE, size, v, instret),
            PLIC_BASE..=0xfffffff => self.plic.write(paddr - PLIC_BASE, v),
            UART_BASE..=0x100000ff => self.uart.write(paddr - UART_BASE, v, &mut self.plic),
            0x10001000..=0x10001fff => match self.blk.as_mut() {
                Some(d) => d.write(paddr - VIRTIO_BASE, v, &mut self.ram, &mut self.plic),
                None => return false,
            },
            0x10002000..=0x10002fff => match self.net.as_mut() {
                Some(d) => d.write(paddr - VIRTIO_BASE - 0x1000, v, &mut self.ram, &mut self.plic),
                None => return false,
            },
            _ => return false,
        }
        true
    }

    /// Any physical read (RAM or device), e.g. for tohost.
    pub fn read(&mut self, paddr: u64, size: usize, instret: u64) -> Option<u64> {
        if self.ram.contains(paddr, size as u64) {
            let mut b = [0u8; 8];
            self.ram.read_bytes(paddr, &mut b[..size]);
            return Some(u64::from_le_bytes(b));
        }
        self.mmio_read(paddr, size, instret)
    }

    /// Device-side work: console input, network traffic.
    pub fn poll(&mut self) {
        self.uart.poll(&mut self.plic);
        if let Some(n) = self.net.as_mut() {
            n.poll(&mut self.ram, &mut self.plic);
        }
    }
}
