//! virtio over MMIO (version 2, "modern"), with split virtqueues, and the block and network devices.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use crate::bits::{le16, le32, le64};
use crate::bus::Ram;
use crate::devices::Plic;
use crate::net::NetBackend;

const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;
pub const VIRTIO_VERSION_1: u64 = 1 << 32;

#[derive(Clone)]
struct Queue {
    num: u32,
    num_max: u32,
    ready: bool,
    desc: u64,
    driver: u64, // available ring
    device: u64, // used ring
    last_avail: u16,
}

impl Default for Queue {
    fn default() -> Queue {
        Queue { num: 0, num_max: 256, ready: false, desc: 0, driver: 0, device: 0, last_avail: 0 }
    }
}

#[derive(Clone, Copy)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
}

/// A descriptor chain, split into the device-readable and device-writable parts.
#[derive(Default)]
pub struct Chain {
    pub head: u16,
    pub readable: Vec<Desc>,
    pub writable: Vec<Desc>,
}

/// The transport: registers and virtqueues shared by every device type.
pub struct Transport {
    irq: u32,
    device_id: u32,
    queues: Vec<Queue>,
    queue_sel: u32,
    status: u32,
    interrupt_status: u32,
    dev_feat_sel: u32,
    drv_feat_sel: u32,
    driver_features: u64,
}

/// What a register write asks the device to do.
enum Action {
    None,
    Notify(usize),
    Reset,
}

impl Transport {
    fn new(irq: u32, device_id: u32, num_queues: usize) -> Transport {
        Transport {
            irq,
            device_id,
            queues: vec![Queue::default(); num_queues],
            queue_sel: 0,
            status: 0,
            interrupt_status: 0,
            dev_feat_sel: 0,
            drv_feat_sel: 0,
            driver_features: 0,
        }
    }

    pub fn driver_ok(&self) -> bool {
        self.status & 4 != 0
    }

    fn read(&self, off: u64, features: u64) -> u64 {
        let q = self.queues.get(self.queue_sel as usize);
        match off {
            0x000 => 0x74726976, // "virt"
            0x004 => 2,          // version
            0x008 => self.device_id as u64,
            0x00c => 0x554d4551, // vendor
            0x010 => (features >> (32 * self.dev_feat_sel)) as u32 as u64,
            0x034 => q.map_or(0, |q| q.num_max as u64),
            0x044 => q.map_or(0, |q| q.ready as u64),
            0x060 => self.interrupt_status as u64,
            0x070 => self.status as u64,
            _ => 0,
        }
    }

    fn write(&mut self, off: u64, v: u64, plic: &mut Plic) -> Action {
        let w = v as u32;
        let sel = self.queue_sel as usize;
        let nq = self.queues.len();
        let q = self.queues.get_mut(sel);
        match off {
            0x014 => self.dev_feat_sel = w & 1,
            0x020 => {
                if self.drv_feat_sel != 0 {
                    self.driver_features = (self.driver_features & 0xffffffff) | ((w as u64) << 32);
                } else {
                    self.driver_features = (self.driver_features & !0xffffffff) | w as u64;
                }
            }
            0x024 => self.drv_feat_sel = w & 1,
            0x030 => self.queue_sel = w,
            0x038 => {
                if let Some(q) = q {
                    q.num = w;
                }
            }
            0x044 => {
                if let Some(q) = q {
                    q.ready = w & 1 != 0;
                }
            }
            0x050 => {
                if (w as usize) < nq && self.driver_ok() {
                    return Action::Notify(w as usize);
                }
            }
            0x064 => {
                self.interrupt_status &= !w;
                if self.interrupt_status == 0 {
                    plic.set_level(self.irq, false);
                }
            }
            0x070 => {
                self.status = w;
                if w == 0 {
                    for qq in self.queues.iter_mut() {
                        *qq = Queue::default();
                    }
                    self.interrupt_status = 0;
                    self.driver_features = 0;
                    plic.set_level(self.irq, false);
                    return Action::Reset;
                }
            }
            0x080 => q.into_iter().for_each(|q| q.desc = (q.desc & !0xffffffff) | w as u64),
            0x084 => q.into_iter().for_each(|q| q.desc = (q.desc & 0xffffffff) | ((w as u64) << 32)),
            0x090 => q.into_iter().for_each(|q| q.driver = (q.driver & !0xffffffff) | w as u64),
            0x094 => q.into_iter().for_each(|q| q.driver = (q.driver & 0xffffffff) | ((w as u64) << 32)),
            0x0a0 => q.into_iter().for_each(|q| q.device = (q.device & !0xffffffff) | w as u64),
            0x0a4 => q.into_iter().for_each(|q| q.device = (q.device & 0xffffffff) | ((w as u64) << 32)),
            _ => {}
        }
        Action::None
    }

    /// Pops the next available chain of queue `qi`.
    pub fn pop(&mut self, qi: usize, ram: &Ram) -> Option<Chain> {
        let q = &mut self.queues[qi];
        if !q.ready || q.num == 0 {
            return None;
        }
        let mut b2 = [0u8; 2];
        if !ram.read_bytes(q.driver + 2, &mut b2) {
            return None;
        }
        let avail_idx = u16::from_le_bytes(b2);
        if q.last_avail == avail_idx {
            return None;
        }
        if !ram.read_bytes(q.driver + 4 + 2 * (q.last_avail as u64 % q.num as u64), &mut b2) {
            return None;
        }
        let head = u16::from_le_bytes(b2);
        q.last_avail = q.last_avail.wrapping_add(1);
        let mut c = Chain { head, ..Default::default() };
        let mut i = head;
        for _ in 0..q.num {
            let mut raw = [0u8; 16];
            if !ram.read_bytes(q.desc + 16 * (i as u64 % q.num as u64), &mut raw) {
                return None;
            }
            let d = Desc { addr: le64(&raw, 0), len: le32(&raw, 8) };
            let flags = le16(&raw, 12);
            if flags & DESC_WRITE != 0 {
                c.writable.push(d);
            } else {
                c.readable.push(d);
            }
            if flags & DESC_NEXT == 0 {
                break;
            }
            i = le16(&raw, 14);
        }
        Some(c)
    }

    /// Returns a chain to the driver with `written` bytes in its writable part, and interrupts.
    pub fn push_used(&mut self, qi: usize, head: u16, written: u32, ram: &mut Ram, plic: &mut Plic) {
        let q = &self.queues[qi];
        let mut b2 = [0u8; 2];
        ram.read_bytes(q.device + 2, &mut b2);
        let used_idx = u16::from_le_bytes(b2);
        let mut elem = [0u8; 8];
        elem[..4].copy_from_slice(&(head as u32).to_le_bytes());
        elem[4..].copy_from_slice(&written.to_le_bytes());
        ram.dma_write(q.device + 4 + 8 * (used_idx as u64 % q.num as u64), &elem);
        ram.dma_write(q.device + 2, &used_idx.wrapping_add(1).to_le_bytes());
        self.interrupt_status |= 1;
        plic.set_level(self.irq, true);
    }
}

fn config_bytes(cfg: &[u8], off: u64, size: usize) -> u64 {
    let mut b = [0u8; 8];
    let off = off as usize;
    if off + size <= cfg.len() {
        b[..size].copy_from_slice(&cfg[off..off + size]);
    }
    u64::from_le_bytes(b)
}

// --- block ---------------------------------------------------------------------------------------

pub struct VirtioBlk {
    t: Transport,
    file: File,
    size: u64,
    readonly: bool,
    pub reads: u64,
    pub writes: u64,
}

impl VirtioBlk {
    pub fn new(irq: u32, path: &str, readonly: bool) -> std::io::Result<VirtioBlk> {
        let file = OpenOptions::new().read(true).write(!readonly).open(path)?;
        let size = file.metadata()?.len();
        Ok(VirtioBlk { t: Transport::new(irq, 2, 1), file, size, readonly, reads: 0, writes: 0 })
    }

    fn features(&self) -> u64 {
        VIRTIO_VERSION_1 | if self.readonly { 1 << 5 } else { 0 } | (1 << 9) // RO, FLUSH
    }

    pub fn read(&mut self, off: u64, size: usize) -> u64 {
        if off >= 0x100 {
            // capacity (u64, in 512-byte sectors) at offset 0.
            return config_bytes(&(self.size / 512).to_le_bytes(), off - 0x100, size);
        }
        self.t.read(off, self.features())
    }

    pub fn write(&mut self, off: u64, v: u64, ram: &mut Ram, plic: &mut Plic) {
        if let Action::Notify(q) = self.t.write(off, v, plic) {
            self.notify(q, ram, plic);
        }
    }

    fn notify(&mut self, qi: usize, ram: &mut Ram, plic: &mut Plic) {
        let mut buf = Vec::new();
        while let Some(c) = self.t.pop(qi, ram) {
            // Header: type, reserved, sector.
            if c.readable.is_empty() || c.readable[0].len < 16 || c.writable.is_empty() {
                self.t.push_used(qi, c.head, 0, ram, plic);
                continue;
            }
            let mut hdr = [0u8; 16];
            ram.read_bytes(c.readable[0].addr, &mut hdr);
            let kind = le32(&hdr, 0);
            let sector = le64(&hdr, 8);
            let status_desc = *c.writable.last().unwrap();
            let mut status = 0u8; // OK
            let mut written = 0u32;
            let mut pos = sector * 512;
            match kind {
                0 => {
                    // read
                    self.reads += 1;
                    for d in &c.writable[..c.writable.len() - 1] {
                        buf.clear();
                        buf.resize(d.len as usize, 0);
                        if pos + d.len as u64 > self.size {
                            status = 1;
                        } else {
                            let _ = self.file.seek(SeekFrom::Start(pos)).and_then(|_| self.file.read_exact(&mut buf));
                        }
                        ram.dma_write(d.addr, &buf);
                        pos += d.len as u64;
                        written += d.len;
                    }
                }
                1 => {
                    // write
                    self.writes += 1;
                    if self.readonly {
                        status = 1;
                    }
                    for d in c.readable.iter().skip(1) {
                        if status != 0 {
                            break;
                        }
                        buf.clear();
                        buf.resize(d.len as usize, 0);
                        ram.read_bytes(d.addr, &mut buf);
                        if pos + d.len as u64 > self.size {
                            status = 1;
                            break;
                        }
                        if self.file.seek(SeekFrom::Start(pos)).and_then(|_| self.file.write_all(&buf)).is_err() {
                            status = 1;
                        }
                        pos += d.len as u64;
                    }
                }
                4 => {
                    // flush
                    let _ = self.file.flush();
                }
                8 => {
                    // get id
                    let mut id = [0u8; 20];
                    id[..10].copy_from_slice(b"rivet-disk");
                    if c.writable.len() >= 2 {
                        let n = c.writable[0].len.min(20);
                        ram.dma_write(c.writable[0].addr, &id[..n as usize]);
                        written = n;
                    }
                }
                _ => status = 2, // unsupported
            }
            ram.dma_write(status_desc.addr, &[status]);
            self.t.push_used(qi, c.head, written + 1, ram, plic);
        }
    }
}

// --- network -------------------------------------------------------------------------------------

const NET_HDR: usize = 12; // virtio_net_hdr with num_buffers (VERSION_1)

pub struct VirtioNet {
    t: Transport,
    backend: Box<dyn NetBackend>,
    mac: [u8; 6],
    pub rx_frames: u64,
    pub tx_frames: u64,
}

impl VirtioNet {
    pub fn new(irq: u32, backend: Box<dyn NetBackend>) -> VirtioNet {
        VirtioNet { t: Transport::new(irq, 1, 2), backend, mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], rx_frames: 0, tx_frames: 0 }
    }

    pub fn read(&mut self, off: u64, size: usize) -> u64 {
        if off >= 0x100 {
            let mut cfg = [0u8; 8];
            cfg[..6].copy_from_slice(&self.mac);
            cfg[6..8].copy_from_slice(&1u16.to_le_bytes()); // status: link up
            return config_bytes(&cfg, off - 0x100, size);
        }
        self.t.read(off, VIRTIO_VERSION_1 | (1 << 5)) // MAC
    }

    pub fn write(&mut self, off: u64, v: u64, ram: &mut Ram, plic: &mut Plic) {
        if let Action::Notify(q) = self.t.write(off, v, plic) {
            if q == 1 {
                // transmit
                while let Some(c) = self.t.pop(1, ram) {
                    let mut frame = Vec::new();
                    for d in &c.readable {
                        let at = frame.len();
                        frame.resize(at + d.len as usize, 0);
                        ram.read_bytes(d.addr, &mut frame[at..]);
                    }
                    if frame.len() > NET_HDR {
                        self.tx_frames += 1;
                        self.backend.send(frame[NET_HDR..].to_vec());
                    }
                    self.t.push_used(1, c.head, 0, ram, plic);
                }
            }
            self.poll(ram, plic);
        }
    }

    /// Delivers frames the backend has produced to the guest.
    pub fn poll(&mut self, ram: &mut Ram, plic: &mut Plic) {
        if !self.t.driver_ok() {
            return;
        }
        self.backend.poll();
        while self.backend.has_frame() {
            let Some(c) = self.t.pop(0, ram) else { return }; // no receive buffer: the frame waits
            let frame = self.backend.take_frame();
            let mut pkt = vec![0u8; NET_HDR];
            pkt[10..12].copy_from_slice(&1u16.to_le_bytes()); // num_buffers
            pkt.extend_from_slice(&frame);
            let mut done = 0usize;
            for d in &c.writable {
                if done >= pkt.len() {
                    break;
                }
                let n = (d.len as usize).min(pkt.len() - done);
                ram.dma_write(d.addr, &pkt[done..done + n]);
                done += n;
            }
            self.rx_frames += 1;
            self.t.push_used(0, c.head, done as u32, ram, plic);
        }
    }
}
