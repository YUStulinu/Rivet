//! One RV64GC hart: the integer and floating-point registers, the CSRs of the machine and supervisor
//! levels, the Sv39 MMU with its TLBs, and trap and interrupt handling.
//!
//! The layout is `repr(C)`: the JIT addresses registers, pc, instret and the TLBs by offset.

use crate::bits::{read_le, sext, write_le};
use crate::bus::{Bus, BOOT_ROM_BASE};

pub type Priv = u8;
pub const USER: Priv = 0;
pub const SUPERVISOR: Priv = 1;
pub const MACHINE: Priv = 3;

// Exceptions.
pub const INST_MISALIGNED: u64 = 0;
pub const INST_ACCESS_FAULT: u64 = 1;
pub const ILLEGAL_INST: u64 = 2;
pub const BREAKPOINT: u64 = 3;
pub const LOAD_MISALIGNED: u64 = 4;
pub const LOAD_ACCESS_FAULT: u64 = 5;
pub const STORE_MISALIGNED: u64 = 6;
pub const STORE_ACCESS_FAULT: u64 = 7;
pub const ECALL_U: u64 = 8;
pub const ECALL_S: u64 = 9;
pub const ECALL_M: u64 = 11;
pub const INST_PAGE_FAULT: u64 = 12;
pub const LOAD_PAGE_FAULT: u64 = 13;
pub const STORE_PAGE_FAULT: u64 = 15;

pub const INTERRUPT_BIT: u64 = 1 << 63;
// Interrupts.
pub const SSI: u64 = 1;
pub const MSI: u64 = 3;
pub const STI: u64 = 5;
pub const MTI: u64 = 7;
pub const SEI: u64 = 9;
pub const MEI: u64 = 11;

/// mstatus fields.
pub mod ms {
    pub const SIE: u64 = 1 << 1;
    pub const MIE: u64 = 1 << 3;
    pub const SPIE: u64 = 1 << 5;
    pub const UBE: u64 = 1 << 6;
    pub const MPIE: u64 = 1 << 7;
    pub const SPP: u64 = 1 << 8;
    pub const VS: u64 = 3 << 9;
    pub const MPP: u64 = 3 << 11;
    pub const FS: u64 = 3 << 13;
    pub const XS: u64 = 3 << 15;
    pub const MPRV: u64 = 1 << 17;
    pub const SUM: u64 = 1 << 18;
    pub const MXR: u64 = 1 << 19;
    pub const TVM: u64 = 1 << 20;
    pub const TW: u64 = 1 << 21;
    pub const TSR: u64 = 1 << 22;
    pub const UXL: u64 = 3 << 32;
    pub const SXL: u64 = 3 << 34;
    pub const SD: u64 = 1 << 63;
    /// What sstatus exposes.
    pub const SSTATUS_MASK: u64 = SIE | SPIE | UBE | SPP | VS | FS | XS | SUM | MXR | UXL | SD;
}

// CSR numbers.
pub mod csr {
    pub const FFLAGS: u32 = 0x001;
    pub const FRM: u32 = 0x002;
    pub const FCSR: u32 = 0x003;
    pub const CYCLE: u32 = 0xC00;
    pub const TIME: u32 = 0xC01;
    pub const INSTRET: u32 = 0xC02;
    pub const SSTATUS: u32 = 0x100;
    pub const SIE: u32 = 0x104;
    pub const STVEC: u32 = 0x105;
    pub const SCOUNTEREN: u32 = 0x106;
    pub const SENVCFG: u32 = 0x10A;
    pub const SSCRATCH: u32 = 0x140;
    pub const SEPC: u32 = 0x141;
    pub const SCAUSE: u32 = 0x142;
    pub const STVAL: u32 = 0x143;
    pub const SIP: u32 = 0x144;
    pub const STIMECMP: u32 = 0x14D;
    pub const SATP: u32 = 0x180;
    pub const MVENDORID: u32 = 0xF11;
    pub const MARCHID: u32 = 0xF12;
    pub const MIMPID: u32 = 0xF13;
    pub const MHARTID: u32 = 0xF14;
    pub const MCONFIGPTR: u32 = 0xF15;
    pub const MSTATUS: u32 = 0x300;
    pub const MISA: u32 = 0x301;
    pub const MEDELEG: u32 = 0x302;
    pub const MIDELEG: u32 = 0x303;
    pub const MIE: u32 = 0x304;
    pub const MTVEC: u32 = 0x305;
    pub const MCOUNTEREN: u32 = 0x306;
    pub const MENVCFG: u32 = 0x30A;
    pub const MCOUNTINHIBIT: u32 = 0x320;
    pub const MSCRATCH: u32 = 0x340;
    pub const MEPC: u32 = 0x341;
    pub const MCAUSE: u32 = 0x342;
    pub const MTVAL: u32 = 0x343;
    pub const MIP: u32 = 0x344;
    pub const PMPCFG0: u32 = 0x3A0;
    pub const PMPADDR0: u32 = 0x3B0;
    pub const MCYCLE: u32 = 0xB00;
    pub const MINSTRET: u32 = 0xB02;
    pub const TSELECT: u32 = 0x7A0;
    pub const TDATA1: u32 = 0x7A1;
    pub const TDATA2: u32 = 0x7A2;
    pub const TDATA3: u32 = 0x7A3;
}

const SIP_MASK: u64 = (1 << SSI) | (1 << STI) | (1 << SEI);
const MIP_WRITABLE: u64 = (1 << SSI) | (1 << STI) | (1 << SEI); // the rest is driven by devices
const MENVCFG_STCE: u64 = 1 << 63;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Fetch = 0,
    Load = 1,
    Store = 2,
}

/// A software TLB entry: virtual page -> host address of the RAM page (only RAM is cached).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TlbEntry {
    pub tag: u64,        // virtual page number, !0 when empty
    pub addend: u64,     // host pointer of the page minus its virtual address
    pub paddr_page: u64, // physical page address (for the JIT's code invalidation)
    pub pad: u64,        // 32 bytes: the JIT indexes entries with a shift
}

const EMPTY: TlbEntry = TlbEntry { tag: !0, addend: 0, paddr_page: 0, pad: 0 };

pub const TLB_SIZE: usize = 256;
/// One TLB set per "effective translation mode" (M or bare, S, S with SUM, U), so that toggling SUM - which
/// Linux does around every user copy - selects another set instead of flushing.
pub const TLB_MODES: usize = 4;

#[repr(C)]
pub struct Hart {
    // --- architectural state (offsets used by the JIT) ---
    pub x: [u64; 32],
    pub f: [u64; 32], // NaN-boxed singles
    pub pc: u64,
    pub instret: u64, // retired instructions (also drives the deterministic clock)
    pub trap_pending: bool,
    /// Set when a store hit translated code: the running JIT block must stop.
    pub exit_request: u8,
    pub priv_: Priv,
    pub wfi: bool,
    pub fflags: u32,
    pub frm: u32,
    /// Byte offsets, from the Hart, of the current load and store TLB sets (for the JIT's inline lookups).
    pub tlb_load_off: u64,
    pub tlb_store_off: u64,
    pub trap_cause: u64,
    pub trap_tval: u64,

    pub mhartid: u64,
    pub mstatus: u64,
    pub misa: u64,
    pub medeleg: u64,
    pub mideleg: u64,
    pub mie: u64,
    pub mip: u64,
    pub mtvec: u64,
    pub mscratch: u64,
    pub mepc: u64,
    pub mcause: u64,
    pub mtval: u64,
    pub mcounteren: u64,
    pub menvcfg: u64,
    pub mcountinhibit: u64,
    pub stvec: u64,
    pub sscratch: u64,
    pub sepc: u64,
    pub scause: u64,
    pub stval: u64,
    pub scounteren: u64,
    pub senvcfg: u64,
    pub satp: u64,
    pub stimecmp: u64,
    pub pmpcfg: [u64; 16],
    pub pmpaddr: [u64; 64],
    pub tdata2: u64,
    /// LR/SC reservation (physical address).
    pub reservation: u64,

    /// [mode][access][index]
    pub tlb: [[[TlbEntry; TLB_SIZE]; 3]; TLB_MODES],
    pub tlb_mode: usize,       // the set for data accesses (depends on MPRV/MPP, SUM)
    pub tlb_fetch_mode: usize, // the set for fetches (depends on the privilege only)
    pub tlb_flushes: u64,

    pub bus: Bus,
}

impl Hart {
    pub fn new(bus: Bus) -> Box<Hart> {
        let mut h = Box::new(Hart {
            x: [0; 32],
            f: [0; 32],
            pc: 0,
            instret: 0,
            trap_pending: false,
            exit_request: 0,
            priv_: MACHINE,
            wfi: false,
            fflags: 0,
            frm: 0,
            tlb_load_off: 0,
            tlb_store_off: 0,
            trap_cause: 0,
            trap_tval: 0,
            mhartid: 0,
            mstatus: 0,
            misa: 0,
            medeleg: 0,
            mideleg: 0,
            mie: 0,
            mip: 0,
            mtvec: 0,
            mscratch: 0,
            mepc: 0,
            mcause: 0,
            mtval: 0,
            mcounteren: 0,
            menvcfg: 0,
            mcountinhibit: 0,
            stvec: 0,
            sscratch: 0,
            sepc: 0,
            scause: 0,
            stval: 0,
            scounteren: 0,
            senvcfg: 0,
            satp: 0,
            stimecmp: !0,
            pmpcfg: [0; 16],
            pmpaddr: [0; 64],
            tdata2: 0,
            reservation: !0,
            tlb: [[[EMPTY; TLB_SIZE]; 3]; TLB_MODES],
            tlb_mode: 0,
            tlb_fetch_mode: 0,
            tlb_flushes: 0,
            bus,
        });
        h.reset(BOOT_ROM_BASE);
        h
    }

    pub fn reset(&mut self, start: u64) {
        self.x = [0; 32];
        self.f = [0; 32];
        self.pc = start;
        self.priv_ = MACHINE;
        // RV64 IMAFDC + S + U.
        let ext = |c: u8| 1u64 << (c - b'a');
        self.misa = (2 << 62) | ext(b'i') | ext(b'm') | ext(b'a') | ext(b'f') | ext(b'd') | ext(b'c') | ext(b's') | ext(b'u');
        self.mstatus = (2 << 32) | (2 << 34); // UXL = SXL = 64
        self.medeleg = 0;
        self.mideleg = 0;
        self.mie = 0;
        self.mip = 0;
        self.satp = 0;
        self.stimecmp = !0;
        self.fflags = 0;
        self.frm = 0;
        self.reservation = !0;
        self.trap_pending = false;
        self.wfi = false;
        self.flush_tlb();
        self.update_tlb_mode();
    }

    pub fn time(&self) -> u64 {
        self.bus.clint.mtime(self.instret)
    }

    // --- traps ---

    #[inline(always)]
    pub fn raise(&mut self, cause: u64, tval: u64) {
        self.trap_pending = true;
        self.trap_cause = cause;
        self.trap_tval = tval;
    }

    /// The highest-priority interrupt that is pending, enabled and allowed now, or 0.
    pub fn pending_interrupt(&self) -> u64 {
        let pending = self.mip & self.mie;
        if pending == 0 {
            return 0;
        }
        // Machine-level interrupts (not delegated): enabled below M, or in M with MIE.
        let m = pending & !self.mideleg;
        let m_on = self.priv_ < MACHINE || self.mstatus & ms::MIE != 0;
        // Delegated ones: enabled below S, or in S with SIE; never in M.
        let s = pending & self.mideleg;
        let s_on = self.priv_ < SUPERVISOR || (self.priv_ == SUPERVISOR && self.mstatus & ms::SIE != 0);
        const ORDER: [u64; 6] = [MEI, MSI, MTI, SEI, SSI, STI];
        if m_on && m != 0 {
            for i in ORDER {
                if m & (1 << i) != 0 {
                    return INTERRUPT_BIT | i;
                }
            }
        }
        if s_on && s != 0 {
            for i in ORDER {
                if s & (1 << i) != 0 {
                    return INTERRUPT_BIT | i;
                }
            }
        }
        0
    }

    /// Takes a trap (an exception, or an interrupt with INTERRUPT_BIT) into M or S mode.
    pub fn take_trap(&mut self, cause: u64, tval: u64) {
        self.trap_pending = false;
        self.wfi = false;
        let interrupt = cause & INTERRUPT_BIT != 0;
        let code = cause & !INTERRUPT_BIT;
        let deleg = if interrupt { self.mideleg } else { self.medeleg };
        let to_s = self.priv_ <= SUPERVISOR && (deleg >> code) & 1 != 0;
        if to_s {
            self.scause = cause;
            self.sepc = self.pc;
            self.stval = tval;
            let mut st = self.mstatus;
            st = (st & !ms::SPIE) | if st & ms::SIE != 0 { ms::SPIE } else { 0 };
            st &= !ms::SIE;
            st = (st & !ms::SPP) | if self.priv_ == SUPERVISOR { ms::SPP } else { 0 };
            self.mstatus = st;
            self.priv_ = SUPERVISOR;
            let base = self.stvec & !3;
            self.pc = if self.stvec & 3 == 1 && interrupt { base + 4 * code } else { base };
        } else {
            self.mcause = cause;
            self.mepc = self.pc;
            self.mtval = tval;
            let mut st = self.mstatus;
            st = (st & !ms::MPIE) | if st & ms::MIE != 0 { ms::MPIE } else { 0 };
            st &= !ms::MIE;
            st = (st & !ms::MPP) | ((self.priv_ as u64) << 11);
            self.mstatus = st;
            self.priv_ = MACHINE;
            let base = self.mtvec & !3;
            self.pc = if self.mtvec & 3 == 1 && interrupt { base + 4 * code } else { base };
        }
        self.update_tlb_mode();
    }

    pub fn mret(&mut self) {
        let mut st = self.mstatus;
        let mpp = ((st & ms::MPP) >> 11) as Priv;
        st = (st & !ms::MIE) | if st & ms::MPIE != 0 { ms::MIE } else { 0 };
        st |= ms::MPIE;
        st &= !ms::MPP; // MPP <- U
        if mpp != MACHINE {
            st &= !ms::MPRV;
        }
        self.mstatus = st;
        self.priv_ = mpp;
        self.pc = self.mepc;
        self.update_tlb_mode();
    }

    pub fn sret(&mut self) {
        let mut st = self.mstatus;
        let spp = if st & ms::SPP != 0 { SUPERVISOR } else { USER };
        st = (st & !ms::SIE) | if st & ms::SPIE != 0 { ms::SIE } else { 0 };
        st |= ms::SPIE;
        st &= !ms::SPP;
        st &= !ms::MPRV;
        self.mstatus = st;
        self.priv_ = spp;
        self.pc = self.sepc;
        self.update_tlb_mode();
    }

    pub fn fs_enabled(&self) -> bool {
        self.mstatus & ms::FS != 0
    }
    pub fn set_fs_dirty(&mut self) {
        self.mstatus |= ms::FS | ms::SD;
    }

    // --- CSRs ---

    /// None: an illegal instruction.
    pub fn csr_read(&self, c: u32) -> Option<u64> {
        // Privilege check: bits 9:8 give the lowest level allowed.
        if ((c >> 8) & 3) as Priv > self.priv_ {
            return None;
        }
        let v = match c {
            csr::FFLAGS | csr::FRM | csr::FCSR => {
                if !self.fs_enabled() {
                    return None;
                }
                match c {
                    csr::FFLAGS => self.fflags as u64,
                    csr::FRM => self.frm as u64,
                    _ => ((self.frm << 5) | self.fflags) as u64,
                }
            }
            csr::CYCLE | csr::INSTRET | csr::TIME => {
                // Counter access below M depends on mcounteren (and scounteren below S).
                let b = c - csr::CYCLE;
                if self.priv_ < MACHINE && (self.mcounteren >> b) & 1 == 0 {
                    return None;
                }
                if self.priv_ < SUPERVISOR && (self.scounteren >> b) & 1 == 0 {
                    return None;
                }
                if c == csr::TIME {
                    self.time()
                } else {
                    self.instret
                }
            }
            csr::SSTATUS => self.mstatus & ms::SSTATUS_MASK,
            csr::SIE => self.mie & self.mideleg,
            csr::SIP => self.mip & self.mideleg,
            csr::STVEC => self.stvec,
            csr::SCOUNTEREN => self.scounteren,
            csr::SENVCFG => self.senvcfg,
            csr::SSCRATCH => self.sscratch,
            csr::SEPC => self.sepc,
            csr::SCAUSE => self.scause,
            csr::STVAL => self.stval,
            csr::STIMECMP => {
                if self.priv_ < MACHINE && self.menvcfg & MENVCFG_STCE == 0 {
                    return None;
                }
                self.stimecmp
            }
            csr::SATP => {
                if self.priv_ == SUPERVISOR && self.mstatus & ms::TVM != 0 {
                    return None;
                }
                self.satp
            }
            csr::MVENDORID | csr::MARCHID | csr::MIMPID | csr::MCONFIGPTR => 0,
            csr::MHARTID => self.mhartid,
            csr::MSTATUS => self.mstatus,
            csr::MISA => self.misa,
            csr::MEDELEG => self.medeleg,
            csr::MIDELEG => self.mideleg,
            csr::MIE => self.mie,
            csr::MTVEC => self.mtvec,
            csr::MCOUNTEREN => self.mcounteren,
            csr::MENVCFG => self.menvcfg,
            csr::MCOUNTINHIBIT => self.mcountinhibit,
            csr::MSCRATCH => self.mscratch,
            csr::MEPC => self.mepc,
            csr::MCAUSE => self.mcause,
            csr::MTVAL => self.mtval,
            csr::MIP => self.mip,
            csr::MCYCLE | csr::MINSTRET => self.instret,
            // One trigger slot of type 0 ("none"): debuggers see that hardware breakpoints are unavailable.
            csr::TSELECT | csr::TDATA1 => 0,
            csr::TDATA2 | csr::TDATA3 => self.tdata2,
            _ => {
                if (csr::PMPCFG0..csr::PMPCFG0 + 16).contains(&c) {
                    // RV64: only even pmpcfg registers exist.
                    if c & 1 != 0 {
                        return None;
                    }
                    self.pmpcfg[(c - csr::PMPCFG0) as usize]
                } else if (csr::PMPADDR0..csr::PMPADDR0 + 64).contains(&c) {
                    self.pmpaddr[(c - csr::PMPADDR0) as usize]
                } else if (0xB03..=0xB1F).contains(&c) || (0x323..=0x33F).contains(&c) || (0xC03..=0xC1F).contains(&c) {
                    0 // unimplemented hardware performance counters read as zero
                } else {
                    return None;
                }
            }
        };
        Some(v)
    }

    /// false: an illegal instruction.
    pub fn csr_write(&mut self, c: u32, v: u64) -> bool {
        if ((c >> 8) & 3) as Priv > self.priv_ {
            return false;
        }
        if (c >> 10) == 3 {
            return false; // read-only CSRs
        }
        match c {
            csr::FFLAGS | csr::FRM | csr::FCSR => {
                if !self.fs_enabled() {
                    return false;
                }
                match c {
                    csr::FFLAGS => self.fflags = (v & 0x1f) as u32,
                    csr::FRM => self.frm = (v & 7) as u32,
                    _ => {
                        self.fflags = (v & 0x1f) as u32;
                        self.frm = ((v >> 5) & 7) as u32;
                    }
                }
                self.set_fs_dirty();
            }
            csr::SSTATUS => {
                let mask = ms::SIE | ms::SPIE | ms::SPP | ms::FS | ms::SUM | ms::MXR;
                let old = self.mstatus;
                self.mstatus = (self.mstatus & !mask) | (v & mask);
                if self.mstatus & ms::FS == ms::FS {
                    self.mstatus |= ms::SD;
                } else {
                    self.mstatus &= !ms::SD;
                }
                if (old ^ self.mstatus) & ms::MXR != 0 {
                    self.flush_tlb();
                }
                self.update_tlb_mode();
            }
            csr::SIE => self.mie = (self.mie & !self.mideleg) | (v & self.mideleg),
            csr::SIP => {
                // Only SSIP is writable from S mode.
                let m = self.mideleg & (1 << SSI);
                self.mip = (self.mip & !m) | (v & m);
            }
            csr::STVEC => self.stvec = v & !2,
            csr::SCOUNTEREN => self.scounteren = v & 7,
            csr::SENVCFG => self.senvcfg = v & 1,
            csr::SSCRATCH => self.sscratch = v,
            csr::SEPC => self.sepc = v & !1,
            csr::SCAUSE => self.scause = v,
            csr::STVAL => self.stval = v,
            csr::STIMECMP => {
                if self.priv_ < MACHINE && self.menvcfg & MENVCFG_STCE == 0 {
                    return false;
                }
                self.stimecmp = v;
            }
            csr::SATP => {
                if self.priv_ == SUPERVISOR && self.mstatus & ms::TVM != 0 {
                    return false;
                }
                let mode = v >> 60;
                if mode != 0 && mode != 8 {
                    return true; // only bare and Sv39: other writes are ignored
                }
                self.satp = v & ((0xF << 60) | ((1 << 44) - 1)); // no ASIDs
                self.flush_tlb();
                self.update_tlb_mode();
            }
            csr::MSTATUS => {
                let mask = ms::SIE | ms::MIE | ms::SPIE | ms::MPIE | ms::SPP | ms::MPP | ms::FS | ms::MPRV | ms::SUM | ms::MXR | ms::TVM | ms::TW | ms::TSR;
                let old = self.mstatus;
                let mut nv = (self.mstatus & !mask) | (v & mask);
                if (nv & ms::MPP) >> 11 == 2 {
                    nv = (nv & !ms::MPP) | (old & ms::MPP); // MPP = 2 is reserved
                }
                if nv & ms::FS == ms::FS {
                    nv |= ms::SD;
                } else {
                    nv &= !ms::SD;
                }
                self.mstatus = nv;
                if (old ^ nv) & ms::MXR != 0 {
                    self.flush_tlb();
                }
                self.update_tlb_mode();
            }
            csr::MISA => {} // WARL: fixed
            csr::MEDELEG => self.medeleg = v & 0xB3FF, // not ecall from M (11)
            csr::MIDELEG => self.mideleg = v & SIP_MASK,
            csr::MIE => self.mie = v & 0xAAA,
            csr::MTVEC => self.mtvec = v & !2,
            csr::MCOUNTEREN => self.mcounteren = v & 7,
            csr::MENVCFG => self.menvcfg = v & (MENVCFG_STCE | 1),
            csr::MCOUNTINHIBIT => self.mcountinhibit = v & 5,
            csr::MSCRATCH => self.mscratch = v,
            csr::MEPC => self.mepc = v & !1,
            csr::MCAUSE => self.mcause = v,
            csr::MTVAL => self.mtval = v,
            csr::MIP => self.mip = (self.mip & !MIP_WRITABLE) | (v & MIP_WRITABLE),
            // The write takes the place of this instruction's increment (the run loop adds one after it).
            csr::MCYCLE | csr::MINSTRET => self.instret = v.wrapping_sub(1),
            csr::TSELECT | csr::TDATA1 => {}
            csr::TDATA2 | csr::TDATA3 => self.tdata2 = v,
            _ => {
                if (csr::PMPCFG0..csr::PMPCFG0 + 16).contains(&c) {
                    if c & 1 != 0 {
                        return false;
                    }
                    self.pmpcfg[(c - csr::PMPCFG0) as usize] = v; // PMP is not enforced (everything is accessible)
                } else if (csr::PMPADDR0..csr::PMPADDR0 + 64).contains(&c) {
                    self.pmpaddr[(c - csr::PMPADDR0) as usize] = v & ((1 << 54) - 1);
                } else if !((0xB03..=0xB1F).contains(&c) || (0x323..=0x33F).contains(&c)) {
                    return false;
                }
            }
        }
        true
    }

    // --- MMU ---

    pub fn flush_tlb(&mut self) {
        for mode in self.tlb.iter_mut() {
            for acc in mode.iter_mut() {
                for e in acc.iter_mut() {
                    e.tag = !0;
                }
            }
        }
        self.tlb_flushes += 1;
    }

    pub fn update_tlb_mode(&mut self) {
        let satp_on = (self.satp >> 60) != 0;
        let mode_of = |p: Priv, mstatus: u64| -> usize {
            if p == MACHINE || !satp_on {
                0
            } else if p == SUPERVISOR {
                if mstatus & ms::SUM != 0 {
                    2
                } else {
                    1
                }
            } else {
                3
            }
        };
        let data_priv = if self.mstatus & ms::MPRV != 0 && self.priv_ == MACHINE { ((self.mstatus & ms::MPP) >> 11) as Priv } else { self.priv_ };
        self.tlb_mode = mode_of(data_priv, self.mstatus);
        self.tlb_fetch_mode = mode_of(self.priv_, self.mstatus);
        let set = std::mem::size_of::<[TlbEntry; TLB_SIZE]>() as u64;
        let base = std::mem::offset_of!(Hart, tlb) as u64 + (self.tlb_mode as u64) * 3 * set;
        self.tlb_load_off = base + set;
        self.tlb_store_off = base + 2 * set;
    }

    /// Translates `vaddr`; on failure raises the page or access fault and returns None.
    pub fn translate(&mut self, vaddr: u64, acc: Access, update_tlb: bool) -> Option<u64> {
        // (x, w, r below are PTE bits)
        let mut p = self.priv_;
        if acc != Access::Fetch && self.mstatus & ms::MPRV != 0 && self.priv_ == MACHINE {
            p = ((self.mstatus & ms::MPP) >> 11) as Priv;
        }
        let fault = match acc {
            Access::Fetch => INST_PAGE_FAULT,
            Access::Load => LOAD_PAGE_FAULT,
            Access::Store => STORE_PAGE_FAULT,
        };
        if p == MACHINE || (self.satp >> 60) == 0 {
            return Some(vaddr);
        }
        // Sv39: bits 63:39 must equal bit 38.
        if sext(vaddr, 39) as u64 != vaddr {
            self.raise(fault, vaddr);
            return None;
        }
        let mut table = (self.satp & ((1 << 44) - 1)) << 12;
        let mut pte;
        let mut pte_addr;
        let mut level = 2i32;
        loop {
            let vpn = (vaddr >> (12 + 9 * level)) & 0x1ff;
            pte_addr = table + vpn * 8;
            if !self.bus.ram.contains(pte_addr, 8) {
                let f = match acc {
                    Access::Fetch => INST_ACCESS_FAULT,
                    Access::Load => LOAD_ACCESS_FAULT,
                    Access::Store => STORE_ACCESS_FAULT,
                };
                self.raise(f, vaddr);
                return None;
            }
            pte = unsafe { read_le::<8>(self.bus.ram.ptr(pte_addr)) };
            let (v, r, w, xp) = (pte & 1 != 0, pte & 2 != 0, pte & 4 != 0, pte & 8 != 0);
            if !v || (!r && w) || (pte >> 54) != 0 {
                // reserved bits 63:54 (no Svpbmt/Svnapot)
                self.raise(fault, vaddr);
                return None;
            }
            if r || xp {
                break; // leaf
            }
            if level == 0 {
                self.raise(fault, vaddr);
                return None;
            }
            table = ((pte >> 10) & ((1 << 44) - 1)) << 12;
            level -= 1;
        }
        let (r, w, xp, u) = (pte & 2 != 0, pte & 4 != 0, pte & 8 != 0, pte & 16 != 0);
        // Permission checks.
        if p == USER && !u {
            self.raise(fault, vaddr);
            return None;
        }
        if p == SUPERVISOR && u && (acc == Access::Fetch || self.mstatus & ms::SUM == 0) {
            self.raise(fault, vaddr);
            return None;
        }
        let ok = match acc {
            Access::Fetch => xp,
            Access::Load => r || (xp && self.mstatus & ms::MXR != 0),
            Access::Store => w,
        };
        if !ok {
            self.raise(fault, vaddr);
            return None;
        }
        let ppn = (pte >> 10) & ((1 << 44) - 1);
        // A superpage must be aligned.
        if level > 0 && ppn & ((1u64 << (9 * level)) - 1) != 0 {
            self.raise(fault, vaddr);
            return None;
        }
        // Hardware update of the accessed and dirty bits.
        let npte = pte | 0x40 | if acc == Access::Store { 0x80 } else { 0 };
        if npte != pte {
            unsafe { write_le::<8>(self.bus.ram.ptr(pte_addr), npte) };
        }
        let offset_mask = (1u64 << (12 + 9 * level)) - 1;
        let paddr = ((ppn << 12) & !offset_mask) | (vaddr & offset_mask);
        if update_tlb && self.bus.ram.contains(paddr & !0xfff, 4096) {
            // A load also sees stores only if the page is dirty: cache store translations only when D is set.
            let mut cache = acc != Access::Store || npte & 0x80 != 0;
            if acc == Access::Store && self.bus.ram.is_code_page(paddr) {
                cache = false;
            }
            if cache {
                let mode = if acc == Access::Fetch { self.tlb_fetch_mode } else { self.tlb_mode };
                let host = self.bus.ram.ptr(paddr & !0xfff) as u64;
                let e = &mut self.tlb[mode][acc as usize][((vaddr >> 12) as usize) & (TLB_SIZE - 1)];
                e.tag = vaddr >> 12;
                e.paddr_page = paddr & !0xfff;
                e.addend = host.wrapping_sub(vaddr & !0xfff);
            }
        }
        Some(paddr)
    }

    /// Caches an identity-mapped RAM page (M mode or bare) in a TLB set.
    pub fn fill_identity(&mut self, mode: usize, acc: usize, paddr: u64) {
        let host = self.bus.ram.ptr(paddr & !0xfff) as u64;
        let e = &mut self.tlb[mode][acc][((paddr >> 12) as usize) & (TLB_SIZE - 1)];
        e.tag = paddr >> 12;
        e.paddr_page = paddr & !0xfff;
        e.addend = host.wrapping_sub(paddr & !0xfff);
    }

    // Memory access through the MMU (any alignment). N is the size in bytes.

    #[inline(always)]
    pub fn load<const N: usize>(&mut self, vaddr: u64) -> Option<u64> {
        let e = &self.tlb[self.tlb_mode][1][((vaddr >> 12) as usize) & (TLB_SIZE - 1)];
        if e.tag == vaddr >> 12 && (vaddr & 0xfff) <= 0x1000 - N as u64 {
            return Some(unsafe { read_le::<N>(e.addend.wrapping_add(vaddr) as *const u8) });
        }
        self.load_slow(vaddr, N)
    }

    #[inline(always)]
    pub fn store<const N: usize>(&mut self, vaddr: u64, value: u64) -> bool {
        let e = &self.tlb[self.tlb_mode][2][((vaddr >> 12) as usize) & (TLB_SIZE - 1)];
        if e.tag == vaddr >> 12 && (vaddr & 0xfff) <= 0x1000 - N as u64 {
            unsafe { write_le::<N>(e.addend.wrapping_add(vaddr) as *mut u8, value) };
            return true;
        }
        self.store_slow(vaddr, N, value)
    }

    /// Fetches the 16-bit parcel at `vaddr`.
    #[inline(always)]
    pub fn fetch16(&mut self, vaddr: u64) -> Option<u32> {
        let e = &self.tlb[self.tlb_fetch_mode][0][((vaddr >> 12) as usize) & (TLB_SIZE - 1)];
        if e.tag == vaddr >> 12 {
            return Some(unsafe { read_le::<2>(e.addend.wrapping_add(vaddr) as *const u8) } as u32);
        }
        self.fetch_slow(vaddr)
    }

    #[inline(never)]
    pub fn load_slow(&mut self, vaddr: u64, size: usize) -> Option<u64> {
        if (vaddr & 0xfff) + size as u64 > 0x1000 {
            // Crosses a page: byte by byte.
            let mut v = 0u64;
            for i in 0..size {
                let b = self.load::<1>(vaddr.wrapping_add(i as u64))?;
                v |= b << (8 * i);
            }
            return Some(v);
        }
        let paddr = self.translate(vaddr, Access::Load, true)?;
        if self.bus.ram.contains(paddr, size as u64) {
            if self.tlb_mode == 0 {
                self.fill_identity(0, 1, paddr);
            }
            let mut b = [0u8; 8];
            self.bus.ram.read_bytes(paddr, &mut b[..size]);
            return Some(u64::from_le_bytes(b));
        }
        match self.bus.mmio_read(paddr, size, self.instret) {
            Some(v) => Some(v),
            None => {
                self.raise(LOAD_ACCESS_FAULT, vaddr);
                None
            }
        }
    }

    #[inline(never)]
    pub fn store_slow(&mut self, vaddr: u64, size: usize, value: u64) -> bool {
        if (vaddr & 0xfff) + size as u64 > 0x1000 {
            // Translate both pages first, so that a fault on the second leaves memory unchanged.
            if self.translate(vaddr, Access::Store, false).is_none() || self.translate((vaddr | 0xfff).wrapping_add(1), Access::Store, false).is_none() {
                return false;
            }
            for i in 0..size {
                if !self.store::<1>(vaddr.wrapping_add(i as u64), value >> (8 * i)) {
                    return false;
                }
            }
            return true;
        }
        let Some(paddr) = self.translate(vaddr, Access::Store, true) else { return false };
        if self.bus.ram.contains(paddr, size as u64) {
            if self.bus.ram.note_write(paddr) {
                self.exit_request = 1;
            } else if self.tlb_mode == 0 {
                self.fill_identity(0, 2, paddr);
            }
            let b = value.to_le_bytes();
            self.bus.ram.write_bytes(paddr, &b[..size]);
            if self.reservation != !0 && (self.reservation >> 3) == (paddr >> 3) {
                self.reservation = !0;
            }
            return true;
        }
        if !self.bus.mmio_write(paddr, size, value, self.instret) {
            self.raise(STORE_ACCESS_FAULT, vaddr);
            return false;
        }
        true
    }

    #[inline(never)]
    pub fn fetch_slow(&mut self, vaddr: u64) -> Option<u32> {
        let paddr = self.translate(vaddr, Access::Fetch, true)?;
        if self.bus.ram.contains(paddr, 2) {
            if self.tlb_fetch_mode == 0 {
                self.fill_identity(0, 0, paddr);
            }
            return Some(unsafe { read_le::<2>(self.bus.ram.ptr(paddr)) } as u32);
        }
        match self.bus.mmio_read(paddr, 2, self.instret) {
            Some(v) => Some(v as u32),
            None => {
                self.raise(INST_ACCESS_FAULT, vaddr);
                None
            }
        }
    }

    /// The host address of `vaddr` for an atomic access (which must be aligned and in RAM).
    pub fn amo_address(&mut self, vaddr: u64, size: usize) -> Option<*mut u8> {
        if vaddr & (size as u64 - 1) != 0 {
            self.raise(STORE_MISALIGNED, vaddr);
            return None;
        }
        let paddr = self.translate(vaddr, Access::Store, true)?;
        if !self.bus.ram.contains(paddr, size as u64) {
            self.raise(STORE_ACCESS_FAULT, vaddr);
            return None;
        }
        if self.bus.ram.note_write(paddr) {
            self.exit_request = 1;
        }
        Some(self.bus.ram.ptr(paddr))
    }

    /// Drops the TLB store entries of a page (it now holds translated code).
    pub fn scrub_store_tlb(&mut self, page: u64) {
        for mode in self.tlb.iter_mut() {
            for e in mode[Access::Store as usize].iter_mut() {
                if e.tag != !0 && e.paddr_page == page {
                    e.tag = !0;
                }
            }
        }
    }
}
