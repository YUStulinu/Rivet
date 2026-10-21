#include "cpu.h"

namespace rivet {

namespace {

// CSR numbers.
enum : u32 {
    kFflags = 0x001, kFrm = 0x002, kFcsr = 0x003,
    kCycle = 0xC00, kTime = 0xC01, kInstret = 0xC02,
    kSstatus = 0x100, kSie = 0x104, kStvec = 0x105, kScounteren = 0x106, kSenvcfg = 0x10A,
    kSscratch = 0x140, kSepc = 0x141, kScause = 0x142, kStval = 0x143, kSip = 0x144, kStimecmp = 0x14D,
    kSatp = 0x180,
    kMvendorid = 0xF11, kMarchid = 0xF12, kMimpid = 0xF13, kMhartid = 0xF14, kMconfigptr = 0xF15,
    kMstatus = 0x300, kMisa = 0x301, kMedeleg = 0x302, kMideleg = 0x303, kMie = 0x304, kMtvec = 0x305,
    kMcounteren = 0x306, kMenvcfg = 0x30A, kMcountinhibit = 0x320,
    kMscratch = 0x340, kMepc = 0x341, kMcause = 0x342, kMtval = 0x343, kMip = 0x344,
    kPmpcfg0 = 0x3A0, kPmpaddr0 = 0x3B0,
    kMcycle = 0xB00, kMinstret = 0xB02,
    kTselect = 0x7A0, kTdata1 = 0x7A1, kTdata2 = 0x7A2, kTdata3 = 0x7A3,
};

constexpr u64 kSipMask = (1ull << kSSI) | (1ull << kSTI) | (1ull << kSEI);
constexpr u64 kMipWritable = (1ull << kSSI) | (1ull << kSTI) | (1ull << kSEI);  // the rest is driven by devices
constexpr u64 kMenvcfgSTCE = 1ull << 63;

}  // namespace

Hart::Hart() { reset(kBootRomBase); }

void Hart::reset(u64 start) {
    for (u64& r : x) r = 0;
    for (u64& r : f) r = 0;
    pc = start;
    priv = kMachine;
    // RV64 IMAFDC + S + U.
    misa = (2ull << 62) | (1 << ('i' - 'a')) | (1 << ('m' - 'a')) | (1 << ('a' - 'a')) | (1 << ('f' - 'a')) | (1 << ('d' - 'a')) |
           (1 << ('c' - 'a')) | (1 << ('s' - 'a')) | (1 << ('u' - 'a'));
    mstatus = (2ull << 32) | (2ull << 34);  // UXL = SXL = 64
    medeleg = mideleg = mie = mip = 0;
    satp = 0;
    stimecmp = ~0ull;
    fflags = frm = 0;
    reservation = ~0ull;
    trap_pending = false;
    wfi = false;
    flush_tlb();
    update_tlb_mode();
}

// --- interrupts and traps ----------------------------------------------------------------------

u64 Hart::pending_interrupt() const {
    u64 pending = mip & mie;
    if (!pending) return 0;
    // Machine-level interrupts (not delegated): enabled below M, or in M with MIE.
    u64 m = pending & ~mideleg;
    bool m_on = priv < kMachine || (mstatus & ms::MIE);
    // Delegated ones: enabled below S, or in S with SIE; never in M.
    u64 s = pending & mideleg;
    bool s_on = priv < kSupervisor || (priv == kSupervisor && (mstatus & ms::SIE));
    static const u64 order[] = {kMEI, kMSI, kMTI, kSEI, kSSI, kSTI};
    if (m_on && m)
        for (u64 i : order)
            if (m & (1ull << i)) return kInterruptBit | i;
    if (s_on && s)
        for (u64 i : order)
            if (s & (1ull << i)) return kInterruptBit | i;
    return 0;
}

void Hart::take_trap(u64 cause, u64 tval) {
    trap_pending = false;
    wfi = false;
    bool interrupt = (cause & kInterruptBit) != 0;
    u64 code = cause & ~kInterruptBit;
    bool to_s = priv <= kSupervisor && ((interrupt ? mideleg : medeleg) >> code & 1);
    if (to_s) {
        scause = cause;
        sepc = pc;
        stval = tval;
        u64 st = mstatus;
        st = (st & ~ms::SPIE) | ((st & ms::SIE) ? ms::SPIE : 0);
        st &= ~ms::SIE;
        st = (st & ~ms::SPP) | (priv == kSupervisor ? ms::SPP : 0);
        mstatus = st;
        priv = kSupervisor;
        u64 base = stvec & ~3ull;
        pc = ((stvec & 3) == 1 && interrupt) ? base + 4 * code : base;
    } else {
        mcause = cause;
        mepc = pc;
        mtval = tval;
        u64 st = mstatus;
        st = (st & ~ms::MPIE) | ((st & ms::MIE) ? ms::MPIE : 0);
        st &= ~ms::MIE;
        st = (st & ~ms::MPP) | (u64(priv) << 11);
        mstatus = st;
        priv = kMachine;
        u64 base = mtvec & ~3ull;
        pc = ((mtvec & 3) == 1 && interrupt) ? base + 4 * code : base;
    }
    update_tlb_mode();
}

void Hart::mret() {
    u64 st = mstatus;
    Priv mpp = Priv((st & ms::MPP) >> 11);
    st = (st & ~ms::MIE) | ((st & ms::MPIE) ? ms::MIE : 0);
    st |= ms::MPIE;
    st &= ~ms::MPP;  // MPP <- U
    if (mpp != kMachine) st &= ~ms::MPRV;
    mstatus = st;
    priv = mpp;
    pc = mepc;
    update_tlb_mode();
}

void Hart::sret() {
    u64 st = mstatus;
    Priv spp = (st & ms::SPP) ? kSupervisor : kUser;
    st = (st & ~ms::SIE) | ((st & ms::SPIE) ? ms::SIE : 0);
    st |= ms::SPIE;
    st &= ~ms::SPP;
    st &= ~ms::MPRV;
    mstatus = st;
    priv = spp;
    pc = sepc;
    update_tlb_mode();
}

// --- CSRs --------------------------------------------------------------------------------------

bool Hart::csr_read(u32 csr, u64& v) {
    // Privilege check: bits 9:8 give the lowest level allowed.
    if (((csr >> 8) & 3) > priv) return false;
    switch (csr) {
        case kFflags:
            if (!fs_enabled()) return false;
            v = fflags;
            return true;
        case kFrm:
            if (!fs_enabled()) return false;
            v = frm;
            return true;
        case kFcsr:
            if (!fs_enabled()) return false;
            v = (frm << 5) | fflags;
            return true;
        case kCycle:
        case kInstret:
        case kTime: {
            // Counter access below M depends on mcounteren (and scounteren below S).
            u32 b = csr - kCycle;
            if (priv < kMachine && !(mcounteren >> b & 1)) return false;
            if (priv < kSupervisor && !(scounteren >> b & 1)) return false;
            v = csr == kTime ? time() : instret;
            return true;
        }
        case kSstatus: {
            u64 s = mstatus & ms::kSstatusMask;
            v = s;
            return true;
        }
        case kSie: v = mie & mideleg; return true;
        case kSip: v = mip & mideleg; return true;
        case kStvec: v = stvec; return true;
        case kScounteren: v = scounteren; return true;
        case kSenvcfg: v = senvcfg; return true;
        case kSscratch: v = sscratch; return true;
        case kSepc: v = sepc; return true;
        case kScause: v = scause; return true;
        case kStval: v = stval; return true;
        case kStimecmp:
            if (priv < kMachine && !(menvcfg & kMenvcfgSTCE)) return false;
            v = stimecmp;
            return true;
        case kSatp:
            if (priv == kSupervisor && (mstatus & ms::TVM)) return false;
            v = satp;
            return true;
        case kMvendorid: case kMarchid: case kMimpid: case kMconfigptr: v = 0; return true;
        case kMhartid: v = mhartid; return true;
        case kMstatus: v = mstatus; return true;
        case kMisa: v = misa; return true;
        case kMedeleg: v = medeleg; return true;
        case kMideleg: v = mideleg; return true;
        case kMie: v = mie; return true;
        case kMtvec: v = mtvec; return true;
        case kMcounteren: v = mcounteren; return true;
        case kMenvcfg: v = menvcfg; return true;
        case kMcountinhibit: v = mcountinhibit; return true;
        case kMscratch: v = mscratch; return true;
        case kMepc: v = mepc; return true;
        case kMcause: v = mcause; return true;
        case kMtval: v = mtval; return true;
        case kMip: v = mip; return true;
        case kMcycle: case kMinstret: v = instret; return true;
        // One trigger slot of type 0 ("none"): debuggers see that hardware breakpoints are unavailable.
        case kTselect: v = 0; return true;
        case kTdata1: v = 0; return true;
        case kTdata2: case kTdata3: v = tdata2; return true;
        default: break;
    }
    if (csr >= kPmpcfg0 && csr < kPmpcfg0 + 16) {
        v = (csr & 1) ? 0 : pmpcfg[csr - kPmpcfg0];  // RV64: only even pmpcfg registers exist
        return (csr & 1) == 0;
    }
    if (csr >= kPmpaddr0 && csr < kPmpaddr0 + 64) {
        v = pmpaddr[csr - kPmpaddr0];
        return true;
    }
    // Unimplemented hardware performance counters read as zero.
    if ((csr >= 0xB03 && csr <= 0xB1F) || (csr >= 0x323 && csr <= 0x33F) || (csr >= 0xC03 && csr <= 0xC1F)) {
        v = 0;
        return true;
    }
    return false;
}

bool Hart::csr_write(u32 csr, u64 v) {
    if (((csr >> 8) & 3) > priv) return false;
    if ((csr >> 10) == 3) return false;  // read-only CSRs
    switch (csr) {
        case kFflags:
            if (!fs_enabled()) return false;
            fflags = u32(v & 0x1f);
            set_fs_dirty();
            return true;
        case kFrm:
            if (!fs_enabled()) return false;
            frm = u32(v & 7);
            set_fs_dirty();
            return true;
        case kFcsr:
            if (!fs_enabled()) return false;
            fflags = u32(v & 0x1f);
            frm = u32((v >> 5) & 7);
            set_fs_dirty();
            return true;
        case kSstatus: {
            u64 mask = ms::SIE | ms::SPIE | ms::SPP | ms::FS | ms::SUM | ms::MXR;
            u64 old = mstatus;
            mstatus = (mstatus & ~mask) | (v & mask);
            if ((mstatus & ms::FS) == ms::FS) mstatus |= ms::SD;
            else mstatus &= ~ms::SD;
            if ((old ^ mstatus) & ms::MXR) flush_tlb();
            update_tlb_mode();
            return true;
        }
        case kSie: mie = (mie & ~mideleg) | (v & mideleg); return true;
        case kSip: {
            // Only SSIP is writable from S mode.
            u64 m = mideleg & (1ull << kSSI);
            mip = (mip & ~m) | (v & m);
            return true;
        }
        case kStvec: stvec = v & ~2ull; return true;
        case kScounteren: scounteren = v & 7; return true;
        case kSenvcfg: senvcfg = v & 1; return true;
        case kSscratch: sscratch = v; return true;
        case kSepc: sepc = v & ~1ull; return true;
        case kScause: scause = v; return true;
        case kStval: stval = v; return true;
        case kStimecmp:
            if (priv < kMachine && !(menvcfg & kMenvcfgSTCE)) return false;
            stimecmp = v;
            return true;
        case kSatp: {
            if (priv == kSupervisor && (mstatus & ms::TVM)) return false;
            u64 mode = v >> 60;
            if (mode != 0 && mode != 8) return true;  // only bare and Sv39: other writes are ignored
            satp = v & ((0xFull << 60) | ((1ull << 44) - 1));  // no ASIDs
            flush_tlb();
            update_tlb_mode();
            return true;
        }
        case kMstatus: {
            u64 mask = ms::SIE | ms::MIE | ms::SPIE | ms::MPIE | ms::SPP | ms::MPP | ms::FS | ms::MPRV | ms::SUM | ms::MXR | ms::TVM |
                       ms::TW | ms::TSR;
            u64 old = mstatus;
            u64 nv = (mstatus & ~mask) | (v & mask);
            if (((nv & ms::MPP) >> 11) == 2) nv = (nv & ~ms::MPP) | (old & ms::MPP);  // MPP = 2 is reserved
            if ((nv & ms::FS) == ms::FS) nv |= ms::SD;
            else nv &= ~ms::SD;
            mstatus = nv;
            if ((old ^ nv) & ms::MXR) flush_tlb();
            update_tlb_mode();
            return true;
        }
        case kMisa: return true;  // WARL: fixed
        case kMedeleg: medeleg = v & 0xB3FF; return true;  // not ecall from M (11)
        case kMideleg: mideleg = v & kSipMask; return true;
        case kMie: mie = v & 0xAAA; return true;
        case kMtvec: mtvec = v & ~2ull; return true;
        case kMcounteren: mcounteren = v & 7; return true;
        case kMenvcfg: menvcfg = v & (kMenvcfgSTCE | 1); return true;
        case kMcountinhibit: mcountinhibit = v & 5; return true;
        case kMscratch: mscratch = v; return true;
        case kMepc: mepc = v & ~1ull; return true;
        case kMcause: mcause = v; return true;
        case kMtval: mtval = v; return true;
        case kMip: mip = (mip & ~kMipWritable) | (v & kMipWritable); return true;
        // The write takes the place of this instruction's increment (the run loop adds one after it).
        case kMcycle: case kMinstret: instret = v - 1; return true;
        case kTselect: case kTdata1: return true;
        case kTdata2: case kTdata3: tdata2 = v; return true;
        default: break;
    }
    if (csr >= kPmpcfg0 && csr < kPmpcfg0 + 16) {
        if (csr & 1) return false;
        pmpcfg[csr - kPmpcfg0] = v;  // PMP is not enforced (everything is accessible)
        return true;
    }
    if (csr >= kPmpaddr0 && csr < kPmpaddr0 + 64) {
        pmpaddr[csr - kPmpaddr0] = v & ((1ull << 54) - 1);
        return true;
    }
    if ((csr >= 0xB03 && csr <= 0xB1F) || (csr >= 0x323 && csr <= 0x33F)) return true;
    return false;
}

// --- MMU ---------------------------------------------------------------------------------------

void Hart::flush_tlb() {
    for (auto& mode : tlb)
        for (auto& acc : mode)
            for (TlbEntry& e : acc) e.tag = ~0ull;
    tlb_flushes++;
    if (on_flush) on_flush(flush_ctx);
}

void Hart::update_tlb_mode() {
    auto mode_of = [&](Priv p) {
        if (p == kMachine || (satp >> 60) == 0) return 0;
        if (p == kSupervisor) return (mstatus & ms::SUM) ? 2 : 1;
        return 3;
    };
    Priv data_priv = ((mstatus & ms::MPRV) && priv == kMachine) ? Priv((mstatus & ms::MPP) >> 11) : priv;
    tlb_mode = mode_of(data_priv);
    tlb_fetch_mode = mode_of(priv);
    tlb_load_ptr = tlb[tlb_mode][1];
    tlb_store_ptr = tlb[tlb_mode][2];
}

bool Hart::translate(u64 vaddr, Access acc, u64& paddr, bool update_tlb) {
    // (x, w, r below are PTE bits)
    Priv p = priv;
    if (acc != Access::kFetch && (mstatus & ms::MPRV) && priv == kMachine) p = Priv((mstatus & ms::MPP) >> 11);
    u64 fault = acc == Access::kFetch ? kInstPageFault : acc == Access::kLoad ? kLoadPageFault : kStorePageFault;
    if (p == kMachine || (satp >> 60) == 0) {
        paddr = vaddr;
        return true;
    }
    // Sv39: bits 63:39 must equal bit 38.
    if (u64(sext(vaddr, 39)) != vaddr) {
        raise(fault, vaddr);
        return false;
    }
    u64 table = (satp & ((1ull << 44) - 1)) << 12;
    u64 pte = 0, pte_addr = 0;
    int level = 2;
    for (;; level--) {
        u64 vpn = (vaddr >> (12 + 9 * level)) & 0x1ff;
        pte_addr = table + vpn * 8;
        if (!bus->in_ram(pte_addr, 8)) {
            raise(acc == Access::kFetch ? kInstAccessFault : acc == Access::kLoad ? kLoadAccessFault : kStoreAccessFault, vaddr);
            return false;
        }
        pte = load_le<u64>(bus->ram_ptr(pte_addr));
        bool v = pte & 1, r = pte & 2, w = pte & 4, xp = pte & 8;
        if (!v || (!r && w) || (pte >> 54)) {  // reserved bits 63:54 (no Svpbmt/Svnapot)
            raise(fault, vaddr);
            return false;
        }
        if (r || xp) break;  // leaf
        if (level == 0) {
            raise(fault, vaddr);
            return false;
        }
        table = ((pte >> 10) & ((1ull << 44) - 1)) << 12;
    }
    bool r = pte & 2, w = pte & 4, xp = pte & 8, u = pte & 16;
    // Permission checks.
    if (p == kUser && !u) {
        raise(fault, vaddr);
        return false;
    }
    if (p == kSupervisor && u && (acc == Access::kFetch || !(mstatus & ms::SUM))) {
        raise(fault, vaddr);
        return false;
    }
    bool ok = acc == Access::kFetch ? xp : acc == Access::kLoad ? (r || (xp && (mstatus & ms::MXR))) : w;
    if (!ok) {
        raise(fault, vaddr);
        return false;
    }
    u64 ppn = (pte >> 10) & ((1ull << 44) - 1);
    // A superpage must be aligned.
    if (level > 0 && (ppn & ((1ull << (9 * level)) - 1))) {
        raise(fault, vaddr);
        return false;
    }
    // Hardware update of the accessed and dirty bits.
    u64 npte = pte | 0x40 | (acc == Access::kStore ? 0x80 : 0);
    if (npte != pte) store_le<u64>(bus->ram_ptr(pte_addr), npte);
    u64 offset_mask = (1ull << (12 + 9 * level)) - 1;
    paddr = ((ppn << 12) & ~offset_mask) | (vaddr & offset_mask);
    if (update_tlb && bus->in_ram(paddr & ~0xfffull, 4096)) {
        // A load also sees stores only if the page is dirty: cache store translations only when D is set.
        int a = int(acc);
        bool cache = acc != Access::kStore || (npte & 0x80);
        if (acc == Access::kStore && !bus->code_pages.empty() && bus->code_pages[(paddr - kRamBase) >> 12]) cache = false;
        if (cache) {
            int mode = acc == Access::kFetch ? tlb_fetch_mode : tlb_mode;
            TlbEntry& e = tlb[mode][a][(vaddr >> 12) & (kTlbSize - 1)];
            e.tag = vaddr >> 12;
            e.paddr_page = paddr & ~0xfffull;
            e.addend = u64(bus->ram_ptr(paddr & ~0xfffull)) - (vaddr & ~0xfffull);
        }
    }
    return true;
}

void Hart::fill_identity(int mode, int acc, u64 paddr) {
    TlbEntry& e = tlb[mode][acc][(paddr >> 12) & (kTlbSize - 1)];
    e.tag = paddr >> 12;
    e.paddr_page = paddr & ~0xfffull;
    e.addend = u64(bus->ram_ptr(paddr & ~0xfffull)) - (paddr & ~0xfffull);
}

bool Hart::load_slow(u64 vaddr, int size, u64& out) {
    if ((vaddr & 0xfff) + u64(size) > 0x1000) {
        // Crosses a page: byte by byte.
        u64 v = 0;
        for (int i = 0; i < size; i++) {
            u8 b;
            if (!load<u8>(vaddr + u64(i), b)) return false;
            v |= u64(b) << (8 * i);
        }
        out = v;
        return true;
    }
    u64 paddr;
    if (!translate(vaddr, Access::kLoad, paddr)) return false;
    if (bus->in_ram(paddr, u64(size))) {
        if (tlb_mode == 0) fill_identity(0, 1, paddr);
        out = 0;
        std::memcpy(&out, bus->ram_ptr(paddr), size_t(size));
        return true;
    }
    if (!bus->mmio_read(paddr, size, out)) {
        raise(kLoadAccessFault, vaddr);
        return false;
    }
    return true;
}

bool Hart::store_slow(u64 vaddr, int size, u64 value) {
    if ((vaddr & 0xfff) + u64(size) > 0x1000) {
        // Translate both pages first, so that a fault on the second leaves memory unchanged.
        u64 p1, p2;
        if (!translate(vaddr, Access::kStore, p1, false) || !translate((vaddr | 0xfff) + 1, Access::kStore, p2, false)) return false;
        for (int i = 0; i < size; i++)
            if (!store<u8>(vaddr + u64(i), u8(value >> (8 * i)))) return false;
        return true;
    }
    u64 paddr;
    if (!translate(vaddr, Access::kStore, paddr)) return false;
    if (bus->in_ram(paddr, u64(size))) {
        size_t page = size_t((paddr - kRamBase) >> 12);
        if (!bus->code_pages.empty() && bus->code_pages[page] && on_code_write) {
            on_code_write(code_write_ctx, paddr);
            exit_request = 1;
        } else if (tlb_mode == 0) {
            fill_identity(0, 2, paddr);
        }
        std::memcpy(bus->ram_ptr(paddr), &value, size_t(size));
        if (reservation != ~0ull && (reservation >> 3) == (paddr >> 3)) reservation = ~0ull;
        return true;
    }
    if (!bus->mmio_write(paddr, size, value)) {
        raise(kStoreAccessFault, vaddr);
        return false;
    }
    return true;
}

bool Hart::fetch_slow(u64 vaddr, u32& out) {
    u64 paddr;
    if (!translate(vaddr, Access::kFetch, paddr)) return false;
    if (bus->in_ram(paddr, 2)) {
        if (tlb_fetch_mode == 0) fill_identity(0, 0, paddr);
        out = load_le<u16>(bus->ram_ptr(paddr));
        return true;
    }
    u64 v;
    if (!bus->mmio_read(paddr, 2, v)) {
        raise(kInstAccessFault, vaddr);
        return false;
    }
    out = u32(v);
    return true;
}

bool Hart::amo_address(u64 vaddr, int size, u8*& host) {
    if (vaddr & u64(size - 1)) {
        raise(kStoreMisaligned, vaddr);
        return false;
    }
    u64 paddr;
    if (!translate(vaddr, Access::kStore, paddr)) return false;
    if (!bus->in_ram(paddr, u64(size))) {
        raise(kStoreAccessFault, vaddr);
        return false;
    }
    size_t page = size_t((paddr - kRamBase) >> 12);
    if (!bus->code_pages.empty() && bus->code_pages[page] && on_code_write) {
        on_code_write(code_write_ctx, paddr);
        exit_request = 1;
    }
    host = bus->ram_ptr(paddr);
    return true;
}

}  // namespace rivet
