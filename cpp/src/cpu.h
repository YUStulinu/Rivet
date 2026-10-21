// One RV64GC hart: the integer and floating-point registers, the CSRs of the machine and supervisor
// levels, the Sv39 MMU with its TLBs, and trap and interrupt handling.
//
// The layout is fixed and plain (the JIT addresses x[], f[] and pc by offset from a Hart pointer).
#pragma once

#include "bus.h"

namespace rivet {

enum Priv : u8 { kUser = 0, kSupervisor = 1, kMachine = 3 };

enum Exception : u64 {
    kInstMisaligned = 0,
    kInstAccessFault = 1,
    kIllegalInst = 2,
    kBreakpoint = 3,
    kLoadMisaligned = 4,
    kLoadAccessFault = 5,
    kStoreMisaligned = 6,
    kStoreAccessFault = 7,
    kEcallU = 8,
    kEcallS = 9,
    kEcallM = 11,
    kInstPageFault = 12,
    kLoadPageFault = 13,
    kStorePageFault = 15,
};

constexpr u64 kInterruptBit = 1ull << 63;
enum Interrupt : u64 { kSSI = 1, kMSI = 3, kSTI = 5, kMTI = 7, kSEI = 9, kMEI = 11 };

// mstatus fields.
namespace ms {
constexpr u64 SIE = 1ull << 1, MIE = 1ull << 3, SPIE = 1ull << 5, UBE = 1ull << 6, MPIE = 1ull << 7, SPP = 1ull << 8;
constexpr u64 VS = 3ull << 9, MPP = 3ull << 11, FS = 3ull << 13, XS = 3ull << 15, MPRV = 1ull << 17, SUM = 1ull << 18;
constexpr u64 MXR = 1ull << 19, TVM = 1ull << 20, TW = 1ull << 21, TSR = 1ull << 22;
constexpr u64 UXL = 3ull << 32, SXL = 3ull << 34, SD = 1ull << 63;
// What sstatus exposes.
constexpr u64 kSstatusMask = SIE | SPIE | UBE | SPP | VS | FS | XS | SUM | MXR | UXL | SD;
}  // namespace ms

enum class Access : u8 { kFetch = 0, kLoad = 1, kStore = 2 };

// A software TLB entry: virtual page -> host address of the RAM page (only RAM is cached).
struct TlbEntry {
    u64 tag = ~0ull;     // virtual page number, ~0 when empty
    u64 addend = 0;      // host pointer of the page minus its virtual address
    u64 paddr_page = 0;  // physical page address (for the JIT's code invalidation)
    u64 pad = 0;         // 32 bytes: the JIT indexes entries with a shift
};

constexpr int kTlbBits = 8;
constexpr int kTlbSize = 1 << kTlbBits;
// One TLB set per "effective translation mode" (M or bare, S, S with SUM, U), so that toggling SUM - which
// Linux does around every user copy - selects another set instead of flushing.
constexpr int kTlbModes = 4;

struct Hart {
    // --- architectural state (offsets used by the JIT) ---
    u64 x[32] = {};
    u64 f[32] = {};  // NaN-boxed singles
    u64 pc = 0;
    u64 instret = 0;  // retired instructions (also drives the deterministic clock)

    Priv priv = kMachine;
    u64 mhartid = 0;
    u64 mstatus = 0, misa = 0, medeleg = 0, mideleg = 0, mie = 0, mip = 0;
    u64 mtvec = 0, mscratch = 0, mepc = 0, mcause = 0, mtval = 0, mcounteren = 0, menvcfg = 0, mcountinhibit = 0;
    u64 stvec = 0, sscratch = 0, sepc = 0, scause = 0, stval = 0, scounteren = 0, senvcfg = 0, satp = 0;
    u64 stimecmp = ~0ull;
    u32 fflags = 0, frm = 0;
    u64 pmpcfg[16] = {}, pmpaddr[64] = {};
    u64 tdata2 = 0;
    // LR/SC reservation.
    u64 reservation = ~0ull;
    bool wfi = false;

    // Pending trap (set by memory accesses and instructions; taken by the run loop).
    bool trap_pending = false;
    u64 trap_cause = 0, trap_tval = 0;

    Bus* bus = nullptr;
    // Time source: mtime, provided by the CLINT.
    u64 (*read_time)(void*) = nullptr;
    void* time_ctx = nullptr;

    // --- TLBs: [mode][access][index] ---
    TlbEntry tlb[kTlbModes][3][kTlbSize];
    // The current data TLB sets (for the JIT's inline lookups), kept in step with tlb_mode.
    TlbEntry* tlb_load_ptr = nullptr;
    TlbEntry* tlb_store_ptr = nullptr;
    // Set when a store hit translated code: the running JIT block must stop.
    u8 exit_request = 0;
    int tlb_mode = 0;          // the set for data accesses (depends on MPRV/MPP, SUM)
    int tlb_fetch_mode = 0;    // the set for fetches (depends on the privilege only)
    u64 tlb_flushes = 0;       // statistics
    // Called when translations change (sfence.vma, satp), so the JIT can drop cached blocks.
    void (*on_flush)(void*) = nullptr;
    void* flush_ctx = nullptr;

    Hart();
    void reset(u64 pc);

    // --- traps ---
    void raise(u64 cause, u64 tval) {
        trap_pending = true;
        trap_cause = cause;
        trap_tval = tval;
    }
    // Takes the pending trap (or `cause` with kInterruptBit) into M or S mode.
    void take_trap(u64 cause, u64 tval);
    // The highest-priority interrupt that is pending, enabled and allowed now, or 0.
    u64 pending_interrupt() const;
    void mret();
    void sret();

    // --- CSRs ---
    bool csr_read(u32 csr, u64& value);   // false: illegal instruction
    bool csr_write(u32 csr, u64 value);
    u64 time() const { return read_time ? read_time(time_ctx) : instret; }

    // --- MMU ---
    // Translates `vaddr`; on failure raises the page or access fault and returns false.
    bool translate(u64 vaddr, Access acc, u64& paddr, bool update_tlb = true);
    void flush_tlb();
    void update_tlb_mode();
    bool fs_enabled() const { return (mstatus & ms::FS) != 0; }
    void set_fs_dirty() { mstatus |= ms::FS | ms::SD; }

    // Memory access through the MMU (any alignment).
    template <class T>
    RIVET_INLINE bool load(u64 vaddr, T& out) {
        const TlbEntry& e = tlb[tlb_mode][1][(vaddr >> 12) & (kTlbSize - 1)];
        if (RIVET_LIKELY(e.tag == (vaddr >> 12) && (vaddr & 0xfff) <= 0x1000 - sizeof(T))) {
            out = load_le<T>(reinterpret_cast<const u8*>(e.addend + vaddr));
            return true;
        }
        u64 v;
        if (!load_slow(vaddr, int(sizeof(T)), v)) return false;
        out = T(v);
        return true;
    }
    template <class T>
    RIVET_INLINE bool store(u64 vaddr, T value) {
        const TlbEntry& e = tlb[tlb_mode][2][(vaddr >> 12) & (kTlbSize - 1)];
        if (RIVET_LIKELY(e.tag == (vaddr >> 12) && (vaddr & 0xfff) <= 0x1000 - sizeof(T))) {
            store_le<T>(reinterpret_cast<u8*>(e.addend + vaddr), value);
            return true;
        }
        return store_slow(vaddr, int(sizeof(T)), u64(value));
    }
    // Fetches the 16-bit parcel at `vaddr`.
    RIVET_INLINE bool fetch16(u64 vaddr, u32& out) {
        const TlbEntry& e = tlb[tlb_fetch_mode][0][(vaddr >> 12) & (kTlbSize - 1)];
        if (RIVET_LIKELY(e.tag == (vaddr >> 12))) {
            out = load_le<u16>(reinterpret_cast<const u8*>(e.addend + vaddr));
            return true;
        }
        return fetch_slow(vaddr, out);
    }
    bool load_slow(u64 vaddr, int size, u64& out);
    bool store_slow(u64 vaddr, int size, u64 value);
    bool fetch_slow(u64 vaddr, u32& out);
    // Physical address of `vaddr` for a data access, for atomics (which must be aligned and in RAM).
    bool amo_address(u64 vaddr, int size, u8*& host);
    // Caches an identity-mapped RAM page (M mode or bare) in a TLB set.
    void fill_identity(int mode, int acc, u64 paddr);

    // Called on stores that hit a page holding translated code.
    void (*on_code_write)(void*, u64 paddr) = nullptr;
    void* code_write_ctx = nullptr;
};

}  // namespace rivet
