#include "jit/jit.h"

#include <stdexcept>

#include "decode.h"
#include "interp.h"
#include "jit/x64.h"
#include "machine.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/mman.h>
#endif

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace rivet {

using namespace x64;

namespace {

constexpr u32 kMaxBlock = 64;
constexpr size_t kTableSize = 1 << 16;
constexpr size_t kMaxBlockBytes = 64 * 1024;

// Offsets into the Hart used by the generated code.
const i32 kOffX = i32(offsetof(Hart, x));
const i32 kOffPc = i32(offsetof(Hart, pc));
const i32 kOffInstret = i32(offsetof(Hart, instret));
const i32 kOffTlbLoad = i32(offsetof(Hart, tlb_load_ptr));
const i32 kOffTlbStore = i32(offsetof(Hart, tlb_store_ptr));
const i32 kOffTrap = i32(offsetof(Hart, trap_pending));
static_assert(sizeof(TlbEntry) == 32, "the JIT indexes TLB entries with a shift by 5");

Mem xr(u32 i) { return mem(RBX, kOffX + i32(8 * i)); }

// --- helpers called from translated code ---------------------------------------------------------

// Loads of each kind: 0 u8, 1 u16, 2 u32, 3 u64, 4 s8, 5 s16, 6 s32. A fault leaves the trap pending.
u64 helper_load(Hart* h, u64 vaddr, u64 kind) {
    switch (kind) {
        case 0: { u8 v = 0; h->load(vaddr, v); return v; }
        case 1: { u16 v = 0; h->load(vaddr, v); return v; }
        case 2: { u32 v = 0; h->load(vaddr, v); return v; }
        case 3: { u64 v = 0; h->load(vaddr, v); return v; }
        case 4: { u8 v = 0; h->load(vaddr, v); return u64(i64(i8(v))); }
        case 5: { u16 v = 0; h->load(vaddr, v); return u64(i64(i16(v))); }
        default: { u32 v = 0; h->load(vaddr, v); return u64(i64(i32(v))); }
    }
}

// Stores: returns 0 to continue, 1 if the block must end (a fault, or a store into translated code).
u64 helper_store(Hart* h, u64 vaddr, u64 value, u64 size) {
    bool ok;
    switch (size) {
        case 1: ok = h->store<u8>(vaddr, u8(value)); break;
        case 2: ok = h->store<u16>(vaddr, u16(value)); break;
        case 4: ok = h->store<u32>(vaddr, u32(value)); break;
        default: ok = h->store<u64>(vaddr, value); break;
    }
    if (!ok) return 1;
    if (h->exit_request) {
        h->exit_request = 0;
        return 1;
    }
    return 0;
}

// One instruction through the interpreter (h->pc is set and instret is up to date). Returns 0 to continue
// with the next instruction, 1 to end the block (a trap, a jump, or a state change the run loop must see).
u64 helper_exec(Hart* h, u64 inst, u64 raw) {
    u64 pc = h->pc;
    u32 len = (raw & 3) == 3 ? 4 : 2;
    bool check = execute(*h, u32(inst), len, u32(raw));
    if (h->trap_pending) return 1;
    h->instret++;
    if (check || h->exit_request || h->pc != pc + len) {
        h->exit_request = 0;
        return 1;
    }
    return 0;
}

// Interprets the instruction at h->pc (one straddling a page boundary, or an illegal one). Ends the block.
u64 helper_step(Hart* h) {
    step(*h);
    if (!h->trap_pending) h->instret++;
    h->exit_request = 0;
    return 1;
}

u64 helper_mulhsu(u64 a, u64 b) {
#if defined(_MSC_VER)
    u64 hi = __umulh(a, b);
#else
    u64 hi = u64((unsigned __int128)a * b >> 64);
#endif
    return i64(a) < 0 ? hi - b : hi;
}

// Division and remainder with the RISC-V conventions (no traps): op = funct3 | (word ? 8 : 0).
u64 helper_div(u64 a, u64 b, u64 op) {
    if (op & 8) {
        i32 sa = i32(a), sb = i32(b);
        u32 ua = u32(a), ub = u32(b);
        i32 r;
        switch (op & 7) {
            case 4: r = sb == 0 ? -1 : (sa == INT32_MIN && sb == -1) ? sa : sa / sb; break;
            case 5: r = i32(ub == 0 ? ~0u : ua / ub); break;
            case 6: r = sb == 0 ? sa : (sa == INT32_MIN && sb == -1) ? 0 : sa % sb; break;
            default: r = i32(ub == 0 ? ua : ua % ub); break;
        }
        return u64(i64(r));
    }
    i64 sa = i64(a), sb = i64(b);
    switch (op & 7) {
        case 4: return u64(sb == 0 ? -1 : (sa == INT64_MIN && sb == -1) ? sa : sa / sb);
        case 5: return b == 0 ? ~0ull : a / b;
        case 6: return u64(sb == 0 ? sa : (sa == INT64_MIN && sb == -1) ? 0 : sa % sb);
        default: return b == 0 ? a : a % b;
    }
}

void code_write_thunk(void* ctx, u64 paddr) { static_cast<Jit*>(ctx)->invalidate_page(paddr); }

const void* fn(u64 (*f)(Hart*)) { return reinterpret_cast<const void*>(f); }
const void* fn(u64 (*f)(Hart*, u64, u64)) { return reinterpret_cast<const void*>(f); }
const void* fn(u64 (*f)(Hart*, u64, u64, u64)) { return reinterpret_cast<const void*>(f); }
const void* fn(u64 (*f)(u64, u64)) { return reinterpret_cast<const void*>(f); }
const void* fn(u64 (*f)(u64, u64, u64)) { return reinterpret_cast<const void*>(f); }

// --- the translator ------------------------------------------------------------------------------

// `done` counts the block's instructions completed since instret was last updated; every exit adds it.
class Translator {
public:
    explicit Translator(Emitter& e) : e_(e) {}

    void prologue() {
        e_.push(RBX);
        e_.mov(RBX, kArg0);
        e_.alu_imm(Emitter::SUB, RSP, 32);  // shadow space (Windows); keeps rsp 16-byte aligned for calls
    }
    // The epilogue, which every exit jumps to with the return code in rax.
    void finish() {
        emit_stubs();
        size_t epilogue = e_.size();
        for (size_t j : exits_) e_.patch(j, epilogue);
        e_.alu_imm(Emitter::ADD, RSP, 32);
        e_.pop(RBX);
        e_.ret();
    }

    void get(Reg r, u32 g) {
        if (g == 0) e_.alu(Emitter::XOR, r, r, false);
        else e_.mov(r, xr(g));
    }
    void put(u32 g, Reg r) {
        if (g != 0) e_.mov(xr(g), r);
    }
    void set_pc(u64 pc) {
        if (i64(pc) >= INT32_MIN && i64(pc) <= INT32_MAX) {
            e_.mov_mem_imm(mem(RBX, kOffPc), i32(pc));
        } else {
            e_.mov_imm(RAX, pc);
            e_.mov(mem(RBX, kOffPc), RAX);
        }
    }
    void add_instret(u32 n) {
        if (n) e_.alu_mem_imm(Emitter::ADD, mem(RBX, kOffInstret), i32(n));
    }
    void sub_instret(u32 n) {
        if (n) e_.alu_mem_imm(Emitter::SUB, mem(RBX, kOffInstret), i32(n));
    }
    void exit_jump() { exits_.push_back(e_.jmp()); }
    // Ends the block at `pc` with `done` instructions completed.
    void exit(u64 pc, u32 done, u32 code) {
        set_pc(pc);
        add_instret(done);
        e_.mov_imm(RAX, code);
        exit_jump();
    }

    // Calls the interpreter for one instruction; continues or exits on its answer (it sets pc and instret).
    void call_exec(u64 pc, u32& done, u32 inst, u32 raw) {
        set_pc(pc);
        add_instret(done);
        done = 0;
        e_.mov(kArg0, RBX);
        e_.mov_imm(kArg1, inst);
        e_.mov_imm(kArg2, raw);
        e_.call_abs(fn(&helper_exec));
        e_.test(RAX, RAX);
        exits_.push_back(e_.jcc(NE));
    }
    // Interprets the instruction at `pc` and ends the block.
    void call_step(u64 pc, u32 done) {
        set_pc(pc);
        add_instret(done);
        e_.mov(kArg0, RBX);
        e_.call_abs(fn(&helper_step));
        exit_jump();
    }

    void load(u64 pc, u32& done, u32 inst) {
        static const u32 sizes[7] = {1, 2, 4, 8, 1, 2, 4};
        static const u32 kinds[7] = {4, 5, 6, 3, 0, 1, 2};  // lb lh lw ld lbu lhu lwu -> helper kind
        u32 f3 = funct3_of(inst);
        u32 size = sizes[f3];
        address(rs1_of(inst), imm_i(inst));
        std::vector<size_t> misses = tlb_lookup(false, size);
        Mem m = mem(RAX);
        switch (f3) {
            case 0: e_.load_s8(RAX, m); break;
            case 1: e_.load_s16(RAX, m); break;
            case 2: e_.load_s32(RAX, m); break;
            case 3: e_.load_u64(RAX, m); break;
            case 4: e_.load_u8(RAX, m); break;
            case 5: e_.load_u16(RAX, m); break;
            default: e_.load_u32(RAX, m); break;
        }
        size_t resume = e_.size();
        stubs_.push_back({misses, Stub::Load, pc, 0, done, 0, kinds[f3], resume});
        put(rd_of(inst), RAX);
        done++;
    }

    void store(u64 pc, u64 next, u32& done, u32 inst) {
        u32 f3 = funct3_of(inst);
        u32 size = 1u << f3;
        address(rs1_of(inst), imm_s(inst));
        std::vector<size_t> misses = tlb_lookup(true, size);
        get(R10, rs2_of(inst));
        Mem m = mem(RAX);
        switch (f3) {
            case 0: e_.store8(m, R10); break;
            case 1: e_.store16(m, R10); break;
            case 2: e_.store32(m, R10); break;
            default: e_.store64(m, R10); break;
        }
        size_t resume = e_.size();
        stubs_.push_back({misses, Stub::Store, pc, next, done, rs2_of(inst), size, resume});
        done++;
    }

private:
    // Out-of-line slow path of a load or store.
    struct Stub {
        std::vector<size_t> from;  // jumps to it
        enum Kind { Load, Store } kind;
        u64 pc, next;
        u32 done;    // completed instructions before this one (not yet in instret)
        u32 rs2;     // the stored register
        u32 arg;     // load kind or store size
        size_t resume;
    };

    // RAX = x[rs1] + imm, also kept in R9 for the slow path.
    void address(u32 rs1, i64 imm) {
        get(RAX, rs1);
        if (imm) e_.alu_imm(Emitter::ADD, RAX, i32(imm));
        e_.mov(R9, RAX);
    }

    // Inline TLB lookup for an access of `size` bytes at the address in RAX. On a hit RAX becomes the
    // host address; the returned jumps go to the slow path.
    std::vector<size_t> tlb_lookup(bool store, u32 size) {
        std::vector<size_t> misses;
        e_.mov(RDX, RAX);
        e_.shift_imm(Emitter::SHR, RDX, 12);
        e_.mov(R8, mem(RBX, store ? kOffTlbStore : kOffTlbLoad));
        e_.mov32(RCX, RDX);
        e_.alu_imm(Emitter::AND, RCX, kTlbSize - 1, false);
        e_.shift_imm(Emitter::SHL, RCX, 5, false);
        e_.alu(Emitter::CMP, RDX, mem(R8, RCX, 0));
        misses.push_back(e_.jcc(NE));
        if (size > 1) {  // the access must not cross the page
            e_.mov32(RDX, RAX);
            e_.alu_imm(Emitter::AND, RDX, 0xfff, false);
            e_.alu_imm(Emitter::CMP, RDX, i32(0x1000 - size), false);
            misses.push_back(e_.jcc(A));
        }
        e_.alu(Emitter::ADD, RAX, mem(R8, RCX, 8));
        return misses;
    }

    void emit_stubs() {
        for (const Stub& s : stubs_) {
            for (size_t j : s.from) e_.patch(j, e_.size());
            // A fault is raised at this instruction, with the earlier ones counted (instret is also exact
            // for device reads of the deterministic clock).
            set_pc(s.pc);
            add_instret(s.done);
            e_.mov(kArg0, RBX);
            e_.mov(kArg1, R9);
            if (s.kind == Stub::Load) {
                e_.mov_imm(kArg2, s.arg);
                e_.call_abs(fn(&helper_load));
                e_.cmp_byte_mem(mem(RBX, kOffTrap), 0);
                size_t ok = e_.jcc(E);
                e_.mov_imm(RAX, 1);
                exit_jump();
                e_.patch(ok, e_.size());
                sub_instret(s.done);
                e_.patch(e_.jmp(), s.resume);  // rax holds the value; the inline code writes rd
            } else {
                get(kArg2, s.rs2);
                e_.mov_imm(kArg3, s.arg);
                e_.call_abs(fn(&helper_store));
                e_.test(RAX, RAX);
                size_t ok = e_.jcc(E);
                e_.cmp_byte_mem(mem(RBX, kOffTrap), 0);
                size_t fault = e_.jcc(NE);
                // The store completed but hit translated code: end the block after it.
                set_pc(s.next);
                add_instret(1);
                e_.patch(fault, e_.size());
                e_.mov_imm(RAX, 1);
                exit_jump();
                e_.patch(ok, e_.size());
                sub_instret(s.done);
                e_.patch(e_.jmp(), s.resume);
            }
        }
    }

    Emitter& e_;
    std::vector<Stub> stubs_;
    std::vector<size_t> exits_;
};

}  // namespace

Jit::Jit(Machine& m) : m_(m) {
    capacity_ = 64ull << 20;
#if defined(_WIN32)
    buffer_ = static_cast<u8*>(VirtualAlloc(nullptr, capacity_, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
#else
    void* p = mmap(nullptr, capacity_, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    buffer_ = p == MAP_FAILED ? nullptr : static_cast<u8*>(p);
#endif
    if (!buffer_) throw std::runtime_error("cannot allocate the JIT code buffer");
    table_.resize(kTableSize);
    m_.hart.on_code_write = code_write_thunk;
    m_.hart.code_write_ctx = this;
    m_.bus->on_dma_write = [this](u64 paddr, size_t n) {
        Bus& bus = *m_.bus;
        for (u64 p = paddr & ~0xfffull; p < paddr + n; p += 4096)
            if (bus.in_ram(p) && bus.code_pages[(p - kRamBase) >> 12]) invalidate_page(p);
    };
}

Jit::~Jit() {
    m_.hart.on_code_write = nullptr;
    m_.bus->on_dma_write = nullptr;
#if defined(_WIN32)
    VirtualFree(buffer_, 0, MEM_RELEASE);
#else
    munmap(buffer_, capacity_);
#endif
}

void Jit::flush() {
    for (auto& entry : page_blocks_) m_.bus->code_pages[(entry.first - kRamBase) >> 12] = 0;
    page_blocks_.clear();
    by_paddr_.clear();
    blocks_.clear();
    for (Slot& s : table_) s = Slot();
    used_ = 0;
    flushes++;
}

void Jit::invalidate_page(u64 paddr) {
    u64 page = paddr & ~0xfffull;
    auto it = page_blocks_.find(page);
    if (it != page_blocks_.end()) {
        // The blocks' code stays in the buffer (one may be running) until the next flush.
        for (Block* b : it->second) {
            Slot& s = table_[(b->pc >> 1) & (kTableSize - 1)];
            if (s.block == b) s = Slot();
            auto p = by_paddr_.find(b->paddr);
            if (p != by_paddr_.end() && p->second == b) by_paddr_.erase(p);
        }
        page_blocks_.erase(it);
    }
    if (m_.bus->in_ram(page)) m_.bus->code_pages[(page - kRamBase) >> 12] = 0;
    invalidations++;
}

void Jit::mark_code_page(u64 paddr) {
    u64 page = paddr & ~0xfffull;
    u8& flag = m_.bus->code_pages[(page - kRamBase) >> 12];
    if (flag) return;
    flag = 1;
    // From now on no store may reach this page through the TLB.
    for (auto& mode : m_.hart.tlb)
        for (TlbEntry& e : mode[int(Access::kStore)])
            if (e.tag != ~0ull && e.paddr_page == page) e.tag = ~0ull;
}

Jit::Block* Jit::translate(u64 pc, u64 paddr) {
    if (used_ + kMaxBlockBytes > capacity_) flush();
    Emitter e;
    Translator t(e);
    t.prologue();
    const Bus& bus = *m_.bus;
    const u64 page = paddr & ~0xfffull;
    u64 cur = pc;
    u32 done = 0, n = 0;
    bool ended = false;
    while (n < kMaxBlock && !ended) {
        u64 pa = paddr + (cur - pc);
        if ((pa & ~0xfffull) != page) break;  // the next page may map elsewhere
        u32 lo = load_le<u16>(bus.ram_ptr(pa));
        u32 inst, raw, len;
        if ((lo & 3) == 3) {
            if ((pa & 0xfff) == 0xffe) {
                // Straddles the page boundary: the interpreter fetches it (the second half may fault).
                if (n == 0) {
                    t.call_step(cur, done);
                    n++;
                    ended = true;
                }
                break;
            }
            raw = inst = lo | (u32(load_le<u16>(bus.ram_ptr(pa + 2))) << 16);
            len = 4;
        } else {
            raw = lo;
            inst = expand_compressed(lo);
            len = 2;
        }
        n++;
        const u64 next = cur + len;
        if (inst == 0) {  // illegal
            t.call_step(cur, done);
            ended = true;
            break;
        }
        const u32 op = inst & 0x7f, rd = rd_of(inst), rs1 = rs1_of(inst), rs2 = rs2_of(inst);
        const u32 f3 = funct3_of(inst), f7 = funct7_of(inst);
        bool handled = true;
        switch (op) {
            case 0x37:  // LUI
                if (rd) {
                    e.mov_imm(RAX, u64(imm_u(inst)));
                    t.put(rd, RAX);
                }
                done++;
                break;
            case 0x17:  // AUIPC
                if (rd) {
                    e.mov_imm(RAX, cur + u64(imm_u(inst)));
                    t.put(rd, RAX);
                }
                done++;
                break;
            case 0x13: {  // OP-IMM
                const i32 imm = i32(imm_i(inst));
                const u8 sh = u8((inst >> 20) & 63);
                if ((f3 == 1 && (inst >> 26)) || (f3 == 5 && (inst >> 26) != 0 && (inst >> 26) != 0x10)) {
                    handled = false;
                    break;
                }
                if (rd == 0) {  // hints and nops
                    done++;
                    break;
                }
                t.get(RAX, rs1);
                switch (f3) {
                    case 0: if (imm) e.alu_imm(Emitter::ADD, RAX, imm); break;
                    case 1: e.shift_imm(Emitter::SHL, RAX, sh); break;
                    case 2:
                    case 3:
                        e.alu_imm(Emitter::CMP, RAX, imm);
                        e.setcc(f3 == 2 ? L : B, RAX);
                        e.movzx8(RAX, RAX);
                        break;
                    case 4: e.alu_imm(Emitter::XOR, RAX, imm); break;
                    case 5: e.shift_imm((inst >> 30) & 1 ? Emitter::SAR : Emitter::SHR, RAX, sh); break;
                    case 6: e.alu_imm(Emitter::OR, RAX, imm); break;
                    default: e.alu_imm(Emitter::AND, RAX, imm); break;
                }
                t.put(rd, RAX);
                done++;
                break;
            }
            case 0x1B: {  // OP-IMM-32
                const u8 sh = u8((inst >> 20) & 31);
                const u32 hi = inst >> 25;
                if (!(f3 == 0 || (f3 == 1 && hi == 0) || (f3 == 5 && (hi == 0 || hi == 0x20)))) {
                    handled = false;
                    break;
                }
                if (rd == 0) {
                    done++;
                    break;
                }
                t.get(RAX, rs1);
                if (f3 == 0) e.alu_imm(Emitter::ADD, RAX, i32(imm_i(inst)), false);
                else if (f3 == 1) e.shift_imm(Emitter::SHL, RAX, sh, false);
                else e.shift_imm(hi ? Emitter::SAR : Emitter::SHR, RAX, sh, false);
                e.movsxd(RAX, RAX);
                t.put(rd, RAX);
                done++;
                break;
            }
            case 0x33:
            case 0x3B: {  // OP, OP-32
                const bool w32 = op == 0x3B;
                if (f7 == 0x01) {  // M extension
                    if (w32 && (f3 == 1 || f3 == 2 || f3 == 3)) {
                        handled = false;
                        break;
                    }
                    if (rd == 0) {
                        done++;
                        break;
                    }
                    t.get(RAX, rs1);
                    t.get(RCX, rs2);
                    if (f3 == 0) {
                        e.imul(RAX, RCX, !w32);
                        if (w32) e.movsxd(RAX, RAX);
                    } else if (f3 == 1 || f3 == 3) {
                        if (f3 == 1) e.imul1(RCX);
                        else e.mul1(RCX);
                        e.mov(RAX, RDX);
                    } else if (f3 == 2) {
                        e.mov(kArg1, RCX);  // (kArg1 is never RAX; kArg0 may be RCX)
                        e.mov(kArg0, RAX);
                        e.call_abs(fn(&helper_mulhsu));
                    } else {
                        e.mov(kArg1, RCX);
                        e.mov(kArg0, RAX);
                        e.mov_imm(kArg2, f3 | (w32 ? 8 : 0));
                        e.call_abs(fn(&helper_div));
                    }
                    t.put(rd, RAX);
                    done++;
                    break;
                }
                const bool alt = f7 == 0x20;
                if (!(f7 == 0 || (alt && (f3 == 0 || f3 == 5))) || (w32 && !(f3 == 0 || f3 == 1 || f3 == 5))) {
                    handled = false;
                    break;
                }
                if (rd == 0) {
                    done++;
                    break;
                }
                t.get(RAX, rs1);
                t.get(RCX, rs2);
                const bool w = !w32;
                switch (f3) {
                    case 0: e.alu(alt ? Emitter::SUB : Emitter::ADD, RAX, RCX, w); break;
                    case 1: e.shift_cl(Emitter::SHL, RAX, w); break;
                    case 2:
                    case 3:
                        e.alu(Emitter::CMP, RAX, RCX);
                        e.setcc(f3 == 2 ? L : B, RAX);
                        e.movzx8(RAX, RAX);
                        break;
                    case 4: e.alu(Emitter::XOR, RAX, RCX); break;
                    case 5: e.shift_cl(alt ? Emitter::SAR : Emitter::SHR, RAX, w); break;
                    case 6: e.alu(Emitter::OR, RAX, RCX); break;
                    default: e.alu(Emitter::AND, RAX, RCX); break;
                }
                if (w32) e.movsxd(RAX, RAX);
                t.put(rd, RAX);
                done++;
                break;
            }
            case 0x03:  // loads
                if (f3 == 7) {
                    handled = false;
                    break;
                }
                t.load(cur, done, inst);
                break;
            case 0x23:  // stores
                if (f3 > 3) {
                    handled = false;
                    break;
                }
                t.store(cur, next, done, inst);
                break;
            case 0x0F:  // FENCE, FENCE.I: nothing to do (stores into translated code already invalidate it)
                if (f3 > 1) {
                    handled = false;
                    break;
                }
                done++;
                break;
            case 0x63: {  // branches
                static const Cond conds[8] = {E, NE, O, O, L, GE, B, AE};
                if (f3 == 2 || f3 == 3) {
                    handled = false;
                    break;
                }
                t.get(RAX, rs1);
                t.get(RCX, rs2);
                e.alu(Emitter::CMP, RAX, RCX);
                size_t taken = e.jcc(conds[f3]);
                t.exit(next, done + 1, 0);
                e.patch(taken, e.size());
                t.exit(cur + u64(imm_b(inst)), done + 1, 0);
                ended = true;
                break;
            }
            case 0x6F:  // JAL
                if (rd) {
                    e.mov_imm(RAX, next);
                    t.put(rd, RAX);
                }
                t.exit(cur + u64(imm_j(inst)), done + 1, 0);
                ended = true;
                break;
            case 0x67:  // JALR
                if (f3 != 0) {
                    handled = false;
                    break;
                }
                t.get(RAX, rs1);
                if (imm_i(inst)) e.alu_imm(Emitter::ADD, RAX, i32(imm_i(inst)));
                e.alu_imm(Emitter::AND, RAX, -2);
                e.mov(mem(RBX, kOffPc), RAX);
                if (rd) {
                    e.mov_imm(RCX, next);
                    t.put(rd, RCX);
                }
                t.add_instret(done + 1);
                e.mov_imm(RAX, 0);
                t.exit_jump();
                ended = true;
                break;
            default: handled = false; break;
        }
        // Everything else goes through the interpreter, one instruction at a time.
        if (!handled) t.call_exec(cur, done, inst, raw);
        cur = next;
    }
    if (!ended) t.exit(cur, done, 0);
    t.finish();

    if (used_ + e.size() > capacity_) flush();
    u8* dst = buffer_ + used_;
    std::memcpy(dst, e.code.data(), e.size());
    used_ += (e.size() + 15) & ~size_t(15);
    blocks_.push_back({pc, paddr, reinterpret_cast<BlockFn>(dst), n});
    Block* b = &blocks_.back();
    page_blocks_[page].push_back(b);
    by_paddr_[paddr] = b;
    mark_code_page(page);
    blocks_translated++;
    return b;
}

void Jit::run(u64 max_instructions) {
    Hart& h = m_.hart;
    const u64 start = h.instret;
    while (h.instret - start < max_instructions) {
        const u64 pc = h.pc;
        u64 paddr;
        const TlbEntry& te = h.tlb[h.tlb_fetch_mode][int(Access::kFetch)][(pc >> 12) & (kTlbSize - 1)];
        if (te.tag == (pc >> 12)) {
            paddr = te.paddr_page | (pc & 0xfff);
        } else {
            if (!h.translate(pc, Access::kFetch, paddr)) {
                m_.traps++;
                h.take_trap(h.trap_cause, h.trap_tval);
                return;
            }
            if (!m_.bus->in_ram(paddr, 2)) {
                // Code outside RAM (the boot ROM) is interpreted.
                bool check = step(h);
                if (h.trap_pending) {
                    m_.traps++;
                    h.take_trap(h.trap_cause, h.trap_tval);
                    return;
                }
                h.instret++;
                if (check) return;
                continue;
            }
            if (h.tlb_fetch_mode == 0) h.fill_identity(0, int(Access::kFetch), paddr);
        }
        Slot& s = table_[(pc >> 1) & (kTableSize - 1)];
        Block* b = s.block;
        if (s.pc != pc || s.paddr != paddr || !b) {
            auto it = by_paddr_.find(paddr);
            b = it != by_paddr_.end() && it->second->pc == pc ? it->second : translate(pc, paddr);
            s.pc = pc;
            s.paddr = paddr;
            s.block = b;
        }
        u64 r = b->fn(&h);
        blocks_executed++;
        if (h.trap_pending) {
            m_.traps++;
            h.take_trap(h.trap_cause, h.trap_tval);
            return;
        }
        if (r) return;
    }
}

}  // namespace rivet
