#include "interp.h"

#include "decode.h"
#include "fpu.h"

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace rivet {

namespace {

inline u64 mulhu(u64 a, u64 b) {
#if defined(_MSC_VER)
    return __umulh(a, b);
#else
    return u64((unsigned __int128)a * b >> 64);
#endif
}
inline i64 mulh(i64 a, i64 b) {
#if defined(_MSC_VER)
    return __mulh(a, b);
#else
    return i64((__int128)a * b >> 64);
#endif
}
inline i64 mulhsu(i64 a, u64 b) {
    // a * b with a signed: the unsigned high part, corrected by b if a is negative.
    u64 hi = mulhu(u64(a), b);
    return i64(a < 0 ? hi - b : hi);
}

inline i64 div_s(i64 a, i64 b) {
    if (b == 0) return -1;
    if (a == INT64_MIN && b == -1) return a;
    return a / b;
}
inline u64 div_u(u64 a, u64 b) { return b == 0 ? ~0ull : a / b; }
inline i64 rem_s(i64 a, i64 b) {
    if (b == 0) return a;
    if (a == INT64_MIN && b == -1) return 0;
    return a % b;
}
inline u64 rem_u(u64 a, u64 b) { return b == 0 ? a : a % b; }
inline i32 divw(i32 a, i32 b) {
    if (b == 0) return -1;
    if (a == INT32_MIN && b == -1) return a;
    return a / b;
}
inline i32 remw(i32 a, i32 b) {
    if (b == 0) return a;
    if (a == INT32_MIN && b == -1) return 0;
    return a % b;
}

#define ILLEGAL()                       \
    do {                                \
        h.raise(kIllegalInst, raw);     \
        return false;                   \
    } while (0)

// AMO operations (funct5).
template <class T>
T amo_op(u32 f5, T old, T src) {
    using S = std::make_signed_t<T>;
    switch (f5) {
        case 0x01: return src;            // AMOSWAP
        case 0x00: return T(old + src);   // AMOADD
        case 0x04: return old ^ src;      // AMOXOR
        case 0x0C: return old & src;      // AMOAND
        case 0x08: return old | src;      // AMOOR
        case 0x10: return S(old) < S(src) ? old : src;  // AMOMIN
        case 0x14: return S(old) > S(src) ? old : src;  // AMOMAX
        case 0x18: return old < src ? old : src;        // AMOMINU
        default: return old > src ? old : src;          // AMOMAXU (0x1C)
    }
}

bool atomic(Hart& h, u32 inst, u32 raw) {
    u32 f3 = funct3_of(inst), f5 = inst >> 27, rd = rd_of(inst);
    if (f3 != 2 && f3 != 3) ILLEGAL();
    int size = f3 == 2 ? 4 : 8;
    u64 addr = h.x[rs1_of(inst)];
    u64 src = h.x[rs2_of(inst)];
    if (f5 == 0x02) {  // LR
        if (rs2_of(inst) != 0) ILLEGAL();
        if (addr & u64(size - 1)) {
            h.raise(kLoadMisaligned, addr);
            return false;
        }
        u64 paddr;
        if (!h.translate(addr, Access::kLoad, paddr, false)) return false;
        if (!h.bus->in_ram(paddr, u64(size))) {
            h.raise(kLoadAccessFault, addr);
            return false;
        }
        u64 v = size == 4 ? u64(i64(load_le<i32>(h.bus->ram_ptr(paddr)))) : load_le<u64>(h.bus->ram_ptr(paddr));
        h.reservation = paddr;
        if (rd) h.x[rd] = v;
        return false;
    }
    if (f5 == 0x03) {  // SC
        if (addr & u64(size - 1)) {
            h.raise(kStoreMisaligned, addr);
            return false;
        }
        u8* host;
        u64 paddr;
        if (!h.translate(addr, Access::kStore, paddr, false)) return false;
        if (!h.amo_address(addr, size, host)) return false;
        bool ok = h.reservation == paddr;
        h.reservation = ~0ull;
        if (ok) {
            if (size == 4) store_le<u32>(host, u32(src));
            else store_le<u64>(host, src);
        }
        if (rd) h.x[rd] = ok ? 0 : 1;
        return false;
    }
    switch (f5) {
        case 0x00: case 0x01: case 0x04: case 0x08: case 0x0C: case 0x10: case 0x14: case 0x18: case 0x1C: break;
        default: ILLEGAL();
    }
    u8* host;
    if (!h.amo_address(addr, size, host)) return false;
    u64 result;
    if (size == 4) {
        u32 old = load_le<u32>(host);
        store_le<u32>(host, amo_op<u32>(f5, old, u32(src)));
        result = u64(i64(i32(old)));
    } else {
        u64 old = load_le<u64>(host);
        store_le<u64>(host, amo_op<u64>(f5, old, src));
        result = old;
    }
    if (rd) h.x[rd] = result;
    return false;
}

bool system(Hart& h, u32 inst, u32 len, u32 raw) {
    u32 f3 = funct3_of(inst), rd = rd_of(inst), rs1 = rs1_of(inst);
    if (f3 == 0) {
        u32 f12 = inst >> 20;
        if (inst == 0x00000073) {  // ECALL
            h.raise(h.priv == kUser ? kEcallU : h.priv == kSupervisor ? kEcallS : kEcallM, 0);
            return false;
        }
        if (inst == 0x00100073) {  // EBREAK
            h.raise(kBreakpoint, h.pc);
            return false;
        }
        if (inst == 0x30200073) {  // MRET
            if (h.priv < kMachine) ILLEGAL();
            h.mret();
            return true;
        }
        if (inst == 0x10200073) {  // SRET
            if (h.priv < kSupervisor || (h.priv == kSupervisor && (h.mstatus & ms::TSR))) ILLEGAL();
            h.sret();
            return true;
        }
        if (inst == 0x10500073) {  // WFI
            if (h.priv == kUser || (h.priv == kSupervisor && (h.mstatus & ms::TW))) ILLEGAL();
            h.pc += len;
            h.wfi = true;
            return true;
        }
        if ((f12 >> 5) == 0x09 && rd == 0) {  // SFENCE.VMA
            if (h.priv == kUser || (h.priv == kSupervisor && (h.mstatus & ms::TVM))) ILLEGAL();
            h.flush_tlb();
            h.pc += len;
            return true;
        }
        ILLEGAL();
    }
    if (f3 == 4) ILLEGAL();
    u32 csr = inst >> 20;
    bool imm = f3 & 4;
    u64 src = imm ? rs1 : h.x[rs1];
    u32 kind = f3 & 3;  // 1 RW, 2 RS, 3 RC
    u64 old = 0;
    // CSRRW with rd = x0 does not read; CSRRS/C with rs1 = x0 (or uimm 0) do not write.
    bool do_read = !(kind == 1 && rd == 0);
    bool do_write = kind == 1 || rs1 != 0;
    if (do_read || do_write) {
        if (!h.csr_read(csr, old)) ILLEGAL();
    }
    if (do_write) {
        u64 nv = kind == 1 ? src : kind == 2 ? (old | src) : (old & ~src);
        if (!h.csr_write(csr, nv)) ILLEGAL();
    }
    if (rd) h.x[rd] = old;
    h.pc += len;
    return do_write;
}

}  // namespace

bool execute(Hart& h, u32 inst, u32 len, u32 raw) {
    u64* x = h.x;
    u32 rd = rd_of(inst), rs1 = rs1_of(inst), rs2 = rs2_of(inst), f3 = funct3_of(inst);
    u64 next = h.pc + len;
    u64 a = x[rs1], bv = x[rs2];
    u64 result = 0;
    switch (inst & 0x7f) {
        case 0x37: result = u64(imm_u(inst)); break;  // LUI
        case 0x17: result = h.pc + u64(imm_u(inst)); break;  // AUIPC
        case 0x6F: {  // JAL
            u64 target = h.pc + u64(imm_j(inst));
            result = next;
            next = target;
            break;
        }
        case 0x67: {  // JALR
            if (f3 != 0) ILLEGAL();
            u64 target = (a + u64(imm_i(inst))) & ~1ull;
            result = next;
            next = target;
            break;
        }
        case 0x63: {  // branches
            bool take;
            switch (f3) {
                case 0: take = a == bv; break;
                case 1: take = a != bv; break;
                case 4: take = i64(a) < i64(bv); break;
                case 5: take = i64(a) >= i64(bv); break;
                case 6: take = a < bv; break;
                case 7: take = a >= bv; break;
                default: ILLEGAL();
            }
            if (take) next = h.pc + u64(imm_b(inst));
            h.pc = next;
            return false;
        }
        case 0x03: {  // loads
            u64 addr = a + u64(imm_i(inst));
            switch (f3) {
                case 0: { u8 v; if (!h.load(addr, v)) return false; result = u64(i64(i8(v))); break; }
                case 1: { u16 v; if (!h.load(addr, v)) return false; result = u64(i64(i16(v))); break; }
                case 2: { u32 v; if (!h.load(addr, v)) return false; result = u64(i64(i32(v))); break; }
                case 3: { u64 v; if (!h.load(addr, v)) return false; result = v; break; }
                case 4: { u8 v; if (!h.load(addr, v)) return false; result = v; break; }
                case 5: { u16 v; if (!h.load(addr, v)) return false; result = v; break; }
                case 6: { u32 v; if (!h.load(addr, v)) return false; result = v; break; }
                default: ILLEGAL();
            }
            break;
        }
        case 0x23: {  // stores
            u64 addr = a + u64(imm_s(inst));
            bool ok;
            switch (f3) {
                case 0: ok = h.store<u8>(addr, u8(bv)); break;
                case 1: ok = h.store<u16>(addr, u16(bv)); break;
                case 2: ok = h.store<u32>(addr, u32(bv)); break;
                case 3: ok = h.store<u64>(addr, bv); break;
                default: ILLEGAL();
            }
            if (!ok) return false;
            h.pc = next;
            return false;
        }
        case 0x13: {  // OP-IMM
            i64 imm = imm_i(inst);
            u32 shamt = (inst >> 20) & 63;
            switch (f3) {
                case 0: result = a + u64(imm); break;
                case 2: result = i64(a) < imm ? 1 : 0; break;
                case 3: result = a < u64(imm) ? 1 : 0; break;
                case 4: result = a ^ u64(imm); break;
                case 6: result = a | u64(imm); break;
                case 7: result = a & u64(imm); break;
                case 1:
                    if (inst >> 26) ILLEGAL();
                    result = a << shamt;
                    break;
                default:  // 5
                    if ((inst >> 26) == 0) result = a >> shamt;
                    else if ((inst >> 26) == 0x10) result = u64(i64(a) >> shamt);
                    else ILLEGAL();
                    break;
            }
            break;
        }
        case 0x1B: {  // OP-IMM-32
            u32 shamt = (inst >> 20) & 31;
            switch (f3) {
                case 0: result = u64(i64(i32(u32(a + u64(imm_i(inst)))))); break;
                case 1:
                    if (inst >> 25) ILLEGAL();
                    result = u64(i64(i32(u32(a) << shamt)));
                    break;
                case 5:
                    if ((inst >> 25) == 0) result = u64(i64(i32(u32(a) >> shamt)));
                    else if ((inst >> 25) == 0x20) result = u64(i64(i32(a) >> shamt));
                    else ILLEGAL();
                    break;
                default: ILLEGAL();
            }
            break;
        }
        case 0x33: {  // OP
            u32 f7 = funct7_of(inst);
            if (f7 == 0x01) {
                switch (f3) {
                    case 0: result = a * bv; break;
                    case 1: result = u64(mulh(i64(a), i64(bv))); break;
                    case 2: result = u64(mulhsu(i64(a), bv)); break;
                    case 3: result = mulhu(a, bv); break;
                    case 4: result = u64(div_s(i64(a), i64(bv))); break;
                    case 5: result = div_u(a, bv); break;
                    case 6: result = u64(rem_s(i64(a), i64(bv))); break;
                    default: result = rem_u(a, bv); break;
                }
            } else if (f7 == 0) {
                switch (f3) {
                    case 0: result = a + bv; break;
                    case 1: result = a << (bv & 63); break;
                    case 2: result = i64(a) < i64(bv) ? 1 : 0; break;
                    case 3: result = a < bv ? 1 : 0; break;
                    case 4: result = a ^ bv; break;
                    case 5: result = a >> (bv & 63); break;
                    case 6: result = a | bv; break;
                    default: result = a & bv; break;
                }
            } else if (f7 == 0x20 && f3 == 0) {
                result = a - bv;
            } else if (f7 == 0x20 && f3 == 5) {
                result = u64(i64(a) >> (bv & 63));
            } else {
                ILLEGAL();
            }
            break;
        }
        case 0x3B: {  // OP-32
            u32 f7 = funct7_of(inst);
            u32 a32 = u32(a), b32 = u32(bv);
            if (f7 == 0x01) {
                switch (f3) {
                    case 0: result = u64(i64(i32(a32 * b32))); break;
                    case 4: result = u64(i64(divw(i32(a32), i32(b32)))); break;
                    case 5: result = u64(i64(i32(b32 == 0 ? ~0u : a32 / b32))); break;
                    case 6: result = u64(i64(remw(i32(a32), i32(b32)))); break;
                    case 7: result = u64(i64(i32(b32 == 0 ? a32 : a32 % b32))); break;
                    default: ILLEGAL();
                }
            } else if (f7 == 0) {
                switch (f3) {
                    case 0: result = u64(i64(i32(a32 + b32))); break;
                    case 1: result = u64(i64(i32(a32 << (b32 & 31)))); break;
                    case 5: result = u64(i64(i32(a32 >> (b32 & 31)))); break;
                    default: ILLEGAL();
                }
            } else if (f7 == 0x20) {
                if (f3 == 0) result = u64(i64(i32(a32 - b32)));
                else if (f3 == 5) result = u64(i64(i32(a32) >> (b32 & 31)));
                else ILLEGAL();
            } else {
                ILLEGAL();
            }
            break;
        }
        case 0x0F:  // FENCE, FENCE.I (no caches to maintain; the JIT invalidates on stores)
            if (f3 > 1) ILLEGAL();
            h.pc = next;
            return f3 == 1;
        case 0x73: return system(h, inst, len, raw);
        case 0x2F:
            if (!atomic(h, inst, raw) && h.trap_pending) return false;
            h.pc = next;
            return false;
        case 0x07: {  // FLW, FLD
            if (!h.fs_enabled() || (f3 != 2 && f3 != 3)) ILLEGAL();
            u64 addr = a + u64(imm_i(inst));
            if (f3 == 2) {
                u32 v;
                if (!h.load(addr, v)) return false;
                h.f[rd] = fpu::box32(v);
            } else {
                u64 v;
                if (!h.load(addr, v)) return false;
                h.f[rd] = v;
            }
            h.set_fs_dirty();
            h.pc = next;
            return false;
        }
        case 0x27: {  // FSW, FSD
            if (!h.fs_enabled() || (f3 != 2 && f3 != 3)) ILLEGAL();
            u64 addr = a + u64(imm_s(inst));
            bool ok = f3 == 2 ? h.store<u32>(addr, u32(h.f[rs2])) : h.store<u64>(addr, h.f[rs2]);
            if (!ok) return false;
            h.pc = next;
            return false;
        }
        case 0x43: case 0x47: case 0x4B: case 0x4F: case 0x53:
            if (!fpu::execute(h, inst)) ILLEGAL();
            h.pc = next;
            return false;
        default: ILLEGAL();
    }
    if (rd) x[rd] = result;
    h.pc = next;
    return false;
}

bool step(Hart& h) {
    u32 lo;
    if (h.pc & 1) {
        h.raise(kInstMisaligned, h.pc);
        return false;
    }
    if (!h.fetch16(h.pc, lo)) return false;
    if ((lo & 3) != 3) {
        u32 inst = expand_compressed(lo);
        if (!inst) {
            h.raise(kIllegalInst, lo);
            return false;
        }
        return execute(h, inst, 2, lo);
    }
    u32 hi;
    if ((h.pc & 0xfff) == 0xffe) {
        // The instruction straddles a page: fetch the second half separately (it may fault).
        if (!h.fetch16(h.pc + 2, hi)) {
            h.trap_tval = h.pc + 2;
            return false;
        }
    } else {
        // Same page: already translated.
        if (!h.fetch16(h.pc + 2, hi)) return false;
    }
    u32 inst = lo | (hi << 16);
    return execute(h, inst, 4, inst);
}

}  // namespace rivet
