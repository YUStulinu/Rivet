// Compiled with strict floating-point semantics (fenv access): the rounding mode is set per instruction
// and the host's exception flags become fflags.
#include "fpu.h"

#include <immintrin.h>

#include <bit>
#include <cfenv>
#include <cmath>
#include <limits>

#include "cpu.h"

// (GCC has no FENV_ACCESS pragma: -frounding-math gives the same guarantee.)
#if defined(_MSC_VER)
#pragma fenv_access(on)
#elif defined(__clang__)
#pragma STDC FENV_ACCESS ON
#endif

namespace rivet::fpu {

namespace {

enum : u32 { NV = 0x10, DZ = 0x08, OF = 0x04, UF = 0x02, NX = 0x01 };
enum : u32 { RNE = 0, RTZ = 1, RDN = 2, RUP = 3, RMM = 4, DYN = 7 };

u32 host_flags() {
    int e = std::fetestexcept(FE_ALL_EXCEPT);
    u32 f = 0;
    if (e & FE_INVALID) f |= NV;
    if (e & FE_DIVBYZERO) f |= DZ;
    if (e & FE_OVERFLOW) f |= OF;
    if (e & FE_UNDERFLOW) f |= UF;
    if (e & FE_INEXACT) f |= NX;
    return f;
}

int host_mode(u32 rm) {
    switch (rm) {
        case RTZ: return FE_TOWARDZERO;
        case RDN: return FE_DOWNWARD;
        case RUP: return FE_UPWARD;
        default: return FE_TONEAREST;  // RNE, and RMM for arithmetic
    }
}

// Sets the host rounding mode and clears the flags for the duration of one instruction.
struct Scope {
    Hart& h;
    int saved;
    Scope(Hart& hart, u32 rm) : h(hart) {
        saved = std::fegetround();
        std::fesetround(host_mode(rm));
        std::feclearexcept(FE_ALL_EXCEPT);
    }
    ~Scope() {
        h.fflags |= host_flags();
        std::fesetround(saved);
    }
};

// Exact division ties can only occur below the normal range. Factor out powers of two
// and test the quotient in half-units of the smallest subnormal, without changing fflags.
bool div_tie_down(u64 a, u64 b, int fraction, int bias) {
    const u64 hidden = 1ull << fraction;
    const int mask = 2 * bias + 1;
    int ea = static_cast<int>((a >> fraction) & mask);
    int eb = static_cast<int>((b >> fraction) & mask);
    if (ea == mask || eb == mask) return false;
    a = (a & (hidden - 1)) | (ea ? hidden : 0);
    b = (b & (hidden - 1)) | (eb ? hidden : 0);
    if (!a || !b) return false;
    int za = std::countr_zero(a), zb = std::countr_zero(b);
    if ((ea ? ea : 1) + za + bias + fraction != (eb ? eb : 1) + zb) return false;
    a >>= za;
    b >>= zb;
    // A quotient of 4k+1 half-units rounds to 2k under RNE and 2k+1 under RMM.
    return a % b == 0 && (a / b) % 4 == 1;
}

float f32(u32 bits) {
    float v;
    std::memcpy(&v, &bits, 4);
    return v;
}
double f64(u64 bits) {
    double v;
    std::memcpy(&v, &bits, 8);
    return v;
}
u32 bits32(float v) {
    u32 b;
    std::memcpy(&b, &v, 4);
    return b;
}
u64 bits64(double v) {
    u64 b;
    std::memcpy(&b, &v, 8);
    return b;
}

bool is_nan32(u32 b) { return (b & 0x7f800000) == 0x7f800000 && (b & 0x7fffff); }
bool is_nan64(u64 b) { return (b & 0x7ff0000000000000ull) == 0x7ff0000000000000ull && (b & 0xfffffffffffffull); }
bool is_snan32(u32 b) { return is_nan32(b) && !(b & 0x400000); }
bool is_snan64(u64 b) { return is_nan64(b) && !(b & 0x8000000000000ull); }

u32 canon32(float v) { return std::isnan(v) ? kCanonicalNaN32 : bits32(v); }
u64 canon64(double v) { return std::isnan(v) ? kCanonicalNaN64 : bits64(v); }

float fma32(float a, float b, float c) { return _mm_cvtss_f32(_mm_fmadd_ss(_mm_set_ss(a), _mm_set_ss(b), _mm_set_ss(c))); }
double fma64(double a, double b, double c) { return _mm_cvtsd_f64(_mm_fmadd_sd(_mm_set_sd(a), _mm_set_sd(b), _mm_set_sd(c))); }

u32 classify(bool neg, bool inf, bool zero, bool sub, bool nan, bool snan) {
    if (nan) return snan ? 1u << 8 : 1u << 9;
    if (inf) return neg ? 1u << 0 : 1u << 7;
    if (zero) return neg ? 1u << 3 : 1u << 4;
    if (sub) return neg ? 1u << 2 : 1u << 5;
    return neg ? 1u << 1 : 1u << 6;
}

// Rounds to an integral value in the RISC-V mode (exact for RMM).
double round_int(double v, u32 rm) {
    switch (rm) {
        case RTZ: return std::trunc(v);
        case RDN: return std::floor(v);
        case RUP: return std::ceil(v);
        case RMM: return std::round(v);
        default: return std::nearbyint(v);  // the host mode is RNE here
    }
}

// Float to integer with saturation: NaN and overflow give the bounds and NV; inexact gives NX.
template <class I>
u64 to_int(Hart& h, double v, u32 rm, bool nan) {
    using L = std::numeric_limits<I>;
    if (nan) {
        h.fflags |= NV;
        return u64(I(L::max()));
    }
    double r = round_int(v, rm);
    // The bounds as doubles: max+1 is a power of two, exactly representable.
    double lo = double(L::min()), hi_excl = std::is_signed_v<I> ? -double(L::min()) : 2.0 * (double(L::max() / 2) + 1);
    if (r < lo || r >= hi_excl) {
        h.fflags |= NV;
        return u64(I(r < lo ? L::min() : L::max()));
    }
    if (r != v) h.fflags |= NX;
    I out = I(r);
    return u64(out);
}

// u64 to double/float with correct rounding in the current mode (the high bit needs care).
double u64_to_f64(u64 v) {
    if (i64(v) >= 0) return double(i64(v));
    u64 half = (v >> 1) | (v & 1);  // keep a sticky bit
    return double(i64(half)) * 2.0;
}
float u64_to_f32(u64 v) {
    if (i64(v) >= 0) return float(i64(v));
    u64 half = (v >> 1) | (v & 1);
    return float(i64(half)) * 2.0f;
}

}  // namespace

bool execute(Hart& h, u32 inst) {
    u32 opcode = inst & 0x7f;
    u32 rd = (inst >> 7) & 31, rs1 = (inst >> 15) & 31, rs2 = (inst >> 20) & 31, rs3 = inst >> 27;
    u32 funct3 = (inst >> 12) & 7;
    u32 rm = funct3 == DYN ? h.frm : funct3;
    if (!h.fs_enabled()) return false;

    // Fused multiply-add family.
    if (opcode == 0x43 || opcode == 0x47 || opcode == 0x4B || opcode == 0x4F) {
        u32 fmt = (inst >> 25) & 3;
        if (rm > RMM || fmt > 1) return false;
        bool neg_prod = opcode == 0x4B || opcode == 0x4F, neg_add = opcode == 0x47 || opcode == 0x4F;
        Scope s(h, rm);
        if (fmt == 0) {
            float a = f32(unbox32(h.f[rs1])), b = f32(unbox32(h.f[rs2])), c = f32(unbox32(h.f[rs3]));
            if (neg_prod) a = -a;
            if (neg_add) c = -c;
            h.f[rd] = box32(canon32(fma32(a, b, c)));
        } else {
            double a = f64(h.f[rs1]), b = f64(h.f[rs2]), c = f64(h.f[rs3]);
            if (neg_prod) a = -a;
            if (neg_add) c = -c;
            h.f[rd] = canon64(fma64(a, b, c));
        }
        h.set_fs_dirty();
        return true;
    }
    if (opcode != 0x53) return false;
    u32 funct7 = inst >> 25;
    bool dbl = funct7 & 1;
    u32 op = funct7 >> 2;
    u32 a32 = unbox32(h.f[rs1]), b32 = unbox32(h.f[rs2]);
    u64 a64 = h.f[rs1], b64 = h.f[rs2];

    auto write_f32 = [&](u32 v) {
        h.f[rd] = box32(v);
        h.set_fs_dirty();
    };
    auto write_f64 = [&](u64 v) {
        h.f[rd] = v;
        h.set_fs_dirty();
    };
    auto write_x = [&](u64 v) {
        if (rd) h.x[rd] = v;
    };

    switch (op) {
        case 0x00:  // FADD
        case 0x01:  // FSUB
        case 0x02:  // FMUL
        case 0x03: {  // FDIV
            if (rm > RMM || (funct7 & 2)) return false;
            Scope s(h, rm);
            if (!dbl) {
                float a = f32(a32), b = f32(b32), r = op == 0 ? a + b : op == 1 ? a - b : op == 2 ? a * b : a / b;
                write_f32(canon32(r) + (op == 3 && rm == RMM && div_tie_down(a32, b32, 23, 127)));
            } else {
                double a = f64(a64), b = f64(b64), r = op == 0 ? a + b : op == 1 ? a - b : op == 2 ? a * b : a / b;
                write_f64(canon64(r) + (op == 3 && rm == RMM && div_tie_down(a64, b64, 52, 1023)));
            }
            return true;
        }
        case 0x0B: {  // FSQRT
            if (rm > RMM || rs2 != 0 || (funct7 & 2)) return false;
            Scope s(h, rm);
            if (!dbl) write_f32(canon32(_mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(f32(a32))))));
            else write_f64(canon64(_mm_cvtsd_f64(_mm_sqrt_sd(_mm_setzero_pd(), _mm_set_sd(f64(a64))))));
            return true;
        }
        case 0x04: {  // FSGNJ, FSGNJN, FSGNJX
            if (funct3 > 2 || (funct7 & 2)) return false;
            if (!dbl) {
                u32 sign = funct3 == 0 ? (b32 & 0x80000000u) : funct3 == 1 ? (~b32 & 0x80000000u) : ((a32 ^ b32) & 0x80000000u);
                write_f32((a32 & 0x7fffffffu) | sign);
            } else {
                u64 m = 1ull << 63;
                u64 sign = funct3 == 0 ? (b64 & m) : funct3 == 1 ? (~b64 & m) : ((a64 ^ b64) & m);
                write_f64((a64 & ~m) | sign);
            }
            return true;
        }
        case 0x05: {  // FMIN, FMAX
            if (funct3 > 1 || (funct7 & 2)) return false;
            bool max = funct3 == 1;
            if (!dbl) {
                if (is_snan32(a32) || is_snan32(b32)) h.fflags |= NV;
                bool na = is_nan32(a32), nb = is_nan32(b32);
                u32 r;
                if (na && nb) r = kCanonicalNaN32;
                else if (na) r = b32;
                else if (nb) r = a32;
                else {
                    float a = f32(a32), b = f32(b32);
                    if (a == b) r = max ? (a32 & b32) : (a32 | b32);  // -0 < +0: the sign bit decides
                    else r = (max ? a > b : a < b) ? a32 : b32;
                }
                write_f32(r);
            } else {
                if (is_snan64(a64) || is_snan64(b64)) h.fflags |= NV;
                bool na = is_nan64(a64), nb = is_nan64(b64);
                u64 r;
                if (na && nb) r = kCanonicalNaN64;
                else if (na) r = b64;
                else if (nb) r = a64;
                else {
                    double a = f64(a64), b = f64(b64);
                    if (a == b) r = max ? (a64 & b64) : (a64 | b64);
                    else r = (max ? a > b : a < b) ? a64 : b64;
                }
                write_f64(r);
            }
            return true;
        }
        case 0x08: {  // FCVT.S.D (funct7 0x20, rs2 1) and FCVT.D.S (funct7 0x21, rs2 0)
            if (rm > RMM) return false;
            Scope s(h, rm);
            if (funct7 == 0x20 && rs2 == 1) {
                write_f32(canon32(float(f64(a64))));
            } else if (funct7 == 0x21 && rs2 == 0) {
                write_f64(canon64(double(f32(a32))));
            } else {
                return false;
            }
            return true;
        }
        case 0x14: {  // FLE, FLT, FEQ
            if (funct3 > 2 || (funct7 & 2)) return false;
            bool r;
            if (!dbl) {
                bool nan = is_nan32(a32) || is_nan32(b32);
                if (funct3 == 2 ? (is_snan32(a32) || is_snan32(b32)) : nan) h.fflags |= NV;
                float a = f32(a32), b = f32(b32);
                r = !nan && (funct3 == 0 ? a <= b : funct3 == 1 ? a < b : a == b);
            } else {
                bool nan = is_nan64(a64) || is_nan64(b64);
                if (funct3 == 2 ? (is_snan64(a64) || is_snan64(b64)) : nan) h.fflags |= NV;
                double a = f64(a64), b = f64(b64);
                r = !nan && (funct3 == 0 ? a <= b : funct3 == 1 ? a < b : a == b);
            }
            write_x(r ? 1 : 0);
            return true;
        }
        case 0x18: {  // FCVT.W/WU/L/LU from float
            if (rm > RMM || rs2 > 3 || (funct7 & 2)) return false;
            double v = dbl ? f64(a64) : double(f32(a32));
            bool nan = dbl ? is_nan64(a64) : is_nan32(a32);
            u64 r;
            switch (rs2) {
                case 0: r = u64(i64(i32(to_int<i32>(h, v, rm, nan)))); break;
                case 1: r = u64(i64(i32(u32(to_int<u32>(h, v, rm, nan))))); break;  // sign-extended
                case 2: r = to_int<i64>(h, v, rm, nan); break;
                default: r = to_int<u64>(h, v, rm, nan); break;
            }
            write_x(r);
            return true;
        }
        case 0x1A: {  // FCVT.S/D from W/WU/L/LU
            if (rm > RMM || rs2 > 3 || (funct7 & 2)) return false;
            Scope s(h, rm);
            u64 x = h.x[rs1];
            if (!dbl) {
                float r;
                switch (rs2) {
                    case 0: r = float(i32(x)); break;
                    case 1: r = float(i64(u32(x))); break;
                    case 2: r = float(i64(x)); break;
                    default: r = u64_to_f32(x); break;
                }
                write_f32(bits32(r));
            } else {
                double r;
                switch (rs2) {
                    case 0: r = double(i32(x)); break;
                    case 1: r = double(u32(x)); break;
                    case 2: r = double(i64(x)); break;
                    default: r = u64_to_f64(x); break;
                }
                write_f64(bits64(r));
            }
            return true;
        }
        case 0x1C: {  // FMV.X.W/D (rm 0), FCLASS (rm 1)
            if (rs2 != 0 || (funct7 & 2)) return false;
            if (funct3 == 0) {
                write_x(dbl ? a64 : u64(i64(i32(u32(h.f[rs1])))));
            } else if (funct3 == 1) {
                if (!dbl) {
                    u32 e = (a32 >> 23) & 0xff, m = a32 & 0x7fffff;
                    write_x(classify(a32 >> 31, e == 0xff && !m, e == 0 && !m, e == 0 && m, e == 0xff && m, is_snan32(a32)));
                } else {
                    u64 e = (a64 >> 52) & 0x7ff, m = a64 & 0xfffffffffffffull;
                    write_x(classify(a64 >> 63, e == 0x7ff && !m, e == 0 && !m, e == 0 && m, e == 0x7ff && m, is_snan64(a64)));
                }
            } else {
                return false;
            }
            return true;
        }
        case 0x1E: {  // FMV.W.X / FMV.D.X
            if (rs2 != 0 || funct3 != 0 || (funct7 & 2)) return false;
            if (!dbl) write_f32(u32(h.x[rs1]));
            else write_f64(h.x[rs1]);
            return true;
        }
        default: return false;
    }
}

}  // namespace rivet::fpu
