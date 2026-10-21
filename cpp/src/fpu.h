// The F and D extensions on the host FPU: IEEE-754 arithmetic with the RISC-V rounding modes, exception
// flags, NaN-boxing of singles and canonical NaNs.
//
// Rounding: RNE, RTZ, RDN and RUP map to the host's modes; RMM (nearest, ties away from zero) is exact for
// conversions to integers and rounds to nearest-even for arithmetic (the only deviation from the spec).
#pragma once

#include "common.h"

namespace rivet {

struct Hart;

namespace fpu {

constexpr u32 kCanonicalNaN32 = 0x7fc00000u;
constexpr u64 kCanonicalNaN64 = 0x7ff8000000000000ull;

inline u32 unbox32(u64 v) { return (v >> 32) == 0xffffffffu ? u32(v) : kCanonicalNaN32; }
inline u64 box32(u32 v) { return 0xffffffff00000000ull | v; }

// Executes an OP-FP / FMA instruction (opcodes 0x43, 0x47, 0x4B, 0x4F, 0x53). Returns false for an
// illegal instruction (bad rounding mode or encoding).
bool execute(Hart& h, u32 inst);

}  // namespace fpu
}  // namespace rivet
