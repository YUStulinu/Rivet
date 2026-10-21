// Instruction fields and the expansion of compressed (RVC) instructions to their 32-bit equivalents.
#pragma once

#include "common.h"

namespace rivet {

inline u32 rd_of(u32 i) { return (i >> 7) & 31; }
inline u32 rs1_of(u32 i) { return (i >> 15) & 31; }
inline u32 rs2_of(u32 i) { return (i >> 20) & 31; }
inline u32 funct3_of(u32 i) { return (i >> 12) & 7; }
inline u32 funct7_of(u32 i) { return i >> 25; }
inline i64 imm_i(u32 i) { return i64(i32(i)) >> 20; }
inline i64 imm_s(u32 i) { return (i64(i32(i)) >> 25 << 5) | ((i >> 7) & 31); }
inline i64 imm_b(u32 i) {
    return (i64(i32(i)) >> 31 << 12) | (((i >> 7) & 1) << 11) | (((i >> 25) & 0x3f) << 5) | (((i >> 8) & 0xf) << 1);
}
inline i64 imm_u(u32 i) { return i64(i32(i & 0xfffff000u)); }
inline i64 imm_j(u32 i) {
    return (i64(i32(i)) >> 31 << 20) | (((i >> 12) & 0xff) << 12) | (((i >> 20) & 1) << 11) | (((i >> 21) & 0x3ff) << 1);
}

// The 32-bit instruction equivalent to the compressed one, or 0 if it is illegal or reserved.
u32 expand_compressed(u32 c);

}  // namespace rivet
