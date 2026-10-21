#include "decode.h"

namespace rivet {

namespace {

u32 r_type(u32 f7, u32 rs2, u32 rs1, u32 f3, u32 rd, u32 op) { return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op; }
u32 i_type(i64 imm, u32 rs1, u32 f3, u32 rd, u32 op) { return (u32(imm & 0xfff) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op; }
u32 s_type(i64 imm, u32 rs2, u32 rs1, u32 f3, u32 op) {
    u32 u = u32(imm & 0xfff);
    return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((u & 31) << 7) | op;
}
u32 b_type(i64 imm, u32 rs2, u32 rs1, u32 f3) {
    u32 u = u32(imm & 0x1fff);
    return (((u >> 12) & 1) << 31) | (((u >> 5) & 0x3f) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (((u >> 1) & 0xf) << 8) |
           (((u >> 11) & 1) << 7) | 0x63;
}
u32 j_type(i64 imm, u32 rd) {
    u32 u = u32(imm & 0x1fffff);
    return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3ff) << 21) | (((u >> 11) & 1) << 20) | (((u >> 12) & 0xff) << 12) | (rd << 7) | 0x6f;
}
u32 b(u32 x, int hi, int lo) { return (x >> lo) & ((1u << (hi - lo + 1)) - 1); }

}  // namespace

u32 expand_compressed(u32 c) {
    u32 op = c & 3, f3 = (c >> 13) & 7;
    u32 rd = b(c, 11, 7), rs2 = b(c, 6, 2);
    u32 rdp = b(c, 4, 2) + 8, rs1p = b(c, 9, 7) + 8;
    i64 imm6 = sext((b(c, 12, 12) << 5) | b(c, 6, 2), 6);
    switch (op) {
        case 0:
            switch (f3) {
                case 0: {  // C.ADDI4SPN
                    u32 imm = (b(c, 12, 11) << 4) | (b(c, 10, 7) << 6) | (b(c, 6, 6) << 2) | (b(c, 5, 5) << 3);
                    if (!imm) return 0;
                    return i_type(imm, 2, 0, rdp, 0x13);
                }
                case 1: return i_type((b(c, 12, 10) << 3) | (b(c, 6, 5) << 6), rs1p, 3, rdp, 0x07);  // C.FLD
                case 2: return i_type((b(c, 12, 10) << 3) | (b(c, 6, 6) << 2) | (b(c, 5, 5) << 6), rs1p, 2, rdp, 0x03);  // C.LW
                case 3: return i_type((b(c, 12, 10) << 3) | (b(c, 6, 5) << 6), rs1p, 3, rdp, 0x03);  // C.LD
                case 5: return s_type((b(c, 12, 10) << 3) | (b(c, 6, 5) << 6), rdp, rs1p, 3, 0x27);  // C.FSD
                case 6: return s_type((b(c, 12, 10) << 3) | (b(c, 6, 6) << 2) | (b(c, 5, 5) << 6), rdp, rs1p, 2, 0x23);  // C.SW
                case 7: return s_type((b(c, 12, 10) << 3) | (b(c, 6, 5) << 6), rdp, rs1p, 3, 0x23);  // C.SD
                default: return 0;
            }
        case 1:
            switch (f3) {
                case 0: return i_type(imm6, rd, 0, rd, 0x13);  // C.ADDI / C.NOP
                case 1:
                    if (rd == 0) return 0;
                    return i_type(imm6, rd, 0, rd, 0x1b);  // C.ADDIW
                case 2: return i_type(imm6, 0, 0, rd, 0x13);  // C.LI
                case 3:
                    if (rd == 2) {  // C.ADDI16SP
                        i64 imm = sext((b(c, 12, 12) << 9) | (b(c, 6, 6) << 4) | (b(c, 5, 5) << 6) | (b(c, 4, 3) << 7) | (b(c, 2, 2) << 5), 10);
                        if (!imm) return 0;
                        return i_type(imm, 2, 0, 2, 0x13);
                    } else {  // C.LUI
                        i64 imm = sext((b(c, 12, 12) << 17) | (b(c, 6, 2) << 12), 18);
                        if (!imm || rd == 0) return 0;
                        return (u32(imm) & 0xfffff000u) | (rd << 7) | 0x37;
                    }
                case 4: {
                    u32 f2 = b(c, 11, 10);
                    u32 shamt = (b(c, 12, 12) << 5) | b(c, 6, 2);
                    if (f2 == 0) return i_type(shamt, rs1p, 5, rs1p, 0x13);  // C.SRLI
                    if (f2 == 1) return i_type(shamt | 0x400, rs1p, 5, rs1p, 0x13);  // C.SRAI
                    if (f2 == 2) return i_type(imm6, rs1p, 7, rs1p, 0x13);  // C.ANDI
                    u32 f = b(c, 6, 5);
                    if (!b(c, 12, 12)) {
                        static const u32 f3s[4] = {0, 4, 6, 7};  // SUB, XOR, OR, AND
                        return r_type(f == 0 ? 0x20 : 0, rdp, rs1p, f3s[f], rs1p, 0x33);
                    }
                    if (f == 0) return r_type(0x20, rdp, rs1p, 0, rs1p, 0x3b);  // C.SUBW
                    if (f == 1) return r_type(0, rdp, rs1p, 0, rs1p, 0x3b);  // C.ADDW
                    return 0;
                }
                case 5: {  // C.J
                    i64 off = sext((b(c, 12, 12) << 11) | (b(c, 11, 11) << 4) | (b(c, 10, 9) << 8) | (b(c, 8, 8) << 10) | (b(c, 7, 7) << 6) |
                                       (b(c, 6, 6) << 7) | (b(c, 5, 3) << 1) | (b(c, 2, 2) << 5),
                                   12);
                    return j_type(off, 0);
                }
                default: {  // C.BEQZ / C.BNEZ
                    i64 off = sext((b(c, 12, 12) << 8) | (b(c, 11, 10) << 3) | (b(c, 6, 5) << 6) | (b(c, 4, 3) << 1) | (b(c, 2, 2) << 5), 9);
                    return b_type(off, 0, rs1p, f3 == 6 ? 0 : 1);
                }
            }
        case 2:
            switch (f3) {
                case 0: return i_type((b(c, 12, 12) << 5) | b(c, 6, 2), rd, 1, rd, 0x13);  // C.SLLI
                case 1: return i_type((b(c, 12, 12) << 5) | (b(c, 6, 5) << 3) | (b(c, 4, 2) << 6), 2, 3, rd, 0x07);  // C.FLDSP
                case 2:
                    if (rd == 0) return 0;
                    return i_type((b(c, 12, 12) << 5) | (b(c, 6, 4) << 2) | (b(c, 3, 2) << 6), 2, 2, rd, 0x03);  // C.LWSP
                case 3:
                    if (rd == 0) return 0;
                    return i_type((b(c, 12, 12) << 5) | (b(c, 6, 5) << 3) | (b(c, 4, 2) << 6), 2, 3, rd, 0x03);  // C.LDSP
                case 4:
                    if (!b(c, 12, 12)) {
                        if (rs2 == 0) {
                            if (rd == 0) return 0;
                            return i_type(0, rd, 0, 0, 0x67);  // C.JR
                        }
                        return r_type(0, rs2, 0, 0, rd, 0x33);  // C.MV
                    }
                    if (rs2 == 0) {
                        if (rd == 0) return 0x00100073;  // C.EBREAK
                        return i_type(0, rd, 0, 1, 0x67);  // C.JALR
                    }
                    return r_type(0, rs2, rd, 0, rd, 0x33);  // C.ADD
                case 5: return s_type((b(c, 12, 10) << 3) | (b(c, 9, 7) << 6), rs2, 2, 3, 0x27);  // C.FSDSP
                case 6: return s_type((b(c, 12, 9) << 2) | (b(c, 8, 7) << 6), rs2, 2, 2, 0x23);  // C.SWSP
                default: return s_type((b(c, 12, 10) << 3) | (b(c, 9, 7) << 6), rs2, 2, 3, 0x23);  // C.SDSP
            }
        default: return 0;
    }
}

}  // namespace rivet
