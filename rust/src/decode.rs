//! Instruction fields and the expansion of compressed (RVC) instructions to their 32-bit equivalents.

use crate::bits::sext;

#[inline(always)]
pub fn rd(i: u32) -> u32 {
    (i >> 7) & 31
}
#[inline(always)]
pub fn rs1(i: u32) -> u32 {
    (i >> 15) & 31
}
#[inline(always)]
pub fn rs2(i: u32) -> u32 {
    (i >> 20) & 31
}
#[inline(always)]
pub fn funct3(i: u32) -> u32 {
    (i >> 12) & 7
}
#[inline(always)]
pub fn funct7(i: u32) -> u32 {
    i >> 25
}
#[inline(always)]
pub fn imm_i(i: u32) -> i64 {
    (i as i32 as i64) >> 20
}
#[inline(always)]
pub fn imm_s(i: u32) -> i64 {
    (((i as i32 as i64) >> 25) << 5) | ((i >> 7) & 31) as i64
}
#[inline(always)]
pub fn imm_b(i: u32) -> i64 {
    (((i as i32 as i64) >> 31) << 12) | ((((i >> 7) & 1) << 11) | (((i >> 25) & 0x3f) << 5) | (((i >> 8) & 0xf) << 1)) as i64
}
#[inline(always)]
pub fn imm_u(i: u32) -> i64 {
    (i & 0xfffff000) as i32 as i64
}
#[inline(always)]
pub fn imm_j(i: u32) -> i64 {
    (((i as i32 as i64) >> 31) << 20) | ((((i >> 12) & 0xff) << 12) | (((i >> 20) & 1) << 11) | (((i >> 21) & 0x3ff) << 1)) as i64
}

fn r_type(f7: u32, rs2: u32, rs1: u32, f3: u32, rd: u32, op: u32) -> u32 {
    (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op
}
fn i_type(imm: i64, rs1: u32, f3: u32, rd: u32, op: u32) -> u32 {
    (((imm & 0xfff) as u32) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op
}
fn s_type(imm: i64, rs2: u32, rs1: u32, f3: u32, op: u32) -> u32 {
    let u = (imm & 0xfff) as u32;
    ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((u & 31) << 7) | op
}
fn b_type(imm: i64, rs2: u32, rs1: u32, f3: u32) -> u32 {
    let u = (imm & 0x1fff) as u32;
    (((u >> 12) & 1) << 31) | (((u >> 5) & 0x3f) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (((u >> 1) & 0xf) << 8) | (((u >> 11) & 1) << 7) | 0x63
}
fn j_type(imm: i64, rd: u32) -> u32 {
    let u = (imm & 0x1fffff) as u32;
    (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3ff) << 21) | (((u >> 11) & 1) << 20) | (((u >> 12) & 0xff) << 12) | (rd << 7) | 0x6f
}
#[inline(always)]
fn b(x: u32, hi: u32, lo: u32) -> u32 {
    (x >> lo) & ((1u32 << (hi - lo + 1)) - 1)
}

/// The 32-bit instruction equivalent to the compressed one, or 0 if it is illegal or reserved.
pub fn expand_compressed(c: u32) -> u32 {
    let op = c & 3;
    let f3 = (c >> 13) & 7;
    let rd = b(c, 11, 7);
    let rs2 = b(c, 6, 2);
    let rdp = b(c, 4, 2) + 8;
    let rs1p = b(c, 9, 7) + 8;
    let imm6 = sext(((b(c, 12, 12) << 5) | b(c, 6, 2)) as u64, 6);
    match op {
        0 => match f3 {
            0 => {
                // C.ADDI4SPN
                let imm = (b(c, 12, 11) << 4) | (b(c, 10, 7) << 6) | (b(c, 6, 6) << 2) | (b(c, 5, 5) << 3);
                if imm == 0 {
                    return 0;
                }
                i_type(imm as i64, 2, 0, rdp, 0x13)
            }
            1 => i_type(((b(c, 12, 10) << 3) | (b(c, 6, 5) << 6)) as i64, rs1p, 3, rdp, 0x07), // C.FLD
            2 => i_type(((b(c, 12, 10) << 3) | (b(c, 6, 6) << 2) | (b(c, 5, 5) << 6)) as i64, rs1p, 2, rdp, 0x03), // C.LW
            3 => i_type(((b(c, 12, 10) << 3) | (b(c, 6, 5) << 6)) as i64, rs1p, 3, rdp, 0x03), // C.LD
            5 => s_type(((b(c, 12, 10) << 3) | (b(c, 6, 5) << 6)) as i64, rdp, rs1p, 3, 0x27), // C.FSD
            6 => s_type(((b(c, 12, 10) << 3) | (b(c, 6, 6) << 2) | (b(c, 5, 5) << 6)) as i64, rdp, rs1p, 2, 0x23), // C.SW
            7 => s_type(((b(c, 12, 10) << 3) | (b(c, 6, 5) << 6)) as i64, rdp, rs1p, 3, 0x23), // C.SD
            _ => 0,
        },
        1 => match f3 {
            0 => i_type(imm6, rd, 0, rd, 0x13), // C.ADDI / C.NOP
            1 => {
                if rd == 0 {
                    return 0;
                }
                i_type(imm6, rd, 0, rd, 0x1b) // C.ADDIW
            }
            2 => i_type(imm6, 0, 0, rd, 0x13), // C.LI
            3 => {
                if rd == 2 {
                    // C.ADDI16SP
                    let imm = sext(((b(c, 12, 12) << 9) | (b(c, 6, 6) << 4) | (b(c, 5, 5) << 6) | (b(c, 4, 3) << 7) | (b(c, 2, 2) << 5)) as u64, 10);
                    if imm == 0 {
                        return 0;
                    }
                    i_type(imm, 2, 0, 2, 0x13)
                } else {
                    // C.LUI
                    let imm = sext(((b(c, 12, 12) << 17) | (b(c, 6, 2) << 12)) as u64, 18);
                    if imm == 0 || rd == 0 {
                        return 0;
                    }
                    ((imm as u32) & 0xfffff000) | (rd << 7) | 0x37
                }
            }
            4 => {
                let f2 = b(c, 11, 10);
                let shamt = (b(c, 12, 12) << 5) | b(c, 6, 2);
                match f2 {
                    0 => i_type(shamt as i64, rs1p, 5, rs1p, 0x13),           // C.SRLI
                    1 => i_type((shamt | 0x400) as i64, rs1p, 5, rs1p, 0x13), // C.SRAI
                    2 => i_type(imm6, rs1p, 7, rs1p, 0x13),                   // C.ANDI
                    _ => {
                        let f = b(c, 6, 5);
                        if b(c, 12, 12) == 0 {
                            const F3S: [u32; 4] = [0, 4, 6, 7]; // SUB, XOR, OR, AND
                            r_type(if f == 0 { 0x20 } else { 0 }, rdp, rs1p, F3S[f as usize], rs1p, 0x33)
                        } else if f == 0 {
                            r_type(0x20, rdp, rs1p, 0, rs1p, 0x3b) // C.SUBW
                        } else if f == 1 {
                            r_type(0, rdp, rs1p, 0, rs1p, 0x3b) // C.ADDW
                        } else {
                            0
                        }
                    }
                }
            }
            5 => {
                // C.J
                let off = sext(
                    ((b(c, 12, 12) << 11)
                        | (b(c, 11, 11) << 4)
                        | (b(c, 10, 9) << 8)
                        | (b(c, 8, 8) << 10)
                        | (b(c, 7, 7) << 6)
                        | (b(c, 6, 6) << 7)
                        | (b(c, 5, 3) << 1)
                        | (b(c, 2, 2) << 5)) as u64,
                    12,
                );
                j_type(off, 0)
            }
            _ => {
                // C.BEQZ / C.BNEZ
                let off = sext(((b(c, 12, 12) << 8) | (b(c, 11, 10) << 3) | (b(c, 6, 5) << 6) | (b(c, 4, 3) << 1) | (b(c, 2, 2) << 5)) as u64, 9);
                b_type(off, 0, rs1p, if f3 == 6 { 0 } else { 1 })
            }
        },
        2 => match f3 {
            0 => i_type(((b(c, 12, 12) << 5) | b(c, 6, 2)) as i64, rd, 1, rd, 0x13), // C.SLLI
            1 => i_type(((b(c, 12, 12) << 5) | (b(c, 6, 5) << 3) | (b(c, 4, 2) << 6)) as i64, 2, 3, rd, 0x07), // C.FLDSP
            2 => {
                if rd == 0 {
                    return 0;
                }
                i_type(((b(c, 12, 12) << 5) | (b(c, 6, 4) << 2) | (b(c, 3, 2) << 6)) as i64, 2, 2, rd, 0x03) // C.LWSP
            }
            3 => {
                if rd == 0 {
                    return 0;
                }
                i_type(((b(c, 12, 12) << 5) | (b(c, 6, 5) << 3) | (b(c, 4, 2) << 6)) as i64, 2, 3, rd, 0x03) // C.LDSP
            }
            4 => {
                if b(c, 12, 12) == 0 {
                    if rs2 == 0 {
                        if rd == 0 {
                            return 0;
                        }
                        return i_type(0, rd, 0, 0, 0x67); // C.JR
                    }
                    return r_type(0, rs2, 0, 0, rd, 0x33); // C.MV
                }
                if rs2 == 0 {
                    if rd == 0 {
                        return 0x00100073; // C.EBREAK
                    }
                    return i_type(0, rd, 0, 1, 0x67); // C.JALR
                }
                r_type(0, rs2, rd, 0, rd, 0x33) // C.ADD
            }
            5 => s_type(((b(c, 12, 10) << 3) | (b(c, 9, 7) << 6)) as i64, rs2, 2, 3, 0x27), // C.FSDSP
            6 => s_type(((b(c, 12, 9) << 2) | (b(c, 8, 7) << 6)) as i64, rs2, 2, 2, 0x23),  // C.SWSP
            _ => s_type(((b(c, 12, 10) << 3) | (b(c, 9, 7) << 6)) as i64, rs2, 2, 3, 0x23), // C.SDSP
        },
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immediates() {
        // addi a0, a0, -1
        assert_eq!(imm_i(0xfff50513), -1);
        // sd ra, 8(sp)
        assert_eq!(imm_s(0x00113423), 8);
        // beq x0, x0, -4
        assert_eq!(imm_b(0xfe000ee3), -4);
        // jal ra, 2048
        assert_eq!(imm_j(0x001000ef), 2048);
        assert_eq!(imm_u(0x800002b7), -0x8000_0000);
    }

    #[test]
    fn compressed() {
        assert_eq!(expand_compressed(0x0001), 0x00000013); // c.nop
        assert_eq!(expand_compressed(0x8082), 0x00008067); // c.ret = jalr x0, 0(ra)
        assert_eq!(expand_compressed(0x711d), 0xfa010113); // c.addi16sp sp, -96
        assert_eq!(expand_compressed(0xec86), 0x04113c23); // c.sdsp ra, 88(sp)
        assert_eq!(expand_compressed(0x0000), 0); // illegal
        assert_eq!(expand_compressed(0x9002), 0x00100073); // c.ebreak
    }
}
