//! A disassembler for RV64GC (compressed instructions are shown as their 32-bit expansion, prefixed "c.").

use crate::decode::*;

pub const REG_NAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9",
    "s10", "s11", "t3", "t4", "t5", "t6",
];
pub const FREG_NAMES: [&str; 32] = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5",
    "fs6", "fs7", "fs8", "fs9", "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
];

pub fn reg_name(r: u32) -> &'static str {
    REG_NAMES[(r & 31) as usize]
}
pub fn freg_name(r: u32) -> &'static str {
    FREG_NAMES[(r & 31) as usize]
}

pub fn csr_name(c: u32) -> Option<&'static str> {
    Some(match c {
        0x001 => "fflags",
        0x002 => "frm",
        0x003 => "fcsr",
        0xC00 => "cycle",
        0xC01 => "time",
        0xC02 => "instret",
        0x100 => "sstatus",
        0x104 => "sie",
        0x105 => "stvec",
        0x106 => "scounteren",
        0x10A => "senvcfg",
        0x140 => "sscratch",
        0x141 => "sepc",
        0x142 => "scause",
        0x143 => "stval",
        0x144 => "sip",
        0x14D => "stimecmp",
        0x180 => "satp",
        0x300 => "mstatus",
        0x301 => "misa",
        0x302 => "medeleg",
        0x303 => "mideleg",
        0x304 => "mie",
        0x305 => "mtvec",
        0x306 => "mcounteren",
        0x30A => "menvcfg",
        0x320 => "mcountinhibit",
        0x340 => "mscratch",
        0x341 => "mepc",
        0x342 => "mcause",
        0x343 => "mtval",
        0x344 => "mip",
        0x3A0 => "pmpcfg0",
        0x3B0 => "pmpaddr0",
        0x7A0 => "tselect",
        0x7A1 => "tdata1",
        0x7A2 => "tdata2",
        0xB00 => "mcycle",
        0xB02 => "minstret",
        0xF11 => "mvendorid",
        0xF12 => "marchid",
        0xF13 => "mimpid",
        0xF14 => "mhartid",
        _ => return None,
    })
}

fn hex(v: i64) -> String {
    if v < 0 {
        format!("-{:#x}", v.unsigned_abs())
    } else {
        format!("{v:#x}")
    }
}

fn word(i: u32) -> String {
    format!(".word 0x{i:08x}")
}

fn disasm32(i: u32, pc: u64) -> String {
    let op = i & 0x7f;
    let (rd, rs1, rs2, f3, f7) = (rd(i), rs1(i), rs2(i), funct3(i), funct7(i));
    let (d, s1, s2) = (reg_name(rd), reg_name(rs1), reg_name(rs2));
    match op {
        0x37 => format!("lui {d}, {:#x}", (i >> 12) & 0xfffff),
        0x17 => format!("auipc {d}, {:#x}", (i >> 12) & 0xfffff),
        0x6F => {
            let t = pc.wrapping_add(imm_j(i) as u64);
            match rd {
                0 => format!("j {t:#x}"),
                1 => format!("jal {t:#x}"),
                _ => format!("jal {d}, {t:#x}"),
            }
        }
        0x67 => {
            if rd == 0 && rs1 == 1 && imm_i(i) == 0 {
                "ret".into()
            } else if rd == 0 && imm_i(i) == 0 {
                format!("jr {s1}")
            } else {
                format!("jalr {d}, {}({s1})", hex(imm_i(i)))
            }
        }
        0x63 => {
            const N: [&str; 8] = ["beq", "bne", "?", "?", "blt", "bge", "bltu", "bgeu"];
            let t = pc.wrapping_add(imm_b(i) as u64);
            if rs2 == 0 && f3 <= 1 {
                format!("{}z {s1}, {t:#x}", N[f3 as usize])
            } else {
                format!("{} {s1}, {s2}, {t:#x}", N[f3 as usize])
            }
        }
        0x03 => {
            const N: [&str; 8] = ["lb", "lh", "lw", "ld", "lbu", "lhu", "lwu", "?"];
            format!("{} {d}, {}({s1})", N[f3 as usize], hex(imm_i(i)))
        }
        0x23 => {
            const N: [&str; 8] = ["sb", "sh", "sw", "sd", "?", "?", "?", "?"];
            format!("{} {s2}, {}({s1})", N[f3 as usize], hex(imm_s(i)))
        }
        0x13 => {
            let imm = imm_i(i);
            let sh = (i >> 20) & 63;
            match f3 {
                0 => {
                    if rd == 0 && rs1 == 0 && imm == 0 {
                        "nop".into()
                    } else if rs1 == 0 {
                        format!("li {d}, {imm}")
                    } else if imm == 0 {
                        format!("mv {d}, {s1}")
                    } else {
                        format!("addi {d}, {s1}, {imm}")
                    }
                }
                1 => format!("slli {d}, {s1}, {sh}"),
                2 => format!("slti {d}, {s1}, {imm}"),
                3 => {
                    if imm == 1 {
                        format!("seqz {d}, {s1}")
                    } else {
                        format!("sltiu {d}, {s1}, {imm}")
                    }
                }
                4 => {
                    if imm == -1 {
                        format!("not {d}, {s1}")
                    } else {
                        format!("xori {d}, {s1}, {imm}")
                    }
                }
                5 => format!("{} {d}, {s1}, {sh}", if (i >> 30) & 1 != 0 { "srai" } else { "srli" }),
                6 => format!("ori {d}, {s1}, {imm}"),
                _ => format!("andi {d}, {s1}, {imm}"),
            }
        }
        0x1B => {
            let sh = (i >> 20) & 31;
            match f3 {
                0 => {
                    if imm_i(i) == 0 {
                        format!("sext.w {d}, {s1}")
                    } else {
                        format!("addiw {d}, {s1}, {}", imm_i(i))
                    }
                }
                1 => format!("slliw {d}, {s1}, {sh}"),
                5 => format!("{} {d}, {s1}, {sh}", if (i >> 30) & 1 != 0 { "sraiw" } else { "srliw" }),
                _ => word(i),
            }
        }
        0x33 | 0x3B => {
            let w = op == 0x3B;
            let name: Option<&str> = if f7 == 1 {
                const M: [&str; 8] = ["mul", "mulh", "mulhsu", "mulhu", "div", "divu", "rem", "remu"];
                const MW: [Option<&str>; 8] = [Some("mulw"), None, None, None, Some("divw"), Some("divuw"), Some("remw"), Some("remuw")];
                if w {
                    MW[f3 as usize]
                } else {
                    Some(M[f3 as usize])
                }
            } else if f7 == 0 {
                if !w && f3 == 3 && rs1 == 0 {
                    return format!("snez {d}, {s2}");
                }
                const B: [&str; 8] = ["add", "sll", "slt", "sltu", "xor", "srl", "or", "and"];
                const BW: [Option<&str>; 8] = [Some("addw"), Some("sllw"), None, None, None, Some("srlw"), None, None];
                if w {
                    BW[f3 as usize]
                } else {
                    Some(B[f3 as usize])
                }
            } else if f7 == 0x20 && f3 == 0 {
                if rs1 == 0 {
                    return format!("{} {d}, {s2}", if w { "negw" } else { "neg" });
                }
                Some(if w { "subw" } else { "sub" })
            } else if f7 == 0x20 && f3 == 5 {
                Some(if w { "sraw" } else { "sra" })
            } else {
                None
            };
            match name {
                Some(n) => format!("{n} {d}, {s1}, {s2}"),
                None => word(i),
            }
        }
        0x0F => match f3 {
            0 => "fence".into(),
            1 => "fence.i".into(),
            _ => word(i),
        },
        0x73 => {
            if f3 == 0 {
                return match i {
                    0x00000073 => "ecall".into(),
                    0x00100073 => "ebreak".into(),
                    0x30200073 => "mret".into(),
                    0x10200073 => "sret".into(),
                    0x10500073 => "wfi".into(),
                    _ if f7 == 0x09 => format!("sfence.vma {s1}, {s2}"),
                    _ => word(i),
                };
            }
            const N: [&str; 8] = ["?", "csrrw", "csrrs", "csrrc", "?", "csrrwi", "csrrsi", "csrrci"];
            let c = i >> 20;
            let cn = csr_name(c).map(String::from).unwrap_or_else(|| format!("{c:#05x}"));
            if f3 == 2 && rs1 == 0 {
                format!("csrr {d}, {cn}")
            } else if f3 >= 5 {
                format!("{} {d}, {cn}, {rs1}", N[f3 as usize])
            } else if rd == 0 && f3 == 1 {
                format!("csrw {cn}, {s1}")
            } else {
                format!("{} {d}, {cn}, {s1}", N[f3 as usize])
            }
        }
        0x2F => {
            let f5 = i >> 27;
            let sz = match f3 {
                2 => "w",
                3 => "d",
                _ => "?",
            };
            let ord = format!("{}{}", if (i >> 26) & 1 != 0 { ".aq" } else { "" }, if (i >> 25) & 1 != 0 { ".rl" } else { "" });
            let name = match f5 {
                2 => return format!("lr.{sz}{ord} {d}, ({s1})"),
                3 => return format!("sc.{sz}{ord} {d}, {s2}, ({s1})"),
                0x01 => "amoswap",
                0x00 => "amoadd",
                0x04 => "amoxor",
                0x0C => "amoand",
                0x08 => "amoor",
                0x10 => "amomin",
                0x14 => "amomax",
                0x18 => "amominu",
                0x1C => "amomaxu",
                _ => return word(i),
            };
            format!("{name}.{sz}{ord} {d}, {s2}, ({s1})")
        }
        0x07 if f3 == 2 || f3 == 3 => format!("{} {}, {}({s1})", if f3 == 2 { "flw" } else { "fld" }, freg_name(rd), hex(imm_i(i))),
        0x27 if f3 == 2 || f3 == 3 => format!("{} {}, {}({s1})", if f3 == 2 { "fsw" } else { "fsd" }, freg_name(rs2), hex(imm_s(i))),
        0x43 | 0x47 | 0x4B | 0x4F => {
            const N: [&str; 4] = ["fmadd", "fmsub", "fnmsub", "fnmadd"];
            let t = if (i >> 25) & 1 != 0 { "d" } else { "s" };
            format!("{}.{t} {}, {}, {}, {}", N[((op >> 2) & 3) as usize], freg_name(rd), freg_name(rs1), freg_name(rs2), freg_name(i >> 27))
        }
        0x53 => {
            let t = if f7 & 1 != 0 { "d" } else { "s" };
            let (fd, fs1, fs2) = (freg_name(rd), freg_name(rs1), freg_name(rs2));
            match f7 >> 2 {
                0x00 => format!("fadd.{t} {fd}, {fs1}, {fs2}"),
                0x01 => format!("fsub.{t} {fd}, {fs1}, {fs2}"),
                0x02 => format!("fmul.{t} {fd}, {fs1}, {fs2}"),
                0x03 => format!("fdiv.{t} {fd}, {fs1}, {fs2}"),
                0x0B => format!("fsqrt.{t} {fd}, {fs1}"),
                0x04 if f3 < 3 => {
                    if rs1 == rs2 {
                        const P: [&str; 3] = ["fmv", "fneg", "fabs"];
                        format!("{}.{t} {fd}, {fs1}", P[f3 as usize])
                    } else {
                        const N: [&str; 3] = ["fsgnj", "fsgnjn", "fsgnjx"];
                        format!("{}.{t} {fd}, {fs1}, {fs2}", N[f3 as usize])
                    }
                }
                0x05 => format!("{}.{t} {fd}, {fs1}, {fs2}", if f3 != 0 { "fmax" } else { "fmin" }),
                0x08 => format!("fcvt.{t}.{} {fd}, {fs1}", if f7 & 1 != 0 { "s" } else { "d" }),
                0x14 if f3 < 3 => {
                    const N: [&str; 3] = ["fle", "flt", "feq"];
                    format!("{}.{t} {d}, {fs1}, {fs2}", N[f3 as usize])
                }
                0x18 | 0x1A => {
                    const INTS: [&str; 4] = ["w", "wu", "l", "lu"];
                    const RM: [&str; 8] = ["rne", "rtz", "rdn", "rup", "rmm", "?", "?", "dyn"];
                    let it = INTS[(rs2 & 3) as usize];
                    if (f7 >> 2) == 0x18 {
                        format!("fcvt.{it}.{t} {d}, {fs1}, {}", RM[f3 as usize])
                    } else {
                        format!("fcvt.{t}.{it} {fd}, {s1}, {}", RM[f3 as usize])
                    }
                }
                0x1C if f3 == 0 => format!("fmv.x.{} {d}, {fs1}", if f7 & 1 != 0 { "d" } else { "w" }),
                0x1C if f3 == 1 => format!("fclass.{t} {d}, {fs1}"),
                0x1E => format!("fmv.{}.x {fd}, {s1}", if f7 & 1 != 0 { "d" } else { "w" }),
                _ => word(i),
            }
        }
        _ => word(i),
    }
}

/// Disassembles the instruction `raw` (a 16-bit parcel or a 32-bit word) at `pc`.
pub fn disassemble(raw: u32, pc: u64) -> String {
    if raw & 3 != 3 {
        let inst = expand_compressed(raw & 0xffff);
        if inst == 0 {
            return format!(".half 0x{:04x}", raw & 0xffff);
        }
        return format!("c.{}", disasm32(inst, pc));
    }
    disasm32(raw, pc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_instructions() {
        assert_eq!(disassemble(0x00000013, 0), "nop");
        assert_eq!(disassemble(0xfff50513, 0), "addi a0, a0, -1");
        assert_eq!(disassemble(0x00008067, 0), "ret");
        assert_eq!(disassemble(0x8082, 0), "c.ret");
        assert_eq!(disassemble(0x00113423, 0), "sd ra, 0x8(sp)");
        assert_eq!(disassemble(0xfe000ee3, 0x100), "beqz zero, 0xfc");
        assert_eq!(disassemble(0x18051073, 0), "csrw satp, a0");
        assert_eq!(disassemble(0x30200073, 0), "mret");
        assert_eq!(disassemble(0x0000, 0), ".half 0x0000");
    }
}
