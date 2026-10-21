//! The interpreter: fetch, decode and execute one instruction at a time.
//!
//! On a fault or an exception the trap is left pending in the hart (`trap_pending`) with pc unchanged;
//! the caller takes it. The functions return true after an instruction following which interrupts must be
//! re-checked (WFI, MRET/SRET, a CSR write, SFENCE.VMA, FENCE.I).

use crate::bits::{read_le, write_le};
use crate::cpu::*;
use crate::decode::*;
use crate::fpu;

fn mulhu(a: u64, b: u64) -> u64 {
    ((a as u128 * b as u128) >> 64) as u64
}
fn mulh(a: i64, b: i64) -> i64 {
    ((a as i128 * b as i128) >> 64) as i64
}
fn mulhsu(a: i64, b: u64) -> i64 {
    // a * b with a signed: the unsigned high part, corrected by b if a is negative.
    let hi = mulhu(a as u64, b);
    (if a < 0 { hi.wrapping_sub(b) } else { hi }) as i64
}
fn div_s(a: i64, b: i64) -> i64 {
    if b == 0 {
        -1
    } else {
        a.wrapping_div(b)
    }
}
fn div_u(a: u64, b: u64) -> u64 {
    if b == 0 {
        u64::MAX
    } else {
        a / b
    }
}
fn rem_s(a: i64, b: i64) -> i64 {
    if b == 0 {
        a
    } else {
        a.wrapping_rem(b)
    }
}
fn rem_u(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        a % b
    }
}
fn divw(a: i32, b: i32) -> i32 {
    if b == 0 {
        -1
    } else {
        a.wrapping_div(b)
    }
}
fn remw(a: i32, b: i32) -> i32 {
    if b == 0 {
        a
    } else {
        a.wrapping_rem(b)
    }
}

/// Division and remainder for both widths: op = funct3 | (word ? 8 : 0) (shared with the JIT).
pub fn divide(a: u64, b: u64, op: u64) -> u64 {
    if op & 8 != 0 {
        let (a32, b32) = (a as u32, b as u32);
        let r = match op & 7 {
            4 => divw(a32 as i32, b32 as i32),
            5 => (if b32 == 0 { u32::MAX } else { a32 / b32 }) as i32,
            6 => remw(a32 as i32, b32 as i32),
            _ => (if b32 == 0 { a32 } else { a32 % b32 }) as i32,
        };
        return r as i64 as u64;
    }
    match op & 7 {
        4 => div_s(a as i64, b as i64) as u64,
        5 => div_u(a, b),
        6 => rem_s(a as i64, b as i64) as u64,
        _ => rem_u(a, b),
    }
}

pub fn mul_high_signed_unsigned(a: u64, b: u64) -> u64 {
    mulhsu(a as i64, b) as u64
}

macro_rules! illegal {
    ($h:expr, $raw:expr) => {{
        $h.raise(ILLEGAL_INST, $raw as u64);
        return false;
    }};
}

// AMO operations (funct5).
fn amo_op64(f5: u32, old: u64, src: u64) -> u64 {
    match f5 {
        0x01 => src,                                            // AMOSWAP
        0x00 => old.wrapping_add(src),                          // AMOADD
        0x04 => old ^ src,                                      // AMOXOR
        0x0C => old & src,                                      // AMOAND
        0x08 => old | src,                                      // AMOOR
        0x10 => (old as i64).min(src as i64) as u64,            // AMOMIN
        0x14 => (old as i64).max(src as i64) as u64,            // AMOMAX
        0x18 => old.min(src),                                   // AMOMINU
        _ => old.max(src),                                      // AMOMAXU (0x1C)
    }
}
fn amo_op32(f5: u32, old: u32, src: u32) -> u32 {
    match f5 {
        0x01 => src,
        0x00 => old.wrapping_add(src),
        0x04 => old ^ src,
        0x0C => old & src,
        0x08 => old | src,
        0x10 => (old as i32).min(src as i32) as u32,
        0x14 => (old as i32).max(src as i32) as u32,
        0x18 => old.min(src),
        _ => old.max(src),
    }
}

fn atomic(h: &mut Hart, inst: u32, raw: u32) -> bool {
    let f3 = funct3(inst);
    let f5 = inst >> 27;
    let rd = rd(inst) as usize;
    if f3 != 2 && f3 != 3 {
        illegal!(h, raw);
    }
    let size = if f3 == 2 { 4 } else { 8 };
    let addr = h.x[rs1(inst) as usize];
    let src = h.x[rs2(inst) as usize];
    if f5 == 0x02 {
        // LR
        if rs2(inst) != 0 {
            illegal!(h, raw);
        }
        if addr & (size as u64 - 1) != 0 {
            h.raise(LOAD_MISALIGNED, addr);
            return false;
        }
        let Some(paddr) = h.translate(addr, Access::Load, false) else { return false };
        if !h.bus.ram.contains(paddr, size as u64) {
            h.raise(LOAD_ACCESS_FAULT, addr);
            return false;
        }
        let p = h.bus.ram.ptr(paddr);
        let v = unsafe { if size == 4 { read_le::<4>(p) as u32 as i32 as i64 as u64 } else { read_le::<8>(p) } };
        h.reservation = paddr;
        if rd != 0 {
            h.x[rd] = v;
        }
        return false;
    }
    if f5 == 0x03 {
        // SC
        if addr & (size as u64 - 1) != 0 {
            h.raise(STORE_MISALIGNED, addr);
            return false;
        }
        let Some(paddr) = h.translate(addr, Access::Store, false) else { return false };
        let Some(host) = h.amo_address(addr, size) else { return false };
        let ok = h.reservation == paddr;
        h.reservation = !0;
        if ok {
            unsafe {
                if size == 4 {
                    write_le::<4>(host, src)
                } else {
                    write_le::<8>(host, src)
                }
            }
        }
        if rd != 0 {
            h.x[rd] = (!ok) as u64;
        }
        return false;
    }
    if !matches!(f5, 0x00 | 0x01 | 0x04 | 0x08 | 0x0C | 0x10 | 0x14 | 0x18 | 0x1C) {
        illegal!(h, raw);
    }
    let Some(host) = h.amo_address(addr, size) else { return false };
    let result = unsafe {
        if size == 4 {
            let old = read_le::<4>(host) as u32;
            write_le::<4>(host, amo_op32(f5, old, src as u32) as u64);
            old as i32 as i64 as u64
        } else {
            let old = read_le::<8>(host);
            write_le::<8>(host, amo_op64(f5, old, src));
            old
        }
    };
    if rd != 0 {
        h.x[rd] = result;
    }
    false
}

fn system(h: &mut Hart, inst: u32, len: u32, raw: u32) -> bool {
    let f3 = funct3(inst);
    let rd = rd(inst) as usize;
    let rs1 = rs1(inst);
    if f3 == 0 {
        let f12 = inst >> 20;
        match inst {
            0x00000073 => {
                // ECALL
                let cause = match h.priv_ {
                    USER => ECALL_U,
                    SUPERVISOR => ECALL_S,
                    _ => ECALL_M,
                };
                h.raise(cause, 0);
                return false;
            }
            0x00100073 => {
                // EBREAK
                h.raise(BREAKPOINT, h.pc);
                return false;
            }
            0x30200073 => {
                // MRET
                if h.priv_ < MACHINE {
                    illegal!(h, raw);
                }
                h.mret();
                return true;
            }
            0x10200073 => {
                // SRET
                if h.priv_ < SUPERVISOR || (h.priv_ == SUPERVISOR && h.mstatus & ms::TSR != 0) {
                    illegal!(h, raw);
                }
                h.sret();
                return true;
            }
            0x10500073 => {
                // WFI
                if h.priv_ == USER || (h.priv_ == SUPERVISOR && h.mstatus & ms::TW != 0) {
                    illegal!(h, raw);
                }
                h.pc = h.pc.wrapping_add(len as u64);
                h.wfi = true;
                return true;
            }
            _ => {}
        }
        if (f12 >> 5) == 0x09 && rd == 0 {
            // SFENCE.VMA
            if h.priv_ == USER || (h.priv_ == SUPERVISOR && h.mstatus & ms::TVM != 0) {
                illegal!(h, raw);
            }
            h.flush_tlb();
            h.pc = h.pc.wrapping_add(len as u64);
            return true;
        }
        illegal!(h, raw);
    }
    if f3 == 4 {
        illegal!(h, raw);
    }
    let c = inst >> 20;
    let src = if f3 & 4 != 0 { rs1 as u64 } else { h.x[rs1 as usize] };
    let kind = f3 & 3; // 1 RW, 2 RS, 3 RC
    // CSRRW with rd = x0 does not read; CSRRS/C with rs1 = x0 (or uimm 0) do not write.
    let do_read = !(kind == 1 && rd == 0);
    let do_write = kind == 1 || rs1 != 0;
    let mut old = 0;
    if do_read || do_write {
        match h.csr_read(c) {
            Some(v) => old = v,
            None => illegal!(h, raw),
        }
    }
    if do_write {
        let nv = match kind {
            1 => src,
            2 => old | src,
            _ => old & !src,
        };
        if !h.csr_write(c, nv) {
            illegal!(h, raw);
        }
    }
    if rd != 0 {
        h.x[rd] = old;
    }
    h.pc = h.pc.wrapping_add(len as u64);
    do_write
}

/// Executes a decoded 32-bit instruction of length `len` (4, or 2 for an expanded compressed one); `raw`
/// is the original encoding (for the illegal-instruction tval).
pub fn execute(h: &mut Hart, inst: u32, len: u32, raw: u32) -> bool {
    let rd = rd(inst) as usize;
    let f3 = funct3(inst);
    let mut next = h.pc.wrapping_add(len as u64);
    let a = h.x[rs1(inst) as usize];
    let bv = h.x[rs2(inst) as usize];
    let result: u64 = match inst & 0x7f {
        0x37 => imm_u(inst) as u64,                         // LUI
        0x17 => h.pc.wrapping_add(imm_u(inst) as u64),      // AUIPC
        0x6F => {
            // JAL
            let target = h.pc.wrapping_add(imm_j(inst) as u64);
            let r = next;
            next = target;
            r
        }
        0x67 => {
            // JALR
            if f3 != 0 {
                illegal!(h, raw);
            }
            let target = a.wrapping_add(imm_i(inst) as u64) & !1;
            let r = next;
            next = target;
            r
        }
        0x63 => {
            // branches
            let take = match f3 {
                0 => a == bv,
                1 => a != bv,
                4 => (a as i64) < (bv as i64),
                5 => (a as i64) >= (bv as i64),
                6 => a < bv,
                7 => a >= bv,
                _ => illegal!(h, raw),
            };
            if take {
                next = h.pc.wrapping_add(imm_b(inst) as u64);
            }
            h.pc = next;
            return false;
        }
        0x03 => {
            // loads
            let addr = a.wrapping_add(imm_i(inst) as u64);
            let v = match f3 {
                0 => h.load::<1>(addr).map(|v| v as u8 as i8 as i64 as u64),
                1 => h.load::<2>(addr).map(|v| v as u16 as i16 as i64 as u64),
                2 => h.load::<4>(addr).map(|v| v as u32 as i32 as i64 as u64),
                3 => h.load::<8>(addr),
                4 => h.load::<1>(addr),
                5 => h.load::<2>(addr),
                6 => h.load::<4>(addr),
                _ => illegal!(h, raw),
            };
            match v {
                Some(v) => v,
                None => return false,
            }
        }
        0x23 => {
            // stores
            let addr = a.wrapping_add(imm_s(inst) as u64);
            let ok = match f3 {
                0 => h.store::<1>(addr, bv),
                1 => h.store::<2>(addr, bv),
                2 => h.store::<4>(addr, bv),
                3 => h.store::<8>(addr, bv),
                _ => illegal!(h, raw),
            };
            if !ok {
                return false;
            }
            h.pc = next;
            return false;
        }
        0x13 => {
            // OP-IMM
            let imm = imm_i(inst);
            let shamt = (inst >> 20) & 63;
            match f3 {
                0 => a.wrapping_add(imm as u64),
                2 => ((a as i64) < imm) as u64,
                3 => (a < imm as u64) as u64,
                4 => a ^ imm as u64,
                6 => a | imm as u64,
                7 => a & imm as u64,
                1 => {
                    if inst >> 26 != 0 {
                        illegal!(h, raw);
                    }
                    a << shamt
                }
                _ => {
                    if inst >> 26 == 0 {
                        a >> shamt
                    } else if inst >> 26 == 0x10 {
                        ((a as i64) >> shamt) as u64
                    } else {
                        illegal!(h, raw)
                    }
                }
            }
        }
        0x1B => {
            // OP-IMM-32
            let shamt = (inst >> 20) & 31;
            match f3 {
                0 => (a.wrapping_add(imm_i(inst) as u64) as u32) as i32 as i64 as u64,
                1 => {
                    if inst >> 25 != 0 {
                        illegal!(h, raw);
                    }
                    ((a as u32) << shamt) as i32 as i64 as u64
                }
                5 => {
                    if inst >> 25 == 0 {
                        ((a as u32) >> shamt) as i32 as i64 as u64
                    } else if inst >> 25 == 0x20 {
                        ((a as i32) >> shamt) as i64 as u64
                    } else {
                        illegal!(h, raw)
                    }
                }
                _ => illegal!(h, raw),
            }
        }
        0x33 => {
            // OP
            let f7 = funct7(inst);
            if f7 == 0x01 {
                match f3 {
                    0 => a.wrapping_mul(bv),
                    1 => mulh(a as i64, bv as i64) as u64,
                    2 => mulhsu(a as i64, bv) as u64,
                    3 => mulhu(a, bv),
                    _ => divide(a, bv, f3 as u64),
                }
            } else if f7 == 0 {
                match f3 {
                    0 => a.wrapping_add(bv),
                    1 => a << (bv & 63),
                    2 => ((a as i64) < (bv as i64)) as u64,
                    3 => (a < bv) as u64,
                    4 => a ^ bv,
                    5 => a >> (bv & 63),
                    6 => a | bv,
                    _ => a & bv,
                }
            } else if f7 == 0x20 && f3 == 0 {
                a.wrapping_sub(bv)
            } else if f7 == 0x20 && f3 == 5 {
                ((a as i64) >> (bv & 63)) as u64
            } else {
                illegal!(h, raw)
            }
        }
        0x3B => {
            // OP-32
            let f7 = funct7(inst);
            let (a32, b32) = (a as u32, bv as u32);
            if f7 == 0x01 {
                match f3 {
                    0 => a32.wrapping_mul(b32) as i32 as i64 as u64,
                    4..=7 => divide(a, bv, (f3 | 8) as u64),
                    _ => illegal!(h, raw),
                }
            } else if f7 == 0 {
                match f3 {
                    0 => a32.wrapping_add(b32) as i32 as i64 as u64,
                    1 => (a32 << (b32 & 31)) as i32 as i64 as u64,
                    5 => (a32 >> (b32 & 31)) as i32 as i64 as u64,
                    _ => illegal!(h, raw),
                }
            } else if f7 == 0x20 {
                match f3 {
                    0 => a32.wrapping_sub(b32) as i32 as i64 as u64,
                    5 => ((a32 as i32) >> (b32 & 31)) as i64 as u64,
                    _ => illegal!(h, raw),
                }
            } else {
                illegal!(h, raw)
            }
        }
        0x0F => {
            // FENCE, FENCE.I (no caches to maintain; the JIT invalidates on stores)
            if f3 > 1 {
                illegal!(h, raw);
            }
            h.pc = next;
            return f3 == 1;
        }
        0x73 => return system(h, inst, len, raw),
        0x2F => {
            if !atomic(h, inst, raw) && h.trap_pending {
                return false;
            }
            h.pc = next;
            return false;
        }
        0x07 => {
            // FLW, FLD
            if !h.fs_enabled() || (f3 != 2 && f3 != 3) {
                illegal!(h, raw);
            }
            let addr = a.wrapping_add(imm_i(inst) as u64);
            if f3 == 2 {
                let Some(v) = h.load::<4>(addr) else { return false };
                h.f[rd] = fpu::box32(v as u32);
            } else {
                let Some(v) = h.load::<8>(addr) else { return false };
                h.f[rd] = v;
            }
            h.set_fs_dirty();
            h.pc = next;
            return false;
        }
        0x27 => {
            // FSW, FSD
            if !h.fs_enabled() || (f3 != 2 && f3 != 3) {
                illegal!(h, raw);
            }
            let addr = a.wrapping_add(imm_s(inst) as u64);
            let v = h.f[rs2(inst) as usize];
            let ok = if f3 == 2 { h.store::<4>(addr, v) } else { h.store::<8>(addr, v) };
            if !ok {
                return false;
            }
            h.pc = next;
            return false;
        }
        0x43 | 0x47 | 0x4B | 0x4F | 0x53 => {
            if !fpu::execute(h, inst) {
                illegal!(h, raw);
            }
            h.pc = next;
            return false;
        }
        _ => illegal!(h, raw),
    };
    if rd != 0 {
        h.x[rd] = result;
    }
    h.pc = next;
    false
}

/// Executes the instruction at h.pc (fetching it through the MMU).
pub fn step(h: &mut Hart) -> bool {
    if h.pc & 1 != 0 {
        h.raise(INST_MISALIGNED, h.pc);
        return false;
    }
    let Some(lo) = h.fetch16(h.pc) else { return false };
    if lo & 3 != 3 {
        let inst = expand_compressed(lo);
        if inst == 0 {
            h.raise(ILLEGAL_INST, lo as u64);
            return false;
        }
        return execute(h, inst, 2, lo);
    }
    // A 32-bit instruction may straddle a page: the second half is fetched (and may fault) separately.
    let Some(hi) = h.fetch16(h.pc.wrapping_add(2)) else { return false };
    let inst = lo | (hi << 16);
    execute(h, inst, 4, inst)
}
