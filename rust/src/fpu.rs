//! The F and D extensions on the host's SSE unit.
//!
//! Each rounding operation runs in one inline-assembly block that loads MXCSR with the instruction's
//! rounding mode, executes, and reads back the exception flags: the compiler cannot move the operation
//! out of the window where the mode applies (Rust has no `fenv_access`), and the flags are exactly those
//! of this operation. Everything that needs no rounding is plain Rust.

use std::arch::asm;

use crate::cpu::Hart;

pub const CANONICAL_NAN32: u32 = 0x7fc00000;
pub const CANONICAL_NAN64: u64 = 0x7ff8000000000000;

const NV: u32 = 0x10;
const DZ: u32 = 0x08;
const OF: u32 = 0x04;
const UF: u32 = 0x02;
const NX: u32 = 0x01;

#[cfg_attr(not(test), allow(dead_code))]
const RNE: u32 = 0;
const RTZ: u32 = 1;
const RDN: u32 = 2;
const RUP: u32 = 3;
const RMM: u32 = 4;
const DYN: u32 = 7;

/// A single-precision value in a 64-bit register (the upper half all ones).
pub fn box32(v: u32) -> u64 {
    0xffff_ffff_0000_0000 | v as u64
}
/// The single-precision value of a register; an improperly boxed one reads as the canonical NaN.
pub fn unbox32(v: u64) -> u32 {
    if v >> 32 == 0xffff_ffff {
        v as u32
    } else {
        CANONICAL_NAN32
    }
}

/// MXCSR for a RISC-V rounding mode: all exceptions masked, flags clear. RMM rounds like RNE here
/// (x86 has no ties-away mode; it is exact for conversions to integers, which do not use the host).
/// The second word is scratch space where each operation saves the host's own MXCSR.
fn mxcsr_for(rm: u32) -> [u32; 2] {
    let rc = match rm {
        RTZ => 3,
        RDN => 1,
        RUP => 2,
        _ => 0,
    };
    [0x1f80 | (rc << 13), 0]
}

/// RISC-V flags from MXCSR (IE, ZE, OE, UE, PE; DE is ignored).
fn flags_of(mx: [u32; 2]) -> u32 {
    let mxcsr = mx[0];
    let mut f = 0;
    if mxcsr & 0x01 != 0 {
        f |= NV;
    }
    if mxcsr & 0x04 != 0 {
        f |= DZ;
    }
    if mxcsr & 0x08 != 0 {
        f |= OF;
    }
    if mxcsr & 0x10 != 0 {
        f |= UF;
    }
    if mxcsr & 0x20 != 0 {
        f |= NX;
    }
    f
}

// One SSE instruction "op a, b" (a = a op b) under the mode in `csr`, which receives the flags.
macro_rules! sse_binop {
    ($insn:literal, $ty:ty, $a:expr, $b:expr, $csr:expr) => {{
        let mut a: $ty = $a;
        let b: $ty = $b;
        let mut csr: [u32; 2] = [$csr, 0];
        unsafe {
            asm!(
                "stmxcsr [{c} + 4]",
                "ldmxcsr [{c}]",
                concat!($insn, " {a}, {b}"),
                "stmxcsr [{c}]",
                "ldmxcsr [{c} + 4]",
                c = in(reg) csr.as_mut_ptr(),
                a = inout(xmm_reg) a,
                b = in(xmm_reg) b,
                options(nostack),
            );
        }
        $csr = csr[0];
        a
    }};
}

fn arith32(op: u32, a: f32, b: f32, csr: &mut [u32; 2]) -> f32 {
    let mut c = csr[0];
    let r = match op {
        0 => sse_binop!("addss", f32, a, b, c),
        1 => sse_binop!("subss", f32, a, b, c),
        2 => sse_binop!("mulss", f32, a, b, c),
        3 => sse_binop!("divss", f32, a, b, c),
        _ => sse_binop!("sqrtss", f32, a, a, c),
    };
    csr[0] = c;
    r
}

fn arith64(op: u32, a: f64, b: f64, csr: &mut [u32; 2]) -> f64 {
    let mut c = csr[0];
    let r = match op {
        0 => sse_binop!("addsd", f64, a, b, c),
        1 => sse_binop!("subsd", f64, a, b, c),
        2 => sse_binop!("mulsd", f64, a, b, c),
        3 => sse_binop!("divsd", f64, a, b, c),
        _ => sse_binop!("sqrtsd", f64, a, a, c),
    };
    csr[0] = c;
    r
}

// Fused multiply-add: a * b + c with one rounding (vfmadd213: a = a * b + c).
fn fma32(a: f32, b: f32, c: f32, csr: &mut [u32; 2]) -> f32 {
    let mut a = a;
    unsafe {
        asm!("stmxcsr [{m} + 4]", "ldmxcsr [{m}]", "vfmadd213ss {a}, {b}, {c}", "stmxcsr [{m}]", "ldmxcsr [{m} + 4]",
             m = in(reg) csr.as_mut_ptr(), a = inout(xmm_reg) a, b = in(xmm_reg) b, c = in(xmm_reg) c, options(nostack));
    }
    a
}
fn fma64(a: f64, b: f64, c: f64, csr: &mut [u32; 2]) -> f64 {
    let mut a = a;
    unsafe {
        asm!("stmxcsr [{m} + 4]", "ldmxcsr [{m}]", "vfmadd213sd {a}, {b}, {c}", "stmxcsr [{m}]", "ldmxcsr [{m} + 4]",
             m = in(reg) csr.as_mut_ptr(), a = inout(xmm_reg) a, b = in(xmm_reg) b, c = in(xmm_reg) c, options(nostack));
    }
    a
}

fn f64_to_f32(v: f64, csr: &mut [u32; 2]) -> f32 {
    let r: f32;
    unsafe {
        asm!("stmxcsr [{m} + 4]", "ldmxcsr [{m}]", "cvtsd2ss {r}, {v}", "stmxcsr [{m}]", "ldmxcsr [{m} + 4]",
             m = in(reg) csr.as_mut_ptr(), r = out(xmm_reg) r, v = in(xmm_reg) v, options(nostack));
    }
    r
}
fn f32_to_f64(v: f32, csr: &mut [u32; 2]) -> f64 {
    let r: f64;
    unsafe {
        asm!("stmxcsr [{m} + 4]", "ldmxcsr [{m}]", "cvtss2sd {r}, {v}", "stmxcsr [{m}]", "ldmxcsr [{m} + 4]",
             m = in(reg) csr.as_mut_ptr(), r = out(xmm_reg) r, v = in(xmm_reg) v, options(nostack));
    }
    r
}
// Signed 64-bit integer to float, rounded in the mode.
fn i64_to_f64(v: i64, csr: &mut [u32; 2]) -> f64 {
    let r: f64;
    unsafe {
        asm!("stmxcsr [{m} + 4]", "ldmxcsr [{m}]", "cvtsi2sd {r}, {v}", "stmxcsr [{m}]", "ldmxcsr [{m} + 4]",
             m = in(reg) csr.as_mut_ptr(), r = out(xmm_reg) r, v = in(reg) v, options(nostack));
    }
    r
}
fn i64_to_f32(v: i64, csr: &mut [u32; 2]) -> f32 {
    let r: f32;
    unsafe {
        asm!("stmxcsr [{m} + 4]", "ldmxcsr [{m}]", "cvtsi2ss {r}, {v}", "stmxcsr [{m}]", "ldmxcsr [{m} + 4]",
             m = in(reg) csr.as_mut_ptr(), r = out(xmm_reg) r, v = in(reg) v, options(nostack));
    }
    r
}
// Unsigned: values with the top bit set are halved with a sticky bit, converted, and doubled (exact).
fn u64_to_f64(v: u64, csr: &mut [u32; 2]) -> f64 {
    if (v as i64) >= 0 {
        return i64_to_f64(v as i64, csr);
    }
    let half = ((v >> 1) | (v & 1)) as i64;
    let r = i64_to_f64(half, csr);
    r * 2.0
}
fn u64_to_f32(v: u64, csr: &mut [u32; 2]) -> f32 {
    if (v as i64) >= 0 {
        return i64_to_f32(v as i64, csr);
    }
    let half = ((v >> 1) | (v & 1)) as i64;
    let r = i64_to_f32(half, csr);
    r * 2.0
}

fn is_nan32(b: u32) -> bool {
    (b & 0x7f800000) == 0x7f800000 && (b & 0x7fffff) != 0
}
fn is_nan64(b: u64) -> bool {
    (b & 0x7ff0000000000000) == 0x7ff0000000000000 && (b & 0xfffffffffffff) != 0
}
fn is_snan32(b: u32) -> bool {
    is_nan32(b) && b & 0x400000 == 0
}
fn is_snan64(b: u64) -> bool {
    is_nan64(b) && b & 0x8000000000000 == 0
}
fn canon32(v: f32) -> u32 {
    if v.is_nan() {
        CANONICAL_NAN32
    } else {
        v.to_bits()
    }
}
fn canon64(v: f64) -> u64 {
    if v.is_nan() {
        CANONICAL_NAN64
    } else {
        v.to_bits()
    }
}

fn classify(neg: bool, inf: bool, zero: bool, sub: bool, nan: bool, snan: bool) -> u64 {
    let bit = if nan {
        if snan {
            8
        } else {
            9
        }
    } else if inf {
        if neg {
            0
        } else {
            7
        }
    } else if zero {
        if neg {
            3
        } else {
            4
        }
    } else if sub {
        if neg {
            2
        } else {
            5
        }
    } else if neg {
        1
    } else {
        6
    };
    1 << bit
}

/// Rounds to an integral value in the RISC-V mode (exact for every mode, RMM included).
fn round_int(v: f64, rm: u32) -> f64 {
    match rm {
        RTZ => v.trunc(),
        RDN => v.floor(),
        RUP => v.ceil(),
        RMM => v.round(),
        _ => v.round_ties_even(),
    }
}

/// Float to integer with saturation: NaN and overflow give the bounds and NV; inexact gives NX.
/// `lo` and `hi_excl` are the representable range as doubles (both exactly representable).
fn to_int(h: &mut Hart, v: f64, rm: u32, nan: bool, lo: f64, hi_excl: f64, min: u64, max: u64) -> u64 {
    if nan {
        h.fflags |= NV;
        return max;
    }
    let r = round_int(v, rm);
    if r < lo || r >= hi_excl {
        h.fflags |= NV;
        return if r < lo { min } else { max };
    }
    if r != v {
        h.fflags |= NX;
    }
    if lo < 0.0 {
        r as i64 as u64
    } else {
        r as u64
    }
}

/// Only subnormal quotients can be exact division ties. Strip powers of two
/// from each significand to count half-units of the smallest subnormal.
fn div_tie_down(a: u64, b: u64, fraction: u32, bias: u32) -> bool {
    let parts = |bits: u64| {
        let hidden = 1u64 << fraction;
        let mask = 2 * bias + 1;
        let exp = (bits >> fraction) as u32 & mask;
        let sig = (bits & (hidden - 1)) | if exp == 0 { 0 } else { hidden };
        if sig == 0 || exp == mask {
            return None;
        }
        let zeros = sig.trailing_zeros();
        Some((sig >> zeros, exp.max(1) + zeros))
    };
    let (Some((a, ea)), Some((b, eb))) = (parts(a), parts(b)) else {
        return false;
    };
    // Only 4k+1 half-units round toward zero under RNE at a tie.
    ea + bias + fraction == eb && a % b == 0 && (a / b) % 4 == 1
}

/// Executes an OP-FP or fused multiply-add instruction. false: illegal.
pub fn execute(h: &mut Hart, inst: u32) -> bool {
    let opcode = inst & 0x7f;
    let rd = ((inst >> 7) & 31) as usize;
    let rs1 = ((inst >> 15) & 31) as usize;
    let rs2 = ((inst >> 20) & 31) as usize;
    let rs3 = (inst >> 27) as usize;
    let funct3 = (inst >> 12) & 7;
    let rm = if funct3 == DYN { h.frm } else { funct3 };
    if !h.fs_enabled() {
        return false;
    }

    // Fused multiply-add family.
    if matches!(opcode, 0x43 | 0x47 | 0x4B | 0x4F) {
        let fmt = (inst >> 25) & 3;
        if rm > RMM || fmt > 1 {
            return false;
        }
        let neg_prod = opcode == 0x4B || opcode == 0x4F;
        let neg_add = opcode == 0x47 || opcode == 0x4F;
        let mut csr = mxcsr_for(rm);
        if fmt == 0 {
            let mut a = f32::from_bits(unbox32(h.f[rs1]));
            let b = f32::from_bits(unbox32(h.f[rs2]));
            let mut c = f32::from_bits(unbox32(h.f[rs3]));
            if neg_prod {
                a = -a;
            }
            if neg_add {
                c = -c;
            }
            h.f[rd] = box32(canon32(fma32(a, b, c, &mut csr)));
        } else {
            let mut a = f64::from_bits(h.f[rs1]);
            let b = f64::from_bits(h.f[rs2]);
            let mut c = f64::from_bits(h.f[rs3]);
            if neg_prod {
                a = -a;
            }
            if neg_add {
                c = -c;
            }
            h.f[rd] = canon64(fma64(a, b, c, &mut csr));
        }
        h.fflags |= flags_of(csr);
        h.set_fs_dirty();
        return true;
    }
    if opcode != 0x53 {
        return false;
    }
    let funct7 = inst >> 25;
    let dbl = funct7 & 1 != 0;
    let op = funct7 >> 2;
    let a32 = unbox32(h.f[rs1]);
    let b32 = unbox32(h.f[rs2]);
    let a64 = h.f[rs1];
    let b64 = h.f[rs2];

    macro_rules! write_f32 {
        ($v:expr) => {{
            h.f[rd] = box32($v);
            h.set_fs_dirty();
        }};
    }
    macro_rules! write_f64 {
        ($v:expr) => {{
            h.f[rd] = $v;
            h.set_fs_dirty();
        }};
    }
    macro_rules! write_x {
        ($v:expr) => {{
            let v = $v;
            if rd != 0 {
                h.x[rd] = v;
            }
        }};
    }

    match op {
        0x00..=0x03 | 0x0B => {
            // FADD, FSUB, FMUL, FDIV, FSQRT
            if rm > RMM || funct7 & 2 != 0 || (op == 0x0B && rs2 != 0) {
                return false;
            }
            let mut csr = mxcsr_for(rm);
            let k = if op == 0x0B { 4 } else { op };
            if !dbl {
                let r = arith32(k, f32::from_bits(a32), f32::from_bits(b32), &mut csr);
                let bump = op == 3 && rm == RMM && div_tie_down(a32 as u64, b32 as u64, 23, 127);
                write_f32!(canon32(r) + u32::from(bump));
            } else {
                let r = arith64(k, f64::from_bits(a64), f64::from_bits(b64), &mut csr);
                let bump = op == 3 && rm == RMM && div_tie_down(a64, b64, 52, 1023);
                write_f64!(canon64(r) + u64::from(bump));
            }
            h.fflags |= flags_of(csr);
        }
        0x04 => {
            // FSGNJ, FSGNJN, FSGNJX
            if funct3 > 2 || funct7 & 2 != 0 {
                return false;
            }
            if !dbl {
                let m = 0x80000000u32;
                let sign = match funct3 {
                    0 => b32 & m,
                    1 => !b32 & m,
                    _ => (a32 ^ b32) & m,
                };
                write_f32!((a32 & !m) | sign);
            } else {
                let m = 1u64 << 63;
                let sign = match funct3 {
                    0 => b64 & m,
                    1 => !b64 & m,
                    _ => (a64 ^ b64) & m,
                };
                write_f64!((a64 & !m) | sign);
            }
        }
        0x05 => {
            // FMIN, FMAX
            if funct3 > 1 || funct7 & 2 != 0 {
                return false;
            }
            let max = funct3 == 1;
            if !dbl {
                if is_snan32(a32) || is_snan32(b32) {
                    h.fflags |= NV;
                }
                let (na, nb) = (is_nan32(a32), is_nan32(b32));
                let r = if na && nb {
                    CANONICAL_NAN32
                } else if na {
                    b32
                } else if nb {
                    a32
                } else {
                    let (a, b) = (f32::from_bits(a32), f32::from_bits(b32));
                    if a == b {
                        // -0 < +0: the sign bit decides
                        if max {
                            a32 & b32
                        } else {
                            a32 | b32
                        }
                    } else if (max && a > b) || (!max && a < b) {
                        a32
                    } else {
                        b32
                    }
                };
                write_f32!(r);
            } else {
                if is_snan64(a64) || is_snan64(b64) {
                    h.fflags |= NV;
                }
                let (na, nb) = (is_nan64(a64), is_nan64(b64));
                let r = if na && nb {
                    CANONICAL_NAN64
                } else if na {
                    b64
                } else if nb {
                    a64
                } else {
                    let (a, b) = (f64::from_bits(a64), f64::from_bits(b64));
                    if a == b {
                        if max {
                            a64 & b64
                        } else {
                            a64 | b64
                        }
                    } else if (max && a > b) || (!max && a < b) {
                        a64
                    } else {
                        b64
                    }
                };
                write_f64!(r);
            }
        }
        0x08 => {
            // FCVT.S.D (funct7 0x20, rs2 1) and FCVT.D.S (funct7 0x21, rs2 0)
            if rm > RMM {
                return false;
            }
            let mut csr = mxcsr_for(rm);
            if funct7 == 0x20 && rs2 == 1 {
                let r = f64_to_f32(f64::from_bits(a64), &mut csr);
                write_f32!(canon32(r));
            } else if funct7 == 0x21 && rs2 == 0 {
                let r = f32_to_f64(f32::from_bits(a32), &mut csr);
                write_f64!(canon64(r));
            } else {
                return false;
            }
            h.fflags |= flags_of(csr);
        }
        0x14 => {
            // FLE, FLT, FEQ
            if funct3 > 2 || funct7 & 2 != 0 {
                return false;
            }
            let r = if !dbl {
                let nan = is_nan32(a32) || is_nan32(b32);
                if if funct3 == 2 { is_snan32(a32) || is_snan32(b32) } else { nan } {
                    h.fflags |= NV;
                }
                let (a, b) = (f32::from_bits(a32), f32::from_bits(b32));
                !nan && match funct3 {
                    0 => a <= b,
                    1 => a < b,
                    _ => a == b,
                }
            } else {
                let nan = is_nan64(a64) || is_nan64(b64);
                if if funct3 == 2 { is_snan64(a64) || is_snan64(b64) } else { nan } {
                    h.fflags |= NV;
                }
                let (a, b) = (f64::from_bits(a64), f64::from_bits(b64));
                !nan && match funct3 {
                    0 => a <= b,
                    1 => a < b,
                    _ => a == b,
                }
            };
            write_x!(r as u64);
        }
        0x18 => {
            // FCVT.W/WU/L/LU from float
            if rm > RMM || rs2 > 3 || funct7 & 2 != 0 {
                return false;
            }
            let v = if dbl { f64::from_bits(a64) } else { f32::from_bits(a32) as f64 };
            let nan = if dbl { is_nan64(a64) } else { is_nan32(a32) };
            let r = match rs2 {
                0 => to_int(h, v, rm, nan, -2147483648.0, 2147483648.0, i32::MIN as i64 as u64, i32::MAX as u64) as i32 as i64 as u64,
                1 => to_int(h, v, rm, nan, 0.0, 4294967296.0, 0, u32::MAX as u64) as u32 as i32 as i64 as u64, // sign-extended
                2 => to_int(h, v, rm, nan, -9223372036854775808.0, 9223372036854775808.0, i64::MIN as u64, i64::MAX as u64),
                _ => to_int(h, v, rm, nan, 0.0, 18446744073709551616.0, 0, u64::MAX),
            };
            write_x!(r);
        }
        0x1A => {
            // FCVT.S/D from W/WU/L/LU
            if rm > RMM || rs2 > 3 || funct7 & 2 != 0 {
                return false;
            }
            let mut csr = mxcsr_for(rm);
            let x = h.x[rs1];
            if !dbl {
                let r = match rs2 {
                    0 => i64_to_f32(x as i32 as i64, &mut csr),
                    1 => i64_to_f32(x as u32 as i64, &mut csr),
                    2 => i64_to_f32(x as i64, &mut csr),
                    _ => u64_to_f32(x, &mut csr),
                };
                write_f32!(r.to_bits());
            } else {
                let r = match rs2 {
                    0 => i64_to_f64(x as i32 as i64, &mut csr),
                    1 => i64_to_f64(x as u32 as i64, &mut csr),
                    2 => i64_to_f64(x as i64, &mut csr),
                    _ => u64_to_f64(x, &mut csr),
                };
                write_f64!(r.to_bits());
            }
            h.fflags |= flags_of(csr);
        }
        0x1C => {
            // FMV.X.W/D (rm 0), FCLASS (rm 1)
            if rs2 != 0 || funct7 & 2 != 0 {
                return false;
            }
            if funct3 == 0 {
                write_x!(if dbl { a64 } else { h.f[rs1] as u32 as i32 as i64 as u64 });
            } else if funct3 == 1 {
                let c = if !dbl {
                    let (e, m) = ((a32 >> 23) & 0xff, a32 & 0x7fffff);
                    classify(a32 >> 31 != 0, e == 0xff && m == 0, e == 0 && m == 0, e == 0 && m != 0, e == 0xff && m != 0, is_snan32(a32))
                } else {
                    let (e, m) = ((a64 >> 52) & 0x7ff, a64 & 0xfffffffffffff);
                    classify(a64 >> 63 != 0, e == 0x7ff && m == 0, e == 0 && m == 0, e == 0 && m != 0, e == 0x7ff && m != 0, is_snan64(a64))
                };
                write_x!(c);
            } else {
                return false;
            }
        }
        0x1E => {
            // FMV.W.X / FMV.D.X
            if rs2 != 0 || funct3 != 0 || funct7 & 2 != 0 {
                return false;
            }
            if !dbl {
                write_f32!(h.x[rs1] as u32);
            } else {
                write_f64!(h.x[rs1]);
            }
        }
        _ => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_modes_and_flags() {
        // 1/3 rounds down toward zero and up toward +inf; both are inexact.
        let mut c = mxcsr_for(RTZ);
        let down = arith64(3, 1.0, 3.0, &mut c);
        assert_eq!(flags_of(c), NX);
        let mut c = mxcsr_for(RUP);
        let up = arith64(3, 1.0, 3.0, &mut c);
        assert!(up > down);
        // Division by zero.
        let mut c = mxcsr_for(RNE);
        assert!(arith64(3, 1.0, 0.0, &mut c).is_infinite());
        assert_eq!(flags_of(c), DZ);
        // 0/0 is invalid.
        let mut c = mxcsr_for(RNE);
        assert!(arith32(3, 0.0, 0.0, &mut c).is_nan());
        assert_eq!(flags_of(c), NV);
    }

    #[test]
    fn division_ties_at_underflow() {
        let two = 2.0_f64.to_bits();
        assert!(div_tie_down(5, two, 52, 1023));
        assert!(div_tie_down(15, 6.0_f64.to_bits(), 52, 1023));
        assert!(!div_tie_down(7, two, 52, 1023));
        assert!(!div_tie_down(5, 6.0_f64.to_bits(), 52, 1023));
        assert!(!div_tie_down(5, 0, 52, 1023));
        assert!(div_tie_down(0x8000_0001, 0x4000_0000, 23, 127));
    }

    #[test]
    fn fused_multiply_add_rounds_once() {
        let mut c = mxcsr_for(RNE);
        let a = 1.0 + f64::EPSILON;
        // a*a - 1 exactly is 2e + e^2; a separate multiply would lose the e^2 term.
        let r = fma64(a, a, -1.0, &mut c);
        assert_eq!(r, 2.0 * f64::EPSILON + f64::EPSILON * f64::EPSILON);
    }

    #[test]
    fn unsigned_conversion_of_large_values() {
        let mut c = mxcsr_for(RNE);
        assert_eq!(u64_to_f64(u64::MAX, &mut c), 18446744073709551616.0);
        let mut c = mxcsr_for(RTZ);
        assert_eq!(u64_to_f32(u64::MAX, &mut c), 18446742974197923840.0);
    }

    #[test]
    fn nan_boxing() {
        assert_eq!(unbox32(box32(0x3f800000)), 0x3f800000);
        assert_eq!(unbox32(0x3f800000), CANONICAL_NAN32);
    }
}
