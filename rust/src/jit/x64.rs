//! A small x86-64 machine-code emitter: just the instructions the translator uses.

pub type Reg = u8;
pub const RAX: Reg = 0;
pub const RCX: Reg = 1;
pub const RDX: Reg = 2;
pub const RBX: Reg = 3;
pub const RSP: Reg = 4;
pub const RBP: Reg = 5;
pub const RSI: Reg = 6;
pub const RDI: Reg = 7;
pub const R8: Reg = 8;
pub const R9: Reg = 9;
pub const R10: Reg = 10;

// Integer argument registers of the host calling convention.
#[cfg(windows)]
pub const ARGS: [Reg; 4] = [RCX, RDX, R8, R9];
#[cfg(not(windows))]
pub const ARGS: [Reg; 4] = [RDI, RSI, RDX, RCX];

/// A memory operand [base + index + disp] (index RSP means none).
#[derive(Clone, Copy)]
pub struct Mem {
    pub base: Reg,
    pub index: Reg,
    pub disp: i32,
}
pub fn mem(base: Reg, disp: i32) -> Mem {
    Mem { base, index: RSP, disp }
}
pub fn mem_index(base: Reg, index: Reg, disp: i32) -> Mem {
    Mem { base, index, disp }
}

pub type Cond = u8;
pub const O: Cond = 0;
pub const B: Cond = 2;
pub const AE: Cond = 3;
pub const E: Cond = 4;
pub const NE: Cond = 5;
pub const A: Cond = 7;
pub const L: Cond = 12;
pub const GE: Cond = 13;

#[derive(Clone, Copy)]
pub enum Alu {
    Add = 0,
    Or = 1,
    And = 4,
    Sub = 5,
    Xor = 6,
    Cmp = 7,
}

#[derive(Clone, Copy)]
pub enum Shift {
    Shl = 4,
    Shr = 5,
    Sar = 7,
}

#[derive(Default)]
pub struct Emitter {
    pub code: Vec<u8>,
}

impl Emitter {
    pub fn size(&self) -> usize {
        self.code.len()
    }
    fn byte(&mut self, b: u8) {
        self.code.push(b);
    }
    fn u32le(&mut self, v: u32) {
        self.code.extend_from_slice(&v.to_le_bytes());
    }
    fn u64le(&mut self, v: u64) {
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    /// REX prefix: W (64-bit), R (reg), X (index), B (base/rm). `force` emits it even if empty (byte regs).
    fn rex(&mut self, w: bool, reg: u8, index: u8, base: u8, force: bool) {
        let r = 0x40 | if w { 8 } else { 0 } | if reg & 8 != 0 { 4 } else { 0 } | if index & 8 != 0 { 2 } else { 0 } | if base & 8 != 0 { 1 } else { 0 };
        if r != 0x40 || force {
            self.byte(r);
        }
    }
    /// ModRM (+SIB, +disp) for a memory operand.
    fn modrm_mem(&mut self, reg: u8, m: Mem) {
        let base = m.base & 7;
        let need_sib = m.index != RSP || base == 4;
        let md = if m.disp == 0 && base != 5 {
            0
        } else if (-128..=127).contains(&m.disp) {
            1
        } else {
            2
        };
        self.byte((md << 6) | ((reg & 7) << 3) | if need_sib { 4 } else { base });
        if need_sib {
            self.byte(((m.index & 7) << 3) | base);
        }
        if md == 1 {
            self.byte(m.disp as i8 as u8);
        } else if md == 2 {
            self.u32le(m.disp as u32);
        }
    }
    fn modrm_reg(&mut self, reg: u8, rm: u8) {
        self.byte(0xC0 | ((reg & 7) << 3) | (rm & 7));
    }
    // op r, [m] / op [m], r with a 1- or 2-byte opcode (0x0F-prefixed as the high byte).
    fn op_mem(&mut self, w: bool, opcode: u16, reg: u8, m: Mem, force_rex: bool) {
        self.rex(w, reg, m.index, m.base, force_rex);
        if opcode > 0xff {
            self.byte((opcode >> 8) as u8);
        }
        self.byte(opcode as u8);
        self.modrm_mem(reg, m);
    }
    fn op_reg(&mut self, w: bool, opcode: u16, reg: u8, rm: u8) {
        self.rex(w, reg, 0, rm, false);
        if opcode > 0xff {
            self.byte((opcode >> 8) as u8);
        }
        self.byte(opcode as u8);
        self.modrm_reg(reg, rm);
    }

    // --- moves ---
    pub fn load64(&mut self, dst: Reg, m: Mem) {
        self.op_mem(true, 0x8B, dst, m, false);
    }
    pub fn store64(&mut self, m: Mem, src: Reg) {
        self.op_mem(true, 0x89, src, m, false);
    }
    pub fn mov(&mut self, dst: Reg, src: Reg) {
        self.op_reg(true, 0x89, src, dst);
    }
    /// mov r32, r32 (zero-extends).
    pub fn mov32(&mut self, dst: Reg, src: Reg) {
        self.op_reg(false, 0x89, src, dst);
    }
    pub fn mov_imm(&mut self, dst: Reg, v: u64) {
        if v <= 0xffff_ffff {
            // mov r32, imm32 zero-extends
            self.rex(false, 0, 0, dst, false);
            self.byte(0xB8 + (dst & 7));
            self.u32le(v as u32);
        } else if (v as i64) >= i32::MIN as i64 && (v as i64) <= i32::MAX as i64 {
            // mov r64, simm32
            self.rex(true, 0, 0, dst, false);
            self.byte(0xC7);
            self.modrm_reg(0, dst);
            self.u32le(v as u32);
        } else {
            self.rex(true, 0, 0, dst, false);
            self.byte(0xB8 + (dst & 7));
            self.u64le(v);
        }
    }
    /// mov qword [m], simm32
    pub fn mov_mem_imm(&mut self, m: Mem, v: i32) {
        self.op_mem(true, 0xC7, 0, m, false);
        self.u32le(v as u32);
    }
    // Loads of each width into a 64-bit register, extended.
    pub fn load_u8(&mut self, dst: Reg, m: Mem) {
        self.op_mem(false, 0x0FB6, dst, m, false);
    }
    pub fn load_u16(&mut self, dst: Reg, m: Mem) {
        self.op_mem(false, 0x0FB7, dst, m, false);
    }
    pub fn load_u32(&mut self, dst: Reg, m: Mem) {
        self.op_mem(false, 0x8B, dst, m, false);
    }
    pub fn load_s8(&mut self, dst: Reg, m: Mem) {
        self.op_mem(true, 0x0FBE, dst, m, false);
    }
    pub fn load_s16(&mut self, dst: Reg, m: Mem) {
        self.op_mem(true, 0x0FBF, dst, m, false);
    }
    pub fn load_s32(&mut self, dst: Reg, m: Mem) {
        self.op_mem(true, 0x63, dst, m, false);
    }
    // Stores of each width.
    pub fn store8(&mut self, m: Mem, src: Reg) {
        self.op_mem(false, 0x88, src, m, src >= RSP);
    }
    pub fn store16(&mut self, m: Mem, src: Reg) {
        self.byte(0x66);
        self.op_mem(false, 0x89, src, m, false);
    }
    pub fn store32(&mut self, m: Mem, src: Reg) {
        self.op_mem(false, 0x89, src, m, false);
    }
    pub fn movsxd(&mut self, dst: Reg, src: Reg) {
        self.op_reg(true, 0x63, dst, src);
    }

    // --- arithmetic ---
    pub fn alu(&mut self, op: Alu, dst: Reg, src: Reg, w: bool) {
        self.op_reg(w, (op as u16) * 8 + 1, src, dst);
    }
    pub fn alu_mem(&mut self, op: Alu, dst: Reg, m: Mem) {
        self.op_mem(true, (op as u16) * 8 + 3, dst, m, false);
    }
    pub fn alu_imm(&mut self, op: Alu, dst: Reg, v: i32, w: bool) {
        self.rex(w, 0, 0, dst, false);
        if (-128..=127).contains(&v) {
            self.byte(0x83);
            self.modrm_reg(op as u8, dst);
            self.byte(v as i8 as u8);
        } else {
            self.byte(0x81);
            self.modrm_reg(op as u8, dst);
            self.u32le(v as u32);
        }
    }
    /// qword [m] op= simm
    pub fn alu_mem_imm(&mut self, op: Alu, m: Mem, v: i32) {
        if (-128..=127).contains(&v) {
            self.op_mem(true, 0x83, op as u8, m, false);
            self.byte(v as i8 as u8);
        } else {
            self.op_mem(true, 0x81, op as u8, m, false);
            self.u32le(v as u32);
        }
    }
    pub fn cmp_byte_mem(&mut self, m: Mem, v: u8) {
        self.op_mem(false, 0x80, 7, m, false);
        self.byte(v);
    }
    pub fn test(&mut self, a: Reg, b: Reg) {
        self.op_reg(true, 0x85, b, a);
    }
    pub fn imul(&mut self, dst: Reg, src: Reg, w: bool) {
        self.op_reg(w, 0x0FAF, dst, src);
    }
    /// rdx:rax = rax * src (unsigned)
    pub fn mul1(&mut self, src: Reg) {
        self.op_reg(true, 0xF7, 4, src);
    }
    /// rdx:rax = rax * src (signed)
    pub fn imul1(&mut self, src: Reg) {
        self.op_reg(true, 0xF7, 5, src);
    }
    pub fn shift_cl(&mut self, s: Shift, r: Reg, w: bool) {
        self.op_reg(w, 0xD3, s as u8, r);
    }
    pub fn shift_imm(&mut self, s: Shift, r: Reg, n: u8, w: bool) {
        self.rex(w, 0, 0, r, false);
        self.byte(0xC1);
        self.modrm_reg(s as u8, r);
        self.byte(n);
    }
    /// r8 <- cc
    pub fn setcc(&mut self, c: Cond, r: Reg) {
        self.rex(false, 0, 0, r, r >= RSP);
        self.byte(0x0F);
        self.byte(0x90 + c);
        self.modrm_reg(0, r);
    }
    pub fn movzx8(&mut self, dst: Reg, src: Reg) {
        self.rex(false, dst, 0, src, src >= RSP);
        self.byte(0x0F);
        self.byte(0xB6);
        self.modrm_reg(dst, src);
    }

    // --- control flow ---
    /// Jumps with a 32-bit displacement; they return the position of the displacement for patching.
    pub fn jcc(&mut self, c: Cond) -> usize {
        self.byte(0x0F);
        self.byte(0x80 + c);
        let at = self.size();
        self.u32le(0);
        at
    }
    pub fn jmp(&mut self) -> usize {
        self.byte(0xE9);
        let at = self.size();
        self.u32le(0);
        at
    }
    /// Points the rel32 at `at` to `target` (both offsets in this buffer).
    pub fn patch(&mut self, at: usize, target: usize) {
        let rel = (target as i64 - (at as i64 + 4)) as i32;
        self.code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    pub fn call_abs(&mut self, f: usize) {
        self.mov_imm(RAX, f as u64);
        self.byte(0xFF);
        self.byte(0xD0); // call rax
    }
    pub fn push(&mut self, r: Reg) {
        self.rex(false, 0, 0, r, false);
        self.byte(0x50 + (r & 7));
    }
    pub fn pop(&mut self, r: Reg) {
        self.rex(false, 0, 0, r, false);
        self.byte(0x58 + (r & 7));
    }
    pub fn ret(&mut self) {
        self.byte(0xC3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings() {
        let mut e = Emitter::default();
        e.mov(RBX, RCX); // mov rbx, rcx
        assert_eq!(e.code, [0x48, 0x89, 0xCB]);
        let mut e = Emitter::default();
        e.load64(RAX, mem(RBX, 0x100)); // mov rax, [rbx+0x100]
        assert_eq!(e.code, [0x48, 0x8B, 0x83, 0x00, 0x01, 0x00, 0x00]);
        let mut e = Emitter::default();
        e.alu_mem(Alu::Cmp, RDX, mem_index(R8, RCX, 0)); // cmp rdx, [r8+rcx]
        assert_eq!(e.code, [0x49, 0x3B, 0x14, 0x08]);
        let mut e = Emitter::default();
        e.store8(mem(RAX, 0), R10); // mov [rax], r10b
        assert_eq!(e.code, [0x44, 0x88, 0x10]);
        let mut e = Emitter::default();
        e.setcc(L, RAX);
        e.movzx8(RAX, RAX); // setl al; movzx eax, al
        assert_eq!(e.code, [0x0F, 0x9C, 0xC0, 0x0F, 0xB6, 0xC0]);
    }
}
