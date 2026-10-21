// A small x86-64 machine-code emitter: just the instructions the translator uses.
#pragma once

#include <vector>

#include "common.h"

namespace rivet::x64 {

enum Reg : u8 { RAX = 0, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15 };

// Integer argument registers of the host calling convention.
#if defined(_WIN32)
constexpr Reg kArg0 = RCX, kArg1 = RDX, kArg2 = R8, kArg3 = R9;
#else
constexpr Reg kArg0 = RDI, kArg1 = RSI, kArg2 = RDX, kArg3 = RCX;
#endif

// A memory operand [base + index * scale + disp].
struct Mem {
    Reg base;
    Reg index = RSP;  // RSP as index means "none"
    u8 scale = 1;
    i32 disp = 0;
};
inline Mem mem(Reg base, i32 disp = 0) { return Mem{base, RSP, 1, disp}; }
inline Mem mem(Reg base, Reg index, i32 disp = 0) { return Mem{base, index, 1, disp}; }

enum Cond : u8 { O = 0, NO, B, AE, E, NE, BE, A, S, NS, P, NP, L, GE, LE, G };

class Emitter {
public:
    std::vector<u8> code;
    size_t size() const { return code.size(); }

    void byte(u8 b) { code.push_back(b); }
    void u32le(u32 v) {
        for (int i = 0; i < 4; i++) byte(u8(v >> (8 * i)));
    }
    void u64le(u64 v) {
        for (int i = 0; i < 8; i++) byte(u8(v >> (8 * i)));
    }

    // REX prefix: W (64-bit), R (reg), X (index), B (base/rm). `force` emits it even if empty (byte regs).
    void rex(bool w, u8 reg, u8 index, u8 base, bool force = false) {
        u8 r = 0x40 | (w ? 8 : 0) | ((reg & 8) ? 4 : 0) | ((index & 8) ? 2 : 0) | ((base & 8) ? 1 : 0);
        if (r != 0x40 || force) byte(r);
    }
    // ModRM (+SIB, +disp) for a memory operand.
    void modrm_mem(u8 reg, const Mem& m) {
        u8 base = m.base & 7;
        bool need_sib = m.index != RSP || base == 4;
        u8 mod = (m.disp == 0 && base != 5) ? 0 : (m.disp >= -128 && m.disp <= 127) ? 1 : 2;
        byte(u8((mod << 6) | ((reg & 7) << 3) | (need_sib ? 4 : base)));
        if (need_sib) {
            u8 ss = m.scale == 8 ? 3 : m.scale == 4 ? 2 : m.scale == 2 ? 1 : 0;
            byte(u8((ss << 6) | ((m.index & 7) << 3) | base));
        }
        if (mod == 1) byte(u8(i8(m.disp)));
        else if (mod == 2) u32le(u32(m.disp));
    }
    void modrm_reg(u8 reg, u8 rm) { byte(u8(0xC0 | ((reg & 7) << 3) | (rm & 7))); }

    // op r, [m] / op [m], r with an opcode (1 or 2 bytes, 0x0F-prefixed as the high byte).
    void op_mem(bool w, u16 opcode, u8 reg, const Mem& m, bool force_rex = false) {
        rex(w, reg, m.index, m.base, force_rex);
        if (opcode > 0xff) byte(u8(opcode >> 8));
        byte(u8(opcode));
        modrm_mem(reg, m);
    }
    void op_reg(bool w, u16 opcode, u8 reg, u8 rm) {
        rex(w, reg, 0, rm);
        if (opcode > 0xff) byte(u8(opcode >> 8));
        byte(u8(opcode));
        modrm_reg(reg, rm);
    }

    // --- moves ---
    void mov(Reg dst, const Mem& m) { op_mem(true, 0x8B, dst, m); }      // mov r64, [m]
    void mov(const Mem& m, Reg src) { op_mem(true, 0x89, src, m); }      // mov [m], r64
    void mov(Reg dst, Reg src) { op_reg(true, 0x89, src, dst); }         // mov r64, r64
    void mov32(Reg dst, Reg src) { op_reg(false, 0x89, src, dst); }      // mov r32, r32 (zero-extends)
    void mov_imm(Reg dst, u64 v) {
        if (v <= 0xffffffffull) {  // mov r32, imm32 zero-extends
            rex(false, 0, 0, dst);
            byte(u8(0xB8 + (dst & 7)));
            u32le(u32(v));
        } else if (i64(v) >= INT32_MIN && i64(v) <= INT32_MAX) {  // mov r64, simm32
            rex(true, 0, 0, dst);
            byte(0xC7);
            modrm_reg(0, dst);
            u32le(u32(v));
        } else {
            rex(true, 0, 0, dst);
            byte(u8(0xB8 + (dst & 7)));
            u64le(v);
        }
    }
    // mov qword [m], simm32
    void mov_mem_imm(const Mem& m, i32 v) {
        op_mem(true, 0xC7, 0, m);
        u32le(u32(v));
    }
    // Loads of each width (into a 64-bit register, extended).
    void load_u8(Reg dst, const Mem& m) { op_mem(false, 0x0FB6, dst, m); }
    void load_u16(Reg dst, const Mem& m) { op_mem(false, 0x0FB7, dst, m); }
    void load_u32(Reg dst, const Mem& m) { op_mem(false, 0x8B, dst, m); }
    void load_s8(Reg dst, const Mem& m) { op_mem(true, 0x0FBE, dst, m); }
    void load_s16(Reg dst, const Mem& m) { op_mem(true, 0x0FBF, dst, m); }
    void load_s32(Reg dst, const Mem& m) { op_mem(true, 0x63, dst, m); }
    void load_u64(Reg dst, const Mem& m) { mov(dst, m); }
    // Stores of each width.
    void store8(const Mem& m, Reg src) { op_mem(false, 0x88, src, m, src >= RSP); }
    void store16(const Mem& m, Reg src) {
        byte(0x66);
        op_mem(false, 0x89, src, m);
    }
    void store32(const Mem& m, Reg src) { op_mem(false, 0x89, src, m); }
    void store64(const Mem& m, Reg src) { op_mem(true, 0x89, src, m); }
    void movsxd(Reg dst, Reg src) { op_reg(true, 0x63, dst, src); }
    void lea(Reg dst, const Mem& m) { op_mem(true, 0x8D, dst, m); }

    // --- arithmetic: op r64, r64 / op r64, [m] / op r64, imm32 ---
    enum Alu : u8 { ADD = 0, OR = 1, AND = 4, SUB = 5, XOR = 6, CMP = 7 };
    void alu(Alu op, Reg dst, Reg src, bool w = true) { op_reg(w, u16(op * 8 + 1), src, dst); }
    void alu(Alu op, Reg dst, const Mem& m, bool w = true) { op_mem(w, u16(op * 8 + 3), dst, m); }
    void alu_imm(Alu op, Reg dst, i32 v, bool w = true) {
        if (v >= -128 && v <= 127) {
            rex(w, 0, 0, dst);
            byte(0x83);
            modrm_reg(op, dst);
            byte(u8(i8(v)));
        } else {
            rex(w, 0, 0, dst);
            byte(0x81);
            modrm_reg(op, dst);
            u32le(u32(v));
        }
    }
    void alu_mem_imm(Alu op, const Mem& m, i32 v) {  // qword [m] op= simm8/32
        if (v >= -128 && v <= 127) {
            op_mem(true, 0x83, op, m);
            byte(u8(i8(v)));
        } else {
            op_mem(true, 0x81, op, m);
            u32le(u32(v));
        }
    }
    void cmp_byte_mem(const Mem& m, u8 v) {
        op_mem(false, 0x80, 7, m);
        byte(v);
    }
    void test(Reg a, Reg b, bool w = true) { op_reg(w, 0x85, b, a); }
    void imul(Reg dst, Reg src, bool w = true) { op_reg(w, 0x0FAF, dst, src); }
    void mul1(Reg src) { op_reg(true, 0xF7, 4, src); }   // rdx:rax = rax * src (unsigned)
    void imul1(Reg src) { op_reg(true, 0xF7, 5, src); }  // signed
    void neg(Reg r) { op_reg(true, 0xF7, 3, r); }
    void not_(Reg r) { op_reg(true, 0xF7, 2, r); }
    // Shifts by cl (/4 shl, /5 shr, /7 sar) or by an immediate.
    enum Shift : u8 { SHL = 4, SHR = 5, SAR = 7 };
    void shift_cl(Shift s, Reg r, bool w = true) { op_reg(w, 0xD3, s, r); }
    void shift_imm(Shift s, Reg r, u8 n, bool w = true) {
        rex(w, 0, 0, r);
        byte(0xC1);
        modrm_reg(s, r);
        byte(n);
    }
    void setcc(Cond c, Reg r) {  // r8 <- cc
        rex(false, 0, 0, r, r >= RSP);
        byte(0x0F);
        byte(u8(0x90 + c));
        modrm_reg(0, r);
    }
    void movzx8(Reg dst, Reg src) {
        rex(false, dst, 0, src, src >= RSP);
        byte(0x0F);
        byte(0xB6);
        modrm_reg(dst, src);
    }
    void cmov(Cond c, Reg dst, Reg src) { op_reg(true, u16(0x0F40 + c), dst, src); }

    // --- control flow ---
    // Jumps with a 32-bit displacement; returns the position of the displacement for patching.
    size_t jcc(Cond c) {
        byte(0x0F);
        byte(u8(0x80 + c));
        size_t at = size();
        u32le(0);
        return at;
    }
    size_t jmp() {
        byte(0xE9);
        size_t at = size();
        u32le(0);
        return at;
    }
    // Points the rel32 at `at` to `target` (both offsets in this buffer).
    void patch(size_t at, size_t target) {
        i32 rel = i32(i64(target) - i64(at + 4));
        std::memcpy(&code[at], &rel, 4);
    }
    void call_abs(const void* fn) {
        mov_imm(RAX, u64(fn));
        byte(0xFF);
        byte(0xD0);  // call rax
    }
    void push(Reg r) {
        rex(false, 0, 0, r);
        byte(u8(0x50 + (r & 7)));
    }
    void pop(Reg r) {
        rex(false, 0, 0, r);
        byte(u8(0x58 + (r & 7)));
    }
    void ret() { byte(0xC3); }
};

}  // namespace rivet::x64
