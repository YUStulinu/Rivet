#include "disasm.h"

#include <cstdarg>
#include <cstdio>

#include "decode.h"

namespace rivet {

namespace {

std::string fmt(const char* f, ...) {
    char buf[160];
    va_list ap;
    va_start(ap, f);
    std::vsnprintf(buf, sizeof buf, f, ap);
    va_end(ap);
    return buf;
}

std::string hex(i64 v) {
    if (v < 0) return fmt("-0x%llx", (unsigned long long)(-v));
    return fmt("0x%llx", (unsigned long long)v);
}

const char* rm_name(u32 rm) {
    static const char* names[8] = {"rne", "rtz", "rdn", "rup", "rmm", "?", "?", "dyn"};
    return names[rm & 7];
}

std::string disasm32(u32 i, u64 pc) {
    const u32 op = i & 0x7f, rd = rd_of(i), rs1 = rs1_of(i), rs2 = rs2_of(i), f3 = funct3_of(i), f7 = funct7_of(i);
    const char *d = reg_name(rd), *s1 = reg_name(rs1), *s2 = reg_name(rs2);
    switch (op) {
        case 0x37: return fmt("lui %s, 0x%x", d, (i >> 12) & 0xfffff);
        case 0x17: return fmt("auipc %s, 0x%x", d, (i >> 12) & 0xfffff);
        case 0x6F: {
            u64 t = pc + u64(imm_j(i));
            if (rd == 0) return fmt("j 0x%llx", (unsigned long long)t);
            if (rd == 1) return fmt("jal 0x%llx", (unsigned long long)t);
            return fmt("jal %s, 0x%llx", d, (unsigned long long)t);
        }
        case 0x67:
            if (rd == 0 && rs1 == 1 && imm_i(i) == 0) return "ret";
            if (rd == 0 && imm_i(i) == 0) return fmt("jr %s", s1);
            return fmt("jalr %s, %s(%s)", d, hex(imm_i(i)).c_str(), s1);
        case 0x63: {
            static const char* names[8] = {"beq", "bne", "?", "?", "blt", "bge", "bltu", "bgeu"};
            u64 t = pc + u64(imm_b(i));
            if (rs2 == 0 && (f3 == 0 || f3 == 1)) return fmt("%sz %s, 0x%llx", names[f3], s1, (unsigned long long)t);
            return fmt("%s %s, %s, 0x%llx", names[f3], s1, s2, (unsigned long long)t);
        }
        case 0x03: {
            static const char* names[8] = {"lb", "lh", "lw", "ld", "lbu", "lhu", "lwu", "?"};
            return fmt("%s %s, %s(%s)", names[f3], d, hex(imm_i(i)).c_str(), s1);
        }
        case 0x23: {
            static const char* names[8] = {"sb", "sh", "sw", "sd", "?", "?", "?", "?"};
            return fmt("%s %s, %s(%s)", names[f3], s2, hex(imm_s(i)).c_str(), s1);
        }
        case 0x13: {
            i64 imm = imm_i(i);
            u32 sh = (i >> 20) & 63;
            switch (f3) {
                case 0:
                    if (rd == 0 && rs1 == 0 && imm == 0) return "nop";
                    if (rs1 == 0) return fmt("li %s, %lld", d, (long long)imm);
                    if (imm == 0) return fmt("mv %s, %s", d, s1);
                    return fmt("addi %s, %s, %lld", d, s1, (long long)imm);
                case 1: return fmt("slli %s, %s, %u", d, s1, sh);
                case 2: return fmt("slti %s, %s, %lld", d, s1, (long long)imm);
                case 3: return imm == 1 ? fmt("seqz %s, %s", d, s1) : fmt("sltiu %s, %s, %lld", d, s1, (long long)imm);
                case 4: return imm == -1 ? fmt("not %s, %s", d, s1) : fmt("xori %s, %s, %lld", d, s1, (long long)imm);
                case 5: return fmt("%s %s, %s, %u", (i >> 30) & 1 ? "srai" : "srli", d, s1, sh);
                case 6: return fmt("ori %s, %s, %lld", d, s1, (long long)imm);
                default: return fmt("andi %s, %s, %lld", d, s1, (long long)imm);
            }
        }
        case 0x1B: {
            u32 sh = (i >> 20) & 31;
            switch (f3) {
                case 0: return imm_i(i) == 0 ? fmt("sext.w %s, %s", d, s1) : fmt("addiw %s, %s, %lld", d, s1, (long long)imm_i(i));
                case 1: return fmt("slliw %s, %s, %u", d, s1, sh);
                case 5: return fmt("%s %s, %s, %u", (i >> 30) & 1 ? "sraiw" : "srliw", d, s1, sh);
                default: return fmt(".word 0x%08x", i);
            }
        }
        case 0x33:
        case 0x3B: {
            bool w = op == 0x3B;
            const char* name = nullptr;
            if (f7 == 1) {
                static const char* m[8] = {"mul", "mulh", "mulhsu", "mulhu", "div", "divu", "rem", "remu"};
                static const char* mw[8] = {"mulw", nullptr, nullptr, nullptr, "divw", "divuw", "remw", "remuw"};
                name = w ? mw[f3] : m[f3];
            } else if (f7 == 0) {
                static const char* b[8] = {"add", "sll", "slt", "sltu", "xor", "srl", "or", "and"};
                static const char* bw[8] = {"addw", "sllw", nullptr, nullptr, nullptr, "srlw", nullptr, nullptr};
                name = w ? bw[f3] : b[f3];
                if (!w && f3 == 3 && rs1 == 0) return fmt("snez %s, %s", d, s2);
            } else if (f7 == 0x20) {
                if (f3 == 0) {
                    if (rs1 == 0) return fmt("%s %s, %s", w ? "negw" : "neg", d, s2);
                    name = w ? "subw" : "sub";
                }
                if (f3 == 5) name = w ? "sraw" : "sra";
            }
            if (!name) return fmt(".word 0x%08x", i);
            return fmt("%s %s, %s, %s", name, d, s1, s2);
        }
        case 0x0F:
            if (f3 == 1) return "fence.i";
            if (f3 == 0) return "fence";
            return fmt(".word 0x%08x", i);
        case 0x73: {
            if (f3 == 0) {
                if (i == 0x00000073) return "ecall";
                if (i == 0x00100073) return "ebreak";
                if (i == 0x30200073) return "mret";
                if (i == 0x10200073) return "sret";
                if (i == 0x10500073) return "wfi";
                if (f7 == 0x09) return fmt("sfence.vma %s, %s", s1, s2);
                return fmt(".word 0x%08x", i);
            }
            static const char* names[8] = {"?", "csrrw", "csrrs", "csrrc", "?", "csrrwi", "csrrsi", "csrrci"};
            u32 csr = i >> 20;
            const char* cn = csr_name(csr);
            std::string c = cn ? cn : fmt("0x%03x", csr);
            if (f3 == 2 && rs1 == 0) return fmt("csrr %s, %s", d, c.c_str());
            if (f3 >= 5) return fmt("%s %s, %s, %u", names[f3], d, c.c_str(), rs1);
            if (rd == 0 && f3 == 1) return fmt("csrw %s, %s", c.c_str(), s1);
            return fmt("%s %s, %s, %s", names[f3], d, c.c_str(), s1);
        }
        case 0x2F: {
            u32 f5 = i >> 27;
            const char* sz = f3 == 2 ? "w" : f3 == 3 ? "d" : "?";
            std::string ord = std::string((i >> 26) & 1 ? ".aq" : "") + ((i >> 25) & 1 ? ".rl" : "");
            if (f5 == 2) return fmt("lr.%s%s %s, (%s)", sz, ord.c_str(), d, s1);
            if (f5 == 3) return fmt("sc.%s%s %s, %s, (%s)", sz, ord.c_str(), d, s2, s1);
            const char* name = nullptr;
            switch (f5) {
                case 0x01: name = "amoswap"; break;
                case 0x00: name = "amoadd"; break;
                case 0x04: name = "amoxor"; break;
                case 0x0C: name = "amoand"; break;
                case 0x08: name = "amoor"; break;
                case 0x10: name = "amomin"; break;
                case 0x14: name = "amomax"; break;
                case 0x18: name = "amominu"; break;
                case 0x1C: name = "amomaxu"; break;
                default: return fmt(".word 0x%08x", i);
            }
            return fmt("%s.%s%s %s, %s, (%s)", name, sz, ord.c_str(), d, s2, s1);
        }
        case 0x07:
            if (f3 == 2 || f3 == 3) return fmt("%s %s, %s(%s)", f3 == 2 ? "flw" : "fld", freg_name(rd), hex(imm_i(i)).c_str(), s1);
            return fmt(".word 0x%08x", i);
        case 0x27:
            if (f3 == 2 || f3 == 3) return fmt("%s %s, %s(%s)", f3 == 2 ? "fsw" : "fsd", freg_name(rs2), hex(imm_s(i)).c_str(), s1);
            return fmt(".word 0x%08x", i);
        case 0x43:
        case 0x47:
        case 0x4B:
        case 0x4F: {
            static const char* names[4] = {"fmadd", "fmsub", "fnmsub", "fnmadd"};
            const char* t = (i >> 25) & 1 ? "d" : "s";
            return fmt("%s.%s %s, %s, %s, %s", names[(op >> 2) & 3], t, freg_name(rd), freg_name(rs1), freg_name(rs2), freg_name(i >> 27));
        }
        case 0x53: {
            const char* t = (f7 & 1) ? "d" : "s";
            const char *fd = freg_name(rd), *fs1 = freg_name(rs1), *fs2 = freg_name(rs2);
            switch (f7 >> 2) {
                case 0x00: return fmt("fadd.%s %s, %s, %s", t, fd, fs1, fs2);
                case 0x01: return fmt("fsub.%s %s, %s, %s", t, fd, fs1, fs2);
                case 0x02: return fmt("fmul.%s %s, %s, %s", t, fd, fs1, fs2);
                case 0x03: return fmt("fdiv.%s %s, %s, %s", t, fd, fs1, fs2);
                case 0x0B: return fmt("fsqrt.%s %s, %s", t, fd, fs1);
                case 0x04: {
                    static const char* n[3] = {"fsgnj", "fsgnjn", "fsgnjx"};
                    if (rs1 == rs2 && f3 < 3) {
                        static const char* p[3] = {"fmv", "fneg", "fabs"};
                        return fmt("%s.%s %s, %s", p[f3], t, fd, fs1);
                    }
                    return f3 < 3 ? fmt("%s.%s %s, %s, %s", n[f3], t, fd, fs1, fs2) : fmt(".word 0x%08x", i);
                }
                case 0x05: return fmt("%s.%s %s, %s, %s", f3 ? "fmax" : "fmin", t, fd, fs1, fs2);
                case 0x08: return fmt("fcvt.%s.%s %s, %s", t, (f7 & 1) ? "s" : "d", fd, fs1);
                case 0x14: {
                    static const char* n[3] = {"fle", "flt", "feq"};
                    return f3 < 3 ? fmt("%s.%s %s, %s, %s", n[f3], t, d, fs1, fs2) : fmt(".word 0x%08x", i);
                }
                case 0x18:
                case 0x1A: {
                    static const char* ints[4] = {"w", "wu", "l", "lu"};
                    const char* it = ints[rs2 & 3];
                    if ((f7 >> 2) == 0x18) return fmt("fcvt.%s.%s %s, %s, %s", it, t, d, fs1, rm_name(f3));
                    return fmt("fcvt.%s.%s %s, %s, %s", t, it, fd, s1, rm_name(f3));
                }
                case 0x1C:
                    if (f3 == 0) return fmt("fmv.x.%s %s, %s", (f7 & 1) ? "d" : "w", d, fs1);
                    if (f3 == 1) return fmt("fclass.%s %s, %s", t, d, fs1);
                    return fmt(".word 0x%08x", i);
                case 0x1E: return fmt("fmv.%s.x %s, %s", (f7 & 1) ? "d" : "w", fd, s1);
                default: return fmt(".word 0x%08x", i);
            }
        }
        default: return fmt(".word 0x%08x", i);
    }
}

}  // namespace

const char* reg_name(u32 r) {
    static const char* names[32] = {"zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0",
                                    "a1",   "a2", "a3", "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5",
                                    "s6",   "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6"};
    return names[r & 31];
}

const char* freg_name(u32 r) {
    static const char* names[32] = {"ft0", "ft1", "ft2",  "ft3",  "ft4", "ft5", "ft6",  "ft7",  "fs0",  "fs1",  "fa0",
                                    "fa1", "fa2", "fa3",  "fa4",  "fa5", "fa6", "fa7",  "fs2",  "fs3",  "fs4",  "fs5",
                                    "fs6", "fs7", "fs8",  "fs9",  "fs10", "fs11", "ft8", "ft9", "ft10", "ft11"};
    return names[r & 31];
}

const char* csr_name(u32 csr) {
    switch (csr) {
        case 0x001: return "fflags";
        case 0x002: return "frm";
        case 0x003: return "fcsr";
        case 0xC00: return "cycle";
        case 0xC01: return "time";
        case 0xC02: return "instret";
        case 0x100: return "sstatus";
        case 0x104: return "sie";
        case 0x105: return "stvec";
        case 0x106: return "scounteren";
        case 0x10A: return "senvcfg";
        case 0x140: return "sscratch";
        case 0x141: return "sepc";
        case 0x142: return "scause";
        case 0x143: return "stval";
        case 0x144: return "sip";
        case 0x14D: return "stimecmp";
        case 0x180: return "satp";
        case 0x300: return "mstatus";
        case 0x301: return "misa";
        case 0x302: return "medeleg";
        case 0x303: return "mideleg";
        case 0x304: return "mie";
        case 0x305: return "mtvec";
        case 0x306: return "mcounteren";
        case 0x30A: return "menvcfg";
        case 0x320: return "mcountinhibit";
        case 0x340: return "mscratch";
        case 0x341: return "mepc";
        case 0x342: return "mcause";
        case 0x343: return "mtval";
        case 0x344: return "mip";
        case 0x3A0: return "pmpcfg0";
        case 0x3B0: return "pmpaddr0";
        case 0x7A0: return "tselect";
        case 0x7A1: return "tdata1";
        case 0x7A2: return "tdata2";
        case 0xB00: return "mcycle";
        case 0xB02: return "minstret";
        case 0xF11: return "mvendorid";
        case 0xF12: return "marchid";
        case 0xF13: return "mimpid";
        case 0xF14: return "mhartid";
        default: return nullptr;
    }
}

std::string disassemble(u32 raw, u64 pc) {
    if ((raw & 3) != 3) {
        u32 inst = expand_compressed(raw & 0xffff);
        if (!inst) return fmt(".half 0x%04x", raw & 0xffff);
        return "c." + disasm32(inst, pc);
    }
    return disasm32(raw, pc);
}

}  // namespace rivet
