// Unit tests: decoding, the disassembler, devices, the FPU, the x86-64 emitter, the network stack, and a
// differential test of the JIT against the interpreter on random programs.
#include <cmath>
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

#include "decode.h"
#include "devices.h"
#include "disasm.h"
#include "fpu.h"
#include "interp.h"
#include "jit/jit.h"
#include "jit/x64.h"
#include "machine.h"
#include "net.h"

using namespace rivet;

namespace {

int g_failures = 0;
std::vector<std::pair<const char*, std::function<void()>>>& registry() {
    static std::vector<std::pair<const char*, std::function<void()>>> r;
    return r;
}
struct Register {
    Register(const char* name, std::function<void()> f) { registry().push_back({name, std::move(f)}); }
};

#define TEST(name)                                   \
    void test_##name();                              \
    Register register_##name(#name, test_##name);    \
    void test_##name()

#define CHECK(cond)                                                                 \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::printf("  %s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);  \
            g_failures++;                                                           \
        }                                                                           \
    } while (0)

#define CHECK_EQ(a, b)                                                                                     \
    do {                                                                                                   \
        auto va = (a);                                                                                     \
        auto vb = (b);                                                                                     \
        if (!(va == vb)) {                                                                                 \
            std::printf("  %s:%d: CHECK_EQ failed: %s != %s\n", __FILE__, __LINE__, #a, #b);               \
            g_failures++;                                                                                  \
        }                                                                                                  \
    } while (0)

MachineOptions bare() {
    MachineOptions o;
    o.ram_size = 64ull << 20;
    o.deterministic = true;
    return o;
}

// --- decoding and disassembly ---

TEST(immediates) {
    CHECK_EQ(imm_i(0xfff50513), -1);  // addi a0, a0, -1
    CHECK_EQ(imm_s(0x00113423), 8);   // sd ra, 8(sp)
    CHECK_EQ(imm_b(0xfe000ee3), -4);  // beq x0, x0, -4
    CHECK_EQ(imm_j(0x001000ef), 2048);
    CHECK_EQ(imm_u(0x800002b7), -0x80000000ll);
}

TEST(compressed) {
    CHECK_EQ(expand_compressed(0x0001), 0x00000013u);  // c.nop
    CHECK_EQ(expand_compressed(0x8082), 0x00008067u);  // c.ret
    CHECK_EQ(expand_compressed(0x711d), 0xfa010113u);  // c.addi16sp sp, -96
    CHECK_EQ(expand_compressed(0xec86), 0x04113c23u);  // c.sdsp ra, 88(sp)
    CHECK_EQ(expand_compressed(0x0000), 0u);           // illegal
    CHECK_EQ(expand_compressed(0x9002), 0x00100073u);  // c.ebreak
}

TEST(disassembler) {
    CHECK_EQ(disassemble(0x00000013, 0), std::string("nop"));
    CHECK_EQ(disassemble(0xfff50513, 0), std::string("addi a0, a0, -1"));
    CHECK_EQ(disassemble(0x00008067, 0), std::string("ret"));
    CHECK_EQ(disassemble(0x8082, 0), std::string("c.ret"));
    CHECK_EQ(disassemble(0x00113423, 0), std::string("sd ra, 0x8(sp)"));
    CHECK_EQ(disassemble(0xfe000ee3, 0x100), std::string("beqz zero, 0xfc"));
    CHECK_EQ(disassemble(0x18051073, 0), std::string("csrw satp, a0"));
    CHECK_EQ(disassemble(0x30200073, 0), std::string("mret"));
}

// --- devices ---

TEST(device_tree) {
    std::vector<u8> dtb = build_device_tree(BoardConfig{64ull << 20, "console=ttyS0", true, false});
    CHECK(dtb.size() > 40);
    CHECK_EQ((u32(dtb[0]) << 24) | (u32(dtb[1]) << 16) | (u32(dtb[2]) << 8) | dtb[3], 0xd00dfeedu);
    u32 total = (u32(dtb[4]) << 24) | (u32(dtb[5]) << 16) | (u32(dtb[6]) << 8) | dtb[7];
    CHECK_EQ(size_t(total), dtb.size());
    std::string text(dtb.begin(), dtb.end());
    CHECK(text.find("rv64imafdc") != std::string::npos);
    CHECK(text.find("virtio_mmio@10001000") != std::string::npos);
    CHECK(text.find("virtio_mmio@10002000") == std::string::npos);
}

TEST(plic_claim_complete) {
    Plic p;
    u64 v;
    p.write(4 * 10, 4, 1);           // priority of source 10
    p.write(0x2080, 4, 1u << 10);    // enable for context 1
    p.set_level(10, true);
    CHECK(p.pending_for(1));
    CHECK(!p.pending_for(0));
    p.read(0x201004, 4, v);  // claim
    CHECK_EQ(v, 10ull);
    CHECK(!p.pending_for(1));
    p.write(0x201004, 4, 10);  // complete: the line is still high
    CHECK(p.pending_for(1));
}

TEST(clint_deterministic) {
    Clint c(true);
    u64 instret = 1000;
    c.instret = &instret;
    CHECK_EQ(c.mtime(), 10ull);
    c.advance_to(500);
    CHECK_EQ(c.mtime(), 500ull);
}

// --- FPU (through the interpreter) ---

// Runs one OP-FP instruction on f1, f2 into f3 and returns the result bits.
u64 fp_op(Machine& m, u32 inst) {
    Hart& h = m.hart;
    h.pc = kRamBase;
    execute(h, inst, 4, inst);
    return h.f[3];
}

TEST(fdiv_subnormal_ties) {
    Machine m(bare());
    Hart& h = m.hart;
    h.mstatus |= ms::FS;
    const u32 fdiv = (0x0D << 25) | (2 << 20) | (1 << 15) | (3 << 7) | 0x53;
    h.f[1] = 5;
    h.f[2] = 0x4000000000000000ull;  // 2.0
    CHECK_EQ(fp_op(m, fdiv), 2ull);
    h.fflags = 0;
    CHECK_EQ(fp_op(m, fdiv | (4 << 12)), 3ull);
    CHECK_EQ(h.fflags, 3u);
    h.f[1] = fpu::box32(0x80000001u);
    h.f[2] = fpu::box32(0x40000000u);
    CHECK_EQ(fp_op(m, (fdiv ^ (1 << 25)) | (4 << 12)), fpu::box32(0x80000001u));
}

TEST(fpu_rounding_and_flags) {
    Machine m(bare());
    Hart& h = m.hart;
    h.mstatus |= ms::FS;
    double one = 1.0, three = 3.0;
    std::memcpy(&h.f[1], &one, 8);
    std::memcpy(&h.f[2], &three, 8);
    // fdiv.d f3, f1, f2 with rm = RTZ (1) and RUP (3).
    u32 fdiv = (0x0D << 25) | (2 << 20) | (1 << 15) | (3 << 7) | 0x53;
    h.fflags = 0;
    u64 down = fp_op(m, fdiv | (1 << 12));
    CHECK_EQ(h.fflags, 1u);  // inexact
    u64 up = fp_op(m, fdiv | (3 << 12));
    CHECK(up == down + 1);
    // Division by zero.
    double zero = 0.0;
    std::memcpy(&h.f[2], &zero, 8);
    h.fflags = 0;
    fp_op(m, fdiv);
    CHECK_EQ(h.fflags, 0x08u);
    // fcvt.w.d saturates on overflow with NV.
    double big = 1e20;
    std::memcpy(&h.f[1], &big, 8);
    h.fflags = 0;
    u32 fcvt = (0x61 << 25) | (0 << 20) | (1 << 15) | (1 << 12) | (5 << 7) | 0x53;  // fcvt.w.d t0, f1, rtz
    execute(h, fcvt, 4, fcvt);
    CHECK_EQ(h.x[5], u64(i64(INT32_MAX)));
    CHECK_EQ(h.fflags, 0x10u);
}

TEST(nan_boxing) {
    CHECK_EQ(fpu::unbox32(fpu::box32(0x3f800000)), 0x3f800000u);
    CHECK_EQ(fpu::unbox32(0x3f800000), fpu::kCanonicalNaN32);
}

// --- x86-64 emitter ---

TEST(x64_encodings) {
    using namespace x64;
    {
        Emitter e;
        e.mov(RBX, RCX);
        CHECK((e.code == std::vector<u8>{0x48, 0x89, 0xCB}));
    }
    {
        Emitter e;
        e.mov(RAX, mem(RBX, 0x100));
        CHECK((e.code == std::vector<u8>{0x48, 0x8B, 0x83, 0x00, 0x01, 0x00, 0x00}));
    }
    {
        Emitter e;
        e.alu(Emitter::CMP, RDX, mem(R8, RCX, 0));
        CHECK((e.code == std::vector<u8>{0x49, 0x3B, 0x14, 0x08}));
    }
    {
        Emitter e;
        e.store8(mem(RAX), R10);
        CHECK((e.code == std::vector<u8>{0x44, 0x88, 0x10}));
    }
}

// --- network ---

std::vector<u8> arp_request(u8 last) {
    std::vector<u8> f(42, 0);
    std::memset(&f[0], 0xff, 6);
    const u8 mac[6] = {0x52, 0x54, 0, 0x12, 0x34, 0x56};
    std::memcpy(&f[6], mac, 6);
    f[12] = 0x08;
    f[13] = 0x06;
    const u8 hdr[8] = {0, 1, 8, 0, 6, 4, 0, 1};
    std::memcpy(&f[14], hdr, 8);
    std::memcpy(&f[22], mac, 6);
    const u8 sender[4] = {10, 0, 2, 15};
    std::memcpy(&f[28], sender, 4);
    const u8 target[4] = {10, 0, 2, last};
    std::memcpy(&f[38], target, 4);
    return f;
}

TEST(arp_answers_for_the_router_only) {
    auto n = make_user_network();
    n->send(arp_request(2));
    CHECK(n->has_frame());
    std::vector<u8> r = n->take_frame();
    CHECK_EQ(r.size(), size_t(42));
    CHECK_EQ(r[21], u8(2));  // reply
    CHECK_EQ(r[22], u8(0x52));
    n->send(arp_request(15));  // the guest's own address (duplicate detection)
    CHECK(!n->has_frame());
}

// --- JIT against the interpreter ---

struct Rng {
    u64 s;
    u32 next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return u32(s);
    }
    u32 below(u32 n) { return next() % n; }
};

// A random program of integer, multiply/divide, load/store and short-branch instructions; x31 points to
// a scratch buffer and is never written. It ends in self-loops.
std::vector<u32> random_program(Rng& r, int n) {
    std::vector<u32> p;
    auto reg = [&] { return 1 + r.below(30); };
    for (int i = 0; i < n; i++) {
        u32 rd = reg(), rs1 = r.below(31), rs2 = r.below(31);
        u32 kind = r.below(10);
        if (kind < 3) {  // OP / OP-32 / M
            static const u32 f7s[3] = {0, 0x20, 1};
            u32 f7 = f7s[r.below(3)];
            u32 f3 = r.below(8);
            bool w = r.below(2);
            if (f7 == 0x20) f3 = r.below(2) ? 0 : 5;
            if (w && f7 != 1 && !(f3 == 0 || f3 == 1 || f3 == 5)) f3 = 0;
            if (w && f7 == 1 && f3 >= 1 && f3 <= 3) f3 = 0;
            p.push_back((f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | (w ? 0x3B : 0x33));
        } else if (kind < 6) {  // OP-IMM / OP-IMM-32
            u32 f3 = r.below(8);
            bool w = r.below(3) == 0;
            u32 imm = r.below(4096);
            if (f3 == 1) imm = r.below(w ? 32 : 64);
            if (f3 == 5) imm = r.below(w ? 32 : 64) | (r.below(2) ? 0x400 : 0);
            if (w && !(f3 == 0 || f3 == 1 || f3 == 5)) f3 = 0;
            p.push_back((imm << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | (w ? 0x1B : 0x13));
        } else if (kind == 6) {  // LUI / AUIPC
            p.push_back((r.next() & 0xfffff000u) | (rd << 7) | (r.below(2) ? 0x37 : 0x17));
        } else if (kind == 7) {  // loads from the scratch buffer (any alignment)
            static const u32 f3s[7] = {0, 1, 2, 3, 4, 5, 6};
            p.push_back((r.below(2040) << 20) | (31 << 15) | (f3s[r.below(7)] << 12) | (rd << 7) | 0x03);
        } else if (kind == 8) {  // stores
            u32 off = r.below(2040);
            p.push_back(((off >> 5) << 25) | (rs2 << 20) | (31 << 15) | (r.below(4) << 12) | ((off & 31) << 7) | 0x23);
        } else {  // a branch over the next instruction
            static const u32 f3s[6] = {0, 1, 4, 5, 6, 7};
            u32 f3 = f3s[r.below(6)];
            p.push_back((rs2 << 20) | (rs1 << 15) | (f3 << 12) | (4 << 8) | 0x63);  // offset +8
        }
    }
    p.push_back(0x0000006f);  // j .
    p.push_back(0x0000006f);  // (a branch just before may skip the first)
    return p;
}

void run_program(Machine& m, const std::vector<u32>& prog, Rng init) {
    m.bus->write_bytes(kRamBase, prog.data(), prog.size() * 4);
    for (int i = 1; i < 31; i++) m.hart.x[i] = u64(init.next()) << 32 | init.next();
    m.hart.x[31] = kRamBase + 0x100000;
    m.hart.pc = kRamBase;
    m.run(prog.size() * 2 + 200);
}

TEST(jit_matches_interpreter) {
    for (u64 seed = 1; seed <= 40; seed++) {
        Rng r{seed * 0x9e3779b97f4a7c15ull};
        std::vector<u32> prog = random_program(r, 1500);
        MachineOptions o = bare();
        Machine a(o);
        o.jit = true;
        Machine b(o);
        Rng init{seed + 12345};
        run_program(a, prog, init);
        run_program(b, prog, init);
        bool same = a.hart.pc == b.hart.pc;
        for (int i = 0; i < 32; i++) same &= a.hart.x[i] == b.hart.x[i];
        same &= std::memcmp(a.bus->ram_ptr(kRamBase + 0x100000), b.bus->ram_ptr(kRamBase + 0x100000), 4096) == 0;
        if (!same) {
            std::printf("  seed %llu: the JIT and the interpreter disagree\n", (unsigned long long)seed);
            for (int i = 0; i < 32; i++)
                if (a.hart.x[i] != b.hart.x[i])
                    std::printf("    x%d: %016llx vs %016llx\n", i, (unsigned long long)a.hart.x[i], (unsigned long long)b.hart.x[i]);
            g_failures++;
        }
        CHECK(b.jit->blocks_translated > 0);
    }
}

TEST(jit_self_modifying_code) {
    // The program overwrites one of its own instructions (addi a0, a0, 1 -> addi a0, a0, 100) and loops
    // back to it: the stale translation must be dropped. Interpreter and JIT must agree.
    const std::vector<u32> prog = {
        0x00000513,  // base+0   li a0, 0
        0x00000597,  // base+4   auipc a1, 0         a1 = base + 4
        0x00150513,  // base+8   addi a0, a0, 1      (patched)
        0x064506b7,  // base+12  lui a3, 0x06450
        0x51368693,  // base+16  addi a3, a3, 0x513  a3 = addi a0, a0, 100
        0x00d5a223,  // base+20  sw a3, 4(a1)        overwrite base+8
        0x0000100f,  // base+24  fence.i
        0xfedff06f,  // base+28  j base+8
    };
    for (bool jit : {false, true}) {
        MachineOptions o = bare();
        o.jit = jit;
        Machine m(o);
        m.bus->write_bytes(kRamBase, prog.data(), prog.size() * 4);
        m.hart.pc = kRamBase;
        m.run(200);
        u64 a0 = m.hart.x[10];
        CHECK(a0 >= 101);
        CHECK_EQ((a0 - 1) % 100, 0ull);
        if (jit) CHECK(m.jit->invalidations > 0);
    }
}

}  // namespace

int main() {
    int failed_tests = 0;
    for (auto& [name, f] : registry()) {
        int before = g_failures;
        f();
        bool ok = g_failures == before;
        if (!ok) failed_tests++;
        std::printf("%-36s %s\n", name, ok ? "ok" : "FAILED");
    }
    std::printf("%zu tests, %d failed\n", registry().size(), failed_tests);
    return failed_tests ? 1 : 0;
}
