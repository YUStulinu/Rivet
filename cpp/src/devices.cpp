#include "devices.h"

#include <chrono>

namespace rivet {

// --- boot ROM ------------------------------------------------------------------------------------

BootRom::BootRom(u64 entry, u64 dtb_addr) {
    const u32 code[] = {
        0x00000297,  // auipc t0, 0
        0xf1402573,  // csrr  a0, mhartid
        0x0202b583,  // ld    a1, 32(t0)    device tree
        0x0182b283,  // ld    t0, 24(t0)    entry point
        0x00028067,  // jr    t0
        0x00000013,  // nop (padding)
    };
    rom_.resize(4096, 0);
    std::memcpy(rom_.data(), code, sizeof(code));
    store_le<u64>(rom_.data() + 24, entry);
    store_le<u64>(rom_.data() + 32, dtb_addr);
}

bool BootRom::read(u64 off, int size, u64& v) {
    if (off + u64(size) > rom_.size()) return false;
    v = 0;
    std::memcpy(&v, rom_.data() + off, size_t(size));
    return true;
}

// --- CLINT ---------------------------------------------------------------------------------------

namespace {
u64 now_ns() {
    return u64(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}
}  // namespace

Clint::Clint(bool deterministic) : deterministic_(deterministic), base_ns_(now_ns()) {}

u64 Clint::mtime() const {
    if (deterministic_) return (instret ? *instret / 100 : 0) + offset_;
    return (now_ns() - base_ns_) / (1'000'000'000 / kFrequency) + offset_;
}

void Clint::advance_to(u64 t) {
    u64 now = mtime();
    if (t > now) offset_ += t - now;
}

bool Clint::read(u64 off, int size, u64& v) {
    if (off == 0) {
        v = msip ? 1 : 0;
    } else if (off >= 0x4000 && off < 0x4008) {
        v = mtimecmp >> (8 * (off - 0x4000));
    } else if (off >= 0xBFF8 && off < 0xC000) {
        v = mtime() >> (8 * (off - 0xBFF8));
    } else {
        v = 0;
        return true;
    }
    if (size < 8) v &= (1ull << (8 * size)) - 1;
    return true;
}

bool Clint::write(u64 off, int size, u64 v) {
    auto merge = [&](u64 old, u64 at) {
        u64 shift = 8 * at;
        u64 mask = (size == 8 ? ~0ull : ((1ull << (8 * size)) - 1)) << shift;
        return (old & ~mask) | ((v << shift) & mask);
    };
    if (off == 0) msip = v & 1;
    else if (off >= 0x4000 && off < 0x4008) mtimecmp = merge(mtimecmp, off - 0x4000);
    else if (off >= 0xBFF8 && off < 0xC000) {
        u64 t = merge(mtime(), off - 0xBFF8);
        offset_ += t - mtime();
    }
    return true;
}

// --- PLIC ----------------------------------------------------------------------------------------

int Plic::best(int ctx) const {
    u32 cand = pending_ & enable_[ctx] & ~claimed_;
    int id = 0;
    u32 prio = threshold_[ctx];
    for (int s = 1; s < kSources; s++)
        if ((cand >> s & 1) && priority_[s] > prio) {
            prio = priority_[s];
            id = s;
        }
    return id;
}

bool Plic::pending_for(int ctx) const { return best(ctx) != 0; }

void Plic::update() {
    // Level-triggered gateways: a high line is pending unless it is being serviced.
    pending_ |= level_ & ~claimed_;
    if (on_change) on_change();
}

void Plic::set_level(int source, bool high) {
    u32 b = 1u << source;
    if (high) level_ |= b;
    else {
        level_ &= ~b;
        pending_ &= ~b;
    }
    update();
}

bool Plic::read(u64 off, int size, u64& v) {
    (void)size;
    v = 0;
    if (off < 0x1000) {
        if (off / 4 < kSources) v = priority_[off / 4];
    } else if (off == 0x1000) {
        v = pending_;
    } else if (off >= 0x2000 && off < 0x2000 + 0x80 * 2) {
        int ctx = int((off - 0x2000) / 0x80);
        if ((off - 0x2000) % 0x80 == 0) v = enable_[ctx];
    } else if (off >= 0x200000 && off < 0x200000 + 0x1000 * 2) {
        int ctx = int((off - 0x200000) / 0x1000);
        u64 reg = (off - 0x200000) % 0x1000;
        if (reg == 0) v = threshold_[ctx];
        else if (reg == 4) {
            // Claim.
            int id = best(ctx);
            if (id) {
                claimed_ |= 1u << id;
                pending_ &= ~(1u << id);
                update();
            }
            v = u64(id);
        }
    }
    return true;
}

bool Plic::write(u64 off, int size, u64 v) {
    (void)size;
    if (off < 0x1000) {
        if (off / 4 < kSources) priority_[off / 4] = u32(v & 7);
    } else if (off >= 0x2000 && off < 0x2000 + 0x80 * 2) {
        int ctx = int((off - 0x2000) / 0x80);
        if ((off - 0x2000) % 0x80 == 0) enable_[ctx] = u32(v) & ~1u;
    } else if (off >= 0x200000 && off < 0x200000 + 0x1000 * 2) {
        int ctx = int((off - 0x200000) / 0x1000);
        u64 reg = (off - 0x200000) % 0x1000;
        if (reg == 0) threshold_[ctx] = u32(v & 7);
        else if (reg == 4 && v < kSources) claimed_ &= ~(1u << v);  // complete
    }
    update();
    return true;
}

// --- UART ----------------------------------------------------------------------------------------

void Uart::push_input(u8 c) {
    std::lock_guard<std::mutex> lock(in_mutex_);
    incoming_.push_back(c);
}

void Uart::poll() {
    {
        std::lock_guard<std::mutex> lock(in_mutex_);
        while (!incoming_.empty() && rx_.size() < 256) {
            rx_.push_back(incoming_.front());
            incoming_.pop_front();
        }
    }
    update_irq();
}

void Uart::update_irq() {
    bool irq = ((ier_ & 1) && !rx_.empty()) || ((ier_ & 2) && thre_pending_);
    plic_->set_level(irq_, irq);
}

bool Uart::read(u64 off, int size, u64& v) {
    (void)size;
    bool dlab = lcr_ & 0x80;
    switch (off) {
        case 0:
            if (dlab) v = dll_;
            else if (!rx_.empty()) {
                v = rx_.front();
                rx_.pop_front();
            } else {
                v = 0;
            }
            break;
        case 1: v = dlab ? dlm_ : ier_; break;
        case 2: {
            // IIR: the highest-priority pending interrupt; reading it clears a THRE interrupt.
            u8 fifo = (fcr_ & 1) ? 0xC0 : 0;
            if ((ier_ & 1) && !rx_.empty()) v = fifo | 0x04;
            else if ((ier_ & 2) && thre_pending_) {
                v = fifo | 0x02;
                thre_pending_ = false;
            } else {
                v = fifo | 0x01;
            }
            break;
        }
        case 3: v = lcr_; break;
        case 4: v = mcr_; break;
        case 5: v = 0x60 | (rx_.empty() ? 0 : 1); break;  // THR empty, transmitter empty, data ready
        case 6: v = 0xB0; break;                          // CTS, DSR, DCD
        case 7: v = scr_; break;
        default: v = 0; break;
    }
    update_irq();
    return true;
}

bool Uart::write(u64 off, int size, u64 v) {
    (void)size;
    bool dlab = lcr_ & 0x80;
    u8 b = u8(v);
    switch (off) {
        case 0:
            if (dlab) dll_ = b;
            else {
                if (output) output(b);
                thre_pending_ = true;  // sent at once: the holding register is empty again
            }
            break;
        case 1:
            if (dlab) dlm_ = b;
            else {
                // Enabling the THRE interrupt with an empty holding register raises it.
                if ((b & 2) && !(ier_ & 2)) thre_pending_ = true;
                ier_ = b & 0x0f;
            }
            break;
        case 2: fcr_ = b; break;
        case 3: lcr_ = b; break;
        case 4: mcr_ = b; break;
        case 7: scr_ = b; break;
        default: break;
    }
    update_irq();
    return true;
}

// --- SiFive test ---------------------------------------------------------------------------------

bool SifiveTest::write(u64 off, int size, u64 v) {
    (void)size;
    if (off != 0) return true;
    u32 status = u32(v) & 0xffff;
    if (status == 0x5555) request = Request::PowerOff;
    else if (status == 0x7777) request = Request::Reset;
    else if (status == 0x3333) {
        request = Request::Fail;
        code = u32(v) >> 16;
    }
    return true;
}

// --- device tree ---------------------------------------------------------------------------------

namespace {
void put_be32(std::vector<u8>& b, u32 v) {
    for (int i = 3; i >= 0; i--) b.push_back(u8(v >> (8 * i)));
}
void pad4(std::vector<u8>& b) {
    while (b.size() % 4) b.push_back(0);
}
}  // namespace

void Fdt::token(u32 t) { put_be32(structure_, t); }

u32 Fdt::string_offset(const std::string& s) {
    // Reuse an existing entry.
    for (size_t i = 0; i + s.size() < strings_.size(); i++)
        if (std::memcmp(strings_.data() + i, s.c_str(), s.size() + 1) == 0) return u32(i);
    u32 off = u32(strings_.size());
    strings_.insert(strings_.end(), s.begin(), s.end());
    strings_.push_back(0);
    return off;
}

void Fdt::begin(const std::string& name) {
    token(1);
    structure_.insert(structure_.end(), name.begin(), name.end());
    structure_.push_back(0);
    pad4(structure_);
}

void Fdt::end() { token(2); }

void Fdt::prop(const std::string& name, const void* data, size_t n) {
    token(3);
    put_be32(structure_, u32(n));
    put_be32(structure_, string_offset(name));
    const u8* p = static_cast<const u8*>(data);
    if (n) structure_.insert(structure_.end(), p, p + n);
    pad4(structure_);
}

void Fdt::prop_u32(const std::string& name, std::initializer_list<u32> cells) {
    std::vector<u8> b;
    for (u32 c : cells) put_be32(b, c);
    prop(name, b.data(), b.size());
}

void Fdt::prop_u64(const std::string& name, std::initializer_list<u64> cells) {
    std::vector<u8> b;
    for (u64 c : cells) {
        put_be32(b, u32(c >> 32));
        put_be32(b, u32(c));
    }
    prop(name, b.data(), b.size());
}

void Fdt::prop_str(const std::string& name, const std::string& s) { prop(name, s.c_str(), s.size() + 1); }

void Fdt::prop_strs(const std::string& name, std::initializer_list<std::string> list) {
    std::vector<u8> b;
    for (const std::string& s : list) {
        b.insert(b.end(), s.begin(), s.end());
        b.push_back(0);
    }
    prop(name, b.data(), b.size());
}

std::vector<u8> Fdt::finish() {
    token(9);  // FDT_END
    std::vector<u8> out;
    u32 header = 40, rsvmap = 16;
    u32 off_struct = header + rsvmap;
    u32 off_strings = off_struct + u32(structure_.size());
    u32 total = off_strings + u32(strings_.size());
    put_be32(out, 0xd00dfeed);
    put_be32(out, total);
    put_be32(out, off_struct);
    put_be32(out, off_strings);
    put_be32(out, header);  // off_mem_rsvmap
    put_be32(out, 17);      // version
    put_be32(out, 16);      // last compatible version
    put_be32(out, 0);       // boot cpu
    put_be32(out, u32(strings_.size()));
    put_be32(out, u32(structure_.size()));
    out.resize(off_struct, 0);  // empty memory reservation map
    out.insert(out.end(), structure_.begin(), structure_.end());
    out.insert(out.end(), strings_.begin(), strings_.end());
    return out;
}

std::vector<u8> build_device_tree(const BoardConfig& cfg) {
    const u32 kCpuIntc = 1, kPlicPhandle = 2, kTestPhandle = 3;
    Fdt f;
    f.begin("");
    f.prop_u32("#address-cells", {2});
    f.prop_u32("#size-cells", {2});
    f.prop_str("compatible", "riscv-virtio");
    f.prop_str("model", "Rivet RISC-V virtual machine");

    f.begin("chosen");
    f.prop_str("bootargs", cfg.bootargs);
    f.prop_str("stdout-path", "/soc/serial@10000000");
    f.end();

    f.begin("cpus");
    f.prop_u32("#address-cells", {1});
    f.prop_u32("#size-cells", {0});
    f.prop_u32("timebase-frequency", {u32(Clint::kFrequency)});
    f.begin("cpu@0");
    f.prop_str("device_type", "cpu");
    f.prop_u32("reg", {0});
    f.prop_str("status", "okay");
    f.prop_str("compatible", "riscv");
    f.prop_str("riscv,isa", "rv64imafdc_zicntr_zicsr_zifencei_sstc");
    f.prop_str("riscv,isa-base", "rv64i");
    f.prop_strs("riscv,isa-extensions", {"i", "m", "a", "f", "d", "c", "zicntr", "zicsr", "zifencei", "sstc"});
    f.prop_str("mmu-type", "riscv,sv39");
    f.begin("interrupt-controller");
    f.prop_u32("#interrupt-cells", {1});
    f.prop_empty("interrupt-controller");
    f.prop_str("compatible", "riscv,cpu-intc");
    f.prop_u32("phandle", {kCpuIntc});
    f.end();
    f.end();
    f.end();

    f.begin("memory@80000000");
    f.prop_str("device_type", "memory");
    f.prop_u64("reg", {kRamBase, cfg.ram_size});
    f.end();

    f.begin("soc");
    f.prop_u32("#address-cells", {2});
    f.prop_u32("#size-cells", {2});
    f.prop_str("compatible", "simple-bus");
    f.prop_empty("ranges");

    f.begin("clint@2000000");
    f.prop_strs("compatible", {"sifive,clint0", "riscv,clint0"});
    f.prop_u64("reg", {kClintBase, 0x10000});
    f.prop_u32("interrupts-extended", {kCpuIntc, 3, kCpuIntc, 7});
    f.end();

    f.begin("plic@c000000");
    f.prop_strs("compatible", {"sifive,plic-1.0.0", "riscv,plic0"});
    f.prop_u64("reg", {kPlicBase, 0x4000000});
    f.prop_empty("interrupt-controller");
    f.prop_u32("#interrupt-cells", {1});
    f.prop_u32("#address-cells", {0});
    f.prop_u32("riscv,ndev", {31});
    f.prop_u32("interrupts-extended", {kCpuIntc, 11, kCpuIntc, 9});
    f.prop_u32("phandle", {kPlicPhandle});
    f.end();

    f.begin("serial@10000000");
    f.prop_str("compatible", "ns16550a");
    f.prop_u64("reg", {kUartBase, 0x100});
    f.prop_u32("clock-frequency", {3686400});
    f.prop_u32("interrupt-parent", {kPlicPhandle});
    f.prop_u32("interrupts", {10});
    f.end();

    if (cfg.has_disk) {
        f.begin("virtio_mmio@10001000");
        f.prop_str("compatible", "virtio,mmio");
        f.prop_u64("reg", {kVirtioBase, 0x1000});
        f.prop_u32("interrupt-parent", {kPlicPhandle});
        f.prop_u32("interrupts", {1});
        f.end();
    }
    if (cfg.has_net) {
        f.begin("virtio_mmio@10002000");
        f.prop_str("compatible", "virtio,mmio");
        f.prop_u64("reg", {kVirtioBase + 0x1000, 0x1000});
        f.prop_u32("interrupt-parent", {kPlicPhandle});
        f.prop_u32("interrupts", {2});
        f.end();
    }

    f.begin("test@100000");
    f.prop_strs("compatible", {"sifive,test1", "sifive,test0", "syscon"});
    f.prop_u64("reg", {kTestBase, 0x1000});
    f.prop_u32("phandle", {kTestPhandle});
    f.end();
    f.end();  // soc

    f.begin("poweroff");
    f.prop_str("compatible", "syscon-poweroff");
    f.prop_u32("regmap", {kTestPhandle});
    f.prop_u32("offset", {0});
    f.prop_u32("value", {0x5555});
    f.end();
    f.begin("reboot");
    f.prop_str("compatible", "syscon-reboot");
    f.prop_u32("regmap", {kTestPhandle});
    f.prop_u32("offset", {0});
    f.prop_u32("value", {0x7777});
    f.end();

    f.end();  // root
    return f.finish();
}

}  // namespace rivet
