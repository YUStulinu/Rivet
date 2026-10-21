#include "machine.h"

#include <chrono>
#include <fstream>
#include <stdexcept>
#include <thread>

#include "interp.h"
#include "jit/jit.h"
#include "net.h"
#include "virtio.h"

namespace rivet {

namespace {

constexpr u64 kFirmwareBase = kRamBase;
constexpr u64 kKernelBase = kRamBase + 0x200000;
constexpr int kPlicUart = 10, kPlicBlk = 1, kPlicNet = 2;

std::vector<u8> read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open " + path);
    return std::vector<u8>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

u64 time_thunk(void* ctx) { return static_cast<Clint*>(ctx)->mtime(); }

}  // namespace

Machine::Machine(const MachineOptions& opt) : opt_(opt) {
    bus = std::make_unique<Bus>(opt.ram_size);
    hart.bus = bus.get();
    clint = std::make_unique<Clint>(opt.deterministic);
    clint->instret = &hart.instret;
    hart.read_time = time_thunk;
    hart.time_ctx = clint.get();
    plic = std::make_unique<Plic>();
    uart = std::make_unique<Uart>(plic.get(), kPlicUart);
    test = std::make_unique<SifiveTest>();
    bus->map(kTestBase, 0x1000, test.get());
    bus->map(kClintBase, 0x10000, clint.get());
    bus->map(kPlicBase, 0x4000000, plic.get());
    bus->map(kUartBase, 0x100, uart.get());
    if (!opt.disk.empty()) {
        blk = std::make_unique<VirtioBlk>(bus.get(), plic.get(), kPlicBlk, opt.disk, opt.disk_readonly);
        bus->map(kVirtioBase, 0x1000, blk.get());
    }
    if (opt.net) {
        net_backend_ = make_user_network();
        net = std::make_unique<VirtioNet>(bus.get(), plic.get(), kPlicNet, net_backend_.get());
        bus->map(kVirtioBase + 0x1000, 0x1000, net.get());
    }

    // Firmware, kernel and the device tree at the top of RAM.
    if (!opt.firmware.empty()) {
        std::vector<u8> fw = read_file(opt.firmware);
        if (!bus->write_bytes(kFirmwareBase, fw.data(), fw.size())) throw std::runtime_error("firmware does not fit in RAM");
    }
    if (!opt.kernel.empty()) {
        std::vector<u8> k = read_file(opt.kernel);
        if (!bus->write_bytes(kKernelBase, k.data(), k.size())) throw std::runtime_error("kernel does not fit in RAM");
    }
    BoardConfig cfg{opt.ram_size, opt.bootargs, !opt.disk.empty(), opt.net};
    std::vector<u8> dtb = build_device_tree(cfg);
    u64 dtb_addr = (kRamBase + opt.ram_size - dtb.size() - 0x1000) & ~0xfffull;
    bus->write_bytes(dtb_addr, dtb.data(), dtb.size());
    rom = std::make_unique<BootRom>(kFirmwareBase, dtb_addr);
    bus->map(kBootRomBase, 0x1000, rom.get());
    hart.reset(kBootRomBase);

    if (opt.jit) jit = std::make_unique<Jit>(*this);
}

Machine::~Machine() = default;

u64 Machine::load_elf(const std::string& path) {
    std::vector<u8> f = read_file(path);
    if (f.size() < 64 || std::memcmp(f.data(), "\x7f" "ELF", 4) != 0 || f[4] != 2) throw std::runtime_error(path + " is not a 64-bit ELF");
    u64 entry = load_le<u64>(&f[24]);
    u64 phoff = load_le<u64>(&f[32]), shoff = load_le<u64>(&f[40]);
    u16 phnum = load_le<u16>(&f[56]), shnum = load_le<u16>(&f[60]);
    for (u16 i = 0; i < phnum; i++) {
        const u8* ph = &f[phoff + 56ull * i];
        if (load_le<u32>(ph) != 1) continue;  // PT_LOAD
        u64 off = load_le<u64>(ph + 8), paddr = load_le<u64>(ph + 24), filesz = load_le<u64>(ph + 32), memsz = load_le<u64>(ph + 40);
        std::vector<u8> seg(memsz, 0);
        std::memcpy(seg.data(), &f[off], filesz);
        if (!bus->write_bytes(paddr, seg.data(), seg.size())) throw std::runtime_error(path + ": segment outside RAM");
    }
    // Symbols (for tohost and the debugger).
    for (u16 i = 0; i < shnum; i++) {
        const u8* sh = &f[shoff + 64ull * i];
        if (load_le<u32>(sh + 4) != 2) continue;  // SHT_SYMTAB
        u64 off = load_le<u64>(sh + 24), size = load_le<u64>(sh + 32), entsize = load_le<u64>(sh + 56);
        u32 link = load_le<u32>(sh + 40);
        const u8* strsh = &f[shoff + 64ull * link];
        u64 stroff = load_le<u64>(strsh + 24);
        for (u64 s = 0; s + entsize <= size; s += entsize) {
            const u8* sym = &f[off + s];
            u32 name = load_le<u32>(sym);
            u64 value = load_le<u64>(sym + 8);
            if (name) symbols[reinterpret_cast<const char*>(&f[stroff + name])] = value;
        }
    }
    auto it = symbols.find("tohost");
    if (it != symbols.end()) tohost_addr = it->second;
    hart.reset(entry);
    return entry;
}

void Machine::update_interrupt_lines() {
    u64 t = clint->mtime();
    u64 mip = hart.mip;
    auto set = [&](u64 b, bool on) { mip = on ? (mip | (1ull << b)) : (mip & ~(1ull << b)); };
    set(kMTI, t >= clint->mtimecmp);
    set(kMSI, clint->msip);
    set(kMEI, plic->pending_for(0));
    set(kSEI, plic->pending_for(1));
    // Sstc: the supervisor timer comes from stimecmp; otherwise STIP is software-managed by the firmware.
    if (hart.menvcfg >> 63) set(kSTI, t >= hart.stimecmp);
    hart.mip = mip;
}

void Machine::poll_devices() {
    if (on_poll) on_poll();
    uart->poll();
    if (net) net->poll();
}

bool Machine::idle() {
    // WFI: if nothing is pending, wait for the next timer event (or input).
    update_interrupt_lines();
    if (hart.mip & hart.mie) {
        hart.wfi = false;
        return true;
    }
    u64 next = clint->mtimecmp;
    if ((hart.menvcfg >> 63) && (hart.mie & (1ull << kSTI))) next = std::min(next, hart.stimecmp);
    u64 now = clint->mtime();
    if (opt_.deterministic) {
        if (next == ~0ull) return false;  // would sleep forever
        clint->advance_to(next);
    } else {
        // Sleep in short slices so that console input and network traffic wake the guest promptly.
        u64 ticks = next > now ? next - now : 0;
        u64 us = std::min<u64>(ticks / (Clint::kFrequency / 1'000'000), 2000);
        auto t0 = std::chrono::steady_clock::now();
        if (us) std::this_thread::sleep_for(std::chrono::microseconds(us));
        idle_ns += u64(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count());
    }
    poll_devices();
    update_interrupt_lines();
    if (hart.mip & hart.mie) hart.wfi = false;
    return true;
}

void Machine::single_step() {
    update_interrupt_lines();
    u64 irq = hart.pending_interrupt();
    if (irq) {
        hart.take_trap(irq, 0);
        interrupts++;
        return;
    }
    if (hart.wfi) {
        idle();
        return;
    }
    step(hart);
    if (hart.trap_pending) {
        traps++;
        hart.take_trap(hart.trap_cause, hart.trap_tval);
    } else {
        hart.instret++;
    }
}

StopReason Machine::run(u64 max_instructions) {
    break_requested_ = false;
    u64 limit = max_instructions == ~0ull ? ~0ull : hart.instret + max_instructions;
    u64 batches = 0;
    bool first = true;
    while (true) {
        if (quit_requested_) return StopReason::Exit;
        if (break_requested_) return StopReason::Break;
        if (hart.instret >= limit) return StopReason::Limit;
        if (test->request != SifiveTest::Request::None) {
            auto r = test->request;
            test->request = SifiveTest::Request::None;
            return r == SifiveTest::Request::PowerOff ? StopReason::PowerOff : r == SifiveTest::Request::Reset ? StopReason::Reset : StopReason::Fail;
        }
        if (tohost_addr) {
            u64 v = 0;
            bus->read(tohost_addr, 8, v);
            if (v) {
                tohost_value = v;
                return StopReason::ToHost;
            }
        }
        if ((++batches & 63) == 0) poll_devices();
        update_interrupt_lines();
        u64 irq = hart.pending_interrupt();
        if (irq) {
            hart.take_trap(irq, 0);
            interrupts++;
        }
        if (hart.wfi) {
            if (!idle()) return StopReason::Limit;
            continue;
        }
        if (jit && !stop_at_breakpoints) {
            jit->run(std::min<u64>(limit - hart.instret, 4096));
            first = false;
            continue;
        }
        // A batch of instructions; interrupts are re-checked after it (or sooner, after an instruction
        // that can enable one).
        u64 n = std::min<u64>(limit - hart.instret, 1024);
        for (u64 i = 0; i < n; i++) {
            if (stop_at_breakpoints && !breakpoints.empty()) {
                // The instruction we resume at is not stopped at again.
                bool hit = false;
                for (u64 b : breakpoints) hit |= b == hart.pc;
                if (hit && !first) return StopReason::Breakpoint;
            }
            first = false;
            bool check = step(hart);
            if (hart.trap_pending) {
                traps++;
                hart.take_trap(hart.trap_cause, hart.trap_tval);
                break;
            }
            hart.instret++;
            if (check) break;
        }
    }
}

}  // namespace rivet
