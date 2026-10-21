// The simple devices: boot ROM, CLINT, PLIC, 16550A UART and the SiFive test (power) device.
#pragma once

#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "bus.h"

namespace rivet {

struct Hart;

// Read-only memory with the reset code: a0 = hart id, a1 = device tree, jump to the firmware.
class BootRom : public Device {
public:
    BootRom(u64 entry, u64 dtb_addr);
    const char* name() const override { return "bootrom"; }
    bool read(u64 off, int size, u64& v) override;
    bool write(u64, int, u64) override { return false; }

private:
    std::vector<u8> rom_;
};

// Core-local interruptor: mtime (10 MHz), mtimecmp and msip of hart 0.
class Clint : public Device {
public:
    static constexpr u64 kFrequency = 10'000'000;
    explicit Clint(bool deterministic);
    const char* name() const override { return "clint"; }
    bool read(u64 off, int size, u64& v) override;
    bool write(u64 off, int size, u64 v) override;

    u64 mtime() const;
    u64 mtimecmp = ~0ull;
    bool msip = false;
    // Deterministic mode: time advances with retired instructions (100 per tick: a 1 GHz-ish guest).
    const u64* instret = nullptr;
    // Skips ahead (WFI with nothing to do): the clock jumps to `t`.
    void advance_to(u64 t);

private:
    bool deterministic_;
    u64 base_ns_ = 0;
    u64 offset_ = 0;
};

// Platform-level interrupt controller (SiFive layout), 31 sources, contexts 0 (M) and 1 (S) of hart 0.
class Plic : public Device {
public:
    static constexpr int kSources = 32;
    const char* name() const override { return "plic"; }
    bool read(u64 off, int size, u64& v) override;
    bool write(u64 off, int size, u64 v) override;

    // Level of an interrupt line, set by devices.
    void set_level(int source, bool high);
    // Whether context 0 (M) / 1 (S) has an interrupt to deliver.
    bool pending_for(int ctx) const;
    // Called when the outputs may have changed.
    std::function<void()> on_change;

private:
    int best(int ctx) const;
    void update();
    u32 priority_[kSources] = {};
    u32 pending_ = 0, level_ = 0, claimed_ = 0;
    u32 enable_[2] = {};
    u32 threshold_[2] = {};
};

// 16550A UART (byte registers, no shift). Transmit is immediate; receive comes from a host input queue.
class Uart : public Device {
public:
    explicit Uart(Plic* plic, int irq) : plic_(plic), irq_(irq) {}
    const char* name() const override { return "uart"; }
    bool read(u64 off, int size, u64& v) override;
    bool write(u64 off, int size, u64 v) override;

    // Host side.
    std::function<void(u8)> output;
    void push_input(u8 c);  // thread-safe
    void poll();            // moves queued input in, updates the interrupt line

private:
    void update_irq();
    Plic* plic_;
    int irq_;
    u8 ier_ = 0, lcr_ = 0, mcr_ = 0, scr_ = 0, dll_ = 0, dlm_ = 0, fcr_ = 0;
    bool thre_pending_ = true;
    std::deque<u8> rx_;
    std::mutex in_mutex_;
    std::deque<u8> incoming_;
};

// The SiFive test device: writing 0x5555 powers off, 0x3333 | code << 16 fails, 0x7777 resets.
class SifiveTest : public Device {
public:
    const char* name() const override { return "test"; }
    bool read(u64, int, u64& v) override {
        v = 0;
        return true;
    }
    bool write(u64 off, int size, u64 v) override;
    enum class Request { None, PowerOff, Reset, Fail } request = Request::None;
    u32 code = 0;
};

// A flattened device tree builder (the binary format Linux and OpenSBI read).
class Fdt {
public:
    void begin(const std::string& name);
    void end();
    void prop(const std::string& name, const void* data, size_t n);
    void prop_u32(const std::string& name, std::initializer_list<u32> cells);
    void prop_u64(const std::string& name, std::initializer_list<u64> cells);  // as pairs of cells
    void prop_str(const std::string& name, const std::string& s);
    void prop_strs(const std::string& name, std::initializer_list<std::string> list);
    void prop_empty(const std::string& name) { prop(name, nullptr, 0); }
    std::vector<u8> finish();

private:
    void token(u32 t);
    u32 string_offset(const std::string& s);
    std::vector<u8> structure_, strings_;
};

struct BoardConfig {
    u64 ram_size;
    std::string bootargs;
    bool has_disk = false, has_net = false;
};
std::vector<u8> build_device_tree(const BoardConfig& cfg);

}  // namespace rivet
