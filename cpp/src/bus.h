// The physical address space: RAM plus memory-mapped devices.
//
//   0x0000_1000  boot ROM (reset vector, 4 KB)
//   0x0010_0000  sifive,test0 (power off / reboot)
//   0x0200_0000  CLINT (timer, software interrupts)
//   0x0C00_0000  PLIC (external interrupts)
//   0x1000_0000  UART (16550A)
//   0x1000_1000  virtio-mmio block device
//   0x1000_2000  virtio-mmio network device
//   0x8000_0000  RAM
#pragma once

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "common.h"

namespace rivet {

constexpr u64 kBootRomBase = 0x1000;
constexpr u64 kTestBase = 0x100000;
constexpr u64 kClintBase = 0x2000000;
constexpr u64 kPlicBase = 0xC000000;
constexpr u64 kUartBase = 0x10000000;
constexpr u64 kVirtioBase = 0x10001000;  // + 0x1000 per device
constexpr u64 kRamBase = 0x80000000;

class Device {
public:
    virtual ~Device() = default;
    virtual const char* name() const = 0;
    // Accesses of 1, 2, 4 or 8 bytes at `offset` within the device. Return false for an access fault.
    virtual bool read(u64 offset, int size, u64& value) = 0;
    virtual bool write(u64 offset, int size, u64 value) = 0;
};

class Bus {
public:
    explicit Bus(u64 ram_size);
    ~Bus();
    Bus(const Bus&) = delete;
    Bus& operator=(const Bus&) = delete;

    u8* ram() const { return ram_; }
    u64 ram_size() const { return ram_size_; }
    bool in_ram(u64 paddr, u64 size = 1) const { return paddr >= kRamBase && paddr - kRamBase + size <= ram_size_; }
    u8* ram_ptr(u64 paddr) const { return ram_ + (paddr - kRamBase); }

    void map(u64 base, u64 size, Device* dev);
    // Device access (paddr outside RAM).
    bool mmio_read(u64 paddr, int size, u64& value);
    bool mmio_write(u64 paddr, int size, u64 value);
    // Any physical access (RAM or device); used by DMA and the debugger.
    bool read(u64 paddr, int size, u64& value);
    bool write(u64 paddr, int size, u64 value);
    bool read_bytes(u64 paddr, void* dst, size_t n);
    bool write_bytes(u64 paddr, const void* src, size_t n);

    // Pages of RAM holding translated code (for the JIT): a store into one must invalidate it.
    std::vector<u8> code_pages;
    // Device writes into RAM (DMA), for the same purpose.
    std::function<void(u64 paddr, size_t n)> on_dma_write;

private:
    struct Region {
        u64 base, size;
        Device* dev;
    };
    std::vector<Region> regions_;
    u8* ram_ = nullptr;
    u64 ram_size_ = 0;
};

}  // namespace rivet
