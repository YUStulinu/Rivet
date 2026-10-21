// virtio over MMIO (version 2, "modern"), with split virtqueues, and the block and network devices.
#pragma once

#include <cstdio>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "bus.h"
#include "devices.h"

namespace rivet {

class NetBackend;

class VirtioMmio : public Device {
public:
    VirtioMmio(Bus* bus, Plic* plic, int irq, u32 device_id, int num_queues);
    bool read(u64 off, int size, u64& v) override;
    bool write(u64 off, int size, u64 v) override;

protected:
    struct Queue {
        u32 num = 0, num_max = 256;
        bool ready = false;
        u64 desc = 0, driver = 0, device = 0;  // descriptor table, available ring, used ring
        u16 last_avail = 0;
    };
    struct Desc {
        u64 addr;
        u32 len;
        u16 flags, next;
    };
    // A descriptor chain, split into the device-readable and device-writable parts.
    struct Chain {
        u16 head;
        std::vector<Desc> readable, writable;
    };

    virtual u64 device_features() const = 0;
    virtual void queue_notify(int q) = 0;
    virtual bool config_read(u64 off, int size, u64& v) = 0;
    virtual void reset_device() {}

    // Pops the next available chain of queue q (false if none).
    bool pop(int q, Chain& c);
    // Returns a chain to the driver with `written` bytes in its writable part, and interrupts.
    void push_used(int q, u16 head, u32 written);
    bool read_guest(u64 addr, void* dst, size_t n) { return bus_->read_bytes(addr, dst, n); }
    bool write_guest(u64 addr, const void* src, size_t n);
    void interrupt();
    bool driver_ok() const { return (status_ & 4) != 0; }

    Bus* bus_;
    Plic* plic_;
    int irq_;
    u32 device_id_;
    std::vector<Queue> queues_;
    u32 queue_sel_ = 0, status_ = 0, interrupt_status_ = 0;
    u32 dev_feat_sel_ = 0, drv_feat_sel_ = 0;
    u64 driver_features_ = 0;
};

constexpr u64 kVirtioVersion1 = 1ull << 32;

class VirtioBlk : public VirtioMmio {
public:
    VirtioBlk(Bus* bus, Plic* plic, int irq, const std::string& path, bool readonly);
    ~VirtioBlk() override;
    const char* name() const override { return "virtio-blk"; }
    u64 capacity_sectors() const { return size_ / 512; }
    u64 reads = 0, writes = 0;

protected:
    u64 device_features() const override;
    void queue_notify(int q) override;
    bool config_read(u64 off, int size, u64& v) override;

private:
    std::FILE* file_ = nullptr;
    u64 size_ = 0;
    bool readonly_;
};

class VirtioNet : public VirtioMmio {
public:
    VirtioNet(Bus* bus, Plic* plic, int irq, NetBackend* backend);
    const char* name() const override { return "virtio-net"; }
    // Delivers frames the backend has produced to the guest (called by the run loop).
    void poll();
    u64 rx_frames = 0, tx_frames = 0;

protected:
    u64 device_features() const override;
    void queue_notify(int q) override;
    bool config_read(u64 off, int size, u64& v) override;

private:
    NetBackend* backend_;
    u8 mac_[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
};

}  // namespace rivet
