#include "bus.h"

#include <stdexcept>

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/mman.h>
#endif

namespace rivet {

Bus::Bus(u64 ram_size) : ram_size_(ram_size) {
    // Reserved from the OS directly: zero-filled and committed lazily, so a large guest RAM costs only
    // what the guest touches.
#if defined(_WIN32)
    ram_ = static_cast<u8*>(VirtualAlloc(nullptr, ram_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
#else
    void* p = mmap(nullptr, ram_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    ram_ = p == MAP_FAILED ? nullptr : static_cast<u8*>(p);
#endif
    if (!ram_) throw std::runtime_error("cannot allocate guest RAM");
    code_pages.assign(size_t(ram_size >> 12), 0);
}

Bus::~Bus() {
#if defined(_WIN32)
    VirtualFree(ram_, 0, MEM_RELEASE);
#else
    munmap(ram_, ram_size_);
#endif
}

void Bus::map(u64 base, u64 size, Device* dev) { regions_.push_back({base, size, dev}); }

bool Bus::mmio_read(u64 paddr, int size, u64& value) {
    for (const Region& r : regions_)
        if (paddr >= r.base && paddr - r.base < r.size) return r.dev->read(paddr - r.base, size, value);
    return false;
}

bool Bus::mmio_write(u64 paddr, int size, u64 value) {
    for (const Region& r : regions_)
        if (paddr >= r.base && paddr - r.base < r.size) return r.dev->write(paddr - r.base, size, value);
    return false;
}

bool Bus::read(u64 paddr, int size, u64& value) {
    if (in_ram(paddr, u64(size))) {
        value = 0;
        std::memcpy(&value, ram_ptr(paddr), size_t(size));
        return true;
    }
    return mmio_read(paddr, size, value);
}

bool Bus::write(u64 paddr, int size, u64 value) {
    if (in_ram(paddr, u64(size))) {
        std::memcpy(ram_ptr(paddr), &value, size_t(size));
        return true;
    }
    return mmio_write(paddr, size, value);
}

bool Bus::read_bytes(u64 paddr, void* dst, size_t n) {
    if (!in_ram(paddr, n)) return false;
    std::memcpy(dst, ram_ptr(paddr), n);
    return true;
}

bool Bus::write_bytes(u64 paddr, const void* src, size_t n) {
    if (!in_ram(paddr, n)) return false;
    std::memcpy(ram_ptr(paddr), src, n);
    return true;
}

}  // namespace rivet
