#include "virtio.h"

#include <stdexcept>

#include "net.h"

namespace rivet {

namespace {
constexpr u16 kDescNext = 1, kDescWrite = 2;
#if defined(_WIN32)
int seek64(std::FILE* f, u64 pos, int whence) { return _fseeki64(f, i64(pos), whence); }
u64 tell64(std::FILE* f) { return u64(_ftelli64(f)); }
#else
int seek64(std::FILE* f, u64 pos, int whence) { return fseeko(f, off_t(pos), whence); }
u64 tell64(std::FILE* f) { return u64(ftello(f)); }
#endif
}  // namespace

VirtioMmio::VirtioMmio(Bus* bus, Plic* plic, int irq, u32 device_id, int num_queues)
    : bus_(bus), plic_(plic), irq_(irq), device_id_(device_id), queues_(size_t(num_queues)) {}

bool VirtioMmio::write_guest(u64 addr, const void* src, size_t n) {
    // DMA into pages holding translated code must invalidate them, like a store.
    if (!bus_->write_bytes(addr, src, n)) return false;
    if (bus_->on_dma_write) bus_->on_dma_write(addr, n);
    return true;
}

bool VirtioMmio::read(u64 off, int size, u64& v) {
    if (off >= 0x100) return config_read(off - 0x100, size, v);
    Queue* q = queue_sel_ < queues_.size() ? &queues_[queue_sel_] : nullptr;
    switch (off) {
        case 0x000: v = 0x74726976; break;  // "virt"
        case 0x004: v = 2; break;           // version
        case 0x008: v = device_id_; break;
        case 0x00c: v = 0x554d4551; break;  // vendor
        case 0x010: v = u32(device_features() >> (32 * dev_feat_sel_)); break;
        case 0x034: v = q ? q->num_max : 0; break;
        case 0x044: v = q ? q->ready : 0; break;
        case 0x060: v = interrupt_status_; break;
        case 0x070: v = status_; break;
        case 0x0fc: v = 0; break;  // config generation
        default: v = 0; break;
    }
    return true;
}

bool VirtioMmio::write(u64 off, int size, u64 v) {
    (void)size;
    Queue* q = queue_sel_ < queues_.size() ? &queues_[queue_sel_] : nullptr;
    u32 w = u32(v);
    switch (off) {
        case 0x014: dev_feat_sel_ = w & 1; break;
        case 0x020:
            if (drv_feat_sel_) driver_features_ = (driver_features_ & 0xffffffffull) | (u64(w) << 32);
            else driver_features_ = (driver_features_ & ~0xffffffffull) | w;
            break;
        case 0x024: drv_feat_sel_ = w & 1; break;
        case 0x030: queue_sel_ = w; break;
        case 0x038: if (q) q->num = w; break;
        case 0x044: if (q) q->ready = w & 1; break;
        case 0x050: if (w < queues_.size() && driver_ok()) queue_notify(int(w)); break;
        case 0x064:
            interrupt_status_ &= ~w;
            if (!interrupt_status_) plic_->set_level(irq_, false);
            break;
        case 0x070:
            status_ = w;
            if (w == 0) {  // reset
                for (Queue& qq : queues_) qq = Queue();
                interrupt_status_ = 0;
                driver_features_ = 0;
                plic_->set_level(irq_, false);
                reset_device();
            }
            break;
        case 0x080: if (q) q->desc = (q->desc & ~0xffffffffull) | w; break;
        case 0x084: if (q) q->desc = (q->desc & 0xffffffffull) | (u64(w) << 32); break;
        case 0x090: if (q) q->driver = (q->driver & ~0xffffffffull) | w; break;
        case 0x094: if (q) q->driver = (q->driver & 0xffffffffull) | (u64(w) << 32); break;
        case 0x0a0: if (q) q->device = (q->device & ~0xffffffffull) | w; break;
        case 0x0a4: if (q) q->device = (q->device & 0xffffffffull) | (u64(w) << 32); break;
        default: break;
    }
    return true;
}

bool VirtioMmio::pop(int qi, Chain& c) {
    Queue& q = queues_[size_t(qi)];
    if (!q.ready || !q.num) return false;
    u16 avail_idx;
    if (!read_guest(q.driver + 2, &avail_idx, 2)) return false;
    if (q.last_avail == avail_idx) return false;
    u16 head;
    if (!read_guest(q.driver + 4 + 2 * (q.last_avail % q.num), &head, 2)) return false;
    q.last_avail++;
    c.head = head;
    c.readable.clear();
    c.writable.clear();
    u16 i = head;
    for (u32 n = 0; n < q.num; n++) {
        u8 raw[16];
        if (!read_guest(q.desc + 16 * u64(i % q.num), raw, 16)) return false;
        Desc d{load_le<u64>(raw), load_le<u32>(raw + 8), load_le<u16>(raw + 12), load_le<u16>(raw + 14)};
        (d.flags & kDescWrite ? c.writable : c.readable).push_back(d);
        if (!(d.flags & kDescNext)) break;
        i = d.next;
    }
    return true;
}

void VirtioMmio::push_used(int qi, u16 head, u32 written) {
    Queue& q = queues_[size_t(qi)];
    u16 used_idx;
    read_guest(q.device + 2, &used_idx, 2);
    u8 elem[8];
    store_le<u32>(elem, head);
    store_le<u32>(elem + 4, written);
    write_guest(q.device + 4 + 8 * u64(used_idx % q.num), elem, 8);
    used_idx++;
    write_guest(q.device + 2, &used_idx, 2);
    interrupt();
}

void VirtioMmio::interrupt() {
    interrupt_status_ |= 1;
    plic_->set_level(irq_, true);
}

// --- block ---------------------------------------------------------------------------------------

VirtioBlk::VirtioBlk(Bus* bus, Plic* plic, int irq, const std::string& path, bool readonly)
    : VirtioMmio(bus, plic, irq, 2, 1), readonly_(readonly) {
    file_ = std::fopen(path.c_str(), readonly ? "rb" : "r+b");
    if (!file_) throw std::runtime_error("cannot open disk image " + path);
    seek64(file_, 0, SEEK_END);
    size_ = tell64(file_);
}

VirtioBlk::~VirtioBlk() {
    if (file_) std::fclose(file_);
}

u64 VirtioBlk::device_features() const {
    return kVirtioVersion1 | (readonly_ ? (1ull << 5) : 0) | (1ull << 9);  // RO, FLUSH
}

bool VirtioBlk::config_read(u64 off, int size, u64& v) {
    // capacity (u64, in 512-byte sectors) at offset 0.
    u8 cfg[8];
    store_le<u64>(cfg, capacity_sectors());
    v = 0;
    if (off + u64(size) <= 8) std::memcpy(&v, cfg + off, size_t(size));
    return true;
}

void VirtioBlk::queue_notify(int qi) {
    Chain c;
    std::vector<u8> buf;
    while (pop(qi, c)) {
        // Header: type, reserved, sector.
        u8 hdr[16] = {};
        if (c.readable.empty() || c.readable[0].len < 16 || c.writable.empty()) {
            push_used(qi, c.head, 0);
            continue;
        }
        read_guest(c.readable[0].addr, hdr, 16);
        u32 type = load_le<u32>(hdr);
        u64 sector = load_le<u64>(hdr + 8);
        const Desc& status_desc = c.writable.back();
        u8 status = 0;  // OK
        u32 written = 0;
        u64 pos = sector * 512;
        if (type == 0) {  // read
            reads++;
            for (size_t i = 0; i + 1 < c.writable.size(); i++) {
                const Desc& d = c.writable[i];
                buf.assign(d.len, 0);
                if (pos + d.len > size_) status = 1;
                else {
                    seek64(file_, pos, SEEK_SET);
                    if (std::fread(buf.data(), 1, d.len, file_) != d.len) status = 1;
                }
                write_guest(d.addr, buf.data(), d.len);
                pos += d.len;
                written += d.len;
            }
        } else if (type == 1) {  // write
            writes++;
            if (readonly_) status = 1;
            for (size_t i = 1; i < c.readable.size() && status == 0; i++) {
                const Desc& d = c.readable[i];
                buf.resize(d.len);
                read_guest(d.addr, buf.data(), d.len);
                if (pos + d.len > size_) {
                    status = 1;
                    break;
                }
                seek64(file_, pos, SEEK_SET);
                std::fwrite(buf.data(), 1, d.len, file_);
                pos += d.len;
            }
        } else if (type == 4) {  // flush
            std::fflush(file_);
        } else if (type == 8) {  // get id
            const char id[20] = "rivet-disk";
            if (c.writable.size() >= 2) {
                write_guest(c.writable[0].addr, id, std::min<size_t>(20, c.writable[0].len));
                written = std::min<u32>(20, c.writable[0].len);
            }
        } else {
            status = 2;  // unsupported
        }
        write_guest(status_desc.addr, &status, 1);
        push_used(qi, c.head, written + 1);
    }
}

// --- network -------------------------------------------------------------------------------------

namespace {
constexpr size_t kNetHdr = 12;  // virtio_net_hdr with num_buffers (VERSION_1)
}

VirtioNet::VirtioNet(Bus* bus, Plic* plic, int irq, NetBackend* backend) : VirtioMmio(bus, plic, irq, 1, 2), backend_(backend) {}

u64 VirtioNet::device_features() const { return kVirtioVersion1 | (1ull << 5); }  // MAC

bool VirtioNet::config_read(u64 off, int size, u64& v) {
    u8 cfg[8] = {};
    std::memcpy(cfg, mac_, 6);
    store_le<u16>(cfg + 6, 1);  // status: link up
    v = 0;
    if (off + u64(size) <= 8) std::memcpy(&v, cfg + off, size_t(size));
    return true;
}

void VirtioNet::queue_notify(int qi) {
    if (qi == 1) {  // transmit
        Chain c;
        std::vector<u8> frame;
        while (pop(1, c)) {
            frame.clear();
            for (const Desc& d : c.readable) {
                size_t at = frame.size();
                frame.resize(at + d.len);
                read_guest(d.addr, frame.data() + at, d.len);
            }
            if (frame.size() > kNetHdr) {
                tx_frames++;
                backend_->send(std::vector<u8>(frame.begin() + kNetHdr, frame.end()));
            }
            push_used(1, c.head, 0);
        }
    }
    poll();
}

void VirtioNet::poll() {
    if (!driver_ok()) return;
    backend_->poll();
    while (backend_->has_frame()) {
        Chain c;
        if (!pop(0, c)) return;  // no receive buffer: the frame waits
        std::vector<u8> frame = backend_->take_frame();
        std::vector<u8> pkt(kNetHdr, 0);
        store_le<u16>(pkt.data() + 10, 1);  // num_buffers
        pkt.insert(pkt.end(), frame.begin(), frame.end());
        size_t done = 0;
        for (const Desc& d : c.writable) {
            if (done >= pkt.size()) break;
            size_t n = std::min<size_t>(d.len, pkt.size() - done);
            write_guest(d.addr, pkt.data() + done, n);
            done += n;
        }
        rx_frames++;
        push_used(0, c.head, u32(done));
    }
}

}  // namespace rivet
