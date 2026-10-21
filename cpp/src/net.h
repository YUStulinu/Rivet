// Network backends for virtio-net: frames in from the guest (send), frames out to the guest (take_frame).
#pragma once

#include <deque>
#include <memory>
#include <vector>

#include "common.h"

namespace rivet {

class NetBackend {
public:
    virtual ~NetBackend() = default;
    virtual void send(std::vector<u8> frame) = 0;  // from the guest
    virtual void poll() {}                          // host-side work (sockets)
    bool has_frame() const { return !out_.empty(); }
    std::vector<u8> take_frame() {
        std::vector<u8> f = std::move(out_.front());
        out_.pop_front();
        return f;
    }

protected:
    void deliver(std::vector<u8> f) { out_.push_back(std::move(f)); }
    std::deque<std::vector<u8>> out_;
};

// User-mode networking (no privileges, no TAP device), in the manner of QEMU's slirp: the guest sits on
// 10.0.2.0/24 behind a virtual router 10.0.2.2 that answers ARP, DHCP (the guest gets 10.0.2.15), ping,
// DNS (10.0.2.3, resolved by the host), and relays the guest's UDP and TCP connections through host sockets.
std::unique_ptr<NetBackend> make_user_network();

}  // namespace rivet
