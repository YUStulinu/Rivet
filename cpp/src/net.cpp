// User-mode networking: a tiny router, DHCP and DNS server, and a NAT that relays the guest's TCP and UDP
// through ordinary host sockets.
//
// The guest's TCP connections end here: each one is a small TCP endpoint facing the guest (sequence
// numbers, acknowledgements, windows, FIN/RST, retransmission) whose byte stream goes to a host socket.
#include "net.h"

#include <algorithm>
#include <chrono>
#include <initializer_list>
#include <map>
#include <random>
#include <string>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace rivet {

namespace {

// --- portable sockets ----------------------------------------------------------------------------

#if defined(_WIN32)
using sock_t = SOCKET;
constexpr sock_t kNoSocket = INVALID_SOCKET;
void close_socket(sock_t s) { closesocket(s); }
bool would_block() {
    int e = WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS;
}
void set_nonblocking(sock_t s) {
    u_long on = 1;
    ioctlsocket(s, FIONBIO, &on);
}
constexpr int kSendFlags = 0;
constexpr int kShutWrite = SD_SEND;
#else
using sock_t = int;
constexpr sock_t kNoSocket = -1;
void close_socket(sock_t s) { ::close(s); }
bool would_block() { return errno == EWOULDBLOCK || errno == EAGAIN || errno == EINPROGRESS; }
void set_nonblocking(sock_t s) { fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK); }
constexpr int kSendFlags = MSG_NOSIGNAL;
constexpr int kShutWrite = SHUT_WR;
#endif

// --- addresses and packet helpers ----------------------------------------------------------------

constexpr u32 kGateway = 0x0a000202;  // 10.0.2.2: the router, and the host's loopback
constexpr u32 kDns = 0x0a000203;      // 10.0.2.3
constexpr u32 kGuest = 0x0a00020f;    // 10.0.2.15
constexpr u32 kNetmask = 0xffffff00;
constexpr u8 kRouterMac[6] = {0x52, 0x55, 0x0a, 0x00, 0x02, 0x02};
constexpr u16 kMss = 1460;
constexpr size_t kMaxBuffer = 256 * 1024;  // guest data waiting for a host socket

u16 get16(const u8* p) { return u16((p[0] << 8) | p[1]); }
u32 get32(const u8* p) { return (u32(p[0]) << 24) | (u32(p[1]) << 16) | (u32(p[2]) << 8) | p[3]; }
void put16(u8* p, u16 v) {
    p[0] = u8(v >> 8);
    p[1] = u8(v);
}
void put32(u8* p, u32 v) {
    put16(p, u16(v >> 16));
    put16(p + 2, u16(v));
}

u32 sum16(const u8* p, size_t n, u32 sum = 0) {
    for (size_t i = 0; i + 1 < n; i += 2) sum += get16(p + i);
    if (n & 1) sum += u32(p[n - 1]) << 8;
    return sum;
}
u16 fold(u32 sum) {
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return u16(~sum);
}
// TCP/UDP checksum over the IPv4 pseudo-header and the segment.
u16 l4_checksum(u32 src, u32 dst, u8 proto, const u8* seg, size_t n) {
    u8 pseudo[12];
    put32(pseudo, src);
    put32(pseudo + 4, dst);
    pseudo[8] = 0;
    pseudo[9] = proto;
    put16(pseudo + 10, u16(n));
    return fold(sum16(seg, n, sum16(pseudo, 12)));
}

// The gateway address stands for the host itself.
u32 to_host_ip(u32 ip) { return ip == kGateway ? 0x7f000001 : ip; }
u32 from_host_ip(u32 ip) { return ip == 0x7f000001 ? kGateway : ip; }

sockaddr_in make_addr(u32 ip, u16 port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(ip);
    a.sin_port = htons(port);
    return a;
}

using Clock = std::chrono::steady_clock;

// TCP flags.
constexpr u8 FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16;

// Sequence-number comparisons (mod 2^32).
bool seq_lt(u32 a, u32 b) { return i32(a - b) < 0; }
bool seq_le(u32 a, u32 b) { return i32(a - b) <= 0; }

class UserNetwork : public NetBackend {
public:
    UserNetwork() {
#if defined(_WIN32)
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    }
    ~UserNetwork() override {
        for (auto& entry : tcp_) close_socket(entry.second.s);
        for (auto& entry : udp_) close_socket(entry.second.s);
#if defined(_WIN32)
        WSACleanup();
#endif
    }

    void send(std::vector<u8> f) override {
        if (f.size() < 14) return;
        std::memcpy(guest_mac_, &f[6], 6);
        u16 type = get16(&f[12]);
        if (type == 0x0806) arp(f);
        else if (type == 0x0800) ipv4(f.data() + 14, f.size() - 14);
    }

    void poll() override {
        auto now = Clock::now();
        for (auto it = tcp_.begin(); it != tcp_.end();) {
            if (!tcp_poll(it->second, now)) {
                close_socket(it->second.s);
                it = tcp_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = udp_.begin(); it != udp_.end();) {
            udp_poll(it->first, it->second);
            if (now - it->second.last_used > std::chrono::seconds(120)) {
                close_socket(it->second.s);
                it = udp_.erase(it);
            } else {
                ++it;
            }
        }
    }

private:
    // --- link and network layers ---

    void arp(const std::vector<u8>& f) {
        if (f.size() < 42) return;
        const u8* a = &f[14];
        if (get16(a + 6) != 1) return;  // only requests
        u32 target = get32(a + 24);
        // Every address on the virtual network except the guest's own is the router.
        if ((target & kNetmask) != (kGateway & kNetmask) || target == kGuest || target == get32(a + 14)) return;
        std::vector<u8> r(42);
        std::memcpy(&r[0], a + 8, 6);
        std::memcpy(&r[6], kRouterMac, 6);
        put16(&r[12], 0x0806);
        u8* p = &r[14];
        put16(p, 1);
        put16(p + 2, 0x0800);
        p[4] = 6;
        p[5] = 4;
        put16(p + 6, 2);  // reply
        std::memcpy(p + 8, kRouterMac, 6);
        put32(p + 14, target);
        std::memcpy(p + 18, a + 8, 6);
        std::memcpy(p + 24, a + 14, 4);
        deliver(std::move(r));
    }

    void ipv4(const u8* ip, size_t n) {
        if (n < 20 || (ip[0] >> 4) != 4) return;
        size_t ihl = size_t(ip[0] & 15) * 4;
        size_t total = get16(ip + 2);
        if (ihl < 20 || total > n || total < ihl) return;
        if (get16(ip + 6) & 0x3fff) return;  // fragments are not supported
        u32 src = get32(ip + 12), dst = get32(ip + 16);
        const u8* l4 = ip + ihl;
        size_t len = total - ihl;
        switch (ip[9]) {
            case 1: icmp(src, dst, l4, len); break;
            case 6: tcp(src, dst, l4, len); break;
            case 17: udp(src, dst, l4, len); break;
            default: break;
        }
    }

    // Sends an IPv4 packet to the guest.
    void send_ip(u8 proto, u32 src, u32 dst, const std::vector<u8>& payload, bool broadcast = false) {
        std::vector<u8> f(14 + 20 + payload.size());
        if (broadcast) std::memset(&f[0], 0xff, 6);
        else std::memcpy(&f[0], guest_mac_, 6);
        std::memcpy(&f[6], kRouterMac, 6);
        put16(&f[12], 0x0800);
        u8* ip = &f[14];
        ip[0] = 0x45;
        put16(ip + 2, u16(20 + payload.size()));
        put16(ip + 4, ip_id_++);
        put16(ip + 6, 0x4000);  // don't fragment
        ip[8] = 64;
        ip[9] = proto;
        put32(ip + 12, src);
        put32(ip + 16, dst);
        put16(ip + 10, fold(sum16(ip, 20)));
        std::memcpy(ip + 20, payload.data(), payload.size());
        deliver(std::move(f));
    }

    void icmp(u32 src, u32 dst, const u8* p, size_t n) {
        // Echo requests to the router and the DNS server are answered; others are not relayed.
        if (n < 8 || p[0] != 8 || (dst != kGateway && dst != kDns)) return;
        std::vector<u8> r(p, p + n);
        r[0] = 0;  // echo reply
        put16(&r[2], 0);
        put16(&r[2], fold(sum16(r.data(), r.size())));
        send_ip(1, dst, src, r);
    }

    // --- UDP: DHCP, DNS, and NAT ---

    void send_udp(u32 src, u16 sport, u32 dst, u16 dport, const u8* data, size_t n, bool broadcast = false) {
        std::vector<u8> u(8 + n);
        put16(&u[0], sport);
        put16(&u[2], dport);
        put16(&u[4], u16(8 + n));
        std::memcpy(&u[8], data, n);
        u16 c = l4_checksum(src, dst, 17, u.data(), u.size());
        put16(&u[6], c ? c : 0xffff);
        send_ip(17, src, dst, u, broadcast);
    }

    void udp(u32 src, u32 dst, const u8* p, size_t n) {
        if (n < 8) return;
        u16 sport = get16(p), dport = get16(p + 2);
        size_t len = std::min<size_t>(get16(p + 4), n);
        if (len < 8) return;
        const u8* data = p + 8;
        size_t dlen = len - 8;
        if (dport == 67) dhcp(data, dlen);
        else if (dst == kDns && dport == 53) dns(src, sport, data, dlen);
        else if (dst != kDns && dst != 0xffffffff) udp_nat(sport, dst, dport, data, dlen);
    }

    void dhcp(const u8* p, size_t n) {
        if (n < 240 || p[0] != 1 || get32(p + 236) != 0x63825363) return;
        u8 type = 0;
        for (size_t i = 240; i < n && p[i] != 255;) {
            if (p[i] == 0) {
                i++;
                continue;
            }
            if (i + 2 >= n) break;
            if (p[i] == 53 && p[i + 1] >= 1) type = p[i + 2];
            i += 2 + p[i + 1];
        }
        u8 reply;
        if (type == 1) reply = 2;       // DISCOVER -> OFFER
        else if (type == 3) reply = 5;  // REQUEST -> ACK
        else return;
        std::vector<u8> r(240);
        r[0] = 2;  // BOOTREPLY
        r[1] = 1;
        r[2] = 6;
        std::memcpy(&r[4], p + 4, 4);     // xid
        std::memcpy(&r[10], p + 10, 2);   // flags
        put32(&r[16], kGuest);            // yiaddr
        put32(&r[20], kGateway);          // siaddr
        std::memcpy(&r[28], p + 28, 16);  // chaddr
        put32(&r[236], 0x63825363);
        auto opt = [&](u8 code, std::initializer_list<u8> v) {
            r.push_back(code);
            r.push_back(u8(v.size()));
            r.insert(r.end(), v);
        };
        opt(53, {reply});
        opt(54, {10, 0, 2, 2});       // server
        opt(51, {0, 1, 0x51, 0x80});  // lease: 86400 s
        opt(1, {255, 255, 255, 0});   // netmask
        opt(3, {10, 0, 2, 2});        // router
        opt(6, {10, 0, 2, 3});        // DNS
        r.push_back(255);
        send_udp(kGateway, 67, 0xffffffff, 68, r.data(), r.size(), true);
    }

    // DNS: A queries are answered with the host's resolver; other types get an empty answer.
    void dns(u32 src, u16 sport, const u8* p, size_t n) {
        if (n < 12 || (p[2] & 0x80) || get16(p + 4) != 1) return;
        std::string name;
        size_t i = 12;
        while (i < n && p[i]) {
            u8 l = p[i];
            if (l > 63 || i + 1 + l > n) return;
            if (!name.empty()) name += '.';
            name.append(reinterpret_cast<const char*>(p + i + 1), l);
            i += 1 + l;
        }
        if (i + 5 > n) return;
        u16 qtype = get16(p + i + 1);
        std::vector<u8> r(p, p + i + 5);
        r[2] = 0x81;  // response, recursion desired
        r[3] = 0x80;  // recursion available, no error
        put16(&r[6], 0);
        put16(&r[8], 0);
        put16(&r[10], 0);
        addrinfo hints{}, *res = nullptr;
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(name.c_str(), nullptr, &hints, &res) != 0 || !res) {
            r[3] |= 3;  // NXDOMAIN
        } else {
            u16 answers = 0;
            if (qtype == 1) {
                std::vector<u32> seen;
                for (addrinfo* a = res; a && answers < 8; a = a->ai_next) {
                    u32 ip = ntohl(reinterpret_cast<sockaddr_in*>(a->ai_addr)->sin_addr.s_addr);
                    if (std::find(seen.begin(), seen.end(), ip) != seen.end()) continue;
                    seen.push_back(ip);
                    u8 rr[16] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4};  // name, A, IN, ttl 60, 4 bytes
                    put32(rr + 12, ip);
                    r.insert(r.end(), rr, rr + 16);
                    answers++;
                }
            }
            put16(&r[6], answers);
            freeaddrinfo(res);
        }
        send_udp(kDns, 53, src, sport, r.data(), r.size());
    }

    struct Udp {
        sock_t s = kNoSocket;
        Clock::time_point last_used;
    };

    // One host socket per guest source port; replies come back from wherever they were sent.
    void udp_nat(u16 sport, u32 dst, u16 dport, const u8* data, size_t n) {
        auto it = udp_.find(sport);
        if (it == udp_.end()) {
            Udp u;
            u.s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (u.s == kNoSocket) return;
            set_nonblocking(u.s);
            it = udp_.emplace(sport, u).first;
        }
        it->second.last_used = Clock::now();
        sockaddr_in a = make_addr(to_host_ip(dst), dport);
        sendto(it->second.s, reinterpret_cast<const char*>(data), int(n), 0, reinterpret_cast<sockaddr*>(&a), sizeof a);
    }

    void udp_poll(u16 guest_port, Udp& u) {
        char buf[2048];
        for (;;) {
            sockaddr_in from{};
            socklen_t fl = sizeof from;
            int got = int(recvfrom(u.s, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &fl));
            if (got < 0) return;
            u.last_used = Clock::now();
            send_udp(from_host_ip(ntohl(from.sin_addr.s_addr)), ntohs(from.sin_port), kGuest, guest_port, reinterpret_cast<u8*>(buf),
                     size_t(got));
        }
    }

    // --- TCP ---

    struct Tcp {
        u32 guest_ip = 0, remote_ip = 0;
        u16 guest_port = 0, remote_port = 0;
        sock_t s = kNoSocket;
        bool connecting = true;        // the host connect() has not completed yet
        bool syn_acked = false;        // the guest acknowledged our SYN
        u32 rcv_nxt = 0;               // next sequence number expected from the guest
        u32 snd_una = 0, snd_nxt = 0;  // our oldest unacknowledged and next sequence numbers
        u32 iss = 0;
        u32 guest_window = 0;
        u16 mss = 536;
        std::vector<u8> to_host;  // guest data the host socket has not taken yet
        std::vector<u8> unacked;  // data sent to the guest, from snd_una
        bool guest_fin = false, host_shutdown = false;
        bool host_eof = false, fin_sent = false;
        u32 advertised = 0;  // the window we last advertised
        Clock::time_point last_send;
    };
    using Key = std::pair<u16, u64>;  // guest port, remote ip << 16 | remote port

    static u32 window_of(const Tcp& c) { return u32(std::min<size_t>(65535, kMaxBuffer - std::min(c.to_host.size(), kMaxBuffer))); }

    void send_tcp(Tcp& c, u8 flags, u32 seq, const u8* data, size_t n, bool mss_option = false) {
        size_t hl = mss_option ? 24 : 20;
        std::vector<u8> t(hl + n);
        put16(&t[0], c.remote_port);
        put16(&t[2], c.guest_port);
        put32(&t[4], seq);
        put32(&t[8], (flags & ACK) ? c.rcv_nxt : 0);
        t[12] = u8((hl / 4) << 4);
        t[13] = flags;
        c.advertised = window_of(c);
        put16(&t[14], u16(c.advertised));
        if (mss_option) {
            t[20] = 2;
            t[21] = 4;
            put16(&t[22], kMss);
        }
        if (n) std::memcpy(&t[hl], data, n);
        put16(&t[16], l4_checksum(c.remote_ip, c.guest_ip, 6, t.data(), t.size()));
        send_ip(6, c.remote_ip, c.guest_ip, t);
    }

    // A reset for a segment that belongs to no connection.
    void send_reset(u32 src, u32 dst, const u8* seg, size_t payload) {
        u8 flags = seg[13];
        if (flags & RST) return;
        Tcp c;
        c.guest_ip = src;
        c.remote_ip = dst;
        c.guest_port = get16(seg);
        c.remote_port = get16(seg + 2);
        if (flags & ACK) {
            send_tcp(c, RST, get32(seg + 8), nullptr, 0);
        } else {
            c.rcv_nxt = get32(seg + 4) + u32(payload) + ((flags & SYN) ? 1 : 0) + ((flags & FIN) ? 1 : 0);
            send_tcp(c, RST | ACK, 0, nullptr, 0);
        }
    }

    void tcp(u32 src, u32 dst, const u8* p, size_t n) {
        if (n < 20) return;
        size_t off = size_t(p[12] >> 4) * 4;
        if (off < 20 || off > n) return;
        u16 sport = get16(p), dport = get16(p + 2);
        u32 seq = get32(p + 4), ack = get32(p + 8);
        u8 flags = p[13];
        u16 win = get16(p + 14);
        const u8* data = p + off;
        size_t dlen = n - off;
        Key key{sport, (u64(dst) << 16) | dport};
        auto it = tcp_.find(key);

        if (it == tcp_.end()) {
            if ((flags & (SYN | ACK)) != SYN || dst == kDns) {
                send_reset(src, dst, p, dlen);
                return;
            }
            Tcp c;
            c.guest_ip = src;
            c.remote_ip = dst;
            c.guest_port = sport;
            c.remote_port = dport;
            c.rcv_nxt = seq + 1;
            c.iss = rng_();
            c.snd_una = c.snd_nxt = c.iss;
            c.guest_window = win;
            // The guest's MSS option.
            for (size_t i = 20; i < off;) {
                u8 kind = p[i];
                if (kind == 0) break;
                if (kind == 1) {
                    i++;
                    continue;
                }
                if (i + 1 >= off || p[i + 1] < 2) break;
                if (kind == 2 && p[i + 1] == 4 && i + 3 < off) c.mss = get16(p + i + 2);
                i += p[i + 1];
            }
            c.mss = std::min<u16>(std::max<u16>(c.mss, 64), kMss);
            c.s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (c.s == kNoSocket) {
                send_reset(src, dst, p, dlen);
                return;
            }
            set_nonblocking(c.s);
            sockaddr_in a = make_addr(to_host_ip(dst), dport);
            if (connect(c.s, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 && !would_block()) {
                close_socket(c.s);
                send_reset(src, dst, p, dlen);
                return;
            }
            tcp_.emplace(key, std::move(c));
            return;
        }

        Tcp& c = it->second;
        if (flags & RST) {
            close_socket(c.s);
            tcp_.erase(it);
            return;
        }
        if (flags & SYN) {
            // A retransmitted SYN: answer again once connected.
            if (!c.connecting && !c.syn_acked) send_tcp(c, SYN | ACK, c.iss, nullptr, 0, true);
            return;
        }
        if (c.connecting) return;
        if (flags & ACK) {
            if (!c.syn_acked && ack == c.iss + 1) {
                c.syn_acked = true;
                c.snd_una = c.iss + 1;
            }
            if (c.syn_acked && seq_lt(c.snd_una, ack) && seq_le(ack, c.snd_nxt)) {
                size_t bytes = std::min<size_t>(ack - c.snd_una, c.unacked.size());
                c.unacked.erase(c.unacked.begin(), c.unacked.begin() + long(bytes));
                c.snd_una = ack;
                c.last_send = Clock::now();
            }
            c.guest_window = win;
        }
        bool need_ack = false;
        if (dlen || (flags & FIN)) {
            if (seq == c.rcv_nxt && !c.guest_fin) {
                size_t take = std::min(dlen, kMaxBuffer - std::min(c.to_host.size(), kMaxBuffer));
                c.to_host.insert(c.to_host.end(), data, data + take);
                c.rcv_nxt += u32(take);
                if ((flags & FIN) && take == dlen) {
                    c.rcv_nxt++;
                    c.guest_fin = true;
                }
            }
            need_ack = true;  // also for duplicates and out-of-order segments
        }
        flush_to_host(c);
        if (need_ack) send_tcp(c, ACK, c.snd_nxt, nullptr, 0);
    }

    void flush_to_host(Tcp& c) {
        while (!c.to_host.empty()) {
            int sent = int(::send(c.s, reinterpret_cast<const char*>(c.to_host.data()), int(std::min<size_t>(c.to_host.size(), 65536)), kSendFlags));
            if (sent <= 0) break;
            c.to_host.erase(c.to_host.begin(), c.to_host.begin() + sent);
        }
        if (c.to_host.empty() && c.guest_fin && !c.host_shutdown) {
            shutdown(c.s, kShutWrite);
            c.host_shutdown = true;
        }
    }

    // Host-side progress of one connection; false when it is finished.
    bool tcp_poll(Tcp& c, Clock::time_point now) {
        if (c.connecting) {
            fd_set wr, ex;
            FD_ZERO(&wr);
            FD_ZERO(&ex);
            FD_SET(c.s, &wr);
            FD_SET(c.s, &ex);
            timeval tv{0, 0};
            if (select(int(c.s + 1), nullptr, &wr, &ex, &tv) <= 0) return true;
            int err = 0;
            socklen_t len = sizeof err;
            getsockopt(c.s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len);
            if (err || FD_ISSET(c.s, &ex)) {
                send_tcp(c, RST | ACK, 0, nullptr, 0);  // connection refused
                return false;
            }
            c.connecting = false;
            c.snd_nxt = c.iss + 1;
            c.last_send = now;
            send_tcp(c, SYN | ACK, c.iss, nullptr, 0, true);
            return true;
        }
        if (!c.syn_acked) {
            if (now - c.last_send > std::chrono::seconds(1)) {
                c.last_send = now;
                send_tcp(c, SYN | ACK, c.iss, nullptr, 0, true);
            }
            return true;
        }
        flush_to_host(c);
        // Host to guest, within the guest's window.
        while (!c.host_eof) {
            u32 in_flight = u32(c.unacked.size());
            if (in_flight >= c.guest_window) break;
            u32 room = std::min<u32>(c.guest_window - in_flight, c.mss);
            u8 buf[kMss];
            int got = int(recv(c.s, reinterpret_cast<char*>(buf), int(room), 0));
            if (got == 0) {
                c.host_eof = true;
                break;
            }
            if (got < 0) {
                if (would_block()) break;
                send_tcp(c, RST | ACK, c.snd_nxt, nullptr, 0);
                return false;
            }
            if (c.unacked.empty()) c.last_send = now;
            send_tcp(c, PSH | ACK, c.snd_nxt, buf, size_t(got));
            c.unacked.insert(c.unacked.end(), buf, buf + got);
            c.snd_nxt += u32(got);
        }
        if (c.host_eof && !c.fin_sent) {
            send_tcp(c, FIN | ACK, c.snd_nxt, nullptr, 0);
            c.snd_nxt++;
            c.fin_sent = true;
            c.last_send = now;
        }
        // A window update once the host has drained what the guest sent.
        if (!c.guest_fin && window_of(c) >= c.advertised + 2u * c.mss) send_tcp(c, ACK, c.snd_nxt, nullptr, 0);
        // Retransmission of unacknowledged data (and FIN).
        if (c.snd_una != c.snd_nxt && now - c.last_send > std::chrono::milliseconds(500)) {
            c.last_send = now;
            size_t limit = std::min<size_t>(c.unacked.size(), std::max<u32>(c.guest_window, c.mss));
            for (size_t i = 0; i < limit; i += c.mss)
                send_tcp(c, PSH | ACK, c.snd_una + u32(i), c.unacked.data() + i, std::min<size_t>(c.mss, limit - i));
            if (c.fin_sent && c.unacked.size() < size_t(c.snd_nxt - c.snd_una)) send_tcp(c, FIN | ACK, c.snd_nxt - 1, nullptr, 0);
        }
        // Finished when both directions are closed and acknowledged.
        return !(c.fin_sent && c.snd_una == c.snd_nxt && c.guest_fin && c.to_host.empty());
    }

    u8 guest_mac_[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    u16 ip_id_ = 1;
    std::mt19937 rng_{12345};
    std::map<Key, Tcp> tcp_;
    std::map<u16, Udp> udp_;
};

}  // namespace

std::unique_ptr<NetBackend> make_user_network() { return std::make_unique<UserNetwork>(); }

}  // namespace rivet
