//! Network backends for virtio-net, and user-mode networking: a tiny router, DHCP and DNS server, and a
//! NAT that relays the guest's TCP and UDP through ordinary host sockets (no privileges, no TAP device),
//! in the manner of QEMU's slirp.
//!
//! The guest sits on 10.0.2.0/24 behind the router 10.0.2.2, which also stands for the host itself; the
//! guest gets 10.0.2.15 by DHCP and resolves names through 10.0.2.3 (the host's resolver). Each guest TCP
//! connection ends here in a small TCP endpoint (sequence numbers, acknowledgements, windows, FIN/RST,
//! retransmission) whose byte stream goes to a host socket.

use std::collections::{BTreeMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::time::{Duration, Instant};

pub trait NetBackend {
    /// A frame from the guest.
    fn send(&mut self, frame: Vec<u8>);
    /// Host-side work (sockets).
    fn poll(&mut self) {}
    /// Frames for the guest.
    fn queue(&mut self) -> &mut VecDeque<Vec<u8>>;
    fn has_frame(&mut self) -> bool {
        !self.queue().is_empty()
    }
    fn take_frame(&mut self) -> Vec<u8> {
        self.queue().pop_front().unwrap_or_default()
    }
}

pub fn make_user_network() -> Box<dyn NetBackend> {
    Box::new(UserNetwork::default())
}

const GATEWAY: u32 = 0x0a000202; // 10.0.2.2
const DNS: u32 = 0x0a000203; // 10.0.2.3
const GUEST: u32 = 0x0a00020f; // 10.0.2.15
const NETMASK: u32 = 0xffffff00;
const ROUTER_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];
const MSS: u16 = 1460;
const MAX_BUFFER: usize = 256 * 1024; // guest data waiting for a host socket

// TCP flags.
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;

fn get16(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([p[at], p[at + 1]])
}
fn get32(p: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(p[at..at + 4].try_into().unwrap())
}
fn put16(p: &mut [u8], at: usize, v: u16) {
    p[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn put32(p: &mut [u8], at: usize, v: u32) {
    p[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn sum16(p: &[u8], mut sum: u32) -> u32 {
    let mut chunks = p.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    sum
}
fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
/// TCP/UDP checksum over the IPv4 pseudo-header and the segment.
fn l4_checksum(src: u32, dst: u32, proto: u8, seg: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12];
    put32(&mut pseudo, 0, src);
    put32(&mut pseudo, 4, dst);
    pseudo[9] = proto;
    put16(&mut pseudo, 10, seg.len() as u16);
    fold(sum16(seg, sum16(&pseudo, 0)))
}

// The gateway address stands for the host itself.
fn to_host_ip(ip: u32) -> u32 {
    if ip == GATEWAY {
        0x7f000001
    } else {
        ip
    }
}
fn from_host_ip(ip: u32) -> u32 {
    if ip == 0x7f000001 {
        GATEWAY
    } else {
        ip
    }
}

// Sequence-number comparisons (mod 2^32).
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

struct Udp {
    sock: UdpSocket,
    last_used: Instant,
}

struct Tcp {
    guest_ip: u32,
    remote_ip: u32,
    guest_port: u16,
    remote_port: u16,
    stream: Option<TcpStream>,
    /// The host connect() in progress (on a helper thread).
    connecting: Option<Receiver<std::io::Result<TcpStream>>>,
    syn_acked: bool, // the guest acknowledged our SYN
    rcv_nxt: u32,    // next sequence number expected from the guest
    snd_una: u32,    // our oldest unacknowledged sequence number
    snd_nxt: u32,
    iss: u32,
    guest_window: u32,
    mss: u16,
    to_host: Vec<u8>, // guest data the host socket has not taken yet
    unacked: Vec<u8>, // data sent to the guest, from snd_una
    guest_fin: bool,
    host_shutdown: bool,
    host_eof: bool,
    fin_sent: bool,
    advertised: u32, // the window we last advertised
    last_send: Instant,
}

impl Tcp {
    fn new(guest_ip: u32, remote_ip: u32, guest_port: u16, remote_port: u16) -> Tcp {
        Tcp {
            guest_ip,
            remote_ip,
            guest_port,
            remote_port,
            stream: None,
            connecting: None,
            syn_acked: false,
            rcv_nxt: 0,
            snd_una: 0,
            snd_nxt: 0,
            iss: 0,
            guest_window: 0,
            mss: 536,
            to_host: Vec::new(),
            unacked: Vec::new(),
            guest_fin: false,
            host_shutdown: false,
            host_eof: false,
            fin_sent: false,
            advertised: 0,
            last_send: Instant::now(),
        }
    }
    fn window(&self) -> u32 {
        65535.min(MAX_BUFFER - self.to_host.len().min(MAX_BUFFER)) as u32
    }
}

type Key = (u16, u64); // guest port, remote ip << 16 | remote port

pub struct UserNetwork {
    out: VecDeque<Vec<u8>>,
    guest_mac: [u8; 6],
    ip_id: u16,
    rng: u64,
    tcp: BTreeMap<Key, Tcp>,
    udp: BTreeMap<u16, Udp>,
}

impl Default for UserNetwork {
    fn default() -> Self {
        UserNetwork {
            out: VecDeque::new(),
            guest_mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            ip_id: 1,
            rng: 0x9e3779b97f4a7c15,
            tcp: BTreeMap::new(),
            udp: BTreeMap::new(),
        }
    }
}

impl NetBackend for UserNetwork {
    fn send(&mut self, f: Vec<u8>) {
        if f.len() < 14 {
            return;
        }
        self.guest_mac.copy_from_slice(&f[6..12]);
        match get16(&f, 12) {
            0x0806 => self.arp(&f),
            0x0800 => self.ipv4(&f[14..]),
            _ => {}
        }
    }

    fn poll(&mut self) {
        let now = Instant::now();
        let keys: Vec<Key> = self.tcp.keys().copied().collect();
        for k in keys {
            let mut c = self.tcp.remove(&k).unwrap();
            if self.tcp_poll(&mut c, now) {
                self.tcp.insert(k, c);
            }
        }
        let ports: Vec<u16> = self.udp.keys().copied().collect();
        for p in ports {
            self.udp_poll(p);
            if now.duration_since(self.udp[&p].last_used) > Duration::from_secs(120) {
                self.udp.remove(&p);
            }
        }
    }

    fn queue(&mut self) -> &mut VecDeque<Vec<u8>> {
        &mut self.out
    }
}

impl UserNetwork {
    fn random(&mut self) -> u32 {
        // xorshift: initial sequence numbers need not be secret here
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng as u32
    }

    // --- link and network layers ---

    fn arp(&mut self, f: &[u8]) {
        if f.len() < 42 {
            return;
        }
        let a = &f[14..];
        if get16(a, 6) != 1 {
            return; // only requests
        }
        let target = get32(a, 24);
        // Every address on the virtual network except the guest's own is the router.
        if target & NETMASK != GATEWAY & NETMASK || target == GUEST || target == get32(a, 14) {
            return;
        }
        let mut r = vec![0u8; 42];
        r[0..6].copy_from_slice(&a[8..14]);
        r[6..12].copy_from_slice(&ROUTER_MAC);
        put16(&mut r, 12, 0x0806);
        let p = &mut r[14..];
        put16(p, 0, 1);
        put16(p, 2, 0x0800);
        p[4] = 6;
        p[5] = 4;
        put16(p, 6, 2); // reply
        p[8..14].copy_from_slice(&ROUTER_MAC);
        put32(p, 14, target);
        p[18..24].copy_from_slice(&a[8..14]);
        p[24..28].copy_from_slice(&a[14..18]);
        self.out.push_back(r);
    }

    fn ipv4(&mut self, ip: &[u8]) {
        if ip.len() < 20 || ip[0] >> 4 != 4 {
            return;
        }
        let ihl = (ip[0] & 15) as usize * 4;
        let total = get16(ip, 2) as usize;
        if ihl < 20 || total > ip.len() || total < ihl {
            return;
        }
        if get16(ip, 6) & 0x3fff != 0 {
            return; // fragments are not supported
        }
        let (src, dst) = (get32(ip, 12), get32(ip, 16));
        let l4 = &ip[ihl..total];
        match ip[9] {
            1 => self.icmp(src, dst, l4),
            6 => self.tcp_in(src, dst, l4),
            17 => self.udp_in(src, dst, l4),
            _ => {}
        }
    }

    /// Sends an IPv4 packet to the guest.
    fn send_ip(&mut self, proto: u8, src: u32, dst: u32, payload: &[u8], broadcast: bool) {
        let mut f = vec![0u8; 14 + 20 + payload.len()];
        if broadcast {
            f[0..6].fill(0xff);
        } else {
            f[0..6].copy_from_slice(&self.guest_mac);
        }
        f[6..12].copy_from_slice(&ROUTER_MAC);
        put16(&mut f, 12, 0x0800);
        let id = self.ip_id;
        self.ip_id = self.ip_id.wrapping_add(1);
        let ip = &mut f[14..];
        ip[0] = 0x45;
        put16(ip, 2, (20 + payload.len()) as u16);
        put16(ip, 4, id);
        put16(ip, 6, 0x4000); // don't fragment
        ip[8] = 64;
        ip[9] = proto;
        put32(ip, 12, src);
        put32(ip, 16, dst);
        let c = fold(sum16(&ip[..20], 0));
        put16(ip, 10, c);
        ip[20..].copy_from_slice(payload);
        self.out.push_back(f);
    }

    fn icmp(&mut self, src: u32, dst: u32, p: &[u8]) {
        // Echo requests to the router and the DNS server are answered; others are not relayed.
        if p.len() < 8 || p[0] != 8 || (dst != GATEWAY && dst != DNS) {
            return;
        }
        let mut r = p.to_vec();
        r[0] = 0; // echo reply
        put16(&mut r, 2, 0);
        let c = fold(sum16(&r, 0));
        put16(&mut r, 2, c);
        self.send_ip(1, dst, src, &r, false);
    }

    // --- UDP: DHCP, DNS, and NAT ---

    fn send_udp(&mut self, src: u32, sport: u16, dst: u32, dport: u16, data: &[u8], broadcast: bool) {
        let mut u = vec![0u8; 8 + data.len()];
        put16(&mut u, 0, sport);
        put16(&mut u, 2, dport);
        put16(&mut u, 4, (8 + data.len()) as u16);
        u[8..].copy_from_slice(data);
        let c = l4_checksum(src, dst, 17, &u);
        put16(&mut u, 6, if c == 0 { 0xffff } else { c });
        self.send_ip(17, src, dst, &u, broadcast);
    }

    fn udp_in(&mut self, src: u32, dst: u32, p: &[u8]) {
        if p.len() < 8 {
            return;
        }
        let (sport, dport) = (get16(p, 0), get16(p, 2));
        let len = (get16(p, 4) as usize).min(p.len());
        if len < 8 {
            return;
        }
        let data = &p[8..len];
        if dport == 67 {
            self.dhcp(data);
        } else if dst == DNS && dport == 53 {
            self.dns(src, sport, data);
        } else if dst != DNS && dst != 0xffffffff {
            self.udp_nat(sport, dst, dport, data);
        }
    }

    fn dhcp(&mut self, p: &[u8]) {
        if p.len() < 240 || p[0] != 1 || get32(p, 236) != 0x63825363 {
            return;
        }
        let mut kind = 0;
        let mut i = 240;
        while i < p.len() && p[i] != 255 {
            if p[i] == 0 {
                i += 1;
                continue;
            }
            if i + 2 >= p.len() {
                break;
            }
            if p[i] == 53 && p[i + 1] >= 1 {
                kind = p[i + 2];
            }
            i += 2 + p[i + 1] as usize;
        }
        let reply = match kind {
            1 => 2, // DISCOVER -> OFFER
            3 => 5, // REQUEST -> ACK
            _ => return,
        };
        let mut r = vec![0u8; 240];
        r[0] = 2; // BOOTREPLY
        r[1] = 1;
        r[2] = 6;
        r[4..8].copy_from_slice(&p[4..8]); // xid
        r[10..12].copy_from_slice(&p[10..12]); // flags
        put32(&mut r, 16, GUEST); // yiaddr
        put32(&mut r, 20, GATEWAY); // siaddr
        r[28..44].copy_from_slice(&p[28..44]); // chaddr
        put32(&mut r, 236, 0x63825363);
        let mut opt = |code: u8, v: &[u8]| {
            r.push(code);
            r.push(v.len() as u8);
            r.extend_from_slice(v);
        };
        opt(53, &[reply]);
        opt(54, &[10, 0, 2, 2]); // server
        opt(51, &[0, 1, 0x51, 0x80]); // lease: 86400 s
        opt(1, &[255, 255, 255, 0]); // netmask
        opt(3, &[10, 0, 2, 2]); // router
        opt(6, &[10, 0, 2, 3]); // DNS
        r.push(255);
        self.send_udp(GATEWAY, 67, 0xffffffff, 68, &r, true);
    }

    /// DNS: A queries are answered with the host's resolver; other types get an empty answer.
    fn dns(&mut self, src: u32, sport: u16, p: &[u8]) {
        if p.len() < 12 || p[2] & 0x80 != 0 || get16(p, 4) != 1 {
            return;
        }
        let mut name = String::new();
        let mut i = 12;
        while i < p.len() && p[i] != 0 {
            let l = p[i] as usize;
            if l > 63 || i + 1 + l > p.len() {
                return;
            }
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(&String::from_utf8_lossy(&p[i + 1..i + 1 + l]));
            i += 1 + l;
        }
        if i + 5 > p.len() {
            return;
        }
        let qtype = get16(p, i + 1);
        let mut r = p[..i + 5].to_vec();
        r[2] = 0x81; // response, recursion desired
        r[3] = 0x80; // recursion available, no error
        put16(&mut r, 6, 0);
        put16(&mut r, 8, 0);
        put16(&mut r, 10, 0);
        let addrs: Vec<Ipv4Addr> = match (name.as_str(), 0u16).to_socket_addrs() {
            Ok(it) => it
                .filter_map(|a| match a {
                    SocketAddr::V4(v) => Some(*v.ip()),
                    _ => None,
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        if addrs.is_empty() {
            r[3] |= 3; // NXDOMAIN
        } else {
            let mut answers = 0u16;
            if qtype == 1 {
                let mut seen = Vec::new();
                for ip in addrs {
                    if seen.contains(&ip) || answers >= 8 {
                        continue;
                    }
                    seen.push(ip);
                    // name (a pointer to the question), A, IN, ttl 60, 4 bytes
                    r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    r.extend_from_slice(&ip.octets());
                    answers += 1;
                }
            }
            put16(&mut r, 6, answers);
        }
        self.send_udp(DNS, 53, src, sport, &r, false);
    }

    /// One host socket per guest source port; replies come back from wherever they were sent.
    fn udp_nat(&mut self, sport: u16, dst: u32, dport: u16, data: &[u8]) {
        if !self.udp.contains_key(&sport) {
            let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return };
            let _ = sock.set_nonblocking(true);
            self.udp.insert(sport, Udp { sock, last_used: Instant::now() });
        }
        let u = self.udp.get_mut(&sport).unwrap();
        u.last_used = Instant::now();
        let _ = u.sock.send_to(data, SocketAddrV4::new(Ipv4Addr::from(to_host_ip(dst)), dport));
    }

    fn udp_poll(&mut self, guest_port: u16) {
        let mut buf = [0u8; 2048];
        loop {
            let u = self.udp.get_mut(&guest_port).unwrap();
            let Ok((n, from)) = u.sock.recv_from(&mut buf) else { return };
            u.last_used = Instant::now();
            if let SocketAddr::V4(v) = from {
                self.send_udp(from_host_ip(u32::from(*v.ip())), v.port(), GUEST, guest_port, &buf[..n], false);
            }
        }
    }

    // --- TCP ---

    fn send_tcp(&mut self, c: &mut Tcp, flags: u8, seq: u32, data: &[u8], mss_option: bool) {
        let hl = if mss_option { 24 } else { 20 };
        let mut t = vec![0u8; hl + data.len()];
        put16(&mut t, 0, c.remote_port);
        put16(&mut t, 2, c.guest_port);
        put32(&mut t, 4, seq);
        put32(&mut t, 8, if flags & ACK != 0 { c.rcv_nxt } else { 0 });
        t[12] = ((hl / 4) << 4) as u8;
        t[13] = flags;
        c.advertised = c.window();
        put16(&mut t, 14, c.advertised as u16);
        if mss_option {
            t[20] = 2;
            t[21] = 4;
            put16(&mut t, 22, MSS);
        }
        t[hl..].copy_from_slice(data);
        let sum = l4_checksum(c.remote_ip, c.guest_ip, 6, &t);
        put16(&mut t, 16, sum);
        self.send_ip(6, c.remote_ip, c.guest_ip, &t, false);
    }

    /// A reset for a segment that belongs to no connection.
    fn send_reset(&mut self, src: u32, dst: u32, seg: &[u8], payload: usize) {
        let flags = seg[13];
        if flags & RST != 0 {
            return;
        }
        let mut c = Tcp::new(src, dst, get16(seg, 0), get16(seg, 2));
        if flags & ACK != 0 {
            self.send_tcp(&mut c, RST, get32(seg, 8), &[], false);
        } else {
            c.rcv_nxt = get32(seg, 4).wrapping_add(payload as u32 + (flags & SYN != 0) as u32 + (flags & FIN != 0) as u32);
            self.send_tcp(&mut c, RST | ACK, 0, &[], false);
        }
    }

    fn tcp_in(&mut self, src: u32, dst: u32, p: &[u8]) {
        if p.len() < 20 {
            return;
        }
        let off = (p[12] >> 4) as usize * 4;
        if off < 20 || off > p.len() {
            return;
        }
        let (sport, dport) = (get16(p, 0), get16(p, 2));
        let (seq, ack) = (get32(p, 4), get32(p, 8));
        let flags = p[13];
        let win = get16(p, 14) as u32;
        let data = &p[off..];
        let key = (sport, ((dst as u64) << 16) | dport as u64);

        let Some(mut c) = self.tcp.remove(&key) else {
            if flags & (SYN | ACK) != SYN || dst == DNS {
                self.send_reset(src, dst, p, data.len());
                return;
            }
            let mut c = Tcp::new(src, dst, sport, dport);
            c.rcv_nxt = seq.wrapping_add(1);
            c.iss = self.random();
            c.snd_una = c.iss;
            c.snd_nxt = c.iss;
            c.guest_window = win;
            // The guest's MSS option.
            let mut i = 20;
            while i < off {
                match p[i] {
                    0 => break,
                    1 => i += 1,
                    kind => {
                        if i + 1 >= off || p[i + 1] < 2 {
                            break;
                        }
                        if kind == 2 && p[i + 1] == 4 && i + 3 < off {
                            c.mss = get16(p, i + 2);
                        }
                        i += p[i + 1] as usize;
                    }
                }
            }
            c.mss = c.mss.clamp(64, MSS);
            // A blocking connect on a helper thread; tcp_poll picks up the result.
            let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(to_host_ip(dst)), dport));
            let (tx, rx) = channel();
            std::thread::spawn(move || {
                let _ = tx.send(TcpStream::connect_timeout(&addr, Duration::from_secs(10)));
            });
            c.connecting = Some(rx);
            self.tcp.insert(key, c);
            return;
        };

        if flags & RST != 0 {
            return; // dropped (the stream closes)
        }
        if flags & SYN != 0 {
            // A retransmitted SYN: answer again once connected.
            if c.connecting.is_none() && !c.syn_acked {
                let iss = c.iss;
                self.send_tcp(&mut c, SYN | ACK, iss, &[], true);
            }
            self.tcp.insert(key, c);
            return;
        }
        if c.connecting.is_some() {
            self.tcp.insert(key, c);
            return;
        }
        if flags & ACK != 0 {
            if !c.syn_acked && ack == c.iss.wrapping_add(1) {
                c.syn_acked = true;
                c.snd_una = ack;
            }
            if c.syn_acked && seq_lt(c.snd_una, ack) && seq_le(ack, c.snd_nxt) {
                let bytes = (ack.wrapping_sub(c.snd_una) as usize).min(c.unacked.len());
                c.unacked.drain(..bytes);
                c.snd_una = ack;
                c.last_send = Instant::now();
            }
            c.guest_window = win;
        }
        let mut need_ack = false;
        if !data.is_empty() || flags & FIN != 0 {
            if seq == c.rcv_nxt && !c.guest_fin {
                let take = data.len().min(MAX_BUFFER - c.to_host.len().min(MAX_BUFFER));
                c.to_host.extend_from_slice(&data[..take]);
                c.rcv_nxt = c.rcv_nxt.wrapping_add(take as u32);
                if flags & FIN != 0 && take == data.len() {
                    c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
                    c.guest_fin = true;
                }
            }
            need_ack = true; // also for duplicates and out-of-order segments
        }
        flush_to_host(&mut c);
        if need_ack {
            let nxt = c.snd_nxt;
            self.send_tcp(&mut c, ACK, nxt, &[], false);
        }
        self.tcp.insert(key, c);
    }

    /// Host-side progress of one connection; false when it is finished.
    fn tcp_poll(&mut self, c: &mut Tcp, now: Instant) -> bool {
        if let Some(rx) = &c.connecting {
            match rx.try_recv() {
                Err(TryRecvError::Empty) => return true,
                Ok(Ok(s)) => {
                    let _ = s.set_nonblocking(true);
                    let _ = s.set_nodelay(true);
                    c.stream = Some(s);
                    c.connecting = None;
                    c.snd_nxt = c.iss.wrapping_add(1);
                    c.last_send = now;
                    let iss = c.iss;
                    self.send_tcp(c, SYN | ACK, iss, &[], true);
                    return true;
                }
                _ => {
                    self.send_tcp(c, RST | ACK, 0, &[], false); // connection refused
                    return false;
                }
            }
        }
        if !c.syn_acked {
            if now.duration_since(c.last_send) > Duration::from_secs(1) {
                c.last_send = now;
                let iss = c.iss;
                self.send_tcp(c, SYN | ACK, iss, &[], true);
            }
            return true;
        }
        flush_to_host(c);
        // Host to guest, within the guest's window.
        let mut buf = [0u8; MSS as usize];
        while !c.host_eof {
            let in_flight = c.unacked.len() as u32;
            if in_flight >= c.guest_window {
                break;
            }
            let room = (c.guest_window - in_flight).min(c.mss as u32) as usize;
            let got = c.stream.as_mut().unwrap().read(&mut buf[..room]);
            match got {
                Ok(0) => {
                    c.host_eof = true;
                    break;
                }
                Ok(n) => {
                    if c.unacked.is_empty() {
                        c.last_send = now;
                    }
                    let nxt = c.snd_nxt;
                    self.send_tcp(c, PSH | ACK, nxt, &buf[..n], false);
                    c.unacked.extend_from_slice(&buf[..n]);
                    c.snd_nxt = c.snd_nxt.wrapping_add(n as u32);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => {
                    let nxt = c.snd_nxt;
                    self.send_tcp(c, RST | ACK, nxt, &[], false);
                    return false;
                }
            }
        }
        if c.host_eof && !c.fin_sent {
            let nxt = c.snd_nxt;
            self.send_tcp(c, FIN | ACK, nxt, &[], false);
            c.snd_nxt = c.snd_nxt.wrapping_add(1);
            c.fin_sent = true;
            c.last_send = now;
        }
        // A window update once the host has drained what the guest sent.
        if !c.guest_fin && c.window() >= c.advertised + 2 * c.mss as u32 {
            let nxt = c.snd_nxt;
            self.send_tcp(c, ACK, nxt, &[], false);
        }
        // Retransmission of unacknowledged data (and FIN).
        if c.snd_una != c.snd_nxt && now.duration_since(c.last_send) > Duration::from_millis(500) {
            c.last_send = now;
            let limit = c.unacked.len().min(c.guest_window.max(c.mss as u32) as usize);
            let mut i = 0;
            while i < limit {
                let len = (c.mss as usize).min(limit - i);
                let chunk = c.unacked[i..i + len].to_vec();
                let seq = c.snd_una.wrapping_add(i as u32);
                self.send_tcp(c, PSH | ACK, seq, &chunk, false);
                i += len;
            }
            if c.fin_sent && c.unacked.len() < c.snd_nxt.wrapping_sub(c.snd_una) as usize {
                let seq = c.snd_nxt.wrapping_sub(1);
                self.send_tcp(c, FIN | ACK, seq, &[], false);
            }
        }
        // Finished when both directions are closed and acknowledged.
        !(c.fin_sent && c.snd_una == c.snd_nxt && c.guest_fin && c.to_host.is_empty())
    }
}

fn flush_to_host(c: &mut Tcp) {
    let Some(s) = c.stream.as_mut() else { return };
    while !c.to_host.is_empty() {
        match s.write(&c.to_host[..c.to_host.len().min(65536)]) {
            Ok(n) if n > 0 => {
                c.to_host.drain(..n);
            }
            _ => break,
        }
    }
    if c.to_host.is_empty() && c.guest_fin && !c.host_shutdown {
        let _ = s.shutdown(Shutdown::Write);
        c.host_shutdown = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arp_request(target: [u8; 4]) -> Vec<u8> {
        let mut f = vec![0u8; 42];
        f[0..6].fill(0xff);
        f[6..12].copy_from_slice(&[0x52, 0x54, 0, 0x12, 0x34, 0x56]);
        f[12..14].copy_from_slice(&[0x08, 0x06]);
        let a = &mut f[14..];
        a[0..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        a[8..14].copy_from_slice(&[0x52, 0x54, 0, 0x12, 0x34, 0x56]);
        a[14..18].copy_from_slice(&[10, 0, 2, 15]);
        a[24..28].copy_from_slice(&target);
        f
    }

    #[test]
    fn arp_answers_for_the_router_only() {
        let mut n = UserNetwork::default();
        n.send(arp_request([10, 0, 2, 2]));
        let r = n.take_frame();
        assert_eq!(get16(&r, 20), 2); // reply
        assert_eq!(&r[22..28], &ROUTER_MAC);
        n.send(arp_request([10, 0, 2, 15])); // the guest's own address (duplicate detection)
        assert!(!n.has_frame());
    }

    #[test]
    fn checksum_of_a_known_header() {
        // The example IPv4 header from RFC 1071-style tutorials: checksum 0xb861.
        let mut h = [0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7];
        let c = fold(sum16(&h, 0));
        assert_eq!(c, 0xb861);
        put16(&mut h, 10, c);
        assert_eq!(fold(sum16(&h, 0)), 0);
    }
}
