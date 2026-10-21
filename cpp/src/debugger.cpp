#include "debugger.h"

#include <algorithm>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <fstream>
#include <sstream>

#include "decode.h"
#include "disasm.h"
#include "jit/jit.h"

namespace rivet {

namespace {

std::string fmt(const char* f, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, f);
    std::vsnprintf(buf, sizeof buf, f, ap);
    va_end(ap);
    return buf;
}

std::vector<std::string> split(const std::string& s) {
    std::vector<std::string> out;
    std::istringstream in(s);
    for (std::string w; in >> w;) out.push_back(w);
    return out;
}

bool parse_number(const std::string& s, u64& out) {
    if (s.empty()) return false;
    const char* p = s.c_str();
    char* end = nullptr;
    bool all_hex = std::all_of(s.begin(), s.end(), [](char c) { return std::isxdigit(u8(c)) != 0; });
    // Long bare hex strings (as System.map prints them) are addresses too.
    int base = (all_hex && s.size() >= 8 && s.find_first_of("abcdefABCDEF") != std::string::npos) || (all_hex && s.size() == 16) ? 16 : 0;
    out = std::strtoull(p, &end, base);
    return end && *end == 0;
}

const char* priv_name(Priv p) { return p == kMachine ? "M" : p == kSupervisor ? "S" : "U"; }

const char* kHelp =
    "commands (an empty line repeats step/next):\n"
    "  c, continue            run until a breakpoint or Ctrl-A b\n"
    "  s, step [n]            execute n instructions (default 1)\n"
    "  n, next                step over a call\n"
    "  u, until <loc>         run to a location\n"
    "  b, break <loc>         set a breakpoint (address, symbol, symbol+off)\n"
    "  d, delete <n>|all      delete breakpoints\n"
    "  i, info                list breakpoints\n"
    "  r, regs                integer registers\n"
    "  f, fregs               floating-point registers\n"
    "  csr                    control and status registers\n"
    "  x <addr> [n]           dump n bytes of virtual memory (default 64)\n"
    "  xp <paddr> [n]         dump physical memory\n"
    "  l, dis [addr] [n]      disassemble (default: 10 at pc)\n"
    "  sym <addr|name>        look up a symbol\n"
    "  tr <vaddr>             show the Sv39 page walk for an address\n"
    "  set <reg> <value>      write an integer register or pc\n"
    "  stats                  execution statistics\n"
    "  q, quit                quit\n";

}  // namespace

Debugger::Debugger(Machine& m, std::function<void(const std::string&)> out) : m_(m), out_(std::move(out)) {
    for (const auto& [name, addr] : m_.symbols) by_addr_.push_back({addr, name});
    std::sort(by_addr_.begin(), by_addr_.end());
}

bool Debugger::load_system_map(const std::string& path) {
    std::ifstream in(path);
    if (!in) return false;
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream ls(line);
        std::string a, type, name;
        if (!(ls >> a >> type >> name)) continue;
        u64 addr = std::strtoull(a.c_str(), nullptr, 16);
        m_.symbols[name] = addr;
        if (type == "T" || type == "t" || type == "W" || type == "w") by_addr_.push_back({addr, name});
    }
    std::sort(by_addr_.begin(), by_addr_.end());
    return true;
}

void Debugger::feed(u8 c) {
    std::lock_guard<std::mutex> lock(mu_);
    if (c == '\r' || c == '\n') {
        if (c == '\r' || !partial_.empty()) {
            lines_.push_back(partial_);
            partial_.clear();
            if (echo_input) out_("\n");
        }
        cv_.notify_all();
    } else if (c == 0x7f || c == 8) {
        if (!partial_.empty()) {
            partial_.pop_back();
            if (echo_input) out_("\b \b");
        }
    } else if (c >= 0x20 && c < 0x7f) {
        partial_.push_back(char(c));
        if (echo_input) out_(std::string(1, char(c)));
    }
}

void Debugger::set_eof() {
    std::lock_guard<std::mutex> lock(mu_);
    eof_ = true;
    cv_.notify_all();
}

void Debugger::wake() {
    std::lock_guard<std::mutex> lock(mu_);
    cv_.notify_all();
}

bool Debugger::read_line(std::string& line) {
    std::unique_lock<std::mutex> lock(mu_);
    cv_.wait(lock, [&] { return !lines_.empty() || eof_ || m_.quit_requested(); });
    if (m_.quit_requested() || lines_.empty()) return false;
    line = lines_.front();
    lines_.pop_front();
    if (!echo_input) out_(line + "\n");  // piped commands are shown in the transcript
    return true;
}

StopReason Debugger::repl() {
    print("rivet debugger: 'help' lists the commands; in the guest, Ctrl-A b breaks back here\n");
    show_location();
    std::string line, previous;
    while (true) {
        print("(rivet) ");
        if (!read_line(line)) {
            print("\n");
            return StopReason::Exit;
        }
        if (split(line).empty()) {
            std::vector<std::string> p = split(previous);
            if (p.empty() || !(p[0] == "s" || p[0] == "step" || p[0] == "n" || p[0] == "next")) continue;
            line = previous;
        }
        previous = line;
        if (!command(line)) return last_ == StopReason::None ? StopReason::Exit : last_;
    }
}

bool Debugger::command(const std::string& line) {
    std::vector<std::string> a = split(line);
    if (a.empty()) return true;
    const std::string& c = a[0];
    auto arg_address = [&](size_t i, u64& v) {
        if (a.size() <= i) {
            print("missing address\n");
            return false;
        }
        if (!parse_address(a[i], v)) {
            print("unknown address or symbol '" + a[i] + "'\n");
            return false;
        }
        return true;
    };
    if (c == "help" || c == "h" || c == "?") {
        print(kHelp);
    } else if (c == "q" || c == "quit") {
        return false;
    } else if (c == "c" || c == "continue") {
        return resume(~0ull);
    } else if (c == "u" || c == "until") {
        u64 v;
        if (arg_address(1, v)) return resume(v);
    } else if (c == "s" || c == "step") {
        u64 n = 1;
        if (a.size() > 1 && !parse_number(a[1], n)) n = 1;
        for (u64 i = 0; i < n; i++) {
            m_.single_step();
            if (m_.test->request != SifiveTest::Request::None) break;
        }
        show_location();
    } else if (c == "n" || c == "next") {
        // A call (jal/jalr with rd = ra) is stepped over with a breakpoint after it.
        u32 lo = 0, hi = 0;
        u64 pc = m_.hart.pc;
        peek(pc, &lo, 2);
        u32 len = (lo & 3) == 3 ? 4 : 2;
        if (len == 4) peek(pc + 2, &hi, 2);
        u32 inst = len == 4 ? (lo | (hi << 16)) : expand_compressed(lo);
        bool call = ((inst & 0x7f) == 0x6F || (inst & 0x7f) == 0x67) && ((inst >> 7) & 31) == 1;
        if (call) return resume(pc + len);
        m_.single_step();
        show_location();
    } else if (c == "b" || c == "break") {
        u64 v;
        if (arg_address(1, v)) {
            m_.breakpoints.push_back(v);
            std::string s = symbolize(v);
            print(fmt("breakpoint %zu at 0x%llx%s\n", m_.breakpoints.size(), (unsigned long long)v, s.empty() ? "" : (" <" + s + ">").c_str()));
        }
    } else if (c == "d" || c == "delete") {
        if (a.size() < 2 || a[1] == "all") {
            m_.breakpoints.clear();
            print("all breakpoints deleted\n");
        } else {
            u64 n;
            if (!parse_number(a[1], n) || n < 1 || n > m_.breakpoints.size()) print("no such breakpoint\n");
            else m_.breakpoints.erase(m_.breakpoints.begin() + long(n - 1));
        }
    } else if (c == "i" || c == "info") {
        if (m_.breakpoints.empty()) print("no breakpoints\n");
        for (size_t i = 0; i < m_.breakpoints.size(); i++) {
            std::string s = symbolize(m_.breakpoints[i]);
            print(fmt("  %zu  0x%016llx %s\n", i + 1, (unsigned long long)m_.breakpoints[i], s.c_str()));
        }
    } else if (c == "r" || c == "regs") {
        show_registers();
    } else if (c == "f" || c == "fregs") {
        show_fregs();
    } else if (c == "csr" || c == "csrs") {
        show_csrs();
    } else if (c == "x" || c == "xp") {
        u64 v, n = 64;
        if (arg_address(1, v)) {
            if (a.size() > 2) parse_number(a[2], n);
            dump(v, std::min<u64>(n, 4096), c == "xp");
        }
    } else if (c == "l" || c == "dis") {
        u64 v = m_.hart.pc, n = 10;
        if (a.size() > 1 && !arg_address(1, v)) return true;
        if (a.size() > 2) parse_number(a[2], n);
        disasm(v, u32(std::min<u64>(n, 1000)));
    } else if (c == "sym") {
        u64 v;
        if (arg_address(1, v)) {
            std::string s = symbolize(v);
            print(fmt("0x%llx%s\n", (unsigned long long)v, s.empty() ? "" : (" <" + s + ">").c_str()));
        }
    } else if (c == "tr") {
        u64 v;
        if (arg_address(1, v)) translate_verbose(v);
    } else if (c == "set") {
        u64 v;
        if (a.size() < 3 || !parse_address(a[2], v)) {
            print("usage: set <reg> <value>\n");
            return true;
        }
        if (a[1] == "pc") {
            m_.hart.pc = v;
        } else {
            bool found = false;
            for (u32 r = 1; r < 32; r++)
                if (a[1] == reg_name(r) || a[1] == "x" + std::to_string(r)) {
                    m_.hart.x[r] = v;
                    found = true;
                }
            if (!found) print("unknown register " + a[1] + "\n");
        }
    } else if (c == "stats") {
        print(fmt("%llu instructions, %llu traps, %llu interrupts, %llu TLB flushes\n", (unsigned long long)m_.hart.instret, (unsigned long long)m_.traps,
                  (unsigned long long)m_.interrupts, (unsigned long long)m_.hart.tlb_flushes));
        if (m_.jit)
            print(fmt("jit: %llu blocks translated, %llu executed\n", (unsigned long long)m_.jit->blocks_translated, (unsigned long long)m_.jit->blocks_executed));
    } else {
        print("unknown command '" + c + "' (try 'help')\n");
    }
    return true;
}

bool Debugger::resume(u64 temporary) {
    if (temporary != ~0ull) m_.breakpoints.push_back(temporary);
    m_.stop_at_breakpoints = !m_.breakpoints.empty();
    active_ = false;
    StopReason r = m_.run();
    active_ = true;
    if (temporary != ~0ull) {
        auto it = std::find(m_.breakpoints.rbegin(), m_.breakpoints.rend(), temporary);
        if (it != m_.breakpoints.rend()) m_.breakpoints.erase(std::next(it).base());
    }
    m_.stop_at_breakpoints = false;
    last_ = r;
    switch (r) {
        case StopReason::Breakpoint: {
            auto it = std::find(m_.breakpoints.begin(), m_.breakpoints.end(), m_.hart.pc);
            if (it != m_.breakpoints.end()) print(fmt("\nbreakpoint %zu, ", size_t(it - m_.breakpoints.begin()) + 1));
            else print("\n");
            show_location();
            return true;
        }
        case StopReason::Break:
            print("\ninterrupted, ");
            show_location();
            return true;
        case StopReason::PowerOff: print("\nthe guest powered off\n"); return false;
        case StopReason::Reset: print("\nthe guest requested a reset\n"); return false;
        case StopReason::Fail: print("\nthe guest reported failure\n"); return false;
        case StopReason::ToHost: print(fmt("\ntohost = %llu\n", (unsigned long long)m_.tohost_value)); return false;
        default: return false;
    }
}

bool Debugger::peek_translate(u64 vaddr, u64& paddr) const {
    const Hart& h = m_.hart;
    if (h.priv == kMachine || (h.satp >> 60) != 8) {
        paddr = vaddr;
        return true;
    }
    if (u64(sext(vaddr, 39)) != vaddr) return false;
    u64 table = (h.satp & ((1ull << 44) - 1)) << 12;
    for (int level = 2; level >= 0; level--) {
        u64 pte_addr = table + ((vaddr >> (12 + 9 * level)) & 0x1ff) * 8;
        if (!m_.bus->in_ram(pte_addr, 8)) return false;
        u64 pte = load_le<u64>(m_.bus->ram_ptr(pte_addr));
        if (!(pte & 1)) return false;
        u64 ppn = (pte >> 10) & ((1ull << 44) - 1);
        if (pte & 0xA) {  // leaf (R or X)
            u64 mask = (1ull << (12 + 9 * level)) - 1;
            paddr = ((ppn << 12) & ~mask) | (vaddr & mask);
            return true;
        }
        table = ppn << 12;
    }
    return false;
}

bool Debugger::peek(u64 vaddr, void* dst, size_t n) const {
    u8* out = static_cast<u8*>(dst);
    for (size_t i = 0; i < n;) {
        u64 va = vaddr + i, pa;
        size_t chunk = std::min<size_t>(n - i, size_t(0x1000 - (va & 0xfff)));
        if (!peek_translate(va, pa)) return false;
        if (m_.bus->in_ram(pa, chunk)) {
            std::memcpy(out + i, m_.bus->ram_ptr(pa), chunk);
        } else if (pa >= kBootRomBase && pa + chunk <= kBootRomBase + 0x1000) {
            for (size_t k = 0; k < chunk; k++) {  // device reads only from the ROM (they have no side effects)
                u64 v = 0;
                m_.bus->read(pa + k, 1, v);
                out[i + k] = u8(v);
            }
        } else {
            return false;
        }
        i += chunk;
    }
    return true;
}

std::string Debugger::symbolize(u64 addr) const {
    auto it = std::upper_bound(by_addr_.begin(), by_addr_.end(), std::make_pair(addr, std::string("\xff")));
    if (it == by_addr_.begin()) return "";
    --it;
    u64 off = addr - it->first;
    if (off > 0x100000) return "";
    return off ? fmt("%s+0x%llx", it->second.c_str(), (unsigned long long)off) : it->second;
}

bool Debugger::parse_address(const std::string& s, u64& out) const {
    if (s == "pc") {
        out = m_.hart.pc;
        return true;
    }
    for (u32 r = 0; r < 32; r++)
        if (s == reg_name(r) || s == "x" + std::to_string(r)) {
            out = m_.hart.x[r];
            return true;
        }
    if (parse_number(s, out)) return true;
    size_t plus = s.find('+');
    std::string name = s.substr(0, plus);
    auto it = m_.symbols.find(name);
    if (it == m_.symbols.end()) return false;
    u64 off = 0;
    if (plus != std::string::npos && !parse_number(s.substr(plus + 1), off)) return false;
    out = it->second + off;
    return true;
}

void Debugger::show_location() {
    const Hart& h = m_.hart;
    std::string s = symbolize(h.pc);
    print(fmt("pc 0x%llx%s (%s-mode, %llu instructions)\n", (unsigned long long)h.pc, s.empty() ? "" : (" <" + s + ">").c_str(), priv_name(h.priv),
              (unsigned long long)h.instret));
    disasm(h.pc, 1);
}

void Debugger::show_registers() {
    const Hart& h = m_.hart;
    std::string out = fmt("pc   0x%016llx  priv %s\n", (unsigned long long)h.pc, priv_name(h.priv));
    for (u32 r = 0; r < 32; r++) {
        out += fmt("%-4s 0x%016llx", reg_name(r), (unsigned long long)h.x[r]);
        out += (r % 4 == 3) ? "\n" : "  ";
    }
    print(out);
}

void Debugger::show_fregs() {
    const Hart& h = m_.hart;
    std::string out;
    for (u32 r = 0; r < 32; r++) {
        double d;
        std::memcpy(&d, &h.f[r], 8);
        out += fmt("%-4s 0x%016llx %-14.6g", freg_name(r), (unsigned long long)h.f[r], d);
        out += (r % 2 == 1) ? "\n" : "  ";
    }
    out += fmt("fflags 0x%x  frm %u\n", h.fflags, h.frm);
    print(out);
}

void Debugger::show_csrs() {
    const Hart& h = m_.hart;
    auto row = [&](const char* n1, u64 v1, const char* n2, u64 v2) {
        return fmt("%-9s 0x%016llx   %-9s 0x%016llx\n", n1, (unsigned long long)v1, n2, (unsigned long long)v2);
    };
    std::string out;
    out += row("mstatus", h.mstatus, "sstatus", h.mstatus & ms::kSstatusMask);
    out += row("mtvec", h.mtvec, "stvec", h.stvec);
    out += row("mepc", h.mepc, "sepc", h.sepc);
    out += row("mcause", h.mcause, "scause", h.scause);
    out += row("mtval", h.mtval, "stval", h.stval);
    out += row("mscratch", h.mscratch, "sscratch", h.sscratch);
    out += row("medeleg", h.medeleg, "mideleg", h.mideleg);
    out += row("mie", h.mie, "mip", h.mip);
    out += row("satp", h.satp, "stimecmp", h.stimecmp);
    out += row("menvcfg", h.menvcfg, "time", h.time());
    print(out);
}

void Debugger::dump(u64 addr, u64 n, bool physical) {
    for (u64 off = 0; off < n; off += 16) {
        u8 buf[16];
        u64 len = std::min<u64>(16, n - off);
        bool ok;
        if (physical) {
            ok = m_.bus->in_ram(addr + off, len);
            if (ok) std::memcpy(buf, m_.bus->ram_ptr(addr + off), size_t(len));
        } else {
            ok = peek(addr + off, buf, size_t(len));
        }
        if (!ok) {
            print(fmt("0x%016llx: <not mapped>\n", (unsigned long long)(addr + off)));
            return;
        }
        std::string line = fmt("0x%016llx: ", (unsigned long long)(addr + off));
        for (u64 i = 0; i < 16; i++) line += i < len ? fmt("%02x ", buf[i]) : "   ";
        line += " ";
        for (u64 i = 0; i < len; i++) line += (buf[i] >= 0x20 && buf[i] < 0x7f) ? char(buf[i]) : '.';
        print(line + "\n");
    }
}

void Debugger::disasm(u64 addr, u32 count) {
    std::string out;
    for (u32 k = 0; k < count; k++) {
        u16 lo = 0, hi = 0;
        if (!peek(addr, &lo, 2)) {
            out += fmt("   0x%016llx: <not mapped>\n", (unsigned long long)addr);
            break;
        }
        u32 len = (lo & 3) == 3 ? 4 : 2;
        if (len == 4 && !peek(addr + 2, &hi, 2)) hi = 0;
        u32 raw = len == 4 ? (u32(lo) | (u32(hi) << 16)) : lo;
        for (auto it = std::lower_bound(by_addr_.begin(), by_addr_.end(), std::make_pair(addr, std::string()));
             it != by_addr_.end() && it->first == addr; ++it) {
            out += "<" + it->second + ">:\n";
            break;
        }
        out += fmt("%s 0x%016llx:  %s  %s\n", addr == m_.hart.pc ? "=>" : "  ", (unsigned long long)addr,
                   len == 4 ? fmt("%08x", raw).c_str() : fmt("    %04x", raw).c_str(), disassemble(raw, addr).c_str());
        addr += len;
    }
    print(out);
}

void Debugger::translate_verbose(u64 vaddr) {
    const Hart& h = m_.hart;
    if ((h.satp >> 60) != 8) {
        print("translation is off (satp.MODE = Bare)\n");
        return;
    }
    if (u64(sext(vaddr, 39)) != vaddr) {
        print("not a canonical Sv39 address\n");
        return;
    }
    u64 table = (h.satp & ((1ull << 44) - 1)) << 12;
    for (int level = 2; level >= 0; level--) {
        u64 vpn = (vaddr >> (12 + 9 * level)) & 0x1ff;
        u64 pte_addr = table + vpn * 8;
        if (!m_.bus->in_ram(pte_addr, 8)) {
            print(fmt("  level %d: page table at 0x%llx is outside RAM\n", level, (unsigned long long)table));
            return;
        }
        u64 pte = load_le<u64>(m_.bus->ram_ptr(pte_addr));
        std::string flags;
        const char* names = "VRWXUGAD";
        for (int b = 0; b < 8; b++) flags += (pte >> b) & 1 ? names[b] : '-';
        print(fmt("  level %d: vpn[%d] = 0x%03llx  pte @ 0x%llx = 0x%016llx  %s\n", level, level, (unsigned long long)vpn, (unsigned long long)pte_addr,
                  (unsigned long long)pte, flags.c_str()));
        if (!(pte & 1)) {
            print("  invalid: a page fault\n");
            return;
        }
        u64 ppn = (pte >> 10) & ((1ull << 44) - 1);
        if (pte & 0xA) {
            u64 mask = (1ull << (12 + 9 * level)) - 1;
            u64 pa = ((ppn << 12) & ~mask) | (vaddr & mask);
            static const char* sizes[3] = {"4 KB", "2 MB", "1 GB"};
            print(fmt("  -> 0x%llx (%s page)\n", (unsigned long long)pa, sizes[level]));
            return;
        }
        table = ppn << 12;
    }
    print("  no leaf: a page fault\n");
}

}  // namespace rivet
