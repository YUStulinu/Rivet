// Rivet: a RISC-V (RV64GC) virtual machine that boots Linux.
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "console.h"
#include "debugger.h"
#include "jit/jit.h"
#include "machine.h"
#include "virtio.h"

using namespace rivet;
namespace fs = std::filesystem;

namespace {

void usage() {
    std::printf(
        "Rivet: a RISC-V RV64GC virtual machine that boots Linux\n"
        "\n"
        "usage:\n"
        "  rivet boot [options]          boot OpenSBI + Linux (Ctrl-A x quits)\n"
        "  rivet test <elf>...           run riscv-tests binaries (pass/fail through tohost)\n"
        "  rivet run <elf>               run a bare-metal ELF\n"
        "  rivet debug [boot options]    boot under the debugger (breakpoints, stepping, disassembly)\n"
        "\n"
        "options:\n"
        "  --images <dir>       where fw_jump.bin, Image and rootfs.img are (default: images)\n"
        "  --firmware <file>    M-mode firmware (default: <images>/fw_jump.bin)\n"
        "  --kernel <file>      Linux Image (default: <images>/Image)\n"
        "  --disk <file>        virtio disk image (default: <images>/rootfs.img; 'none' for no disk)\n"
        "  --append <args>      kernel command line\n"
        "  --mem <MB>           RAM size (default 512)\n"
        "  --net                user-mode network (10.0.2.15 behind a NAT; DNS, TCP and UDP to the host)\n"
        "  --jit                x86-64 dynamic translation instead of the interpreter\n"
        "  --deterministic      the clock follows retired instructions (reproducible runs)\n"
        "  --limit <n>          stop after n instructions\n"
        "  --stats              print execution statistics at exit\n"
        "  --script <file>      type these lines into the console, each after the prompt appears\n"
        "  --prompt <text>      the prompt --script waits for (default '# ')\n");
}

struct Args {
    std::vector<std::string> pos;
    MachineOptions m;
    std::string images = "images";
    u64 limit = ~0ull;
    bool stats = false;
    std::string script, prompt = "# ";
    bool disk_set = false, fw_set = false, kernel_set = false;
};

Args parse(int argc, char** argv, int first) {
    Args a;
    for (int i = first; i < argc; i++) {
        std::string s = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) throw std::runtime_error(s + " needs a value");
            return argv[++i];
        };
        if (s == "--images") a.images = next();
        else if (s == "--firmware") a.m.firmware = next(), a.fw_set = true;
        else if (s == "--kernel") a.m.kernel = next(), a.kernel_set = true;
        else if (s == "--disk") a.m.disk = next(), a.disk_set = true;
        else if (s == "--append") a.m.bootargs = next();
        else if (s == "--mem") a.m.ram_size = std::stoull(next()) << 20;
        else if (s == "--net") a.m.net = true;
        else if (s == "--jit") a.m.jit = true;
        else if (s == "--deterministic") a.m.deterministic = true;
        else if (s == "--limit") a.limit = std::stoull(next());
        else if (s == "--stats") a.stats = true;
        else if (s == "--script") a.script = next();
        else if (s == "--prompt") a.prompt = next();
        else if (s.rfind("--", 0) == 0) throw std::runtime_error("unknown option " + s);
        else a.pos.push_back(s);
    }
    if (!a.fw_set) a.m.firmware = (fs::path(a.images) / "fw_jump.bin").string();
    if (!a.kernel_set) a.m.kernel = (fs::path(a.images) / "Image").string();
    if (!a.disk_set) a.m.disk = (fs::path(a.images) / "rootfs.img").string();
    if (a.m.disk == "none") a.m.disk.clear();
    return a;
}

void print_stats(Machine& m, double seconds) {
    double mips = double(m.hart.instret) / seconds / 1e6;
    std::fprintf(stderr, "\n[rivet] %llu instructions in %.2f s (%.1f MIPS), %llu traps, %llu interrupts, idle %.2f s, %llu TLB flushes\n",
                 (unsigned long long)m.hart.instret, seconds, mips, (unsigned long long)m.traps, (unsigned long long)m.interrupts,
                 double(m.idle_ns) / 1e9, (unsigned long long)m.hart.tlb_flushes);
    if (m.blk) std::fprintf(stderr, "[rivet] disk: %llu reads, %llu writes\n", (unsigned long long)m.blk->reads, (unsigned long long)m.blk->writes);
    if (m.jit)
        std::fprintf(stderr, "[rivet] jit: %llu blocks translated (%.1f MB of code), %llu executed, %llu page invalidations, %llu flushes\n",
                     (unsigned long long)m.jit->blocks_translated, double(m.jit->code_bytes()) / 1048576.0, (unsigned long long)m.jit->blocks_executed,
                     (unsigned long long)m.jit->invalidations, (unsigned long long)m.jit->flushes);
    if (m.net) std::fprintf(stderr, "[rivet] network: %llu frames received, %llu sent\n", (unsigned long long)m.net->rx_frames, (unsigned long long)m.net->tx_frames);
}

// Types a script into the console: each line once the prompt has appeared in the output.
struct Typist {
    std::vector<std::string> lines;
    std::string prompt, tail;
    size_t next = 0;
    void output(u8 c, Uart& uart) {
        tail.push_back(char(c));
        if (tail.size() > 256) tail.erase(0, 128);
        if (next < lines.size() && tail.size() >= prompt.size() && tail.compare(tail.size() - prompt.size(), prompt.size(), prompt) == 0) {
            for (char ch : lines[next]) uart.push_input(u8(ch));
            uart.push_input('\r');
            next++;
            tail.clear();
        }
    }
};

int cmd_boot(const Args& a, bool debug) {
    Machine m(a.m);
    // The debugger exists before the console so that no early input misses it.
    Console* con = nullptr;
    std::unique_ptr<Debugger> dbg;
    if (debug) {
        dbg = std::make_unique<Debugger>(m, [&](const std::string& s) {
            if (con) con->flush();
            std::fputs(s.c_str(), stdout);
            std::fflush(stdout);
        });
        fs::path map = fs::path(a.kernel_set ? fs::path(a.m.kernel).parent_path() : fs::path(a.images)) / "System.map";
        if (!dbg->load_system_map(map.string())) std::fprintf(stderr, "[rivet] no symbols (%s not found)\n", map.string().c_str());
    }
    Console console(
        [&](u8 c) {
            if (dbg && dbg->active()) dbg->feed(c);
            else m.uart->push_input(c);
        },
        [&] {
            m.request_stop();
            if (dbg) dbg->wake();
        },
        [&] { m.request_break(); },
        [&] {
            if (dbg) dbg->set_eof();
        });
    con = &console;
    if (dbg) dbg->echo_input = console.interactive();
    Typist typist;
    typist.prompt = a.prompt;
    if (!a.script.empty()) {
        std::ifstream in(a.script);
        if (!in) throw std::runtime_error("cannot open " + a.script);
        for (std::string line; std::getline(in, line);) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            typist.lines.push_back(line);
        }
    }
    m.uart->output = [&](u8 c) {
        console.write(c);
        if (!typist.lines.empty()) typist.output(c, *m.uart);
    };
    m.on_poll = [&] { console.flush(); };
    auto t0 = std::chrono::steady_clock::now();
    StopReason r;
    if (dbg) {
        r = dbg->repl();
    } else {
        r = m.run(a.limit);
    }
    console.flush();
    double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    if (a.stats) print_stats(m, s);
    if (r == StopReason::Fail) {
        std::fprintf(stderr, "[rivet] the guest reported failure (code %u)\n", m.fail_code());
        return 1;
    }
    if (r == StopReason::Reset) std::fprintf(stderr, "[rivet] the guest requested a reset\n");
    return 0;
}

// riscv-tests: each binary reports through tohost: 1 is a pass, (n << 1) | 1 a failure of test n.
int cmd_test(const Args& a) {
    int pass = 0, fail = 0;
    for (const std::string& path : a.pos) {
        MachineOptions o = a.m;
        o.firmware.clear();
        o.kernel.clear();
        o.disk.clear();
        o.ram_size = 64ull << 20;
        o.deterministic = true;
        Machine m(o);
        std::string result;
        try {
            m.load_elf(path);
            StopReason r = m.run(a.limit == ~0ull ? 100'000'000ull : a.limit);
            if (r == StopReason::ToHost && m.tohost_value == 1) result = "ok";
            else if (r == StopReason::ToHost) result = "FAIL (test " + std::to_string(m.tohost_value >> 1) + ")";
            else result = "FAIL (no result after " + std::to_string(m.hart.instret) + " instructions, pc " + std::to_string(m.hart.pc) + ")";
        } catch (const std::exception& e) {
            result = std::string("FAIL (") + e.what() + ")";
        }
        bool ok = result == "ok";
        (ok ? pass : fail)++;
        if (!ok || a.stats) std::printf("%-28s %s\n", fs::path(path).filename().string().c_str(), result.c_str());
    }
    std::printf("%d passed, %d failed\n", pass, fail);
    return fail ? 1 : 0;
}

int cmd_run(const Args& a) {
    if (a.pos.size() != 1) throw std::runtime_error("usage: rivet run <elf>");
    MachineOptions o = a.m;
    o.firmware.clear();
    o.kernel.clear();
    o.disk.clear();
    Machine m(o);
    Console console([&](u8 c) { m.uart->push_input(c); }, [&] { m.request_stop(); });
    m.uart->output = [&](u8 c) { console.write(c); };
    m.on_poll = [&] { console.flush(); };
    m.load_elf(a.pos[0]);
    auto t0 = std::chrono::steady_clock::now();
    StopReason r = m.run(a.limit);
    console.flush();
    if (a.stats) print_stats(m, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    if (r == StopReason::ToHost) return m.tohost_value == 1 ? 0 : 1;
    return r == StopReason::Fail ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2 || std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h") {
        usage();
        return argc < 2 ? 1 : 0;
    }
    std::string cmd = argv[1];
    try {
        Args a = parse(argc, argv, 2);
        if (cmd == "boot") return cmd_boot(a, false);
        if (cmd == "debug") return cmd_boot(a, true);
        if (cmd == "test") return cmd_test(a);
        if (cmd == "run") return cmd_run(a);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    std::fprintf(stderr, "unknown command %s\n", cmd.c_str());
    return 1;
}
