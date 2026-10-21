// The interactive debugger: breakpoints, stepping, registers, memory, disassembly and symbols.
//
// It owns the console while the guest is stopped; `continue` hands the console back to the guest until a
// breakpoint is hit or the user presses Ctrl-A b.
#pragma once

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "machine.h"

namespace rivet {

class Debugger {
public:
    // `out` prints debugger output (after the guest's pending console output).
    Debugger(Machine& m, std::function<void(const std::string&)> out);

    // Adds the symbols of a Linux System.map (returns false if the file cannot be read).
    bool load_system_map(const std::string& path);
    // Input from the console thread while the debugger has control.
    bool active() const { return active_; }
    void feed(u8 c);
    // The input has ended (piped commands), or wakes a waiting repl() so it can see that the user quit.
    void set_eof();
    void wake();
    // Echo typed characters (an interactive terminal in raw mode); otherwise each command is printed.
    bool echo_input = false;

    StopReason repl();

    // Runs one command line. Returns false to leave the REPL.
    bool command(const std::string& line);

    // Virtual-to-physical translation without side effects (no TLB fill, no A/D update, no faults).
    bool peek_translate(u64 vaddr, u64& paddr) const;
    bool peek(u64 vaddr, void* dst, size_t n) const;
    // "start_kernel+0x1c" for an address, or "" if no symbol is near.
    std::string symbolize(u64 addr) const;
    // Parses an address: a number (hex with 0x, or decimal), a symbol, symbol+offset, or a register name.
    bool parse_address(const std::string& s, u64& out) const;

private:
    bool read_line(std::string& line);
    void print(const std::string& s) { out_(s); }
    void show_location();
    void show_registers();
    void show_fregs();
    void show_csrs();
    void dump(u64 addr, u64 n, bool physical);
    void disasm(u64 addr, u32 count);
    void translate_verbose(u64 vaddr);
    bool resume(u64 temporary_breakpoint);

    Machine& m_;
    std::function<void(const std::string&)> out_;
    std::vector<std::pair<u64, std::string>> by_addr_;  // sorted code symbols
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<std::string> lines_;
    std::string partial_;
    bool eof_ = false;
    std::atomic<bool> active_{true};
    StopReason last_ = StopReason::None;
};

}  // namespace rivet
