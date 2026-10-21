// The whole virtual computer: one RV64GC hart, RAM, the devices, the boot ROM and the device tree, and
// the run loop that interleaves instruction execution with interrupts, timers and device polling.
#pragma once

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "cpu.h"
#include "devices.h"

namespace rivet {

class VirtioBlk;
class VirtioNet;
class Jit;
class NetBackend;

struct MachineOptions {
    u64 ram_size = 512ull << 20;
    std::string firmware;  // loaded at 0x80000000 (e.g. OpenSBI fw_jump.bin)
    std::string kernel;    // loaded at 0x80200000 (Linux Image)
    std::string disk;      // virtio-blk backing file
    std::string bootargs = "console=ttyS0 root=/dev/vda rw";
    bool net = false;
    bool deterministic = false;  // time follows instructions, not the wall clock
    bool jit = false;
    bool disk_readonly = false;
};

// Exit: the user quit (Ctrl-A x); Break: the user broke into the debugger (Ctrl-A b).
enum class StopReason { None, Limit, PowerOff, Reset, Fail, ToHost, Breakpoint, Break, Exit };

class Machine {
public:
    explicit Machine(const MachineOptions& opt);
    ~Machine();

    // Runs until the guest powers off, `max_instructions` have retired, or a stop request.
    StopReason run(u64 max_instructions = ~0ull);
    // Thread-safe: from the console thread. A quit is final; a break only ends the current run().
    void request_stop() { quit_requested_ = true; }
    void request_break() { break_requested_ = true; }
    bool quit_requested() const { return quit_requested_; }

    // Loads an ELF (e.g. a riscv-tests binary) at its physical addresses; returns the entry point.
    u64 load_elf(const std::string& path);
    // Symbols of the loaded ELF.
    std::map<std::string, u64> symbols;
    u64 tohost_addr = 0;  // riscv-tests: the test result is written here
    u64 tohost_value = 0;

    Hart hart;
    std::unique_ptr<Bus> bus;
    std::unique_ptr<Clint> clint;
    std::unique_ptr<Plic> plic;
    std::unique_ptr<Uart> uart;
    std::unique_ptr<SifiveTest> test;
    std::unique_ptr<BootRom> rom;
    std::unique_ptr<VirtioBlk> blk;
    std::unique_ptr<VirtioNet> net;
    std::unique_ptr<Jit> jit;
    u32 fail_code() const { return test->code; }

    // Debugger support: stop before executing at these addresses.
    std::vector<u64> breakpoints;
    bool stop_at_breakpoints = false;
    // Executes exactly one instruction (or takes one interrupt/trap). Returns false on power-off.
    void single_step();

    // Called with the device polling (e.g. to flush console output).
    std::function<void()> on_poll;

    // Statistics.
    u64 traps = 0, interrupts = 0, idle_ns = 0;

private:
    void update_interrupt_lines();
    bool idle();  // WFI with nothing pending: wait for the next event
    void poll_devices();
    std::atomic<bool> quit_requested_{false}, break_requested_{false};
    MachineOptions opt_;
    std::unique_ptr<NetBackend> net_backend_;
};

}  // namespace rivet
