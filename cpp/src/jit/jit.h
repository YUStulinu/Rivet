// Dynamic binary translation of RISC-V to x86-64.
//
// A block is the run of guest instructions from a pc to the first branch, jump or system instruction (at
// most 64, never crossing a page). It is translated once into a host function and cached by its virtual
// pc and physical address, so translations survive TLB flushes and address-space switches.
//
// In a block, guest registers live in the Hart (rbx points to it). Integer arithmetic, branches and
// jumps are translated directly. Loads and stores look up the TLB inline and call out only on a miss.
// The rest (CSRs, atomics, floating point, ecall/xRET, fences) calls the interpreter for that one
// instruction.
//
// Correctness of cached code: a RAM page that holds translated code is never cached for stores, so every
// store into it goes through the slow path, which invalidates the page's blocks and ends the running
// block; DMA does the same.
#pragma once

#include <deque>
#include <unordered_map>
#include <vector>

#include "common.h"

namespace rivet {

class Machine;
struct Hart;

class Jit {
public:
    explicit Jit(Machine& m);
    ~Jit();
    Jit(const Jit&) = delete;
    Jit& operator=(const Jit&) = delete;

    // Runs translated code for about `max_instructions`, returning early when the run loop must look at
    // interrupts (after a CSR write, xRET, WFI or a trap).
    void run(u64 max_instructions);

    void invalidate_page(u64 paddr);
    void flush();

    // Statistics.
    u64 blocks_translated = 0, blocks_executed = 0, invalidations = 0, flushes = 0;
    size_t code_bytes() const { return used_; }

private:
    using BlockFn = u64 (*)(Hart*);
    struct Block {
        u64 pc, paddr;
        BlockFn fn;
        u32 instructions;
    };
    struct Slot {
        u64 pc = ~0ull, paddr = ~0ull;
        Block* block = nullptr;
    };
    Block* translate(u64 pc, u64 paddr);
    void mark_code_page(u64 paddr);

    Machine& m_;
    u8* buffer_ = nullptr;
    size_t capacity_ = 0, used_ = 0;
    std::deque<Block> blocks_;
    std::vector<Slot> table_;
    std::unordered_map<u64, std::vector<Block*>> page_blocks_;
    // Every valid block by physical address (behind the direct-mapped table_).
    std::unordered_map<u64, Block*> by_paddr_;
};

}  // namespace rivet
