// The interpreter: fetch, decode and execute one instruction at a time.
#pragma once

#include "cpu.h"

namespace rivet {

// Executes the instruction at h.pc (fetching it through the MMU). On a fault or an exception the trap
// is left pending in the hart (h.trap_pending) with pc unchanged; the caller takes it.
// Returns true if the instruction was a WFI, an MRET/SRET, a CSR write or an SFENCE (anything after which
// interrupts must be re-checked).
bool step(Hart& h);

// Executes a decoded 32-bit instruction of length `len` (4, or 2 for an expanded compressed one).
// Same contract as step(); `raw` is the original encoding (for illegal-instruction tval).
bool execute(Hart& h, u32 inst, u32 len, u32 raw);

}  // namespace rivet
