// A disassembler for RV64GC (compressed instructions are shown as their 32-bit expansion, prefixed "c.").
#pragma once

#include <string>

#include "common.h"

namespace rivet {

// Disassembles the instruction `raw` (a 16-bit parcel or a 32-bit word) at `pc`.
std::string disassemble(u32 raw, u64 pc);
const char* reg_name(u32 r);   // ABI names: zero, ra, sp, ...
const char* freg_name(u32 r);  // ft0, ..., fa0, ...
const char* csr_name(u32 csr);  // nullptr if unknown

}  // namespace rivet
