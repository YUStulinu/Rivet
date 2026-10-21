// The x86-64 JIT (placeholder until the translator is in).
#pragma once

#include "common.h"

namespace rivet {

class Machine;

class Jit {
public:
    explicit Jit(Machine& m) : m_(m) {}
    void run(u64 max_instructions);

private:
    Machine& m_;
};

}  // namespace rivet
