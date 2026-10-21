// The interactive debugger (placeholder).
#pragma once

#include "machine.h"

namespace rivet {

class Debugger {
public:
    explicit Debugger(Machine& m) : m_(m) {}
    StopReason repl() { return m_.run(); }

private:
    Machine& m_;
};

}  // namespace rivet
