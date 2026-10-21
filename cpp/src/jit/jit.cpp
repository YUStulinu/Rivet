#include "jit/jit.h"

#include "interp.h"
#include "machine.h"

namespace rivet {

void Jit::run(u64 n) {
    Hart& h = m_.hart;
    for (u64 i = 0; i < n; i++) {
        bool check = step(h);
        if (h.trap_pending) {
            h.take_trap(h.trap_cause, h.trap_tval);
            break;
        }
        h.instret++;
        if (check) break;
    }
}

}  // namespace rivet
