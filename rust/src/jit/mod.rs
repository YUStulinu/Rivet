//! The x86-64 JIT (placeholder until the translator is in).

use crate::cpu::Hart;
use crate::interp::step;

pub struct Jit {
    pub blocks_translated: u64,
    pub blocks_executed: u64,
    pub invalidations: u64,
    pub flushes: u64,
}

impl Jit {
    pub fn new() -> Result<Jit, String> {
        Ok(Jit { blocks_translated: 0, blocks_executed: 0, invalidations: 0, flushes: 0 })
    }

    pub fn code_bytes(&self) -> usize {
        0
    }

    /// Returns the number of traps taken.
    pub fn run(&mut self, h: &mut Hart, n: u64) -> u64 {
        for _ in 0..n {
            let check = step(h);
            if h.trap_pending {
                let (c, t) = (h.trap_cause, h.trap_tval);
                h.take_trap(c, t);
                return 1;
            }
            h.instret += 1;
            if check {
                break;
            }
        }
        0
    }
}
