//! The JIT against the interpreter: random programs, and self-modifying code.

use rivet::bus::RAM_BASE;
use rivet::machine::{Machine, MachineOptions};

fn bare(jit: bool) -> MachineOptions {
    MachineOptions { ram_size: 64 << 20, deterministic: true, jit, ..Default::default() }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as u32
    }
    fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }
}

/// A random program of integer, multiply/divide, load/store and short-branch instructions; x31 points to a
/// scratch buffer and is never written. It ends in self-loops.
fn random_program(r: &mut Rng, n: usize) -> Vec<u32> {
    let mut p = Vec::new();
    for _ in 0..n {
        let rd = 1 + r.below(30);
        let rs1 = r.below(31);
        let rs2 = r.below(31);
        match r.below(10) {
            0..=2 => {
                // OP / OP-32 / M
                let f7 = [0, 0x20, 1][r.below(3) as usize];
                let mut f3 = r.below(8);
                let w = r.below(2) == 1;
                if f7 == 0x20 {
                    f3 = if r.below(2) == 1 { 0 } else { 5 };
                }
                if w && f7 != 1 && !(f3 == 0 || f3 == 1 || f3 == 5) {
                    f3 = 0;
                }
                if w && f7 == 1 && (1..=3).contains(&f3) {
                    f3 = 0;
                }
                p.push((f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | if w { 0x3B } else { 0x33 });
            }
            3..=5 => {
                // OP-IMM / OP-IMM-32
                let mut f3 = r.below(8);
                let w = r.below(3) == 0;
                let mut imm = r.below(4096);
                if f3 == 1 {
                    imm = r.below(if w { 32 } else { 64 });
                }
                if f3 == 5 {
                    imm = r.below(if w { 32 } else { 64 }) | if r.below(2) == 1 { 0x400 } else { 0 };
                }
                if w && !(f3 == 0 || f3 == 1 || f3 == 5) {
                    f3 = 0;
                }
                p.push((imm << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | if w { 0x1B } else { 0x13 });
            }
            6 => p.push((r.next() & 0xfffff000) | (rd << 7) | if r.below(2) == 1 { 0x37 } else { 0x17 }), // LUI / AUIPC
            7 => p.push((r.below(2040) << 20) | (31 << 15) | (r.below(7) << 12) | (rd << 7) | 0x03), // loads (any alignment)
            8 => {
                let off = r.below(2040);
                p.push(((off >> 5) << 25) | (rs2 << 20) | (31 << 15) | (r.below(4) << 12) | ((off & 31) << 7) | 0x23);
            }
            _ => {
                // a branch over the next instruction
                let f3 = [0, 1, 4, 5, 6, 7][r.below(6) as usize];
                p.push((rs2 << 20) | (rs1 << 15) | (f3 << 12) | (4 << 8) | 0x63);
            }
        }
    }
    p.push(0x0000006f); // j .
    p.push(0x0000006f); // (a branch just before may skip the first)
    p
}

fn load(m: &mut Machine, prog: &[u32]) {
    let bytes: Vec<u8> = prog.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert!(m.hart.bus.ram.write_bytes(RAM_BASE, &bytes));
    m.hart.pc = RAM_BASE;
}

#[test]
fn jit_matches_interpreter() {
    for seed in 1..=40u64 {
        let mut r = Rng(seed.wrapping_mul(0x9e3779b97f4a7c15));
        let prog = random_program(&mut r, 1500);
        let mut machines = Vec::new();
        for jit in [false, true] {
            let mut m = Machine::new(&bare(jit)).unwrap();
            load(&mut m, &prog);
            let mut init = Rng(seed + 12345);
            for i in 1..31 {
                m.hart.x[i] = ((init.next() as u64) << 32) | init.next() as u64;
            }
            m.hart.x[31] = RAM_BASE + 0x100000;
            m.run(prog.len() as u64 * 2 + 200);
            machines.push(m);
        }
        let (a, b) = (&machines[0], &machines[1]);
        assert_eq!(a.hart.pc, b.hart.pc, "seed {seed}: pc");
        for i in 0..32 {
            assert_eq!(a.hart.x[i], b.hart.x[i], "seed {seed}: x{i}");
        }
        let (mut ma, mut mb) = (vec![0u8; 4096], vec![0u8; 4096]);
        a.hart.bus.ram.read_bytes(RAM_BASE + 0x100000, &mut ma);
        b.hart.bus.ram.read_bytes(RAM_BASE + 0x100000, &mut mb);
        assert!(ma == mb, "seed {seed}: scratch memory");
        assert!(b.jit.as_ref().unwrap().blocks_translated > 0);
    }
}

#[test]
fn self_modifying_code() {
    // The program overwrites one of its own instructions (addi a0, a0, 1 -> addi a0, a0, 100) and loops
    // back to it: the stale translation must be dropped.
    let prog = [
        0x00000513, // base+0   li a0, 0
        0x00000597, // base+4   auipc a1, 0         a1 = base + 4
        0x00150513, // base+8   addi a0, a0, 1      (patched)
        0x064506b7, // base+12  lui a3, 0x06450
        0x51368693, // base+16  addi a3, a3, 0x513  a3 = addi a0, a0, 100
        0x00d5a223, // base+20  sw a3, 4(a1)        overwrite base+8
        0x0000100f, // base+24  fence.i
        0xfedff06f, // base+28  j base+8
    ];
    for jit in [false, true] {
        let mut m = Machine::new(&bare(jit)).unwrap();
        load(&mut m, &prog);
        m.run(200);
        let a0 = m.hart.x[10];
        assert!(a0 >= 101 && (a0 - 1) % 100 == 0, "a0 = {a0} (jit {jit})");
        if let Some(j) = &m.jit {
            assert!(j.invalidations > 0);
        }
    }
}
