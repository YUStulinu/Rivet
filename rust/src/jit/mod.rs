//! Dynamic binary translation of RISC-V to x86-64.
//!
//! A block is the run of guest instructions from a pc to the first branch, jump or system instruction (at
//! most 64, never crossing a page). It is translated once into a host function and cached by its virtual
//! pc and physical address, so translations survive TLB flushes and address-space switches.
//!
//! In a block, guest registers live in the Hart (rbx points to it). Integer arithmetic, branches and
//! jumps are translated directly. Loads and stores look up the TLB inline and call out only on a miss.
//! The rest (CSRs, atomics, floating point, ecall/xRET, fences) calls the interpreter for that one
//! instruction.
//!
//! Correctness of cached code: a RAM page that holds translated code is never cached for stores, so every
//! store into it goes through the slow path, which records the page and ends the running block; DMA
//! records pages the same way. The dispatcher drops the blocks of recorded pages before running more.

pub mod x64;

use std::collections::HashMap;
use std::mem::offset_of;

use crate::bits::read_le;
use crate::bus::RAM_BASE;
use crate::cpu::{Access, Hart, TlbEntry, TLB_SIZE};
use crate::decode::*;
use crate::hostmem::HostMem;
use crate::interp::{divide, execute, mul_high_signed_unsigned, step};
use x64::*;

const MAX_BLOCK: u32 = 64;
const TABLE_SIZE: usize = 1 << 16;
const MAX_BLOCK_BYTES: usize = 64 * 1024;
const CAPACITY: usize = 64 << 20;
const NONE: u32 = u32::MAX;

const _: () = assert!(std::mem::size_of::<TlbEntry>() == 32, "the JIT indexes TLB entries with a shift by 5");

// Offsets into the Hart used by the generated code.
const OFF_X: i32 = offset_of!(Hart, x) as i32;
const OFF_PC: i32 = offset_of!(Hart, pc) as i32;
const OFF_INSTRET: i32 = offset_of!(Hart, instret) as i32;
const OFF_TLB_LOAD: i32 = offset_of!(Hart, tlb_load_off) as i32;
const OFF_TLB_STORE: i32 = offset_of!(Hart, tlb_store_off) as i32;
const OFF_TRAP: i32 = offset_of!(Hart, trap_pending) as i32;

fn xr(i: u32) -> Mem {
    mem(RBX, OFF_X + 8 * i as i32)
}

// --- helpers called from translated code ---------------------------------------------------------

/// The block must end: the store hit translated code (or DMA did).
fn code_written(h: &mut Hart) -> bool {
    if h.exit_request != 0 || !h.bus.ram.dirty_code.is_empty() {
        h.exit_request = 0;
        return true;
    }
    false
}

/// Loads of each kind: 0 u8, 1 u16, 2 u32, 3 u64, 4 s8, 5 s16, 6 s32. A fault leaves the trap pending.
extern "C" fn helper_load(h: *mut Hart, vaddr: u64, kind: u64) -> u64 {
    let h = unsafe { &mut *h };
    let v = match kind {
        0 | 4 => h.load::<1>(vaddr),
        1 | 5 => h.load::<2>(vaddr),
        2 | 6 => h.load::<4>(vaddr),
        _ => h.load::<8>(vaddr),
    }
    .unwrap_or(0);
    match kind {
        4 => v as i8 as i64 as u64,
        5 => v as i16 as i64 as u64,
        6 => v as i32 as i64 as u64,
        _ => v,
    }
}

/// Stores: 0 to continue, 1 if the block must end (a fault, or a store into translated code).
extern "C" fn helper_store(h: *mut Hart, vaddr: u64, value: u64, size: u64) -> u64 {
    let h = unsafe { &mut *h };
    let ok = match size {
        1 => h.store::<1>(vaddr, value),
        2 => h.store::<2>(vaddr, value),
        4 => h.store::<4>(vaddr, value),
        _ => h.store::<8>(vaddr, value),
    };
    (!ok || code_written(h)) as u64
}

/// One instruction through the interpreter (h.pc is set and instret is up to date). 0 to continue with
/// the next instruction, 1 to end the block (a trap, a jump, or a state change the run loop must see).
extern "C" fn helper_exec(h: *mut Hart, inst: u64, raw: u64) -> u64 {
    let h = unsafe { &mut *h };
    let pc = h.pc;
    let len = if raw & 3 == 3 { 4 } else { 2 };
    let check = execute(h, inst as u32, len, raw as u32);
    if h.trap_pending {
        return 1;
    }
    h.instret += 1;
    let written = code_written(h);
    (check || written || h.pc != pc.wrapping_add(len as u64)) as u64
}

/// Interprets the instruction at h.pc (one straddling a page boundary, or an illegal one). Ends the block.
extern "C" fn helper_step(h: *mut Hart) -> u64 {
    let h = unsafe { &mut *h };
    step(h);
    if !h.trap_pending {
        h.instret += 1;
    }
    h.exit_request = 0;
    1
}

extern "C" fn helper_mulhsu(a: u64, b: u64) -> u64 {
    mul_high_signed_unsigned(a, b)
}

extern "C" fn helper_div(a: u64, b: u64, op: u64) -> u64 {
    divide(a, b, op)
}

// --- the translator ------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum StubKind {
    Load,
    Store,
}

/// Out-of-line slow path of a load or store.
struct Stub {
    from: Vec<usize>, // jumps to it
    kind: StubKind,
    pc: u64,
    next: u64,
    done: u32, // completed instructions before this one (not yet in instret)
    rs2: u32,  // the stored register
    arg: u32,  // load kind or store size
    resume: usize,
}

/// `done` counts the block's instructions completed since instret was last updated; every exit adds it.
struct Translator {
    e: Emitter,
    stubs: Vec<Stub>,
    exits: Vec<usize>,
}

impl Translator {
    fn prologue(&mut self) {
        self.e.push(RBX);
        self.e.mov(RBX, ARGS[0]);
        self.e.alu_imm(Alu::Sub, RSP, 32, true); // shadow space (Windows); keeps rsp 16-byte aligned for calls
    }
    /// The epilogue, which every exit jumps to with the return code in rax.
    fn finish(&mut self) {
        self.emit_stubs();
        let epilogue = self.e.size();
        for j in std::mem::take(&mut self.exits) {
            self.e.patch(j, epilogue);
        }
        self.e.alu_imm(Alu::Add, RSP, 32, true);
        self.e.pop(RBX);
        self.e.ret();
    }

    fn get(&mut self, r: Reg, g: u32) {
        if g == 0 {
            self.e.alu(Alu::Xor, r, r, false);
        } else {
            self.e.load64(r, xr(g));
        }
    }
    fn put(&mut self, g: u32, r: Reg) {
        if g != 0 {
            self.e.store64(xr(g), r);
        }
    }
    fn set_pc(&mut self, pc: u64) {
        if (pc as i64) >= i32::MIN as i64 && (pc as i64) <= i32::MAX as i64 {
            self.e.mov_mem_imm(mem(RBX, OFF_PC), pc as i32);
        } else {
            self.e.mov_imm(RAX, pc);
            self.e.store64(mem(RBX, OFF_PC), RAX);
        }
    }
    fn add_instret(&mut self, n: u32) {
        if n != 0 {
            self.e.alu_mem_imm(Alu::Add, mem(RBX, OFF_INSTRET), n as i32);
        }
    }
    fn sub_instret(&mut self, n: u32) {
        if n != 0 {
            self.e.alu_mem_imm(Alu::Sub, mem(RBX, OFF_INSTRET), n as i32);
        }
    }
    fn exit_jump(&mut self) {
        let j = self.e.jmp();
        self.exits.push(j);
    }
    /// Ends the block at `pc` with `done` instructions completed.
    fn exit(&mut self, pc: u64, done: u32, code: u64) {
        self.set_pc(pc);
        self.add_instret(done);
        self.e.mov_imm(RAX, code);
        self.exit_jump();
    }

    /// Calls the interpreter for one instruction; continues or exits on its answer (it sets pc and instret).
    fn call_exec(&mut self, pc: u64, done: &mut u32, inst: u32, raw: u32) {
        self.set_pc(pc);
        self.add_instret(*done);
        *done = 0;
        self.e.mov(ARGS[0], RBX);
        self.e.mov_imm(ARGS[1], inst as u64);
        self.e.mov_imm(ARGS[2], raw as u64);
        self.e.call_abs(helper_exec as *const () as usize);
        self.e.test(RAX, RAX);
        let j = self.e.jcc(NE);
        self.exits.push(j);
    }
    /// Interprets the instruction at `pc` and ends the block.
    fn call_step(&mut self, pc: u64, done: u32) {
        self.set_pc(pc);
        self.add_instret(done);
        self.e.mov(ARGS[0], RBX);
        self.e.call_abs(helper_step as *const () as usize);
        self.exit_jump();
    }

    /// RAX = x[rs1] + imm, also kept in R9 for the slow path.
    fn address(&mut self, rs1: u32, imm: i64) {
        self.get(RAX, rs1);
        if imm != 0 {
            self.e.alu_imm(Alu::Add, RAX, imm as i32, true);
        }
        self.e.mov(R9, RAX);
    }

    /// Inline TLB lookup for an access of `size` bytes at the address in RAX. On a hit RAX becomes the
    /// host address; the returned jumps go to the slow path.
    fn tlb_lookup(&mut self, store: bool, size: u32) -> Vec<usize> {
        let e = &mut self.e;
        let mut misses = Vec::new();
        e.mov(RDX, RAX);
        e.shift_imm(Shift::Shr, RDX, 12, true);
        e.load64(R8, mem(RBX, if store { OFF_TLB_STORE } else { OFF_TLB_LOAD }));
        e.alu(Alu::Add, R8, RBX, true); // the set is an offset from the Hart
        e.mov32(RCX, RDX);
        e.alu_imm(Alu::And, RCX, TLB_SIZE as i32 - 1, false);
        e.shift_imm(Shift::Shl, RCX, 5, false);
        e.alu_mem(Alu::Cmp, RDX, mem_index(R8, RCX, 0));
        misses.push(e.jcc(NE));
        if size > 1 {
            // the access must not cross the page
            e.mov32(RDX, RAX);
            e.alu_imm(Alu::And, RDX, 0xfff, false);
            e.alu_imm(Alu::Cmp, RDX, (0x1000 - size) as i32, false);
            misses.push(e.jcc(A));
        }
        e.alu_mem(Alu::Add, RAX, mem_index(R8, RCX, 8));
        misses
    }

    fn load(&mut self, pc: u64, done: &mut u32, inst: u32) {
        const SIZES: [u32; 7] = [1, 2, 4, 8, 1, 2, 4];
        const KINDS: [u32; 7] = [4, 5, 6, 3, 0, 1, 2]; // lb lh lw ld lbu lhu lwu -> helper kind
        let f3 = funct3(inst) as usize;
        self.address(rs1(inst), imm_i(inst));
        let misses = self.tlb_lookup(false, SIZES[f3]);
        let m = mem(RAX, 0);
        match f3 {
            0 => self.e.load_s8(RAX, m),
            1 => self.e.load_s16(RAX, m),
            2 => self.e.load_s32(RAX, m),
            3 => self.e.load64(RAX, m),
            4 => self.e.load_u8(RAX, m),
            5 => self.e.load_u16(RAX, m),
            _ => self.e.load_u32(RAX, m),
        }
        let resume = self.e.size();
        self.stubs.push(Stub { from: misses, kind: StubKind::Load, pc, next: 0, done: *done, rs2: 0, arg: KINDS[f3], resume });
        self.put(rd(inst), RAX);
        *done += 1;
    }

    fn store(&mut self, pc: u64, next: u64, done: &mut u32, inst: u32) {
        let f3 = funct3(inst);
        let size = 1u32 << f3;
        self.address(rs1(inst), imm_s(inst));
        let misses = self.tlb_lookup(true, size);
        self.get(R10, rs2(inst));
        let m = mem(RAX, 0);
        match f3 {
            0 => self.e.store8(m, R10),
            1 => self.e.store16(m, R10),
            2 => self.e.store32(m, R10),
            _ => self.e.store64(m, R10),
        }
        let resume = self.e.size();
        self.stubs.push(Stub { from: misses, kind: StubKind::Store, pc, next, done: *done, rs2: rs2(inst), arg: size, resume });
        *done += 1;
    }

    fn emit_stubs(&mut self) {
        for s in std::mem::take(&mut self.stubs) {
            let here = self.e.size();
            for &j in &s.from {
                self.e.patch(j, here);
            }
            // A fault is raised at this instruction, with the earlier ones counted (instret is also exact
            // for device reads of the deterministic clock).
            self.set_pc(s.pc);
            self.add_instret(s.done);
            self.e.mov(ARGS[0], RBX);
            self.e.mov(ARGS[1], R9);
            if s.kind == StubKind::Load {
                self.e.mov_imm(ARGS[2], s.arg as u64);
                self.e.call_abs(helper_load as *const () as usize);
                self.e.cmp_byte_mem(mem(RBX, OFF_TRAP), 0);
                let ok = self.e.jcc(E);
                self.e.mov_imm(RAX, 1);
                self.exit_jump();
                let here = self.e.size();
                self.e.patch(ok, here);
                self.sub_instret(s.done);
                let back = self.e.jmp();
                self.e.patch(back, s.resume); // rax holds the value; the inline code writes rd
            } else {
                self.get(ARGS[2], s.rs2);
                self.e.mov_imm(ARGS[3], s.arg as u64);
                self.e.call_abs(helper_store as *const () as usize);
                self.e.test(RAX, RAX);
                let ok = self.e.jcc(E);
                self.e.cmp_byte_mem(mem(RBX, OFF_TRAP), 0);
                let fault = self.e.jcc(NE);
                // The store completed but hit translated code: end the block after it.
                self.set_pc(s.next);
                self.add_instret(1);
                let here = self.e.size();
                self.e.patch(fault, here);
                self.e.mov_imm(RAX, 1);
                self.exit_jump();
                let here = self.e.size();
                self.e.patch(ok, here);
                self.sub_instret(s.done);
                let back = self.e.jmp();
                self.e.patch(back, s.resume);
            }
        }
    }
}

// --- the block cache and dispatcher --------------------------------------------------------------

type BlockFn = unsafe extern "C" fn(*mut Hart) -> u64;

struct Block {
    pc: u64,
    paddr: u64,
    func: BlockFn,
}

#[derive(Clone, Copy)]
struct Slot {
    pc: u64,
    paddr: u64,
    block: u32,
}

const EMPTY_SLOT: Slot = Slot { pc: !0, paddr: !0, block: NONE };

pub struct Jit {
    buffer: HostMem,
    used: usize,
    blocks: Vec<Block>,
    table: Vec<Slot>,
    page_blocks: HashMap<u64, Vec<u32>>,
    /// Every valid block by physical address (behind the direct-mapped table).
    by_paddr: HashMap<u64, u32>,
    pub blocks_translated: u64,
    pub blocks_executed: u64,
    pub invalidations: u64,
    pub flushes: u64,
}

impl Jit {
    pub fn new() -> Result<Jit, String> {
        let buffer = HostMem::new(CAPACITY, true).ok_or("cannot allocate the JIT code buffer")?;
        Ok(Jit {
            buffer,
            used: 0,
            blocks: Vec::new(),
            table: vec![EMPTY_SLOT; TABLE_SIZE],
            page_blocks: HashMap::new(),
            by_paddr: HashMap::new(),
            blocks_translated: 0,
            blocks_executed: 0,
            invalidations: 0,
            flushes: 0,
        })
    }

    pub fn code_bytes(&self) -> usize {
        self.used
    }

    fn flush(&mut self, h: &mut Hart) {
        for page in self.page_blocks.keys() {
            h.bus.ram.code_pages[((page - RAM_BASE) >> 12) as usize] = 0;
        }
        self.page_blocks.clear();
        self.by_paddr.clear();
        self.blocks.clear();
        self.table.fill(EMPTY_SLOT);
        self.used = 0;
        self.flushes += 1;
    }

    fn invalidate_page(&mut self, h: &mut Hart, page: u64) {
        if let Some(list) = self.page_blocks.remove(&page) {
            // The blocks' code stays in the buffer until the next flush.
            for b in list {
                let blk = &self.blocks[b as usize];
                let slot = &mut self.table[((blk.pc >> 1) as usize) & (TABLE_SIZE - 1)];
                if slot.block == b {
                    *slot = EMPTY_SLOT;
                }
                if self.by_paddr.get(&blk.paddr) == Some(&b) {
                    self.by_paddr.remove(&blk.paddr);
                }
            }
        }
        h.bus.ram.code_pages[((page - RAM_BASE) >> 12) as usize] = 0;
        self.invalidations += 1;
    }

    /// Drops the blocks of pages written since the last look.
    fn process_writes(&mut self, h: &mut Hart) {
        while let Some(page) = h.bus.ram.dirty_code.pop() {
            if h.bus.ram.is_code_page(page) {
                self.invalidate_page(h, page);
            }
        }
    }

    fn mark_code_page(&mut self, h: &mut Hart, page: u64) {
        let i = ((page - RAM_BASE) >> 12) as usize;
        if h.bus.ram.code_pages[i] != 0 {
            return;
        }
        h.bus.ram.code_pages[i] = 1;
        // From now on no store may reach this page through the TLB.
        h.scrub_store_tlb(page);
    }

    fn translate(&mut self, h: &mut Hart, pc: u64, paddr: u64) -> u32 {
        if self.used + MAX_BLOCK_BYTES > CAPACITY {
            self.flush(h);
        }
        let mut t = Translator { e: Emitter::default(), stubs: Vec::new(), exits: Vec::new() };
        t.prologue();
        let page = paddr & !0xfff;
        let ram = &h.bus.ram;
        let mut cur = pc;
        let mut done = 0u32;
        let mut n = 0u32;
        let mut ended = false;
        while n < MAX_BLOCK && !ended {
            let pa = paddr + (cur - pc);
            if pa & !0xfff != page {
                break; // the next page may map elsewhere
            }
            let lo = unsafe { read_le::<2>(ram.ptr(pa)) } as u32;
            let (inst, raw, len) = if lo & 3 == 3 {
                if pa & 0xfff == 0xffe {
                    // Straddles the page boundary: the interpreter fetches it (the second half may fault).
                    if n == 0 {
                        t.call_step(cur, done);
                        ended = true;
                    }
                    break;
                }
                let w = lo | ((unsafe { read_le::<2>(ram.ptr(pa + 2)) } as u32) << 16);
                (w, w, 4u64)
            } else {
                (expand_compressed(lo), lo, 2u64)
            };
            n += 1;
            let next = cur.wrapping_add(len);
            if inst == 0 {
                // illegal
                t.call_step(cur, done);
                ended = true;
                break;
            }
            if !translate_one(&mut t, inst, cur, next, &mut done, &mut ended) {
                // Everything else goes through the interpreter, one instruction at a time.
                t.call_exec(cur, &mut done, inst, raw);
            }
            cur = next;
        }
        if !ended {
            t.exit(cur, done, 0);
        }
        t.finish();

        let code = t.e.code;
        if self.used + code.len() > CAPACITY {
            self.flush(h);
        }
        let dst = unsafe { self.buffer.ptr().add(self.used) };
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len()) };
        self.used += (code.len() + 15) & !15;
        let id = self.blocks.len() as u32;
        let func: BlockFn = unsafe { std::mem::transmute::<*mut u8, BlockFn>(dst) };
        self.blocks.push(Block { pc, paddr, func });
        self.page_blocks.entry(page).or_default().push(id);
        self.by_paddr.insert(paddr, id);
        self.mark_code_page(h, page);
        self.blocks_translated += 1;
        id
    }

    /// Runs translated code for about `max_instructions`, returning early when the run loop must look at
    /// interrupts (after a CSR write, xRET, WFI or a trap). Returns the number of traps taken.
    pub fn run(&mut self, h: &mut Hart, max_instructions: u64) -> u64 {
        let start = h.instret;
        self.process_writes(h);
        while h.instret - start < max_instructions {
            let pc = h.pc;
            let te = &h.tlb[h.tlb_fetch_mode][Access::Fetch as usize][((pc >> 12) as usize) & (TLB_SIZE - 1)];
            let paddr = if te.tag == pc >> 12 {
                te.paddr_page | (pc & 0xfff)
            } else {
                let Some(paddr) = h.translate(pc, Access::Fetch, true) else {
                    let (c, t) = (h.trap_cause, h.trap_tval);
                    h.take_trap(c, t);
                    return 1;
                };
                if !h.bus.ram.contains(paddr, 2) {
                    // Code outside RAM (the boot ROM) is interpreted.
                    let check = step(h);
                    if h.trap_pending {
                        let (c, t) = (h.trap_cause, h.trap_tval);
                        h.take_trap(c, t);
                        return 1;
                    }
                    h.instret += 1;
                    if check {
                        return 0;
                    }
                    continue;
                }
                if h.tlb_fetch_mode == 0 {
                    h.fill_identity(0, Access::Fetch as usize, paddr);
                }
                paddr
            };
            let si = ((pc >> 1) as usize) & (TABLE_SIZE - 1);
            let slot = self.table[si];
            let b = if slot.pc == pc && slot.paddr == paddr && slot.block != NONE {
                slot.block
            } else {
                let b = match self.by_paddr.get(&paddr) {
                    Some(&b) if self.blocks[b as usize].pc == pc => b,
                    _ => self.translate(h, pc, paddr),
                };
                self.table[si] = Slot { pc, paddr, block: b };
                b
            };
            let func = self.blocks[b as usize].func;
            let r = unsafe { func(h as *mut Hart) };
            self.blocks_executed += 1;
            if !h.bus.ram.dirty_code.is_empty() {
                self.process_writes(h);
            }
            if h.trap_pending {
                let (c, t) = (h.trap_cause, h.trap_tval);
                h.take_trap(c, t);
                return 1;
            }
            if r != 0 {
                return 0;
            }
        }
        0
    }
}

/// Translates one instruction natively; false if it must go through the interpreter.
fn translate_one(t: &mut Translator, inst: u32, cur: u64, next: u64, done: &mut u32, ended: &mut bool) -> bool {
    let op = inst & 0x7f;
    let (rd, rs1, rs2, f3, f7) = (rd(inst), rs1(inst), rs2(inst), funct3(inst), funct7(inst));
    match op {
        0x37 | 0x17 => {
            // LUI, AUIPC
            if rd != 0 {
                let v = if op == 0x37 { imm_u(inst) as u64 } else { cur.wrapping_add(imm_u(inst) as u64) };
                t.e.mov_imm(RAX, v);
                t.put(rd, RAX);
            }
            *done += 1;
        }
        0x13 => {
            // OP-IMM
            let imm = imm_i(inst) as i32;
            let sh = ((inst >> 20) & 63) as u8;
            if (f3 == 1 && inst >> 26 != 0) || (f3 == 5 && inst >> 26 != 0 && inst >> 26 != 0x10) {
                return false;
            }
            if rd == 0 {
                // hints and nops
                *done += 1;
                return true;
            }
            t.get(RAX, rs1);
            match f3 {
                0 => {
                    if imm != 0 {
                        t.e.alu_imm(Alu::Add, RAX, imm, true);
                    }
                }
                1 => t.e.shift_imm(Shift::Shl, RAX, sh, true),
                2 | 3 => {
                    t.e.alu_imm(Alu::Cmp, RAX, imm, true);
                    t.e.setcc(if f3 == 2 { L } else { B }, RAX);
                    t.e.movzx8(RAX, RAX);
                }
                4 => t.e.alu_imm(Alu::Xor, RAX, imm, true),
                5 => t.e.shift_imm(if (inst >> 30) & 1 != 0 { Shift::Sar } else { Shift::Shr }, RAX, sh, true),
                6 => t.e.alu_imm(Alu::Or, RAX, imm, true),
                _ => t.e.alu_imm(Alu::And, RAX, imm, true),
            }
            t.put(rd, RAX);
            *done += 1;
        }
        0x1B => {
            // OP-IMM-32
            let sh = ((inst >> 20) & 31) as u8;
            let hi = inst >> 25;
            if !(f3 == 0 || (f3 == 1 && hi == 0) || (f3 == 5 && (hi == 0 || hi == 0x20))) {
                return false;
            }
            if rd == 0 {
                *done += 1;
                return true;
            }
            t.get(RAX, rs1);
            match f3 {
                0 => t.e.alu_imm(Alu::Add, RAX, imm_i(inst) as i32, false),
                1 => t.e.shift_imm(Shift::Shl, RAX, sh, false),
                _ => t.e.shift_imm(if hi != 0 { Shift::Sar } else { Shift::Shr }, RAX, sh, false),
            }
            t.e.movsxd(RAX, RAX);
            t.put(rd, RAX);
            *done += 1;
        }
        0x33 | 0x3B => {
            // OP, OP-32
            let w32 = op == 0x3B;
            if f7 == 0x01 {
                // M extension
                if w32 && (1..=3).contains(&f3) {
                    return false;
                }
                if rd == 0 {
                    *done += 1;
                    return true;
                }
                t.get(RAX, rs1);
                t.get(RCX, rs2);
                match f3 {
                    0 => {
                        t.e.imul(RAX, RCX, !w32);
                        if w32 {
                            t.e.movsxd(RAX, RAX);
                        }
                    }
                    1 | 3 => {
                        if f3 == 1 {
                            t.e.imul1(RCX);
                        } else {
                            t.e.mul1(RCX);
                        }
                        t.e.mov(RAX, RDX);
                    }
                    2 => {
                        t.e.mov(ARGS[1], RCX); // (ARGS[1] is never RAX; ARGS[0] may be RCX)
                        t.e.mov(ARGS[0], RAX);
                        t.e.call_abs(helper_mulhsu as *const () as usize);
                    }
                    _ => {
                        t.e.mov(ARGS[1], RCX);
                        t.e.mov(ARGS[0], RAX);
                        t.e.mov_imm(ARGS[2], (f3 | if w32 { 8 } else { 0 }) as u64);
                        t.e.call_abs(helper_div as *const () as usize);
                    }
                }
                t.put(rd, RAX);
                *done += 1;
                return true;
            }
            let alt = f7 == 0x20;
            if !(f7 == 0 || (alt && (f3 == 0 || f3 == 5))) || (w32 && !(f3 == 0 || f3 == 1 || f3 == 5)) {
                return false;
            }
            if rd == 0 {
                *done += 1;
                return true;
            }
            t.get(RAX, rs1);
            t.get(RCX, rs2);
            let w = !w32;
            match f3 {
                0 => t.e.alu(if alt { Alu::Sub } else { Alu::Add }, RAX, RCX, w),
                1 => t.e.shift_cl(Shift::Shl, RAX, w),
                2 | 3 => {
                    t.e.alu(Alu::Cmp, RAX, RCX, true);
                    t.e.setcc(if f3 == 2 { L } else { B }, RAX);
                    t.e.movzx8(RAX, RAX);
                }
                4 => t.e.alu(Alu::Xor, RAX, RCX, true),
                5 => t.e.shift_cl(if alt { Shift::Sar } else { Shift::Shr }, RAX, w),
                6 => t.e.alu(Alu::Or, RAX, RCX, true),
                _ => t.e.alu(Alu::And, RAX, RCX, true),
            }
            if w32 {
                t.e.movsxd(RAX, RAX);
            }
            t.put(rd, RAX);
            *done += 1;
        }
        0x03 => {
            // loads
            if f3 == 7 {
                return false;
            }
            t.load(cur, done, inst);
        }
        0x23 => {
            // stores
            if f3 > 3 {
                return false;
            }
            t.store(cur, next, done, inst);
        }
        0x0F => {
            // FENCE, FENCE.I: nothing to do (stores into translated code already invalidate it)
            if f3 > 1 {
                return false;
            }
            *done += 1;
        }
        0x63 => {
            // branches
            const CONDS: [Cond; 8] = [E, NE, O, O, L, GE, B, AE];
            if f3 == 2 || f3 == 3 {
                return false;
            }
            t.get(RAX, rs1);
            t.get(RCX, rs2);
            t.e.alu(Alu::Cmp, RAX, RCX, true);
            let taken = t.e.jcc(CONDS[f3 as usize]);
            t.exit(next, *done + 1, 0);
            let here = t.e.size();
            t.e.patch(taken, here);
            t.exit(cur.wrapping_add(imm_b(inst) as u64), *done + 1, 0);
            *ended = true;
        }
        0x6F => {
            // JAL
            if rd != 0 {
                t.e.mov_imm(RAX, next);
                t.put(rd, RAX);
            }
            t.exit(cur.wrapping_add(imm_j(inst) as u64), *done + 1, 0);
            *ended = true;
        }
        0x67 => {
            // JALR
            if f3 != 0 {
                return false;
            }
            t.get(RAX, rs1);
            if imm_i(inst) != 0 {
                t.e.alu_imm(Alu::Add, RAX, imm_i(inst) as i32, true);
            }
            t.e.alu_imm(Alu::And, RAX, -2, true);
            t.e.store64(mem(RBX, OFF_PC), RAX);
            if rd != 0 {
                t.e.mov_imm(RCX, next);
                t.put(rd, RCX);
            }
            t.add_instret(*done + 1);
            t.e.mov_imm(RAX, 0);
            t.exit_jump();
            *ended = true;
        }
        _ => return false,
    }
    true
}
