//! The interactive debugger: breakpoints, stepping, registers, memory, disassembly and symbols.
//!
//! It owns the console while the guest is stopped; `continue` hands the console back to the guest until a
//! breakpoint is hit or the user presses Ctrl-A b.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::Write;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use crate::bits::{read_le, sext};
use crate::bus::BOOT_ROM_BASE;
use crate::console::Output;
use crate::cpu::{ms, MACHINE, SUPERVISOR};
use crate::decode::expand_compressed;
use crate::devices::TestRequest;
use crate::disasm::{disassemble, freg_name, reg_name};
use crate::machine::{Machine, StopReason};

/// Console input while the debugger has control, fed from the console thread.
#[derive(Default)]
pub struct DebugInput {
    state: Mutex<InputState>,
    cv: Condvar,
    /// The debugger has the console (the guest is stopped).
    pub active: AtomicBool,
    /// Echo typed characters (an interactive terminal in raw mode); otherwise each command is printed.
    pub echo: AtomicBool,
    pub quit: AtomicBool,
}

#[derive(Default)]
struct InputState {
    lines: VecDeque<String>,
    partial: String,
    eof: bool,
}

impl DebugInput {
    pub fn feed(&self, c: u8) {
        let mut s = self.state.lock().unwrap();
        let echo = self.echo.load(Ordering::Relaxed);
        let mut out = std::io::stdout();
        match c {
            b'\r' | b'\n' => {
                if c == b'\r' || !s.partial.is_empty() {
                    let line = std::mem::take(&mut s.partial);
                    s.lines.push_back(line);
                    if echo {
                        let _ = out.write_all(b"\r\n");
                    }
                }
                self.cv.notify_all();
            }
            0x7f | 8 => {
                if s.partial.pop().is_some() && echo {
                    let _ = out.write_all(b"\x08 \x08");
                }
            }
            0x20..=0x7e => {
                s.partial.push(c as char);
                if echo {
                    let _ = out.write_all(&[c]);
                }
            }
            _ => {}
        }
        let _ = out.flush();
    }

    pub fn set_eof(&self) {
        self.state.lock().unwrap().eof = true;
        self.cv.notify_all();
    }

    /// Wakes a waiting reader so it can see that the user quit.
    pub fn wake(&self) {
        self.quit.store(true, Ordering::Relaxed);
        let _s = self.state.lock().unwrap();
        self.cv.notify_all();
    }

    fn read_line(&self) -> Option<String> {
        let mut s = self.state.lock().unwrap();
        loop {
            if self.quit.load(Ordering::Relaxed) {
                return None;
            }
            if let Some(l) = s.lines.pop_front() {
                return Some(l);
            }
            if s.eof {
                return None;
            }
            s = self.cv.wait(s).unwrap();
        }
    }
}

const HELP: &str = "commands (an empty line repeats step/next):
  c, continue            run until a breakpoint or Ctrl-A b
  s, step [n]            execute n instructions (default 1)
  n, next                step over a call
  u, until <loc>         run to a location
  b, break <loc>         set a breakpoint (address, symbol, symbol+off)
  d, delete <n>|all      delete breakpoints
  i, info                list breakpoints
  r, regs                integer registers
  f, fregs               floating-point registers
  csr                    control and status registers
  x <addr> [n]           dump n bytes of virtual memory (default 64)
  xp <paddr> [n]         dump physical memory
  l, dis [addr] [n]      disassemble (default: 10 at pc)
  sym <addr|name>        look up a symbol
  tr <vaddr>             show the Sv39 page walk for an address
  set <reg> <value>      write an integer register or pc
  stats                  execution statistics
  q, quit                quit
";

fn parse_number(s: &str) -> Option<u64> {
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).ok();
    }
    let all_hex = !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit());
    // Long bare hex strings (as System.map prints them) are addresses too.
    if all_hex && (s.len() == 16 || (s.len() >= 8 && s.bytes().any(|c| c.is_ascii_alphabetic()))) {
        return u64::from_str_radix(s, 16).ok();
    }
    s.parse().ok()
}

fn priv_name(p: u8) -> &'static str {
    match p {
        MACHINE => "M",
        SUPERVISOR => "S",
        _ => "U",
    }
}

pub struct Debugger<'a> {
    m: &'a mut Machine,
    input: Arc<DebugInput>,
    out: Rc<RefCell<Output>>,
    by_addr: Vec<(u64, String)>, // sorted code symbols
    last: StopReason,
}

impl<'a> Debugger<'a> {
    pub fn new(m: &'a mut Machine, input: Arc<DebugInput>, out: Rc<RefCell<Output>>) -> Debugger<'a> {
        let mut by_addr: Vec<(u64, String)> = m.symbols.iter().map(|(n, &a)| (a, n.clone())).collect();
        by_addr.sort();
        Debugger { m, input, out, by_addr, last: StopReason::None }
    }

    fn print(&self, s: &str) {
        self.out.borrow_mut().print(s);
    }

    /// Adds the symbols of a Linux System.map (false if the file cannot be read).
    pub fn load_system_map(&mut self, path: &str) -> bool {
        let Ok(text) = std::fs::read_to_string(path) else { return false };
        for line in text.lines() {
            let mut it = line.split_whitespace();
            let (Some(a), Some(kind), Some(name)) = (it.next(), it.next(), it.next()) else { continue };
            let Ok(addr) = u64::from_str_radix(a, 16) else { continue };
            self.m.symbols.insert(name.to_string(), addr);
            if matches!(kind, "T" | "t" | "W" | "w") {
                self.by_addr.push((addr, name.to_string()));
            }
        }
        self.by_addr.sort();
        true
    }

    pub fn repl(&mut self) -> StopReason {
        self.print("rivet debugger: 'help' lists the commands; in the guest, Ctrl-A b breaks back here\n");
        self.show_location();
        let mut previous = String::new();
        loop {
            self.print("(rivet) ");
            let Some(mut line) = self.input.read_line() else {
                self.print("\n");
                return StopReason::Exit;
            };
            if !self.input.echo.load(Ordering::Relaxed) {
                self.print(&format!("{line}\n")); // piped commands are shown in the transcript
            }
            if line.trim().is_empty() {
                let first = previous.split_whitespace().next().unwrap_or("");
                if !matches!(first, "s" | "step" | "n" | "next") {
                    continue;
                }
                line = previous.clone();
            }
            previous = line.clone();
            if !self.command(&line) {
                return if self.last == StopReason::None { StopReason::Exit } else { self.last };
            }
        }
    }

    /// Runs one command line. false: leave the REPL.
    pub fn command(&mut self, line: &str) -> bool {
        let a: Vec<&str> = line.split_whitespace().collect();
        if a.is_empty() {
            return true;
        }
        let addr_arg = |d: &Debugger, i: usize| -> Option<u64> {
            match a.get(i) {
                None => {
                    d.print("missing address\n");
                    None
                }
                Some(s) => {
                    let v = d.parse_address(s);
                    if v.is_none() {
                        d.print(&format!("unknown address or symbol '{s}'\n"));
                    }
                    v
                }
            }
        };
        match a[0] {
            "help" | "h" | "?" => self.print(HELP),
            "q" | "quit" => return false,
            "c" | "continue" => return self.resume(None),
            "u" | "until" => {
                if let Some(v) = addr_arg(self, 1) {
                    return self.resume(Some(v));
                }
            }
            "s" | "step" => {
                let n = a.get(1).and_then(|s| parse_number(s)).unwrap_or(1);
                for _ in 0..n {
                    self.m.single_step();
                    if self.m.hart.bus.test.request != TestRequest::None {
                        break;
                    }
                }
                self.show_location();
            }
            "n" | "next" => {
                // A call (jal/jalr with rd = ra) is stepped over with a breakpoint after it.
                let pc = self.m.hart.pc;
                let lo = self.peek_u16(pc).unwrap_or(0) as u32;
                let len = if lo & 3 == 3 { 4 } else { 2 };
                let inst = if len == 4 { lo | ((self.peek_u16(pc + 2).unwrap_or(0) as u32) << 16) } else { expand_compressed(lo) };
                let call = matches!(inst & 0x7f, 0x6F | 0x67) && (inst >> 7) & 31 == 1;
                if call {
                    return self.resume(Some(pc + len));
                }
                self.m.single_step();
                self.show_location();
            }
            "b" | "break" => {
                if let Some(v) = addr_arg(self, 1) {
                    self.m.breakpoints.push(v);
                    let s = self.symbolize(v);
                    let tag = if s.is_empty() { String::new() } else { format!(" <{s}>") };
                    self.print(&format!("breakpoint {} at {v:#x}{tag}\n", self.m.breakpoints.len()));
                }
            }
            "d" | "delete" => {
                if a.len() < 2 || a[1] == "all" {
                    self.m.breakpoints.clear();
                    self.print("all breakpoints deleted\n");
                } else {
                    match parse_number(a[1]) {
                        Some(n) if n >= 1 && n as usize <= self.m.breakpoints.len() => {
                            self.m.breakpoints.remove(n as usize - 1);
                        }
                        _ => self.print("no such breakpoint\n"),
                    }
                }
            }
            "i" | "info" => {
                if self.m.breakpoints.is_empty() {
                    self.print("no breakpoints\n");
                }
                let mut s = String::new();
                for (i, &b) in self.m.breakpoints.iter().enumerate() {
                    s += &format!("  {}  0x{b:016x} {}\n", i + 1, self.symbolize(b));
                }
                self.print(&s);
            }
            "r" | "regs" => self.show_registers(),
            "f" | "fregs" => self.show_fregs(),
            "csr" | "csrs" => self.show_csrs(),
            "x" | "xp" => {
                if let Some(v) = addr_arg(self, 1) {
                    let n = a.get(2).and_then(|s| parse_number(s)).unwrap_or(64).min(4096);
                    self.dump(v, n, a[0] == "xp");
                }
            }
            "l" | "dis" => {
                let v = if a.len() > 1 {
                    match addr_arg(self, 1) {
                        Some(v) => v,
                        None => return true,
                    }
                } else {
                    self.m.hart.pc
                };
                let n = a.get(2).and_then(|s| parse_number(s)).unwrap_or(10).min(1000);
                self.disasm(v, n as u32);
            }
            "sym" => {
                if let Some(v) = addr_arg(self, 1) {
                    let s = self.symbolize(v);
                    self.print(&format!("{v:#x}{}\n", if s.is_empty() { String::new() } else { format!(" <{s}>") }));
                }
            }
            "tr" => {
                if let Some(v) = addr_arg(self, 1) {
                    self.translate_verbose(v);
                }
            }
            "set" => {
                let v = a.get(2).and_then(|s| self.parse_address(s));
                match (a.get(1), v) {
                    (Some(&"pc"), Some(v)) => self.m.hart.pc = v,
                    (Some(r), Some(v)) => match (1..32).find(|&i| *r == reg_name(i) || *r == format!("x{i}")) {
                        Some(i) => self.m.hart.x[i as usize] = v,
                        None => self.print(&format!("unknown register {r}\n")),
                    },
                    _ => self.print("usage: set <reg> <value>\n"),
                }
            }
            "stats" => {
                let h = &self.m.hart;
                let mut s = format!("{} instructions, {} traps, {} interrupts, {} TLB flushes\n", h.instret, self.m.traps, self.m.interrupts, h.tlb_flushes);
                if let Some(j) = &self.m.jit {
                    s += &format!("jit: {} blocks translated, {} executed\n", j.blocks_translated, j.blocks_executed);
                }
                self.print(&s);
            }
            other => self.print(&format!("unknown command '{other}' (try 'help')\n")),
        }
        true
    }

    fn resume(&mut self, temporary: Option<u64>) -> bool {
        if let Some(t) = temporary {
            self.m.breakpoints.push(t);
        }
        self.m.stop_at_breakpoints = !self.m.breakpoints.is_empty();
        self.input.active.store(false, Ordering::Relaxed);
        let r = self.m.run(u64::MAX);
        self.input.active.store(true, Ordering::Relaxed);
        if let Some(t) = temporary {
            if let Some(i) = self.m.breakpoints.iter().rposition(|&b| b == t) {
                self.m.breakpoints.remove(i);
            }
        }
        self.m.stop_at_breakpoints = false;
        self.last = r;
        match r {
            StopReason::Breakpoint => {
                let pc = self.m.hart.pc;
                match self.m.breakpoints.iter().position(|&b| b == pc) {
                    Some(i) => self.print(&format!("\nbreakpoint {}, ", i + 1)),
                    None => self.print("\n"),
                }
                self.show_location();
                true
            }
            StopReason::Break => {
                self.print("\ninterrupted, ");
                self.show_location();
                true
            }
            StopReason::PowerOff => {
                self.print("\nthe guest powered off\n");
                false
            }
            StopReason::Reset => {
                self.print("\nthe guest requested a reset\n");
                false
            }
            StopReason::Fail => {
                self.print("\nthe guest reported failure\n");
                false
            }
            StopReason::ToHost => {
                self.print(&format!("\ntohost = {}\n", self.m.tohost_value));
                false
            }
            _ => false,
        }
    }

    /// Virtual-to-physical translation without side effects (no TLB fill, no A/D update, no faults).
    pub fn peek_translate(&self, vaddr: u64) -> Option<u64> {
        let h = &self.m.hart;
        if h.priv_ == MACHINE || (h.satp >> 60) != 8 {
            return Some(vaddr);
        }
        if sext(vaddr, 39) as u64 != vaddr {
            return None;
        }
        let ram = &h.bus.ram;
        let mut table = (h.satp & ((1 << 44) - 1)) << 12;
        for level in (0..3).rev() {
            let pte_addr = table + ((vaddr >> (12 + 9 * level)) & 0x1ff) * 8;
            if !ram.contains(pte_addr, 8) {
                return None;
            }
            let pte = unsafe { read_le::<8>(ram.ptr(pte_addr)) };
            if pte & 1 == 0 {
                return None;
            }
            let ppn = (pte >> 10) & ((1 << 44) - 1);
            if pte & 0xA != 0 {
                // leaf (R or X)
                let mask = (1u64 << (12 + 9 * level)) - 1;
                return Some(((ppn << 12) & !mask) | (vaddr & mask));
            }
            table = ppn << 12;
        }
        None
    }

    /// Reads guest virtual memory (RAM and the boot ROM only: device reads have side effects).
    pub fn peek(&self, vaddr: u64, dst: &mut [u8]) -> bool {
        let mut i = 0;
        while i < dst.len() {
            let va = vaddr.wrapping_add(i as u64);
            let chunk = (dst.len() - i).min((0x1000 - (va & 0xfff)) as usize);
            let Some(pa) = self.peek_translate(va) else { return false };
            let ram = &self.m.hart.bus.ram;
            if ram.contains(pa, chunk as u64) {
                ram.read_bytes(pa, &mut dst[i..i + chunk]);
            } else if pa >= BOOT_ROM_BASE && pa + chunk as u64 <= BOOT_ROM_BASE + 0x1000 {
                for k in 0..chunk {
                    dst[i + k] = self.m.hart.bus.rom.read(pa + k as u64 - BOOT_ROM_BASE, 1).unwrap_or(0) as u8;
                }
            } else {
                return false;
            }
            i += chunk;
        }
        true
    }

    fn peek_u16(&self, vaddr: u64) -> Option<u16> {
        let mut b = [0u8; 2];
        self.peek(vaddr, &mut b).then(|| u16::from_le_bytes(b))
    }

    /// "start_kernel+0x1c" for an address, or "" if no symbol is near.
    pub fn symbolize(&self, addr: u64) -> String {
        let i = self.by_addr.partition_point(|(a, _)| *a <= addr);
        if i == 0 {
            return String::new();
        }
        let (a, name) = &self.by_addr[i - 1];
        let off = addr - a;
        if off > 0x100000 {
            String::new()
        } else if off != 0 {
            format!("{name}+{off:#x}")
        } else {
            name.clone()
        }
    }

    /// Parses an address: a number (hex with 0x, or decimal), a symbol, symbol+offset, or a register name.
    pub fn parse_address(&self, s: &str) -> Option<u64> {
        if s == "pc" {
            return Some(self.m.hart.pc);
        }
        if let Some(r) = (0..32).find(|&i| s == reg_name(i) || s == format!("x{i}")) {
            return Some(self.m.hart.x[r as usize]);
        }
        if let Some(v) = parse_number(s) {
            return Some(v);
        }
        let (name, off) = match s.split_once('+') {
            Some((n, o)) => (n, parse_number(o)?),
            None => (s, 0),
        };
        self.m.symbols.get(name).map(|&a| a + off)
    }

    fn show_location(&self) {
        let h = &self.m.hart;
        let s = self.symbolize(h.pc);
        let tag = if s.is_empty() { String::new() } else { format!(" <{s}>") };
        self.print(&format!("pc {:#x}{tag} ({}-mode, {} instructions)\n", h.pc, priv_name(h.priv_), h.instret));
        self.disasm(h.pc, 1);
    }

    fn show_registers(&self) {
        let h = &self.m.hart;
        let mut out = format!("pc   0x{:016x}  priv {}\n", h.pc, priv_name(h.priv_));
        for r in 0..32 {
            out += &format!("{:<4} 0x{:016x}", reg_name(r), h.x[r as usize]);
            out += if r % 4 == 3 { "\n" } else { "  " };
        }
        self.print(&out);
    }

    fn show_fregs(&self) {
        let h = &self.m.hart;
        let mut out = String::new();
        for r in 0..32 {
            out += &format!("{:<4} 0x{:016x} {:<14.6e}", freg_name(r), h.f[r as usize], f64::from_bits(h.f[r as usize]));
            out += if r % 2 == 1 { "\n" } else { "  " };
        }
        out += &format!("fflags {:#x}  frm {}\n", h.fflags, h.frm);
        self.print(&out);
    }

    fn show_csrs(&self) {
        let h = &self.m.hart;
        let row = |n1: &str, v1: u64, n2: &str, v2: u64| format!("{n1:<9} 0x{v1:016x}   {n2:<9} 0x{v2:016x}\n");
        let mut out = String::new();
        out += &row("mstatus", h.mstatus, "sstatus", h.mstatus & ms::SSTATUS_MASK);
        out += &row("mtvec", h.mtvec, "stvec", h.stvec);
        out += &row("mepc", h.mepc, "sepc", h.sepc);
        out += &row("mcause", h.mcause, "scause", h.scause);
        out += &row("mtval", h.mtval, "stval", h.stval);
        out += &row("mscratch", h.mscratch, "sscratch", h.sscratch);
        out += &row("medeleg", h.medeleg, "mideleg", h.mideleg);
        out += &row("mie", h.mie, "mip", h.mip);
        out += &row("satp", h.satp, "stimecmp", h.stimecmp);
        out += &row("menvcfg", h.menvcfg, "time", h.time());
        self.print(&out);
    }

    fn dump(&self, addr: u64, n: u64, physical: bool) {
        let mut out = String::new();
        let mut off = 0;
        while off < n {
            let len = 16.min(n - off) as usize;
            let mut buf = [0u8; 16];
            let a = addr.wrapping_add(off);
            let ok = if physical { self.m.hart.bus.ram.read_bytes(a, &mut buf[..len]) } else { self.peek(a, &mut buf[..len]) };
            if !ok {
                out += &format!("0x{a:016x}: <not mapped>\n");
                break;
            }
            out += &format!("0x{a:016x}: ");
            for (i, b) in buf.iter().enumerate() {
                out += &if i < len { format!("{b:02x} ") } else { "   ".into() };
            }
            out.push(' ');
            for &b in &buf[..len] {
                out.push(if (0x20..0x7f).contains(&b) { b as char } else { '.' });
            }
            out.push('\n');
            off += 16;
        }
        self.print(&out);
    }

    fn disasm(&self, mut addr: u64, count: u32) {
        let mut out = String::new();
        for _ in 0..count {
            let Some(lo) = self.peek_u16(addr) else {
                out += &format!("   0x{addr:016x}: <not mapped>\n");
                break;
            };
            let len = if lo & 3 == 3 { 4 } else { 2 };
            let raw = if len == 4 { lo as u32 | ((self.peek_u16(addr + 2).unwrap_or(0) as u32) << 16) } else { lo as u32 };
            let i = self.by_addr.partition_point(|(a, _)| *a < addr);
            if i < self.by_addr.len() && self.by_addr[i].0 == addr {
                out += &format!("<{}>:\n", self.by_addr[i].1);
            }
            let enc = if len == 4 { format!("{raw:08x}") } else { format!("    {raw:04x}") };
            out += &format!("{} 0x{addr:016x}:  {enc}  {}\n", if addr == self.m.hart.pc { "=>" } else { "  " }, disassemble(raw, addr));
            addr += len;
        }
        self.print(&out);
    }

    fn translate_verbose(&self, vaddr: u64) {
        let h = &self.m.hart;
        if (h.satp >> 60) != 8 {
            self.print("translation is off (satp.MODE = Bare)\n");
            return;
        }
        if sext(vaddr, 39) as u64 != vaddr {
            self.print("not a canonical Sv39 address\n");
            return;
        }
        let ram = &h.bus.ram;
        let mut out = String::new();
        let mut table = (h.satp & ((1 << 44) - 1)) << 12;
        for level in (0..3).rev() {
            let vpn = (vaddr >> (12 + 9 * level)) & 0x1ff;
            let pte_addr = table + vpn * 8;
            if !ram.contains(pte_addr, 8) {
                out += &format!("  level {level}: page table at {table:#x} is outside RAM\n");
                self.print(&out);
                return;
            }
            let pte = unsafe { read_le::<8>(ram.ptr(pte_addr)) };
            let flags: String = "VRWXUGAD".chars().enumerate().map(|(b, c)| if (pte >> b) & 1 != 0 { c } else { '-' }).collect();
            out += &format!("  level {level}: vpn[{level}] = {vpn:#05x}  pte @ {pte_addr:#x} = 0x{pte:016x}  {flags}\n");
            if pte & 1 == 0 {
                out += "  invalid: a page fault\n";
                self.print(&out);
                return;
            }
            let ppn = (pte >> 10) & ((1 << 44) - 1);
            if pte & 0xA != 0 {
                let mask = (1u64 << (12 + 9 * level)) - 1;
                let pa = ((ppn << 12) & !mask) | (vaddr & mask);
                const SIZES: [&str; 3] = ["4 KB", "2 MB", "1 GB"];
                out += &format!("  -> {pa:#x} ({} page)\n", SIZES[level as usize]);
                self.print(&out);
                return;
            }
            table = ppn << 12;
        }
        out += "  no leaf: a page fault\n";
        self.print(&out);
    }
}
