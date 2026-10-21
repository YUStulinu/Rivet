//! Rivet: a RISC-V (RV64GC) virtual machine that boots Linux.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use rivet::console::{Console, Event, Output};
use rivet::debugger::{DebugInput, Debugger};
use rivet::devices::InputQueue;
use rivet::machine::{Machine, MachineOptions, StopReason};

const USAGE: &str = "Rivet: a RISC-V RV64GC virtual machine that boots Linux

usage:
  rivet boot [options]          boot OpenSBI + Linux (Ctrl-A x quits)
  rivet test <elf>...           run riscv-tests binaries (pass/fail through tohost)
  rivet run <elf>               run a bare-metal ELF
  rivet debug [boot options]    boot under the debugger (breakpoints, stepping, disassembly;
                                Ctrl-A b in the guest breaks back into it)

options:
  --images <dir>       where fw_jump.bin, Image and rootfs.img are (default: images)
  --firmware <file>    M-mode firmware (default: <images>/fw_jump.bin)
  --kernel <file>      Linux Image (default: <images>/Image)
  --disk <file>        virtio disk image (default: <images>/rootfs.img; 'none' for no disk)
  --append <args>      kernel command line
  --mem <MB>           RAM size (default 512)
  --net                user-mode network (10.0.2.15 behind a NAT; DNS, TCP and UDP to the host)
  --jit                x86-64 dynamic translation instead of the interpreter
  --deterministic      the clock follows retired instructions (reproducible runs)
  --limit <n>          stop after n instructions
  --stats              print execution statistics at exit
  --script <file>      type these lines into the console, each after the prompt appears
  --prompt <text>      the prompt --script waits for (default '# ')
";

struct Args {
    pos: Vec<String>,
    m: MachineOptions,
    images: String,
    limit: u64,
    stats: bool,
    script: String,
    prompt: String,
    kernel_set: bool,
}

fn parse(argv: &[String]) -> Result<Args, String> {
    let mut a = Args {
        pos: Vec::new(),
        m: MachineOptions::default(),
        images: "images".into(),
        limit: u64::MAX,
        stats: false,
        script: String::new(),
        prompt: "# ".into(),
        kernel_set: false,
    };
    let (mut fw_set, mut disk_set) = (false, false);
    let mut i = 0;
    while i < argv.len() {
        let s = argv[i].as_str();
        let mut next = || -> Result<String, String> {
            i += 1;
            argv.get(i).cloned().ok_or_else(|| format!("{s} needs a value"))
        };
        match s {
            "--images" => a.images = next()?,
            "--firmware" => {
                a.m.firmware = next()?;
                fw_set = true;
            }
            "--kernel" => {
                a.m.kernel = next()?;
                a.kernel_set = true;
            }
            "--disk" => {
                a.m.disk = next()?;
                disk_set = true;
            }
            "--append" => a.m.bootargs = next()?,
            "--mem" => a.m.ram_size = next()?.parse::<u64>().map_err(|e| e.to_string())? << 20,
            "--net" => a.m.net = true,
            "--jit" => a.m.jit = true,
            "--deterministic" => a.m.deterministic = true,
            "--limit" => a.limit = next()?.parse().map_err(|e: std::num::ParseIntError| e.to_string())?,
            "--stats" => a.stats = true,
            "--script" => a.script = next()?,
            "--prompt" => a.prompt = next()?,
            _ if s.starts_with("--") => return Err(format!("unknown option {s}")),
            _ => a.pos.push(s.to_string()),
        }
        i += 1;
    }
    let img = Path::new(&a.images);
    if !fw_set {
        a.m.firmware = img.join("fw_jump.bin").to_string_lossy().into_owned();
    }
    if !a.kernel_set {
        a.m.kernel = img.join("Image").to_string_lossy().into_owned();
    }
    if !disk_set {
        a.m.disk = img.join("rootfs.img").to_string_lossy().into_owned();
    }
    if a.m.disk == "none" {
        a.m.disk.clear();
    }
    Ok(a)
}

fn print_stats(m: &Machine, seconds: f64) {
    let h = &m.hart;
    eprintln!(
        "\n[rivet] {} instructions in {:.2} s ({:.1} MIPS), {} traps, {} interrupts, idle {:.2} s, {} TLB flushes",
        h.instret,
        seconds,
        h.instret as f64 / seconds / 1e6,
        m.traps,
        m.interrupts,
        m.idle_ns as f64 / 1e9,
        h.tlb_flushes
    );
    if let Some(b) = &h.bus.blk {
        eprintln!("[rivet] disk: {} reads, {} writes", b.reads, b.writes);
    }
    if let Some(j) = &m.jit {
        eprintln!(
            "[rivet] jit: {} blocks translated ({:.1} MB of code), {} executed, {} page invalidations, {} flushes",
            j.blocks_translated,
            j.code_bytes() as f64 / 1048576.0,
            j.blocks_executed,
            j.invalidations,
            j.flushes
        );
    }
    if let Some(n) = &h.bus.net {
        eprintln!("[rivet] network: {} frames received, {} sent", n.rx_frames, n.tx_frames);
    }
}

/// Types a script into the console: each line once the prompt has appeared in the output.
struct Typist {
    lines: Vec<String>,
    prompt: Vec<u8>,
    tail: Vec<u8>,
    next: usize,
    input: InputQueue,
}

impl Typist {
    fn output(&mut self, c: u8) {
        self.tail.push(c);
        if self.tail.len() > 256 {
            self.tail.drain(..128);
        }
        if self.next < self.lines.len() && self.tail.ends_with(&self.prompt) {
            let mut q = self.input.lock().unwrap();
            q.extend(self.lines[self.next].bytes());
            q.push_back(b'\r');
            self.next += 1;
            self.tail.clear();
        }
    }
}

fn cmd_boot(a: &Args, debug: bool) -> Result<i32, String> {
    let mut m = Machine::new(&a.m)?;
    let uart_in = m.hart.bus.uart.input();
    let dbg_in = Arc::new(DebugInput::default());
    dbg_in.active.store(debug, Ordering::Relaxed);
    let (quit, brk) = (m.quit.clone(), m.brk.clone());
    let console = {
        let (uart_in, dbg_in) = (uart_in.clone(), dbg_in.clone());
        Console::new(move |e| match e {
            Event::Byte(c) => {
                if dbg_in.active.load(Ordering::Relaxed) {
                    dbg_in.feed(c);
                } else {
                    uart_in.lock().unwrap().push_back(c);
                }
            }
            Event::Quit => {
                quit.store(true, Ordering::Relaxed);
                dbg_in.wake();
            }
            Event::Break => brk.store(true, Ordering::Relaxed),
            Event::Eof => dbg_in.set_eof(),
        })
    };
    dbg_in.echo.store(console.interactive(), Ordering::Relaxed);
    let out: Rc<RefCell<Output>> = console.output();

    let mut typist = Typist { lines: Vec::new(), prompt: a.prompt.as_bytes().to_vec(), tail: Vec::new(), next: 0, input: uart_in };
    if !a.script.is_empty() {
        let text = std::fs::read_to_string(&a.script).map_err(|e| format!("cannot open {}: {e}", a.script))?;
        typist.lines = text.lines().map(|l| l.trim_end_matches('\r').to_string()).collect();
    }
    {
        let out = out.clone();
        let typing = !typist.lines.is_empty();
        m.hart.bus.uart.output = Some(Box::new(move |c| {
            out.borrow_mut().write(c);
            if typing {
                typist.output(c);
            }
        }));
    }
    {
        let out = out.clone();
        m.on_poll = Some(Box::new(move || out.borrow_mut().flush()));
    }

    let t0 = Instant::now();
    let r = if debug {
        let mut d = Debugger::new(&mut m, dbg_in, out.clone());
        let dir = if a.kernel_set { Path::new(&a.m.kernel).parent().map(Path::to_path_buf).unwrap_or_default() } else { PathBuf::from(&a.images) };
        let map = dir.join("System.map");
        if !d.load_system_map(&map.to_string_lossy()) {
            eprintln!("[rivet] no symbols ({} not found)", map.display());
        }
        d.repl()
    } else {
        m.run(a.limit)
    };
    out.borrow_mut().flush();
    if a.stats {
        print_stats(&m, t0.elapsed().as_secs_f64());
    }
    drop(console);
    match r {
        StopReason::Fail => {
            eprintln!("[rivet] the guest reported failure (code {})", m.fail_code());
            Ok(1)
        }
        StopReason::Reset => {
            eprintln!("[rivet] the guest requested a reset");
            Ok(0)
        }
        _ => Ok(0),
    }
}

/// riscv-tests: each binary reports through tohost: 1 is a pass, (n << 1) | 1 a failure of test n.
fn cmd_test(a: &Args) -> Result<i32, String> {
    let (mut pass, mut fail) = (0, 0);
    for path in &a.pos {
        let mut o = a.m.clone();
        o.firmware.clear();
        o.kernel.clear();
        o.disk.clear();
        o.ram_size = 64 << 20;
        o.deterministic = true;
        let result = (|| -> Result<String, String> {
            let mut m = Machine::new(&o)?;
            m.load_elf(path)?;
            let r = m.run(if a.limit == u64::MAX { 100_000_000 } else { a.limit });
            Ok(if r == StopReason::ToHost && m.tohost_value == 1 {
                "ok".to_string()
            } else if r == StopReason::ToHost {
                format!("FAIL (test {})", m.tohost_value >> 1)
            } else {
                format!("FAIL (no result after {} instructions, pc {:#x})", m.hart.instret, m.hart.pc)
            })
        })()
        .unwrap_or_else(|e| format!("FAIL ({e})"));
        let ok = result == "ok";
        if ok {
            pass += 1;
        } else {
            fail += 1;
        }
        if !ok || a.stats {
            let name = Path::new(path).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            println!("{name:<28} {result}");
        }
    }
    println!("{pass} passed, {fail} failed");
    Ok(if fail > 0 { 1 } else { 0 })
}

fn cmd_run(a: &Args) -> Result<i32, String> {
    if a.pos.len() != 1 {
        return Err("usage: rivet run <elf>".into());
    }
    let mut o = a.m.clone();
    o.firmware.clear();
    o.kernel.clear();
    o.disk.clear();
    let mut m = Machine::new(&o)?;
    let uart_in = m.hart.bus.uart.input();
    let quit = m.quit.clone();
    let console = Console::new(move |e| match e {
        Event::Byte(c) => uart_in.lock().unwrap().push_back(c),
        Event::Quit => quit.store(true, Ordering::Relaxed),
        _ => {}
    });
    let out = console.output();
    {
        let out = out.clone();
        m.hart.bus.uart.output = Some(Box::new(move |c| out.borrow_mut().write(c)));
    }
    m.load_elf(&a.pos[0])?;
    let t0 = Instant::now();
    let r = m.run(a.limit);
    out.borrow_mut().flush();
    if a.stats {
        print_stats(&m, t0.elapsed().as_secs_f64());
    }
    Ok(match r {
        StopReason::ToHost => (m.tohost_value != 1) as i32,
        StopReason::Fail => 1,
        _ => 0,
    })
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || argv[0] == "--help" || argv[0] == "-h" {
        print!("{USAGE}");
        std::process::exit(if argv.is_empty() { 1 } else { 0 });
    }
    let result = parse(&argv[1..]).and_then(|a| match argv[0].as_str() {
        "boot" => cmd_boot(&a, false),
        "debug" => cmd_boot(&a, true),
        "test" => cmd_test(&a),
        "run" => cmd_run(&a),
        other => Err(format!("unknown command {other}")),
    });
    match result {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
