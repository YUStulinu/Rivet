//! The host terminal as the guest's serial console: raw keyboard input on a background thread (Ctrl-A x
//! quits, as in QEMU; Ctrl-A b breaks into the debugger) and buffered output.

use std::cell::RefCell;
use std::io::{Read, Write};
use std::rc::Rc;

pub enum Event {
    Byte(u8),
    Quit,
    Break,
    /// Piped input has ended.
    Eof,
}

/// Console output, buffered until a newline or an explicit flush.
#[derive(Default)]
pub struct Output {
    buf: Vec<u8>,
}

impl Output {
    pub fn write(&mut self, c: u8) {
        self.buf.push(c);
        if c == b'\n' || self.buf.len() >= 4096 {
            self.flush();
        }
    }
    pub fn flush(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(&self.buf);
        let _ = out.flush();
        self.buf.clear();
    }
    /// Text from the emulator itself (the debugger), after the guest's pending output.
    pub fn print(&mut self, s: &str) {
        self.flush();
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(s.as_bytes());
        let _ = out.flush();
    }
}

#[cfg(windows)]
mod term {
    use std::ffi::c_void;
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_INPUT: u32 = 0x200;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x4;
    const DISABLE_NEWLINE_AUTO_RETURN: u32 = 0x8;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n: u32) -> *mut c_void;
        fn GetConsoleMode(h: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(h: *mut c_void, mode: u32) -> i32;
    }
    pub struct Saved {
        input: Option<u32>,
        output: Option<u32>,
    }
    /// Raw mode: no line editing, echo or Ctrl-C handling. Returns whether input is a terminal.
    pub fn enter_raw() -> (bool, Saved) {
        unsafe {
            let (hin, hout) = (GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE));
            let mut saved = Saved { input: None, output: None };
            let mut mode = 0u32;
            if GetConsoleMode(hin, &mut mode) != 0 {
                saved.input = Some(mode);
                SetConsoleMode(hin, ENABLE_VIRTUAL_TERMINAL_INPUT);
            }
            if GetConsoleMode(hout, &mut mode) != 0 {
                saved.output = Some(mode);
                SetConsoleMode(hout, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN);
            }
            (saved.input.is_some(), saved)
        }
    }
    pub fn leave_raw(s: &Saved) {
        unsafe {
            if let Some(m) = s.input {
                SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), m);
            }
            if let Some(m) = s.output {
                SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), m);
            }
        }
    }
}

#[cfg(unix)]
mod term {
    pub struct Saved(Option<libc::termios>);
    pub fn enter_raw() -> (bool, Saved) {
        unsafe {
            if libc::isatty(0) == 0 {
                return (false, Saved(None));
            }
            let mut t: libc::termios = std::mem::zeroed();
            libc::tcgetattr(0, &mut t);
            let saved = t;
            libc::cfmakeraw(&mut t);
            t.c_oflag |= libc::OPOST;
            libc::tcsetattr(0, libc::TCSANOW, &t);
            (true, Saved(Some(saved)))
        }
    }
    pub fn leave_raw(s: &Saved) {
        if let Some(t) = s.0 {
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, &t);
            }
        }
    }
}

pub struct Console {
    interactive: bool,
    saved: term::Saved,
    output: Rc<RefCell<Output>>,
}

impl Console {
    /// Starts reading the keyboard (or piped input); `handler` runs on the reader thread.
    pub fn new(mut handler: impl FnMut(Event) + Send + 'static) -> Console {
        let (interactive, saved) = term::enter_raw();
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin();
            let mut escape = false;
            let mut b = [0u8; 1];
            loop {
                match stdin.read(&mut b) {
                    Ok(1) => {}
                    _ => break,
                }
                let mut c = b[0];
                if interactive {
                    if escape {
                        escape = false;
                        match c {
                            b'x' | b'X' => {
                                handler(Event::Quit);
                                return;
                            }
                            b'b' | b'B' => {
                                handler(Event::Break);
                                continue;
                            }
                            1 => {} // Ctrl-A Ctrl-A sends a literal Ctrl-A
                            _ => continue,
                        }
                    } else if c == 1 {
                        escape = true;
                        continue;
                    }
                } else if c == b'\n' {
                    c = b'\r'; // the guest expects a carriage return for Enter
                }
                handler(Event::Byte(c));
            }
            handler(Event::Eof);
        });
        Console { interactive, saved, output: Rc::new(RefCell::new(Output::default())) }
    }

    pub fn interactive(&self) -> bool {
        self.interactive
    }
    pub fn output(&self) -> Rc<RefCell<Output>> {
        self.output.clone()
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        self.output.borrow_mut().flush();
        term::leave_raw(&self.saved);
    }
}
