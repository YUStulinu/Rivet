#include "console.h"

#include <cstdio>

#if defined(_WIN32)
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace rivet {

#if !defined(_WIN32)
static termios g_saved_termios;
#endif

Console::Console(std::function<void(u8)> on_input, std::function<void()> on_quit, std::function<void()> on_break, std::function<void()> on_eof)
    : on_input_(std::move(on_input)), on_quit_(std::move(on_quit)), on_break_(std::move(on_break)), on_eof_(std::move(on_eof)) {
#if defined(_WIN32)
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    if (GetConsoleMode(in, &mode)) {
        interactive_ = true;
        saved_in_ = mode;
        SetConsoleMode(in, ENABLE_VIRTUAL_TERMINAL_INPUT);  // raw: no line editing, echo or Ctrl-C handling
    }
    if (GetConsoleMode(out, &mode)) {
        saved_out_ = mode;
        SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN);
    }
#else
    if (isatty(0)) {
        interactive_ = true;
        tcgetattr(0, &g_saved_termios);
        termios raw = g_saved_termios;
        cfmakeraw(&raw);
        raw.c_oflag |= OPOST;
        tcsetattr(0, TCSANOW, &raw);
    }
#endif
    thread_ = std::thread([this] { reader(); });
    thread_.detach();  // blocked in a read; it ends with the process
}

Console::~Console() {
    stop_ = true;
    flush();
#if defined(_WIN32)
    if (interactive_) SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), saved_in_);
    if (saved_out_) SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), saved_out_);
#else
    if (interactive_) tcsetattr(0, TCSANOW, &g_saved_termios);
#endif
}

void Console::reader() {
    bool escape = false;
    while (!stop_) {
        char c;
#if defined(_WIN32)
        DWORD got = 0;
        if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), &c, 1, &got, nullptr) || got == 0) break;
#else
        if (::read(0, &c, 1) != 1) break;
#endif
        if (interactive_) {
            if (escape) {
                escape = false;
                if (c == 'x' || c == 'X') {
                    on_quit_();
                    return;
                }
                if ((c == 'b' || c == 'B') && on_break_) {
                    on_break_();
                    continue;
                }
                if (c != 1) continue;  // Ctrl-A Ctrl-A sends a literal Ctrl-A
            } else if (c == 1) {
                escape = true;
                continue;
            }
        }
        // The guest expects a carriage return for Enter.
        if (!interactive_ && c == '\n') c = '\r';
        on_input_(u8(c));
    }
    if (on_eof_) on_eof_();
}

void Console::write(u8 c) {
    buf_[n_++] = char(c);
    if (n_ == sizeof(buf_) || c == '\n') flush();
}

void Console::flush() {
    if (!n_) return;
    std::fwrite(buf_, 1, n_, stdout);
    std::fflush(stdout);
    n_ = 0;
}

}  // namespace rivet
