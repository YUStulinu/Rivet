// The host terminal as the guest's serial console: raw keyboard input on a background thread (Ctrl-A x
// quits, as in QEMU) and buffered output.
#pragma once

#include <atomic>
#include <functional>
#include <thread>

#include "common.h"

namespace rivet {

class Console {
public:
    // `on_input` gets each byte typed (or piped in); `on_quit` the Ctrl-A x escape and `on_break` Ctrl-A b.
    // `on_eof` is called when piped input ends.
    Console(std::function<void(u8)> on_input, std::function<void()> on_quit, std::function<void()> on_break = nullptr,
            std::function<void()> on_eof = nullptr);
    bool interactive() const { return interactive_; }
    ~Console();
    void write(u8 c);
    void flush();

private:
    void reader();
    std::function<void(u8)> on_input_;
    std::function<void()> on_quit_, on_break_, on_eof_;
    std::thread thread_;
    std::atomic<bool> stop_{false};
    char buf_[4096];
    size_t n_ = 0;
    bool interactive_ = false;
    unsigned long saved_in_ = 0, saved_out_ = 0;
};

}  // namespace rivet
