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
    // `on_input` gets each byte typed (or piped in); `on_quit` the Ctrl-A x escape.
    Console(std::function<void(u8)> on_input, std::function<void()> on_quit);
    ~Console();
    void write(u8 c);
    void flush();

private:
    void reader();
    std::function<void(u8)> on_input_;
    std::function<void()> on_quit_;
    std::thread thread_;
    std::atomic<bool> stop_{false};
    char buf_[4096];
    size_t n_ = 0;
    bool interactive_ = false;
    unsigned long saved_in_ = 0, saved_out_ = 0;
};

}  // namespace rivet
