//! Network backends for virtio-net (placeholder).

use std::collections::VecDeque;

pub trait NetBackend {
    /// A frame from the guest.
    fn send(&mut self, frame: Vec<u8>);
    /// Host-side work (sockets).
    fn poll(&mut self) {}
    fn queue(&mut self) -> &mut VecDeque<Vec<u8>>;
    fn has_frame(&mut self) -> bool {
        !self.queue().is_empty()
    }
    fn take_frame(&mut self) -> Vec<u8> {
        self.queue().pop_front().unwrap_or_default()
    }
}

struct Null(VecDeque<Vec<u8>>);
impl NetBackend for Null {
    fn send(&mut self, _: Vec<u8>) {}
    fn queue(&mut self) -> &mut VecDeque<Vec<u8>> {
        &mut self.0
    }
}

pub fn make_user_network() -> Box<dyn NetBackend> {
    Box::new(Null(VecDeque::new()))
}
