//! Large blocks of host memory straight from the OS: guest RAM (zero-filled and committed lazily, so a
//! big RAM costs only what the guest touches) and the JIT's executable code buffer.

pub struct HostMem {
    ptr: *mut u8,
    size: usize,
}

// The memory is plain bytes owned by this value.
unsafe impl Send for HostMem {}

#[cfg(windows)]
mod os {
    use std::ffi::c_void;
    pub const MEM_COMMIT: u32 = 0x1000;
    pub const MEM_RESERVE: u32 = 0x2000;
    pub const MEM_RELEASE: u32 = 0x8000;
    pub const PAGE_READWRITE: u32 = 0x04;
    pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    #[link(name = "kernel32")]
    extern "system" {
        pub fn VirtualAlloc(addr: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
        pub fn VirtualFree(addr: *mut c_void, size: usize, kind: u32) -> i32;
    }
}

impl HostMem {
    /// Allocates `size` zeroed bytes, executable if `exec`. Returns None when the OS refuses.
    pub fn new(size: usize, exec: bool) -> Option<HostMem> {
        #[cfg(windows)]
        let ptr = unsafe {
            let prot = if exec { os::PAGE_EXECUTE_READWRITE } else { os::PAGE_READWRITE };
            os::VirtualAlloc(std::ptr::null_mut(), size, os::MEM_RESERVE | os::MEM_COMMIT, prot) as *mut u8
        };
        #[cfg(unix)]
        let ptr = unsafe {
            let mut prot = libc::PROT_READ | libc::PROT_WRITE;
            if exec {
                prot |= libc::PROT_EXEC;
            }
            let p = libc::mmap(std::ptr::null_mut(), size, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE, -1, 0);
            if p == libc::MAP_FAILED {
                std::ptr::null_mut()
            } else {
                p as *mut u8
            }
        };
        if ptr.is_null() {
            None
        } else {
            Some(HostMem { ptr, size })
        }
    }

    #[inline(always)]
    pub fn ptr(&self) -> *mut u8 {
        self.ptr
    }
    pub fn size(&self) -> usize {
        self.size
    }
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.size) }
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.size) }
    }
}

impl Drop for HostMem {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            os::VirtualFree(self.ptr as *mut _, 0, os::MEM_RELEASE);
        }
        #[cfg(unix)]
        unsafe {
            libc::munmap(self.ptr as *mut _, self.size);
        }
    }
}
