//! Bit helpers and little-endian access to raw memory.

/// Sign-extends the low `width` bits of `x`.
#[inline(always)]
pub fn sext(x: u64, width: u32) -> i64 {
    ((x << (64 - width)) as i64) >> (64 - width)
}

/// Reads a little-endian value of `N` bytes (1, 2, 4 or 8) at `p`.
///
/// # Safety
/// `p` must be valid for reading `N` bytes.
#[inline(always)]
pub unsafe fn read_le<const N: usize>(p: *const u8) -> u64 {
    match N {
        1 => *p as u64,
        2 => u16::from_le(std::ptr::read_unaligned(p as *const u16)) as u64,
        4 => u32::from_le(std::ptr::read_unaligned(p as *const u32)) as u64,
        _ => u64::from_le(std::ptr::read_unaligned(p as *const u64)),
    }
}

/// Writes the low `N` bytes of `v` at `p`, little-endian.
///
/// # Safety
/// `p` must be valid for writing `N` bytes.
#[inline(always)]
pub unsafe fn write_le<const N: usize>(p: *mut u8, v: u64) {
    match N {
        1 => *p = v as u8,
        2 => std::ptr::write_unaligned(p as *mut u16, (v as u16).to_le()),
        4 => std::ptr::write_unaligned(p as *mut u32, (v as u32).to_le()),
        _ => std::ptr::write_unaligned(p as *mut u64, v.to_le()),
    }
}

pub fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
pub fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
pub fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
