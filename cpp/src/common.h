// Basic types and bit helpers.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace rivet {

using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i8 = int8_t;
using i16 = int16_t;
using i32 = int32_t;
using i64 = int64_t;

#if defined(_MSC_VER)
#define RIVET_INLINE __forceinline
#define RIVET_NOINLINE __declspec(noinline)
#define RIVET_LIKELY(x) (x)
#define RIVET_UNLIKELY(x) (x)
#else
#define RIVET_INLINE inline __attribute__((always_inline))
#define RIVET_NOINLINE __attribute__((noinline))
#define RIVET_LIKELY(x) __builtin_expect(!!(x), 1)
#define RIVET_UNLIKELY(x) __builtin_expect(!!(x), 0)
#endif

// Bits [hi:lo] of x.
constexpr u64 bits(u64 x, int hi, int lo) { return (x >> lo) & ((hi - lo + 1 == 64) ? ~0ull : ((1ull << (hi - lo + 1)) - 1)); }
constexpr u64 bit(u64 x, int b) { return (x >> b) & 1; }
// Sign-extends the low `width` bits of x.
constexpr i64 sext(u64 x, int width) { return i64(x << (64 - width)) >> (64 - width); }

template <class T>
inline T load_le(const void* p) {
    T v;
    std::memcpy(&v, p, sizeof(T));
    return v;
}
template <class T>
inline void store_le(void* p, T v) {
    std::memcpy(p, &v, sizeof(T));
}

}  // namespace rivet
