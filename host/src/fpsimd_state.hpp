// Portable helpers for the AArch64 FPSIMD record in a signal frame.
//
// Linux arm64 (and therefore Android arm64) stores the interrupted thread's
// FPSIMD state in an fpsimd_context record inside
// ucontext_t::uc_mcontext.__reserved.  The record is a chain entry:
//
//   struct _aarch64_ctx { u32 magic; u32 size; };        // 8 bytes
//   struct fpsimd_context {
//       struct _aarch64_ctx head;                        // magic 0x46508001
//       u32 fpsr; u32 fpcr;
//       __uint128_t vregs[32];                           // 512 bytes
//   };                                                   // 528 bytes
//
// The definitions above are the kernel UAPI layout verified against the NDK
// <asm/sigcontext.h>.  This header is deliberately free of <ucontext.h> and
// <signal.h> so the record codec and chain scanner can be unit-tested on any
// host, including the x86-64 Windows test build.
#pragma once

#include <cstddef>
#include <cstdint>

namespace windroid::host {

inline constexpr std::uint32_t kFpsimdMagic = 0x46508001u;
inline constexpr std::size_t kFpsimdRecordSize = 528;
inline constexpr std::size_t kFpsimdHeaderSize = 8;
inline constexpr std::size_t kFpsimdVregsOffset = 16;
// Both the kernel sigcontext and glibc/bionic mcontext_t reserve 4096 bytes.
inline constexpr std::size_t kSignalRecordAreaSize = 4096;

// One FPSIMD register file.  v[] holds v0..v31 as 64 little-endian 64-bit
// halves: v[2*i] is the low half of v(i), v[2*i+1] the high half.  fpsr/fpcr are
// stored separately so a caller can inspect them without decoding raw bytes.
struct FpsimdState {
    std::uint64_t v[64] = {};
    std::uint32_t fpsr = 0;
    std::uint32_t fpcr = 0;
    bool valid = false;
};

namespace detail {

inline std::uint32_t load_le32(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

inline std::uint64_t load_le64(const std::uint8_t* p) noexcept {
    return static_cast<std::uint64_t>(load_le32(p)) |
           (static_cast<std::uint64_t>(load_le32(p + 4)) << 32);
}

inline void store_le32(std::uint8_t* p, std::uint32_t value) noexcept {
    p[0] = static_cast<std::uint8_t>(value);
    p[1] = static_cast<std::uint8_t>(value >> 8);
    p[2] = static_cast<std::uint8_t>(value >> 16);
    p[3] = static_cast<std::uint8_t>(value >> 24);
}

inline void store_le64(std::uint8_t* p, std::uint64_t value) noexcept {
    store_le32(p, static_cast<std::uint32_t>(value));
    store_le32(p + 4, static_cast<std::uint32_t>(value >> 32));
}

}  // namespace detail

// Decodes exactly one fpsimd_context record that starts at `record`.  Returns
// false and leaves `out` cleared if the header or length does not match.
inline bool decode_fpsimd_record(const std::uint8_t* record, std::size_t size,
                                 FpsimdState& out) noexcept {
    out = FpsimdState{};
    if (record == nullptr || size < kFpsimdRecordSize) {
        return false;
    }
    if (detail::load_le32(record) != kFpsimdMagic ||
        detail::load_le32(record + 4) != kFpsimdRecordSize) {
        return false;
    }
    out.fpsr = detail::load_le32(record + 8);
    out.fpcr = detail::load_le32(record + 12);
    for (std::size_t i = 0; i < 64; ++i) {
        out.v[i] = detail::load_le64(record + kFpsimdVregsOffset + 8 * i);
    }
    out.valid = true;
    return true;
}

// Serialises `state` as an fpsimd_context record.  The caller owns the record
// area; `size` must be at least kFpsimdRecordSize.  Fails unless
// state.valid is set, so an all-zero "not captured" state is never written.
inline bool encode_fpsimd_record(const FpsimdState& state, std::uint8_t* record,
                                 std::size_t size) noexcept {
    if (record == nullptr || size < kFpsimdRecordSize || !state.valid) {
        return false;
    }
    detail::store_le32(record, kFpsimdMagic);
    detail::store_le32(record + 4, static_cast<std::uint32_t>(kFpsimdRecordSize));
    detail::store_le32(record + 8, state.fpsr);
    detail::store_le32(record + 12, state.fpcr);
    for (std::size_t i = 0; i < 64; ++i) {
        detail::store_le64(record + kFpsimdVregsOffset + 8 * i, state.v[i]);
    }
    return true;
}

// Walks the fpsiomd/extension record chain starting at the beginning of the
// signal record area (uc_mcontext.__reserved) and locates the fpsimd_context.
// Records are self-describing: each one starts with {magic, size} and the next
// record begins `size` bytes later; a zero magic terminates the chain.  Only
// the first FPSIMD record is returned.  On success filled `offset` is the byte
// offset of that record inside `area`.
inline bool find_fpsimd_record(const std::uint8_t* area, std::size_t area_size,
                               std::size_t& offset, FpsimdState& state) noexcept {
    offset = 0;
    state = FpsimdState{};
    if (area == nullptr) {
        return false;
    }
    std::size_t at = 0;
    while (at + kFpsimdHeaderSize <= area_size) {
        const std::uint32_t magic = detail::load_le32(area + at);
        const std::uint32_t size = detail::load_le32(area + at + 4);
        if (magic == kFpsimdMagic) {
            if (size != kFpsimdRecordSize || size > area_size - at) {
                return false;
            }
            if (!decode_fpsimd_record(area + at, size, state)) {
                return false;
            }
            offset = at;
            return true;
        }
        if (magic == 0 || size < kFpsimdHeaderSize || size > area_size - at) {
            return false;
        }
        at += size;
    }
    return false;
}

}  // namespace windroid::host
