// NTSTATUS values used by WinDroid's user-mode NT kernel handlers.
//
// Values are taken from the Windows SDK's shared/ntstatus.h and are part of
// the stable Windows ABI. NTSTATUS is a 32-bit signed value; handlers return
// it zero-extended in a 64-bit register (the guest reads the low 32 bits).
#pragma once

#include <cstdint>

namespace windroid {

inline constexpr std::uint32_t kStatusSuccess = 0x00000000u;
inline constexpr std::uint32_t kStatusNotImplemented = 0xC0000002u;
inline constexpr std::uint32_t kStatusInvalidInfoClass = 0xC0000003u;
inline constexpr std::uint32_t kStatusInfoLengthMismatch = 0xC0000004u;
inline constexpr std::uint32_t kStatusAccessViolation = 0xC0000005u;
inline constexpr std::uint32_t kStatusInvalidHandle = 0xC0000008u;
inline constexpr std::uint32_t kStatusInvalidParameter = 0xC000000Du;
inline constexpr std::uint32_t kStatusNoMemory = 0xC0000017u;
inline constexpr std::uint32_t kStatusConflictingAddresses = 0xC0000018u;
inline constexpr std::uint32_t kStatusInvalidSystemService = 0xC000001Cu;
inline constexpr std::uint32_t kStatusAlreadyCommitted = 0xC0000021u;
inline constexpr std::uint32_t kStatusAccessDenied = 0xC0000022u;
inline constexpr std::uint32_t kStatusBufferTooSmall = 0xC0000023u;
inline constexpr std::uint32_t kStatusObjectNameInvalid = 0xC0000033u;
inline constexpr std::uint32_t kStatusObjectNameNotFound = 0xC0000034u;
inline constexpr std::uint32_t kStatusObjectNameCollision = 0xC0000035u;
inline constexpr std::uint32_t kStatusNotCommitted = 0xC000002Du;
inline constexpr std::uint32_t kStatusInvalidPageProtection = 0xC0000045u;
inline constexpr std::uint32_t kStatusFreeVmNotAtBase = 0xC000009Fu;
inline constexpr std::uint32_t kStatusMemoryNotAllocated = 0xC00000A0u;
inline constexpr std::uint32_t kStatusNotSupported = 0xC00000BBu;
inline constexpr std::uint32_t kStatusInvalidAddress = 0xC0000141u;
inline constexpr std::uint32_t kStatusNotFound = 0xC0000225u;

}  // namespace windroid
