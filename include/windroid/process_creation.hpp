// NtCreateUserProcess (ARM64) fail-closed decode and argument-validation gate.
//
// Status: M1 scaffold. The real service (process creation, WP1 in
// docs/research/smss-boot-map.md) does not exist yet. This module decodes the
// 11-argument ARM64 ABI that the real Windows 11 ARM64 build 26300 ntdll
// passes from RtlCreateUserProcessEx, validates the nested user-mode
// structures, and then stops: it never creates a process or a thread, never
// opens or maps the image section, never copies process parameters, never
// writes ProcessHandle / ThreadHandle, and answers every structurally valid
// call with STATUS_NOT_IMPLEMENTED (0xC0000002). No path returns
// STATUS_SUCCESS.
//
// Evidence for the layout (all from the trace and the real binaries, see
// docs/research/smss-boot-map.md and docs/research/process-creation.md):
//   * Event 477: smss.exe -> ntdll!RtlCreateUserProcessEx (RVA 0x10f2b0) ->
//     internal helper 0x1801110d0 -> NtCreateUserProcess. Arguments:
//       x0 = PHANDLE ProcessHandle      x1 = PHANDLE ThreadHandle
//       x2 = ProcessDesiredAccess (0x02000000 = MAXIMUM_ALLOWED)
//       x3 = ThreadDesiredAccess  (0x02000000 = MAXIMUM_ALLOWED)
//       x4 = POBJECT_ATTRIBUTES Process x5 = POBJECT_ATTRIBUTES Thread
//       w6 = ProcessFlags (0x1c4)       w7 = ThreadFlags (1, CREATE_SUSPENDED)
//     9th argument:  PRTL_USER_PROCESS_PARAMETERS at [sp+0x00] (0x2106f90)
//     10th argument: PPS_CREATE_INFO              at [sp+0x08] (0x7ffbf038)
//     11th argument: PPS_ATTRIBUTE_LIST           at [sp+0x10] (0x7ffbf090)
//     (AAPCS64: arguments 9-11 are stack qwords, NOT registers x8..x10. The
//     struct fields below are named after those stack slots.)
//   * PS_CREATE_INFO at 0x7ffbf038: Size=0x58, State=PsCreateInitialState(0),
//     InitFlags=0x4 at +0x10, AdditionalFileAccess=0 at +0x14.
//   * PS_ATTRIBUTE_LIST at 0x7ffbf090: TotalLength=0xa8 = 8 + 5*32; entries
//     {0x10003,0x10,0x7ffbf588,0} (ClientId output), {0x6,0x40,0x7ffbf598,0}
//     (ImageInfo output), {0x20005,0x38,0x21064d0,0} (ImageName input),
//     {0x2000a,8,0x7ffbefc8,0} (StdHandleInfo input), {0x60011,1,0x61,0}
//     (INPUT|ADDITIVE inline value 0x61).
//   * ProcessParameters at 0x2106f90: ImagePathName at +0x60
//     {Length=0x38, MaximumLength=0x3a, Buffer=0x21075e8}, CommandLine at
//     +0x70 {Length=0x5e, MaximumLength=0x60, Buffer=0x2107628}, Environment
//     at +0x80. The image path is "C:\\Windows\\System32\\smss.exe"; the
//     command line is "C:\\Windows\\System32\\smss.exe 10000008 10000004 ".
//
// The gate is deliberately stricter than what is known about the real kernel
// where its exact behaviour could not be observed on this build. The rules
// below are this module's contract (tested in
// tests/test_process_creation.cpp). In particular the following are NOT
// claimed to be the kernel's own error codes:
//   * output pointers, PROCESS_PARAMETERS / PS_CREATE_INFO / attribute-list
//     pointers and buffers: unreadable/unwritable/null -> STATUS_ACCESS_VIOLATION
//   * PS_CREATE_INFO.Size != 0x58 or State != 0 -> STATUS_INVALID_PARAMETER
//   * OBJECT_ATTRIBUTES.Length != 0x30 -> STATUS_INVALID_PARAMETER
//   * malformed PS_ATTRIBUTE_LIST.TotalLength / entry flags / attribute
//     number / sizes / UNICODE_STRING lengths -> STATUS_INVALID_PARAMETER
//   * per-attribute exact sizes (for example ClientId == 0x10) are NOT
//     enforced; only the generic list/flag/buffer rules are.
//   * NULL ProcessObjectAttributes / ThreadObjectAttributes are accepted as
//     "absent" (ntdll always passes them; the kernel treats them as optional).
//   * ProcessFlags / ThreadFlags / desired access are recorded, not validated;
//     every accepted call still returns STATUS_NOT_IMPLEMENTED. The real
//     service must interpret PROCESS_CREATE_FLAGS (0x4 inherit handles, 0x40
//     protected process, 0x80 create session, 0x100 inherit from parent) and
//     reject what it cannot honour. 0x02000000 is MAXIMUM_ALLOWED, not
//     PROCESS_ALL_ACCESS / THREAD_ALL_ACCESS.
//   * ReturnLength is probed writable for EVERY attribute that supplies one,
//     including input/additive ones where the kernel likely ignores it: this
//     is stricter than the kernel (gate policy). M1 only bounds each output to
//     1..0x10000 bytes; the real service must write the exact sizes there
//     (ClientId 0x10, ImageInfo 0x40) and enforce them.
//   * OBJECT_ATTRIBUTES values (RootDirectory / ObjectName /
//     SecurityDescriptor / SecurityQualityOfService) are recorded raw and are
//     neither probed nor interpreted.
//   * PS_ATTRIBUTE numbers 0..32 are accepted structurally (gate accept-range,
//     see kPsAttributeMaximumNumber). Only PsAttributeImageName (5) is decoded
//     semantically; every other attribute is validated for flags, size and
//     buffer accessibility only.
//
// Nothing here is a substitute for WP1: when real process creation lands, this
// gate is replaced, not extended with fake success paths.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "windroid/nt_status.hpp"

namespace windroid {

// ---- ABI sizes, offsets and masks observed for build 26300 (ARM64) ---------

// sizeof(PS_CREATE_INFO) on 64-bit Windows (0x58); State is at +0x08, the
// InitState union begins at +0x10: ULONG InitFlags, ACCESS_MASK
// AdditionalFileAccess.
inline constexpr std::uint64_t kPsCreateInfoSize = 0x58;
inline constexpr std::uint64_t kPsCreateInfoStateOffset = 0x08;
inline constexpr std::uint64_t kPsCreateInfoInitFlagsOffset = 0x10;
inline constexpr std::uint64_t kPsCreateInfoAdditionalFileAccessOffset = 0x14;
inline constexpr std::uint32_t kPsCreateInitialState = 0;

// sizeof(OBJECT_ATTRIBUTES) on ARM64 (0x30).
inline constexpr std::uint64_t kObjectAttributesSize = 0x30;
inline constexpr std::uint64_t kObjectAttributesLengthOffset = 0x00;
inline constexpr std::uint64_t kObjectAttributesRootDirectoryOffset = 0x08;
inline constexpr std::uint64_t kObjectAttributesObjectNameOffset = 0x10;
inline constexpr std::uint64_t kObjectAttributesAttributesOffset = 0x18;
inline constexpr std::uint64_t kObjectAttributesSecurityDescriptorOffset = 0x20;
inline constexpr std::uint64_t kObjectAttributesSecurityQualityOfServiceOffset = 0x28;

// PS_ATTRIBUTE_LIST: ULONG_PTR TotalLength at +0x00 (8 bytes on ARM64),
// then PS_ATTRIBUTE entries of 32 bytes:
//   +0x00 ULONG_PTR Attribute; +0x08 SIZE_T Size; +0x10 PVOID Value;
//   +0x18 PSIZE_T ReturnLength.
inline constexpr std::uint64_t kPsAttributeListTotalLengthOffset = 0x00;
inline constexpr std::uint64_t kPsAttributeListHeaderSize = 0x08;
inline constexpr std::uint64_t kPsAttributeEntrySize = 0x20;

// PS_ATTRIBUTE flags (high 16 bits of Attribute); low 16 bits are the number.
inline constexpr std::uint32_t kPsAttributeThread = 0x00010000u;
inline constexpr std::uint32_t kPsAttributeInput = 0x00020000u;
inline constexpr std::uint32_t kPsAttributeAdditive = 0x00040000u;
inline constexpr std::uint32_t kPsAttributeFlagMask = 0x00070000u;
inline constexpr std::uint32_t kPsAttributeNumberMask = 0x0000FFFFu;
// Highest attribute number this gate accepts structurally: 0x20 (32) is
// SveVectorLength on Windows 11 24H2+. This is the gate's accept-range policy,
// not a claim that the kernel rejects higher numbers; numbers above the highest
// known PS_ATTRIBUTE_NUMBER value are treated as malformed here. Build 26300's
// RtlCreateUserProcessEx only emits numbers in 0..19 (observed: 0, 1, 2, 3, 5,
// 6, 10, 13, 17, 18, 19); the largest number in the observed smss call is 17.
// 0x0d is PreferredNode and 0x0e is IdealProcessor; neither is a DLL-name
// string attribute. The only string path attribute is 0x05 ImageName.
inline constexpr std::uint32_t kPsAttributeMaximumNumber = 32;

// Observed PS_ATTRIBUTE_NUMBER values (names only; the gate does not require
// any particular attribute to be present).
inline constexpr std::uint32_t kPsAttributeParentProcess = 0;
inline constexpr std::uint32_t kPsAttributeClientId = 3;
inline constexpr std::uint32_t kPsAttributeImageName = 5;
inline constexpr std::uint32_t kPsAttributeImageInfo = 6;
inline constexpr std::uint32_t kPsAttributeStdHandleInfo = 10;
inline constexpr std::uint32_t kPsAttributeProtectionLevel = 17;

// RTL_USER_PROCESS_PARAMETERS header fields read by this gate. Layout matches
// the real block built by RtlCreateProcessParametersEx (and the host's own
// builder in host/src/wnrealinit.cpp): MaximumLength +0x00, Length +0x04,
// Flags +0x08, CurrentDirectory.DosPath +0x38, DllPath +0x50,
// ImagePathName +0x60, CommandLine +0x70, Environment +0x80.
inline constexpr std::uint64_t kProcessParametersMinimumHeaderSize = 0x88;
inline constexpr std::uint64_t kProcessParametersMaximumLengthOffset = 0x00;
inline constexpr std::uint64_t kProcessParametersLengthOffset = 0x04;
inline constexpr std::uint64_t kProcessParametersFlagsOffset = 0x08;
inline constexpr std::uint64_t kProcessParametersCurrentDirectoryOffset = 0x38;
inline constexpr std::uint64_t kProcessParametersDllPathOffset = 0x50;
inline constexpr std::uint64_t kProcessParametersImagePathNameOffset = 0x60;
inline constexpr std::uint64_t kProcessParametersCommandLineOffset = 0x70;
inline constexpr std::uint64_t kProcessParametersEnvironmentOffset = 0x80;

// UNICODE_STRING: USHORT Length (+0x00), USHORT MaximumLength (+0x02),
// PWSTR Buffer (+0x08).
inline constexpr std::uint64_t kUnicodeStringSize = 0x10;
inline constexpr std::uint64_t kUnicodeStringLengthOffset = 0x00;
inline constexpr std::uint64_t kUnicodeStringMaximumLengthOffset = 0x02;
inline constexpr std::uint64_t kUnicodeStringBufferOffset = 0x08;

// Defensive gate limits (not ABI constants). A span larger than these is
// rejected as malformed rather than read or logged.
inline constexpr std::uint64_t kMaxUnicodeStringBytes = 0x10000;
inline constexpr std::uint64_t kMaxAttributeBufferBytes = 0x10000;
inline constexpr std::uint64_t kMaxAttributeListTotalLength = 0x1000;
inline constexpr std::uint64_t kMaxAttributeValueSize = 8;  // one scalar, ADDITIVE

// OBJECT_ATTRIBUTES::Attributes value observed on both smss OBJECT_ATTRIBUTES.
// Raw value recorded; interpretation (OBJ_INHERIT / OBJ_CASE_INSENSITIVE /
// OBJ_KERNEL_HANDLE ...) is left to the real implementation.
inline constexpr std::uint32_t kSmssObjectAttributes = 0x200u;

// ---- Guest memory access ---------------------------------------------------

// Access to the calling guest's address space. Implementations must never
// fault on invalid pointers: an unreadable/unwritable range is reported as
// false and the gate maps that to STATUS_ACCESS_VIOLATION.
class ProcessCreationMemory {
public:
    virtual ~ProcessCreationMemory() = default;

    // True when every byte of [address, address + size) is committed readable
    // guest memory. `size` is non-zero for every call made by the gate.
    virtual bool readable(std::uint64_t address, std::size_t size) const = 0;

    // True when every byte of [address, address + size) could be stored by a
    // later successful service (committed, write access, no guard page).
    virtual bool writable(std::uint64_t address, std::size_t size) const = 0;

    // Copies `size` bytes from guest memory; returns false when the range is
    // not readable. Must not fault.
    virtual bool read(std::uint64_t address, void* destination, std::size_t size) const = 0;
};

// PAGE_* protection predicate for adapters backed by an AddressSpace (same bit
// values as address_space.hpp kPage* and Windows PAGE_*). A guard page raises
// on any access, PAGE_NOACCESS (0x01) denies, and execute-only (0x10) is not
// readable. Non-access attribute bits (GUARD 0x100, NOCACHE 0x200,
// WRITECOMBINE 0x400) do not grant access. Callers remain responsible for
// checking that the region is committed.
inline constexpr std::uint32_t kProtectionGuard = 0x100u;
inline constexpr std::uint32_t kReadableProtectionBits = 0xEEu;  // RO|RW|WC|XR|XRW|XWC
inline constexpr std::uint32_t kWritableProtectionBits = 0xCCu;  // RW|WC|XRW|XWC

inline bool protection_allows_read(std::uint32_t protection) noexcept {
    return (protection & kProtectionGuard) == 0 && (protection & kReadableProtectionBits) != 0;
}

inline bool protection_allows_write(std::uint32_t protection) noexcept {
    return (protection & kProtectionGuard) == 0 && (protection & kWritableProtectionBits) != 0;
}

// ---- Raw ARM64 call arguments ---------------------------------------------

// NtCreateUserProcess raw arguments. The first eight come from the trap frame
// (x0..x7); arguments 9-11 are stack qwords at [sp+0x00], [sp+0x08],
// [sp+0x10] (AAPCS64). host/src/wnrealinit.cpp fills this from
// SyscallCall::arguments[0..7] plus three qwords read from the guest SP.
struct NtCreateUserProcessArguments {
    std::uint64_t process_handle = 0;            // x0: PHANDLE (output)
    std::uint64_t thread_handle = 0;             // x1: PHANDLE (output)
    std::uint64_t process_desired_access = 0;    // x2: ACCESS_MASK
    std::uint64_t thread_desired_access = 0;     // x3: ACCESS_MASK
    std::uint64_t process_object_attributes = 0; // x4: POBJECT_ATTRIBUTES or 0
    std::uint64_t thread_object_attributes = 0;  // x5: POBJECT_ATTRIBUTES or 0
    std::uint64_t process_flags = 0;             // w6: PROCESS_CREATE_FLAGS (low 32 bits used)
    std::uint64_t thread_flags = 0;              // w7: THREAD_CREATE_FLAGS (low 32 bits used)
    std::uint64_t process_parameters = 0;        // 9th argument: [sp+0x00]
    std::uint64_t create_info = 0;               // 10th argument: [sp+0x08]
    std::uint64_t attribute_list = 0;            // 11th argument: [sp+0x10]
    // False when [sp+0x00, sp+0x18) could not be read at the trap. The decoder
    // then answers STATUS_ACCESS_VIOLATION instead of guessing the stack
    // arguments.
    bool stack_arguments_readable = true;
};

// ---- Decoded snapshots -----------------------------------------------------

struct NtObjectAttributesSnapshot {
    bool present = false;
    std::uint32_t length = 0;             // +0x00 (ULONG)
    std::uint64_t root_directory = 0;     // +0x08
    std::uint64_t object_name = 0;        // +0x10
    std::uint32_t attributes = 0;         // +0x18 (ULONG)
    std::uint64_t security_descriptor = 0;        // +0x20
    std::uint64_t security_quality_of_service = 0; // +0x28
};

struct NtCreateUserProcessAttribute {
    std::uint32_t raw_number_and_flags = 0;  // low 32 bits of Attribute
    std::uint32_t number = 0;                // low 16 bits of Attribute
    std::uint32_t flags = 0;                 // high bits: Thread | Input | Additive
    std::uint64_t size = 0;                  // Size
    std::uint64_t value = 0;                 // Value (pointer, or inline scalar for ADDITIVE)
    std::uint64_t return_length = 0;         // ReturnLength (PSIZE_T), 0 when unused
};

// Result of decode_nt_create_user_process(). `accepted == true` means every
// structural check passed and the service still stopped with
// kStatusNotImplemented; `accepted == false` means the call was rejected with
// `status` and nothing was read beyond what validation needed.
struct NtCreateUserProcessDecode {
    std::uint32_t status = kStatusNotImplemented;
    bool accepted = false;
    std::string failure;  // empty when accepted

    // Raw arguments echoed for diagnostics.
    std::uint64_t process_handle_pointer = 0;
    std::uint64_t thread_handle_pointer = 0;
    std::uint64_t process_desired_access = 0;
    std::uint64_t thread_desired_access = 0;
    std::uint32_t process_flags = 0;
    std::uint32_t thread_flags = 0;
    NtObjectAttributesSnapshot process_object_attributes;
    NtObjectAttributesSnapshot thread_object_attributes;

    // PS_CREATE_INFO (input state).
    std::uint64_t create_info_pointer = 0;
    std::uint64_t create_info_size = 0;
    std::uint32_t create_info_state = 0;
    std::uint32_t create_info_init_flags = 0;
    std::uint32_t create_info_additional_file_access = 0;

    // PS_ATTRIBUTE_LIST (input entries; validated, never written).
    std::uint64_t attribute_list_pointer = 0;
    std::uint64_t attribute_list_total_length = 0;
    std::vector<NtCreateUserProcessAttribute> attributes;

    // RTL_USER_PROCESS_PARAMETERS (read live at the trap; never freed or
    // reused after the call the way the host's end-of-run dumps are).
    std::uint64_t process_parameters_pointer = 0;
    std::uint32_t process_parameters_maximum_length = 0;
    std::uint32_t process_parameters_length = 0;
    std::uint32_t process_parameters_flags = 0;
    std::u16string image_path;        // ImagePathName
    std::u16string command_line;      // CommandLine
    std::u16string current_directory; // CurrentDirectory.DosPath (may be empty)
    std::u16string dll_path;          // DllPath (may be empty)
    std::uint64_t environment = 0;    // Environment pointer (not dereferenced)

    // PsAttributeImageName (INPUT, number 5), when present.
    bool image_name_attribute_present = false;
    std::u16string image_name_attribute;
    // True when the attribute text equals ImagePathName. A mismatch is
    // reported, not rejected: real callers always agree, and the gate will
    // not guess which one a kernel would prefer.
    bool image_name_matches_parameters = false;
};

// ---- Gate ------------------------------------------------------------------

// Decodes and validates one NtCreateUserProcess call. Never writes to guest
// memory and never returns STATUS_SUCCESS:
//   * structurally valid (smss-shaped) call -> accepted=true, status=0xC0000002
//   * malformed call -> accepted=false, status=0xC0000005 / 0xC000000D and a
//     non-empty failure description.
// The gate order is: stack arguments; output handle pointers;
// RTL_USER_PROCESS_PARAMETERS header; PS_CREATE_INFO (read, then
// Size/State); PS_ATTRIBUTE_LIST (TotalLength, readability, entries);
// OBJECT_ATTRIBUTES (process, then thread); process-parameter header
// invariants and strings; image-path completeness. See the .cpp for the
// exact per-field rules.
NtCreateUserProcessDecode decode_nt_create_user_process(
    const NtCreateUserProcessArguments& arguments, const ProcessCreationMemory& memory);

// Renders a decode for the host's WN_TRACE_CREATE_DECODE diagnostic. Every
// line starts with "[CREATE_DECODE]"; image paths and command lines are
// ASCII-escaped; the text ends with a newline. Returns a single rejection
// line when the call was not accepted.
std::string format_nt_create_user_process_decode(const NtCreateUserProcessDecode& decode);

}  // namespace windroid
