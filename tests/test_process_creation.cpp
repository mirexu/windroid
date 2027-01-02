// Tests for the NtCreateUserProcess fail-closed decode gate (M1 scaffold).
//
// The "valid" fixture mirrors the real build-26300 call observed at event 477
// of the smss.exe trace (see docs/research/smss-boot-map.md and
// docs/research/process-creation.md): 11-argument ARM64 ABI, both
// OBJECT_ATTRIBUTES, PS_CREATE_INFO, a 5-entry PS_ATTRIBUTE_LIST and a live
// RTL_USER_PROCESS_PARAMETERS block. Addresses are relocated into one fake
// guest region; every other value (lengths, attributes, flags) matches the
// trace.
//
// The tests pin the contract:
//   * a valid smss-shaped call decodes completely and still answers
//     STATUS_NOT_IMPLEMENTED (0xC0000002) - never STATUS_SUCCESS;
//   * the gate never writes any guest memory (full byte snapshot compare);
//   * malformed pointers / structures are rejected with the documented
//     STATUS_ACCESS_VIOLATION (0xC0000005) or STATUS_INVALID_PARAMETER
//     (0xC000000D), and never with NOT_IMPLEMENTED or SUCCESS.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "framework.hpp"
#include "windroid/nt_status.hpp"
#include "windroid/process_creation.hpp"

namespace {

// ---- Fake guest memory -------------------------------------------------------

// One flat region [kBase, kBase + kSize). "Unmapped" memory is any address
// outside it; deny_read / deny_write carve out permission holes so the gate's
// probes and reads can be exercised without a real process.
class FakeMemory final : public windroid::ProcessCreationMemory {
public:
    static constexpr std::uint64_t kBase = 0x100000;
    static constexpr std::size_t kSize = 0x4000;

    FakeMemory() : bytes_(kSize, 0) {}

    void deny_read(std::uint64_t address, std::size_t size) { deny_read_.emplace_back(address, size); }
    void deny_write(std::uint64_t address, std::size_t size) { deny_write_.emplace_back(address, size); }

    std::uint8_t* data(std::uint64_t address) { return bytes_.data() + static_cast<std::size_t>(address - kBase); }

    std::vector<std::uint8_t> snapshot() const { return bytes_; }

    bool readable(std::uint64_t address, std::size_t size) const override {
        return covers(address, size, deny_read_);
    }

    bool writable(std::uint64_t address, std::size_t size) const override {
        return covers(address, size, deny_write_);
    }

    bool read(std::uint64_t address, void* destination, std::size_t size) const override {
        if (!readable(address, size)) {
            return false;
        }
        std::memcpy(destination, bytes_.data() + static_cast<std::size_t>(address - kBase), size);
        return true;
    }

private:
    using Range = std::pair<std::uint64_t, std::size_t>;

    static bool covers(std::uint64_t address, std::size_t size, const std::vector<Range>& denied) {
        if (size == 0 || address < kBase || address > kBase + kSize || size > kBase + kSize - address) {
            return false;
        }
        for (const Range& range : denied) {
            if (address < range.first + range.second && range.first < address + size) {
                return false;
            }
        }
        return true;
    }

    std::vector<std::uint8_t> bytes_;
    std::vector<Range> deny_read_;
    std::vector<Range> deny_write_;
};

// ---- Little-endian fixture writers --------------------------------------------

void put_u16(FakeMemory& memory, std::uint64_t address, std::uint16_t value) {
    memory.data(address)[0] = static_cast<std::uint8_t>(value & 0xff);
    memory.data(address)[1] = static_cast<std::uint8_t>((value >> 8) & 0xff);
}

void put_u32(FakeMemory& memory, std::uint64_t address, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i) {
        memory.data(address)[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xff);
    }
}

void put_u64(FakeMemory& memory, std::uint64_t address, std::uint64_t value) {
    for (std::size_t i = 0; i < 8; ++i) {
        memory.data(address)[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xff);
    }
}

std::uint64_t get_u64(const FakeMemory& memory, std::uint64_t address) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(memory.snapshot()[static_cast<std::size_t>(address - FakeMemory::kBase) + i])
                 << (8 * i);
    }
    return value;
}

void put_utf16(FakeMemory& memory, std::uint64_t address, std::u16string_view text) {
    for (std::size_t i = 0; i < text.size(); ++i) {
        put_u16(memory, address + 2 * i, static_cast<std::uint16_t>(text[i]));
    }
    put_u16(memory, address + 2 * text.size(), 0);  // NUL terminator, as in the trace
}

void put_unicode_string(FakeMemory& memory, std::uint64_t field, std::uint16_t length,
                        std::uint16_t maximum_length, std::uint64_t buffer) {
    put_u16(memory, field + 0x00, length);
    put_u16(memory, field + 0x02, maximum_length);
    put_u64(memory, field + 0x08, buffer);
}

// ---- Fixture layout (single fake guest region) --------------------------------

constexpr std::uint64_t kOut = FakeMemory::kBase + 0x100;
constexpr std::uint64_t kProcessHandlePointer = kOut + 0x08;
constexpr std::uint64_t kThreadHandlePointer = kOut + 0x10;
constexpr std::uint64_t kClientIdOutput = kOut + 0x18;
constexpr std::uint64_t kImageInfoOutput = kOut + 0x28;
constexpr std::uint64_t kProcessObjectAttributes = FakeMemory::kBase + 0x200;
constexpr std::uint64_t kThreadObjectAttributes = FakeMemory::kBase + 0x240;
constexpr std::uint64_t kCreateInfo = FakeMemory::kBase + 0x300;
constexpr std::uint64_t kAttributeList = FakeMemory::kBase + 0x400;
constexpr std::uint64_t kProcessParameters = FakeMemory::kBase + 0x600;
constexpr std::uint64_t kImageNameAttributeBuffer = FakeMemory::kBase + 0x900;
constexpr std::uint64_t kImagePathBuffer = FakeMemory::kBase + 0xA00;
constexpr std::uint64_t kCommandLineBuffer = FakeMemory::kBase + 0xB00;
constexpr std::uint64_t kCurrentDirectoryBuffer = FakeMemory::kBase + 0xC00;
constexpr std::uint64_t kDllPathBuffer = FakeMemory::kBase + 0xC40;
constexpr std::uint64_t kStdHandleInfoBuffer = FakeMemory::kBase + 0xD00;
constexpr std::uint64_t kReadOnlyScratch = FakeMemory::kBase + 0xE00;
constexpr std::uint64_t kUnmapped = 0x200000;  // outside the fake region
constexpr std::uint64_t kSentinel = 0xDEADBEEFCAFEBABEull;

constexpr std::u16string_view kImagePath = u"C:\\Windows\\System32\\smss.exe";                   // 28 chars
constexpr std::u16string_view kCommandLine = u"C:\\Windows\\System32\\smss.exe 10000008 10000004 ";  // 47 chars
constexpr std::u16string_view kCurrentDirectory = u"C:\\";                                   // 3 chars
constexpr std::u16string_view kDllPath = u"C:\\Windows\\System32";                           // 19 chars

void put_attribute(FakeMemory& memory, std::size_t index, std::uint64_t raw_attribute, std::uint64_t size,
                   std::uint64_t value, std::uint64_t return_length) {
    const std::uint64_t entry = kAttributeList + 0x08 + index * 0x20;
    put_u64(memory, entry + 0x00, raw_attribute);
    put_u64(memory, entry + 0x08, size);
    put_u64(memory, entry + 0x10, value);
    put_u64(memory, entry + 0x18, return_length);
}

// A valid call shaped like event 477: smss.exe -> RtlCreateUserProcessEx.
struct SmssCall {
    FakeMemory memory;
    windroid::NtCreateUserProcessArguments args{};

    SmssCall() {
        // Output buffer: sentinels the gate must never overwrite.
        put_u64(memory, kProcessHandlePointer, kSentinel);
        put_u64(memory, kThreadHandlePointer, kSentinel);
        put_u64(memory, kClientIdOutput, kSentinel);
        put_u64(memory, kImageInfoOutput, kSentinel);

        // Both OBJECT_ATTRIBUTES: {Length=0x30, Attributes=0x200, rest zero}.
        for (const std::uint64_t oa : {kProcessObjectAttributes, kThreadObjectAttributes}) {
            put_u32(memory, oa + 0x00, 0x30);
            put_u32(memory, oa + 0x18, 0x200);
        }

        // PS_CREATE_INFO: {Size=0x58, State=0, InitFlags=4, AdditionalFileAccess=0}.
        put_u64(memory, kCreateInfo + 0x00, 0x58);
        put_u32(memory, kCreateInfo + 0x08, 0);
        put_u32(memory, kCreateInfo + 0x10, 4);

        // String buffers (separate "heap" allocations).
        put_utf16(memory, kImageNameAttributeBuffer, kImagePath);
        put_utf16(memory, kImagePathBuffer, kImagePath);
        put_utf16(memory, kCommandLineBuffer, kCommandLine);
        put_utf16(memory, kCurrentDirectoryBuffer, kCurrentDirectory);
        put_utf16(memory, kDllPathBuffer, kDllPath);
        put_u32(memory, kStdHandleInfoBuffer, 2);  // StdHandleInfo: standard handles case 2

        // RTL_USER_PROCESS_PARAMETERS (live block; ntdll frees it right after
        // the call returns, which is why the trace's [CREATE] dump is stale).
        put_u32(memory, kProcessParameters + 0x00, 0x300);  // MaximumLength
        put_u32(memory, kProcessParameters + 0x04, 0x2A0);  // Length
        put_u32(memory, kProcessParameters + 0x08, 1);      // Flags
        put_unicode_string(memory, kProcessParameters + 0x38, 6, 8, kCurrentDirectoryBuffer);
        put_unicode_string(memory, kProcessParameters + 0x50, 38, 40, kDllPathBuffer);
        put_unicode_string(memory, kProcessParameters + 0x60, 56, 58, kImagePathBuffer);
        put_unicode_string(memory, kProcessParameters + 0x70, 94, 96, kCommandLineBuffer);
        put_u64(memory, kProcessParameters + 0x80, FakeMemory::kBase + 0x1F00);  // Environment (recorded only)

        // PS_ATTRIBUTE_LIST: TotalLength = 8 + 5*32 = 0xa8.
        put_u64(memory, kAttributeList + 0x00, 0xa8);
        put_attribute(memory, 0, 0x10003, 0x10, kClientIdOutput, 0);              // ClientId output
        put_attribute(memory, 1, 0x6, 0x40, kImageInfoOutput, 0);                 // ImageInfo output
        put_attribute(memory, 2, 0x20005, 0x38, kImageNameAttributeBuffer, 0);   // ImageName input
        put_attribute(memory, 3, 0x2000a, 8, kStdHandleInfoBuffer, 0);           // StdHandleInfo input
        put_attribute(memory, 4, 0x60011, 1, 0x61, 0);                           // ProtectionLevel inline

        // 11-argument ABI: x0..x7 in the trap frame, x8..x10 on the stack.
        args.process_handle = kProcessHandlePointer;
        args.thread_handle = kThreadHandlePointer;
        args.process_desired_access = 0x2000000;
        args.thread_desired_access = 0x2000000;
        args.process_object_attributes = kProcessObjectAttributes;
        args.thread_object_attributes = kThreadObjectAttributes;
        args.process_flags = 0x1c4;
        args.thread_flags = 1;
        args.process_parameters = kProcessParameters;
        args.create_info = kCreateInfo;
        args.attribute_list = kAttributeList;
        args.stack_arguments_readable = true;
    }
};

// Runs the gate and proves the guest memory is byte-for-byte unchanged.
windroid::NtCreateUserProcessDecode run_gate(SmssCall& call) {
    const std::vector<std::uint8_t> before = call.memory.snapshot();
    const windroid::NtCreateUserProcessDecode result =
        windroid::decode_nt_create_user_process(call.args, call.memory);
    WD_CHECK(before == call.memory.snapshot());
    return result;
}

void expect_rejected(SmssCall& call, std::uint32_t expected_status, const char* expected_fragment) {
    const windroid::NtCreateUserProcessDecode result = run_gate(call);
    WD_CHECK(!result.accepted);
    WD_CHECK_EQ(result.status, expected_status);
    WD_CHECK(!result.failure.empty());
    WD_CHECK(result.failure.find(expected_fragment) != std::string::npos);
    // Rejections never claim success and never claim "decoded, not implemented".
    WD_CHECK(result.status != windroid::kStatusSuccess);
    WD_CHECK(result.status != windroid::kStatusNotImplemented);
    // Raw arguments are still echoed for the log even when nothing decoded.
    WD_CHECK_EQ(result.process_handle_pointer, call.args.process_handle);
    WD_CHECK_EQ(result.thread_handle_pointer, call.args.thread_handle);
}

const std::uint32_t kAccessViolation = windroid::kStatusAccessViolation;    // 0xC0000005
const std::uint32_t kInvalidParameter = windroid::kStatusInvalidParameter;  // 0xC000000D

}  // namespace

// ---- Valid call: decodes, fails closed, writes nothing ------------------------

WD_TEST(process_creation_smss_call_decodes_and_stays_fail_closed) {
    SmssCall call;
    const windroid::NtCreateUserProcessDecode result = run_gate(call);
    WD_CHECK(result.accepted);
    WD_CHECK(result.failure.empty());
    WD_CHECK_EQ(result.status, windroid::kStatusNotImplemented);
    WD_CHECK_EQ(result.status, static_cast<std::uint32_t>(0xC0000002u));
    WD_CHECK(result.status != windroid::kStatusSuccess);

    // Output pointers were never touched (full snapshot compare also ran).
    WD_CHECK_EQ(get_u64(call.memory, kProcessHandlePointer), kSentinel);
    WD_CHECK_EQ(get_u64(call.memory, kThreadHandlePointer), kSentinel);
    WD_CHECK_EQ(get_u64(call.memory, kClientIdOutput), kSentinel);
    WD_CHECK_EQ(get_u64(call.memory, kImageInfoOutput), kSentinel);

    WD_CHECK_EQ(result.process_handle_pointer, kProcessHandlePointer);
    WD_CHECK_EQ(result.thread_handle_pointer, kThreadHandlePointer);
    WD_CHECK_EQ(result.process_desired_access, static_cast<std::uint64_t>(0x2000000));
    WD_CHECK_EQ(result.thread_desired_access, static_cast<std::uint64_t>(0x2000000));
    WD_CHECK_EQ(result.process_flags, static_cast<std::uint32_t>(0x1c4));
    WD_CHECK_EQ(result.thread_flags, static_cast<std::uint32_t>(1));

    // OBJECT_ATTRIBUTES
    WD_CHECK(result.process_object_attributes.present);
    WD_CHECK_EQ(result.process_object_attributes.length, static_cast<std::uint32_t>(0x30));
    WD_CHECK_EQ(result.process_object_attributes.attributes, static_cast<std::uint32_t>(0x200));
    WD_CHECK_EQ(result.process_object_attributes.object_name, static_cast<std::uint64_t>(0));
    WD_CHECK(result.thread_object_attributes.present);
    WD_CHECK_EQ(result.thread_object_attributes.length, static_cast<std::uint32_t>(0x30));
    WD_CHECK_EQ(result.thread_object_attributes.attributes, static_cast<std::uint32_t>(0x200));

    // PS_CREATE_INFO
    WD_CHECK_EQ(result.create_info_pointer, kCreateInfo);
    WD_CHECK_EQ(result.create_info_size, static_cast<std::uint64_t>(0x58));
    WD_CHECK_EQ(result.create_info_state, static_cast<std::uint32_t>(0));
    WD_CHECK_EQ(result.create_info_init_flags, static_cast<std::uint32_t>(4));
    WD_CHECK_EQ(result.create_info_additional_file_access, static_cast<std::uint32_t>(0));

    // PS_ATTRIBUTE_LIST: 5 entries, decoded in order with observed constants.
    WD_CHECK_EQ(result.attribute_list_pointer, kAttributeList);
    WD_CHECK_EQ(result.attribute_list_total_length, static_cast<std::uint64_t>(0xa8));
    WD_CHECK_EQ(result.attributes.size(), static_cast<std::size_t>(5));
    if (result.attributes.size() == 5) {
        const windroid::NtCreateUserProcessAttribute& client_id = result.attributes[0];
        WD_CHECK_EQ(client_id.raw_number_and_flags, static_cast<std::uint32_t>(0x10003));
        WD_CHECK_EQ(client_id.number, static_cast<std::uint32_t>(3));
        WD_CHECK_EQ(client_id.flags, static_cast<std::uint32_t>(0x1));  // THREAD
        WD_CHECK_EQ(client_id.size, static_cast<std::uint64_t>(0x10));
        WD_CHECK_EQ(client_id.value, kClientIdOutput);  // out+0x18, like 0x7ffbf588
        WD_CHECK_EQ(client_id.return_length, static_cast<std::uint64_t>(0));

        const windroid::NtCreateUserProcessAttribute& image_info = result.attributes[1];
        WD_CHECK_EQ(image_info.raw_number_and_flags, static_cast<std::uint32_t>(0x6));
        WD_CHECK_EQ(image_info.number, static_cast<std::uint32_t>(6));
        WD_CHECK_EQ(image_info.flags, static_cast<std::uint32_t>(0));
        WD_CHECK_EQ(image_info.size, static_cast<std::uint64_t>(0x40));
        WD_CHECK_EQ(image_info.value, kImageInfoOutput);  // out+0x28, like 0x7ffbf598

        const windroid::NtCreateUserProcessAttribute& image_name = result.attributes[2];
        WD_CHECK_EQ(image_name.raw_number_and_flags, static_cast<std::uint32_t>(0x20005));
        WD_CHECK_EQ(image_name.number, static_cast<std::uint32_t>(5));
        WD_CHECK_EQ(image_name.flags, static_cast<std::uint32_t>(0x2));  // INPUT
        WD_CHECK_EQ(image_name.size, static_cast<std::uint64_t>(0x38));
        WD_CHECK_EQ(image_name.value, kImageNameAttributeBuffer);

        const windroid::NtCreateUserProcessAttribute& std_handles = result.attributes[3];
        WD_CHECK_EQ(std_handles.raw_number_and_flags, static_cast<std::uint32_t>(0x2000a));
        WD_CHECK_EQ(std_handles.number, static_cast<std::uint32_t>(10));
        WD_CHECK_EQ(std_handles.flags, static_cast<std::uint32_t>(0x2));
        WD_CHECK_EQ(std_handles.size, static_cast<std::uint64_t>(8));
        WD_CHECK_EQ(std_handles.value, kStdHandleInfoBuffer);

        // Inline ADDITIVE value: 0x61 is a scalar, never dereferenced (0x61 is
        // not mapped in the fake memory, so decoding proves it).
        const windroid::NtCreateUserProcessAttribute& protection = result.attributes[4];
        WD_CHECK_EQ(protection.raw_number_and_flags, static_cast<std::uint32_t>(0x60011));
        WD_CHECK_EQ(protection.number, static_cast<std::uint32_t>(17));
        WD_CHECK_EQ(protection.flags, static_cast<std::uint32_t>(0x6));  // INPUT | ADDITIVE
        WD_CHECK_EQ(protection.size, static_cast<std::uint64_t>(1));
        WD_CHECK_EQ(protection.value, static_cast<std::uint64_t>(0x61));
    }

    // RTL_USER_PROCESS_PARAMETERS
    WD_CHECK_EQ(result.process_parameters_pointer, kProcessParameters);
    WD_CHECK_EQ(result.process_parameters_maximum_length, static_cast<std::uint32_t>(0x300));
    WD_CHECK_EQ(result.process_parameters_length, static_cast<std::uint32_t>(0x2a0));
    WD_CHECK_EQ(result.process_parameters_flags, static_cast<std::uint32_t>(1));
    WD_CHECK_EQ(result.environment, static_cast<std::uint64_t>(FakeMemory::kBase + 0x1F00));
    WD_CHECK_EQ(result.image_path, std::u16string(kImagePath));
    WD_CHECK_EQ(result.image_path.size(), static_cast<std::size_t>(28));
    WD_CHECK_EQ(result.command_line, std::u16string(kCommandLine));
    WD_CHECK_EQ(result.command_line.size(), static_cast<std::size_t>(47));
    WD_CHECK_EQ(result.current_directory, std::u16string(kCurrentDirectory));
    WD_CHECK_EQ(result.dll_path, std::u16string(kDllPath));

    WD_CHECK(result.image_name_attribute_present);
    WD_CHECK_EQ(result.image_name_attribute, std::u16string(kImagePath));
    WD_CHECK(result.image_name_matches_parameters);
}

WD_TEST(process_creation_format_reports_live_decode) {
    SmssCall call;
    const windroid::NtCreateUserProcessDecode result = run_gate(call);
    WD_CHECK(result.accepted);
    const std::string text = windroid::format_nt_create_user_process_decode(result);
    const auto contains = [&text](const char* needle) { return text.find(needle) != std::string::npos; };
    WD_CHECK(contains("[CREATE_DECODE] result: accepted=1 status=0xc0000002"));
    WD_CHECK(contains("reason=\"decoded; NtCreateUserProcess is not implemented (fail-closed, nothing written)\""));
    WD_CHECK(contains("ProcessHandle=0x100108 ThreadHandle=0x100110"));
    WD_CHECK(contains("ProcessAccess=0x2000000 ThreadAccess=0x2000000 ProcessFlags=0x1c4 ThreadFlags=0x1"));
    WD_CHECK(contains("ProcessObjectAttributes: present=1 length=0x30 attributes=0x200"));
    WD_CHECK(contains("ThreadObjectAttributes: present=1 length=0x30 attributes=0x200"));
    WD_CHECK(contains("PS_CREATE_INFO: ptr=0x100300 size=0x58 state=0x0 init_flags=0x4 additional_file_access=0x0"));
    WD_CHECK(contains("PS_ATTRIBUTE_LIST: ptr=0x100400 total_length=0xa8 entries=5"));
    WD_CHECK(contains("entry[0]: attribute=0x10003 number=3 flags=0x1 size=0x10 value=0x100118 return_length=0x0"));
    WD_CHECK(contains("entry[2]: attribute=0x20005 number=5 flags=0x2 size=0x38 value=0x100900 return_length=0x0"));
    WD_CHECK(contains("entry[4]: attribute=0x60011 number=17 flags=0x6 size=0x1 value=0x61 return_length=0x0"));
    WD_CHECK(contains("ProcessParameters: ptr=0x100600 maximum_length=0x300 length=0x2a0 flags=0x1 environment=0x101f00"));
    WD_CHECK(contains("ImagePathName: \"C:\\Windows\\System32\\smss.exe\" (28 chars)"));
    WD_CHECK(contains("CommandLine: \"C:\\Windows\\System32\\smss.exe 10000008 10000004 \" (47 chars)"));
    WD_CHECK(contains("CurrentDirectory.DosPath: \"C:\\\" (3 chars)"));
    WD_CHECK(contains("DllPath: \"C:\\Windows\\System32\" (19 chars)"));
    WD_CHECK(contains("PsAttributeImageName: present=1 matches_parameters=1 text=\"C:\\Windows\\System32\\smss.exe\" (28 chars)"));
}

WD_TEST(process_creation_format_reports_rejection) {
    SmssCall call;
    put_u64(call.memory, kCreateInfo + 0x00, 0x50);
    const windroid::NtCreateUserProcessDecode result = run_gate(call);
    WD_CHECK(!result.accepted);
    const std::string text = windroid::format_nt_create_user_process_decode(result);
    const auto contains = [&text](const char* needle) { return text.find(needle) != std::string::npos; };
    WD_CHECK(contains("[CREATE_DECODE] result: accepted=0 status=0xc000000d"));
    WD_CHECK(contains("reason=\"PS_CREATE_INFO.Size is 0x50, expected 0x58\""));
    WD_CHECK(contains("[CREATE_DECODE] args: ProcessHandle=0x100108 ThreadHandle=0x100110"));
    // A rejected decode does not print partially decoded structure sections.
    WD_CHECK(!contains("PS_ATTRIBUTE_LIST:"));
    WD_CHECK(!contains("ImagePathName:"));
}

// ---- Stack arguments and output pointers --------------------------------------

WD_TEST(process_creation_rejects_unreadable_stack_arguments) {
    SmssCall call;
    call.args.stack_arguments_readable = false;
    expect_rejected(call, kAccessViolation, "stack-passed arguments at [sp+0x00, sp+0x18)");
    // The stack slots default to zero; the reported failure is the unreadable stack.
    WD_CHECK_EQ(run_gate(call).status, kAccessViolation);
}

WD_TEST(process_creation_rejects_bad_handle_output_pointers) {
    {
        SmssCall call;
        call.args.process_handle = 0;
        expect_rejected(call, kAccessViolation, "ProcessHandle output pointer is null");
    }
    {
        SmssCall call;
        call.memory.deny_write(kProcessHandlePointer, 8);  // read-only page
        expect_rejected(call, kAccessViolation, "ProcessHandle output buffer 0x100108 is not writable");
    }
    {
        SmssCall call;
        call.args.process_handle = FakeMemory::kBase + 0x3FFC;  // 8 bytes straddle the region end
        expect_rejected(call, kAccessViolation, "ProcessHandle output buffer 0x103ffc is not writable");
    }
    {
        SmssCall call;
        call.args.thread_handle = 0;
        expect_rejected(call, kAccessViolation, "ThreadHandle output pointer is null");
    }
    {
        SmssCall call;
        call.memory.deny_write(kThreadHandlePointer, 8);
        expect_rejected(call, kAccessViolation, "ThreadHandle output buffer 0x100110 is not writable");
    }
    {
        SmssCall call;
        call.args.thread_handle = kUnmapped;
        expect_rejected(call, kAccessViolation, "ThreadHandle output buffer 0x200000 is not writable");
    }
}

// ---- RTL_USER_PROCESS_PARAMETERS pointer / header -----------------------------

WD_TEST(process_creation_rejects_unreadable_process_parameters) {
    {
        SmssCall call;
        call.args.process_parameters = 0;
        expect_rejected(call, kAccessViolation, "ProcessParameters is null");
    }
    {
        SmssCall call;
        call.args.process_parameters = kUnmapped;
        expect_rejected(call, kAccessViolation, "ProcessParameters header (0x88 bytes) at 0x200000 is not readable");
    }
    {
        SmssCall call;
        call.args.process_parameters = FakeMemory::kBase + 0x3FF0;  // header crosses the region end
        expect_rejected(call, kAccessViolation, "ProcessParameters header (0x88 bytes) at 0x103ff0 is not readable");
    }
}

WD_TEST(process_creation_rejects_bad_process_parameters_lengths) {
    {
        SmssCall call;
        put_u32(call.memory, kProcessParameters + 0x00, 0x80);  // MaximumLength below the header
        expect_rejected(call, kInvalidParameter, "ProcessParameters.MaximumLength 0x80 is below the 0x88-byte gate header");
    }
    {
        SmssCall call;
        put_u32(call.memory, kProcessParameters + 0x00, 0x300);
        put_u32(call.memory, kProcessParameters + 0x04, 0x301);  // Length > MaximumLength
        expect_rejected(call, kInvalidParameter, "ProcessParameters.Length 0x301 exceeds MaximumLength 0x300");
    }
    {
        SmssCall call;
        put_u32(call.memory, kProcessParameters + 0x00, 0x300);
        put_u32(call.memory, kProcessParameters + 0x04, 0x80);  // Length below the header
        expect_rejected(call, kInvalidParameter, "ProcessParameters.Length 0x80 is below the 0x88-byte gate header");
    }
}

WD_TEST(process_creation_accepts_minimal_process_parameters_header) {
    SmssCall call;
    put_u32(call.memory, kProcessParameters + 0x00, 0x88);
    put_u32(call.memory, kProcessParameters + 0x04, 0x88);
    const windroid::NtCreateUserProcessDecode result = run_gate(call);
    WD_CHECK(result.accepted);
    WD_CHECK_EQ(result.status, windroid::kStatusNotImplemented);
    WD_CHECK_EQ(result.process_parameters_maximum_length, static_cast<std::uint32_t>(0x88));
    WD_CHECK_EQ(result.process_parameters_length, static_cast<std::uint32_t>(0x88));
}

// ---- PS_CREATE_INFO -------------------------------------------------------------

WD_TEST(process_creation_rejects_bad_create_info) {
    {
        SmssCall call;
        call.args.create_info = 0;
        expect_rejected(call, kAccessViolation, "PS_CREATE_INFO is null");
    }
    {
        SmssCall call;
        call.args.create_info = kUnmapped;
        expect_rejected(call, kAccessViolation, "PS_CREATE_INFO (0x58 bytes) at 0x200000 is not readable");
    }
    {
        SmssCall call;
        call.args.create_info = FakeMemory::kBase + 0x3FC0;  // 0x58 bytes cross the region end
        expect_rejected(call, kAccessViolation, "PS_CREATE_INFO (0x58 bytes) at 0x103fc0 is not readable");
    }
    {
        SmssCall call;
        put_u64(call.memory, kCreateInfo + 0x00, 0x50);  // wrong Size
        expect_rejected(call, kInvalidParameter, "PS_CREATE_INFO.Size is 0x50, expected 0x58");
    }
    {
        SmssCall call;
        put_u64(call.memory, kCreateInfo + 0x00, 0x60);
        expect_rejected(call, kInvalidParameter, "PS_CREATE_INFO.Size is 0x60, expected 0x58");
    }
    {
        SmssCall call;
        put_u32(call.memory, kCreateInfo + 0x08, 1);  // State != PsCreateInitialState
        expect_rejected(call, kInvalidParameter, "PS_CREATE_INFO.State is 0x1, not PsCreateInitialState (0)");
    }
    {
        SmssCall call;
        put_u32(call.memory, kCreateInfo + 0x08, 2);  // e.g. PsCreateSuccessState on input
        expect_rejected(call, kInvalidParameter, "PS_CREATE_INFO.State is 0x2, not PsCreateInitialState (0)");
    }
}

// ---- PS_ATTRIBUTE_LIST structure -----------------------------------------------

WD_TEST(process_creation_rejects_bad_attribute_list_header) {
    {
        SmssCall call;
        call.args.attribute_list = 0;
        expect_rejected(call, kAccessViolation, "PS_ATTRIBUTE_LIST is null");
    }
    {
        SmssCall call;
        call.args.attribute_list = kUnmapped;
        expect_rejected(call, kAccessViolation, "PS_ATTRIBUTE_LIST at 0x200000 is not readable");
    }
    {
        SmssCall call;
        put_u64(call.memory, kAttributeList + 0x00, 0);  // TotalLength smaller than the header
        expect_rejected(call, kInvalidParameter, "PS_ATTRIBUTE_LIST.TotalLength 0x0 is smaller than the 8-byte header");
    }
    {
        SmssCall call;
        put_u64(call.memory, kAttributeList + 0x00, 4);
        expect_rejected(call, kInvalidParameter, "PS_ATTRIBUTE_LIST.TotalLength 0x4 is smaller than the 8-byte header");
    }
    {
        SmssCall call;
        put_u64(call.memory, kAttributeList + 0x00, 0x20);  // 8 + 24, not a multiple of 32
        expect_rejected(call, kInvalidParameter, "PS_ATTRIBUTE_LIST.TotalLength 0x20 is not 8 + N*32");
    }
    {
        SmssCall call;
        put_u64(call.memory, kAttributeList + 0x00, 0x1008);  // over the gate cap
        expect_rejected(call, kInvalidParameter, "PS_ATTRIBUTE_LIST.TotalLength 0x1008 exceeds the 0x1000-byte gate limit");
    }
    {
        SmssCall call;
        call.args.attribute_list = FakeMemory::kBase + 0x3FE0;  // header readable, body crosses the end
        put_u64(call.memory, FakeMemory::kBase + 0x3FE0, 0x48);  // 8 + 2*32
        expect_rejected(call, kAccessViolation, "PS_ATTRIBUTE_LIST bytes at 0x103fe0 are not readable through TotalLength 0x48");
    }
}

// ---- OBJECT_ATTRIBUTES -----------------------------------------------------------

WD_TEST(process_creation_rejects_bad_object_attributes) {
    {
        SmssCall call;
        call.args.process_object_attributes = kUnmapped;
        expect_rejected(call, kAccessViolation, "ProcessObjectAttributes (0x30 bytes) at 0x200000 is not readable");
    }
    {
        SmssCall call;
        call.args.process_object_attributes = FakeMemory::kBase + 0x3FE0;  // crosses the end
        expect_rejected(call, kAccessViolation, "ProcessObjectAttributes (0x30 bytes)");
    }
    {
        SmssCall call;
        put_u32(call.memory, kProcessObjectAttributes + 0x00, 0x28);
        expect_rejected(call, kInvalidParameter, "ProcessObjectAttributes.Length is 0x28, expected 0x30");
    }
    {
        SmssCall call;
        put_u32(call.memory, kProcessObjectAttributes + 0x00, 0x34);
        expect_rejected(call, kInvalidParameter, "ProcessObjectAttributes.Length is 0x34, expected 0x30");
    }
    {
        SmssCall call;
        call.args.thread_object_attributes = kUnmapped;
        expect_rejected(call, kAccessViolation, "ThreadObjectAttributes (0x30 bytes) at 0x200000 is not readable");
    }
    {
        SmssCall call;
        put_u32(call.memory, kThreadObjectAttributes + 0x00, 0x20);
        expect_rejected(call, kInvalidParameter, "ThreadObjectAttributes.Length is 0x20, expected 0x30");
    }
}

WD_TEST(process_creation_accepts_null_object_attributes) {
    SmssCall call;
    call.args.process_object_attributes = 0;
    call.args.thread_object_attributes = 0;
    const windroid::NtCreateUserProcessDecode result = run_gate(call);
    WD_CHECK(result.accepted);
    WD_CHECK_EQ(result.status, windroid::kStatusNotImplemented);
    WD_CHECK(!result.process_object_attributes.present);
    WD_CHECK(!result.thread_object_attributes.present);
    const std::string text = windroid::format_nt_create_user_process_decode(result);
    WD_CHECK(text.find("ProcessObjectAttributes: present=0") != std::string::npos);
    WD_CHECK(text.find("ThreadObjectAttributes: present=0") != std::string::npos);
}

// ---- PS_ATTRIBUTE entries ---------------------------------------------------------

WD_TEST(process_creation_rejects_bad_attribute_flags_and_numbers) {
    {
        SmssCall call;
        put_attribute(call.memory, 4, 0x80011, 1, 0x61, 0);  // unknown flag bit 0x8
        expect_rejected(call, kInvalidParameter,
                        "PS_ATTRIBUTE_LIST entry 4: unknown attribute flag bits 0x8");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 4, 0x10021, 0x10, kClientIdOutput, 0);  // number 33
        expect_rejected(call, kInvalidParameter,
                        "PS_ATTRIBUTE_LIST entry 4: attribute number 0x21 is outside the gate's supported 0..32 range");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 4, 0x100000011ull, 1, 0x61, 0);  // bits above bit 31
        expect_rejected(call, kInvalidParameter,
                        "PS_ATTRIBUTE_LIST entry 4: Attribute 0x100000011 has bits set above bit 31");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 4, 0x40011, 1, 0x61, 0);  // ADDITIVE without INPUT
        expect_rejected(call, kInvalidParameter,
                        "PS_ATTRIBUTE_LIST entry 4: ADDITIVE is only defined together with INPUT");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 4, 0x60011, 16, 0x61, 0);  // ADDITIVE inline value > 8 bytes
        expect_rejected(call, kInvalidParameter,
                        "PS_ATTRIBUTE_LIST entry 4: ADDITIVE inline value size 0x10 exceeds 8 bytes");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 4, 0x60011, 8, 0x1122334455667788ull, 0);  // exactly 8 bytes is valid
        const windroid::NtCreateUserProcessDecode result = run_gate(call);
        WD_CHECK(result.accepted);
        WD_CHECK_EQ(result.status, windroid::kStatusNotImplemented);
        if (result.attributes.size() == 5) {
            WD_CHECK_EQ(result.attributes[4].value, static_cast<std::uint64_t>(0x1122334455667788ull));
        }
    }
    {
        SmssCall call;
        put_attribute(call.memory, 4, 0x60011, 0, 0, 0);  // zero-byte inline scalar is allowed
        const windroid::NtCreateUserProcessDecode result = run_gate(call);
        WD_CHECK(result.accepted);
        WD_CHECK_EQ(result.status, windroid::kStatusNotImplemented);
    }
}

WD_TEST(process_creation_accepts_attribute_number_32_and_checks_page_protections) {
    {
        SmssCall call;
        // 0x20 = SveVectorLength (Windows 11 24H2+): INPUT | ADDITIVE, 2-byte
        // inline scalar. It is accepted structurally (still NOT_IMPLEMENTED).
        put_attribute(call.memory, 4, 0x60020, 2, 0x2, 0);
        const windroid::NtCreateUserProcessDecode result = run_gate(call);
        WD_CHECK(result.accepted);
        WD_CHECK_EQ(result.status, windroid::kStatusNotImplemented);
        if (result.attributes.size() == 5) {
            WD_CHECK_EQ(result.attributes[4].number, static_cast<std::uint32_t>(0x20));
            WD_CHECK_EQ(result.attributes[4].flags, static_cast<std::uint32_t>(0x6));
        }
    }
    // Protection predicate used by host adapters over an AddressSpace: guard
    // pages deny access whatever their base protection, PAGE_NOACCESS denies,
    // execute-only is not readable, NOCACHE/WRITECOMBINE do not grant access.
    WD_CHECK(!windroid::protection_allows_read(0x100u));   // guard alone
    WD_CHECK(!windroid::protection_allows_write(0x100u));
    WD_CHECK(!windroid::protection_allows_read(0x104u));   // RW | GUARD
    WD_CHECK(!windroid::protection_allows_write(0x104u));
    WD_CHECK(!windroid::protection_allows_read(0x102u));   // RO | GUARD
    WD_CHECK(!windroid::protection_allows_write(0x102u));
    WD_CHECK(!windroid::protection_allows_read(0x101u));   // NOACCESS | GUARD
    WD_CHECK(!windroid::protection_allows_read(0x01u));    // NOACCESS
    WD_CHECK(!windroid::protection_allows_write(0x01u));
    WD_CHECK(!windroid::protection_allows_read(0x10u));    // execute-only
    WD_CHECK(!windroid::protection_allows_write(0x10u));
    WD_CHECK(windroid::protection_allows_read(0x02u));     // READONLY
    WD_CHECK(!windroid::protection_allows_write(0x02u));
    WD_CHECK(windroid::protection_allows_read(0x04u));     // READWRITE
    WD_CHECK(windroid::protection_allows_write(0x04u));
    WD_CHECK(windroid::protection_allows_read(0x08u));     // WRITECOPY
    WD_CHECK(windroid::protection_allows_write(0x08u));
    WD_CHECK(windroid::protection_allows_read(0x20u));     // EXECUTE_READ
    WD_CHECK(!windroid::protection_allows_write(0x20u));
    WD_CHECK(windroid::protection_allows_read(0x40u));     // EXECUTE_READWRITE
    WD_CHECK(windroid::protection_allows_write(0x40u));
    WD_CHECK(windroid::protection_allows_read(0x80u));     // EXECUTE_WRITECOPY
    WD_CHECK(windroid::protection_allows_write(0x80u));
    WD_CHECK(windroid::protection_allows_read(0x204u));    // NOCACHE | READWRITE
    WD_CHECK(windroid::protection_allows_write(0x204u));
}

WD_TEST(process_creation_rejects_bad_image_name_attribute) {
    {
        SmssCall call;
        put_attribute(call.memory, 2, 0x5, 0x38, kImageNameAttributeBuffer, 0);  // not INPUT
        expect_rejected(call, kInvalidParameter,
                        "PS_ATTRIBUTE_LIST entry 2: PsAttributeImageName must be a plain INPUT attribute");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 2, 0x60005, 1, 0x61, 0);  // INPUT | ADDITIVE
        expect_rejected(call, kInvalidParameter,
                        "PS_ATTRIBUTE_LIST entry 2: PsAttributeImageName must be a plain INPUT attribute");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 2, 0x20005, 0x37, kImageNameAttributeBuffer, 0);  // odd size
        expect_rejected(call, kInvalidParameter,
                        "PS_ATTRIBUTE_LIST entry 2: PsAttributeImageName size 0x37 is not an even number of UTF-16 code units");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 2, 0x20005, 0x10002, kImageNameAttributeBuffer, 0);  // over the gate cap
        expect_rejected(call, kInvalidParameter,
                        "PS_ATTRIBUTE_LIST entry 2: INPUT buffer size 0x10002 exceeds the 0x10000-byte gate limit");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 2, 0x20005, 0x38, kUnmapped, 0);  // buffer unreadable
        expect_rejected(call, kAccessViolation,
                        "PS_ATTRIBUTE_LIST entry 2: INPUT value buffer 0x200000 is not readable for 0x38 bytes");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 2, 0x20005, 0x38, 0, 0);  // null buffer with size
        expect_rejected(call, kAccessViolation,
                        "PS_ATTRIBUTE_LIST entry 2: INPUT value pointer is null for size 0x38");
    }
}

WD_TEST(process_creation_rejects_bad_attribute_buffers) {
    {
        SmssCall call;
        call.memory.deny_write(kClientIdOutput, 0x10);  // output page read-only
        expect_rejected(call, kAccessViolation,
                        "PS_ATTRIBUTE_LIST entry 0: output buffer 0x100118 is not writable for 0x10 bytes");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 1, 0x6, 0x40, kUnmapped, 0);  // output buffer unmapped
        expect_rejected(call, kAccessViolation,
                        "PS_ATTRIBUTE_LIST entry 1: output buffer 0x200000 is not writable for 0x40 bytes");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 1, 0x6, 0x40, 0, 0);  // output buffer null
        expect_rejected(call, kAccessViolation,
                        "PS_ATTRIBUTE_LIST entry 1: output value pointer is null for size 0x40");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 1, 0x6, 0, 0, 0);  // zero-size output attribute
        expect_rejected(call, kInvalidParameter,
                        "PS_ATTRIBUTE_LIST entry 1: output attribute has zero size");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 3, 0x2000a, 8, kUnmapped, 0);  // INPUT buffer unmapped
        expect_rejected(call, kAccessViolation,
                        "PS_ATTRIBUTE_LIST entry 3: INPUT value buffer 0x200000 is not readable for 0x8 bytes");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 3, 0x2000a, 0x10001, kStdHandleInfoBuffer, 0);  // INPUT buffer over cap
        expect_rejected(call, kInvalidParameter,
                        "PS_ATTRIBUTE_LIST entry 3: INPUT buffer size 0x10001 exceeds the 0x10000-byte gate limit");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 0, 0x10003, 0x10, kClientIdOutput, kReadOnlyScratch);  // ReturnLength read-only
        call.memory.deny_write(kReadOnlyScratch, 8);
        expect_rejected(call, kAccessViolation,
                        "PS_ATTRIBUTE_LIST entry 0: ReturnLength pointer 0x100e00 is not writable");
    }
    {
        SmssCall call;
        put_attribute(call.memory, 0, 0x10003, 0x10, kClientIdOutput, kUnmapped);  // ReturnLength unmapped
        expect_rejected(call, kAccessViolation,
                        "PS_ATTRIBUTE_LIST entry 0: ReturnLength pointer 0x200000 is not writable");
    }
}

// ---- ProcessParameters strings -------------------------------------------------

WD_TEST(process_creation_rejects_bad_image_path_name) {
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x60, 0x37, 0x38, kImagePathBuffer);  // odd
        expect_rejected(call, kInvalidParameter,
                        "ProcessParameters.ImagePathName.Length 0x37 is not an even number of UTF-16 code units");
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x60, 0x38, 0x30, kImagePathBuffer);  // max < len
        expect_rejected(call, kInvalidParameter,
                        "ProcessParameters.ImagePathName.MaximumLength 0x30 is smaller than Length 0x38");
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x60, 0x38, 0x3a, 0);  // null buffer
        expect_rejected(call, kAccessViolation,
                        "ProcessParameters.ImagePathName buffer is null with Length 0x38");
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x60, 0x38, 0x3a, kUnmapped);  // unmapped buffer
        expect_rejected(call, kAccessViolation,
                        "ProcessParameters.ImagePathName buffer 0x200000 is not readable for 0x38 bytes");
    }
    {
        SmssCall call;
        // Buffer starts inside the region but the string runs past its end.
        put_unicode_string(call.memory, kProcessParameters + 0x60, 0x38, 0x3a, FakeMemory::kBase + 0x3FE0);
        expect_rejected(call, kAccessViolation,
                        "ProcessParameters.ImagePathName buffer 0x103fe0 is not readable for 0x38 bytes");
    }
}

WD_TEST(process_creation_rejects_bad_command_line) {
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x70, 0x5d, 0x60, kCommandLineBuffer);  // odd
        expect_rejected(call, kInvalidParameter,
                        "ProcessParameters.CommandLine.Length 0x5d is not an even number of UTF-16 code units");
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x70, 0x5e, 0x5c, kCommandLineBuffer);  // max < len
        expect_rejected(call, kInvalidParameter,
                        "ProcessParameters.CommandLine.MaximumLength 0x5c is smaller than Length 0x5e");
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x70, 0x5e, 0x60, kUnmapped);  // unmapped buffer
        expect_rejected(call, kAccessViolation,
                        "ProcessParameters.CommandLine buffer 0x200000 is not readable for 0x5e bytes");
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x70, 0x5e, 0x60, 0);  // null buffer
        expect_rejected(call, kAccessViolation,
                        "ProcessParameters.CommandLine buffer is null with Length 0x5e");
    }
}

WD_TEST(process_creation_rejects_bad_current_directory_and_dll_path) {
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x38, 5, 8, kCurrentDirectoryBuffer);  // odd DosPath
        expect_rejected(call, kInvalidParameter,
                        "ProcessParameters.CurrentDirectory.DosPath.Length 0x5 is not an even number of UTF-16 code units");
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x38, 6, 8, kUnmapped);  // unmapped DosPath
        expect_rejected(call, kAccessViolation,
                        "ProcessParameters.CurrentDirectory.DosPath buffer 0x200000 is not readable for 0x6 bytes");
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x38, 0, 0, 0);  // empty DosPath is valid
        const windroid::NtCreateUserProcessDecode result = run_gate(call);
        WD_CHECK(result.accepted);
        WD_CHECK(result.current_directory.empty());
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x50, 38, 36, kDllPathBuffer);  // max < len
        expect_rejected(call, kInvalidParameter,
                        "ProcessParameters.DllPath.MaximumLength 0x24 is smaller than Length 0x26");
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x50, 38, 40, kUnmapped);  // unmapped DllPath
        expect_rejected(call, kAccessViolation,
                        "ProcessParameters.DllPath buffer 0x200000 is not readable for 0x26 bytes");
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x50, 0, 0, 0);  // empty DllPath is valid
        const windroid::NtCreateUserProcessDecode result = run_gate(call);
        WD_CHECK(result.accepted);
        WD_CHECK(result.dll_path.empty());
    }
}

// ---- Effective image path and cross-check ---------------------------------------

WD_TEST(process_creation_rejects_empty_image_path) {
    SmssCall call;
    put_attribute(call.memory, 2, 0x20005, 0, 0, 0);               // ImageName attribute: zero length
    put_unicode_string(call.memory, kProcessParameters + 0x60, 0, 0, 0);  // ImagePathName: zero length
    expect_rejected(call, kInvalidParameter,
                    "image path is empty: PsAttributeImageName and ProcessParameters.ImagePathName both have zero length");
}

WD_TEST(process_creation_reports_image_name_mismatch_but_accepts) {
    SmssCall call;
    // Same 28-char shape, different name: the attribute text no longer agrees
    // with ProcessParameters.ImagePathName.
    put_utf16(call.memory, kImageNameAttributeBuffer, u"C:\\Windows\\System32\\smss.exf");
    const windroid::NtCreateUserProcessDecode result = run_gate(call);
    WD_CHECK(result.accepted);  // disagreement is reported, not rejected
    WD_CHECK_EQ(result.status, windroid::kStatusNotImplemented);
    WD_CHECK(result.image_name_attribute_present);
    WD_CHECK(!result.image_name_matches_parameters);
    WD_CHECK_EQ(result.image_name_attribute, std::u16string(u"C:\\Windows\\System32\\smss.exf"));
    WD_CHECK_EQ(result.image_path, std::u16string(kImagePath));
    const std::string text = windroid::format_nt_create_user_process_decode(result);
    WD_CHECK(text.find("PsAttributeImageName: present=1 matches_parameters=0 text=\"C:\\Windows\\System32\\smss.exf\" (28 chars)") !=
             std::string::npos);
}

WD_TEST(process_creation_accepts_empty_image_path_name_when_attribute_names_image) {
    SmssCall call;
    // Only the attribute carries the image name; ProcessParameters.ImagePathName
    // is empty. The gate accepts (the attribute is a valid image name), and the
    // mismatch flag is false because the two texts are not equal.
    put_unicode_string(call.memory, kProcessParameters + 0x60, 0, 0, 0);
    const windroid::NtCreateUserProcessDecode result = run_gate(call);
    WD_CHECK(result.accepted);
    WD_CHECK_EQ(result.status, windroid::kStatusNotImplemented);
    WD_CHECK(result.image_path.empty());
    WD_CHECK_EQ(result.image_name_attribute, std::u16string(kImagePath));
    WD_CHECK(!result.image_name_matches_parameters);
}

// ---- Status invariants across every rejection path ------------------------------

WD_TEST(process_creation_never_returns_success_or_not_implemented_for_malformed_input) {
    // A representative sweep: each malformed input must land on AV or
    // INVALID_PARAMETER, and no decode path may ever produce SUCCESS.
    std::vector<windroid::NtCreateUserProcessDecode> results;
    {
        SmssCall call;
        call.args.stack_arguments_readable = false;
        results.push_back(run_gate(call));
    }
    {
        SmssCall call;
        call.args.process_handle = 0;
        results.push_back(run_gate(call));
    }
    {
        SmssCall call;
        call.args.process_parameters = 0;
        results.push_back(run_gate(call));
    }
    {
        SmssCall call;
        call.args.create_info = 0;
        results.push_back(run_gate(call));
    }
    {
        SmssCall call;
        call.args.attribute_list = 0;
        results.push_back(run_gate(call));
    }
    {
        SmssCall call;
        put_u64(call.memory, kCreateInfo + 0x00, 0x50);
        results.push_back(run_gate(call));
    }
    {
        SmssCall call;
        put_u64(call.memory, kAttributeList + 0x00, 0x20);
        results.push_back(run_gate(call));
    }
    {
        SmssCall call;
        put_unicode_string(call.memory, kProcessParameters + 0x60, 0x38, 0x3a, kUnmapped);
        results.push_back(run_gate(call));
    }
    for (const windroid::NtCreateUserProcessDecode& result : results) {
        WD_CHECK(!result.accepted);
        WD_CHECK(result.status != windroid::kStatusSuccess);
        WD_CHECK(result.status != windroid::kStatusNotImplemented);
        WD_CHECK(result.status == kAccessViolation || result.status == kInvalidParameter);
        WD_CHECK(!result.failure.empty());
    }
    {
        SmssCall call;
        const windroid::NtCreateUserProcessDecode result = run_gate(call);
        WD_CHECK(result.accepted);
        WD_CHECK_EQ(result.status, windroid::kStatusNotImplemented);
        WD_CHECK(result.status != windroid::kStatusSuccess);
    }
}
