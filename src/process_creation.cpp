// NtCreateUserProcess (ARM64) fail-closed decode / argument-validation gate.
// See include/windroid/process_creation.hpp for the contract, the observed
// build-26300 layout and the list of statuses that are gate policy (not
// claimed kernel behaviour). This file never touches guest memory for writing.

#include "windroid/process_creation.hpp"

#include <cstdio>
#include <cstring>
#include <string_view>
#include <utility>

#include "windroid/nt_status.hpp"

namespace windroid {
namespace {

// Little-endian loads from already validated buffers. Windows on ARM64 is
// little-endian; loading byte by byte keeps this module independent of the
// host build's alignment and endianness.
std::uint16_t load_u16(const std::uint8_t* bytes) {
    return static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[0]) |
                                      (static_cast<std::uint16_t>(bytes[1]) << 8));
}

std::uint32_t load_u32(const std::uint8_t* bytes) {
    return static_cast<std::uint32_t>(bytes[0]) | (static_cast<std::uint32_t>(bytes[1]) << 8) |
           (static_cast<std::uint32_t>(bytes[2]) << 16) | (static_cast<std::uint32_t>(bytes[3]) << 24);
}

std::uint64_t load_u64(const std::uint8_t* bytes) {
    return static_cast<std::uint64_t>(load_u32(bytes)) |
           (static_cast<std::uint64_t>(load_u32(bytes + 4)) << 32);
}

std::string hex64(std::uint64_t value) {
    char buffer[24];
    std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(value));
    return std::string(buffer);
}

// Decodes `size` bytes of UTF-16LE; `size` must be even.
std::u16string decode_utf16(const std::uint8_t* bytes, std::size_t size) {
    std::u16string text;
    text.reserve(size / 2);
    for (std::size_t offset = 0; offset + 1 < size; offset += 2) {
        text.push_back(static_cast<char16_t>(load_u16(bytes + offset)));
    }
    return text;
}

bool read_utf16(const ProcessCreationMemory& memory, std::uint64_t address, std::size_t size_bytes,
                std::u16string& text) {
    std::vector<std::uint8_t> bytes(size_bytes);
    if (!memory.read(address, bytes.data(), size_bytes)) {
        return false;
    }
    text = decode_utf16(bytes.data(), size_bytes);
    return true;
}

// ---- UNICODE_STRING validation ---------------------------------------------

struct UnicodeStringResult {
    bool ok = false;
    std::uint32_t status = 0;
    std::string reason;
    std::u16string text;
};

// Validates one UNICODE_STRING whose 16 header bytes were already read. A
// zero-length string is valid and does not probe Buffer. A non-zero string
// must have an even Length, Length <= MaximumLength and a readable Buffer of
// Length bytes. Strings containing an embedded NUL are accepted (the caller
// may legitimately build a command line with one); no trimming is done.
UnicodeStringResult read_gate_unicode_string(const ProcessCreationMemory& memory, const std::uint8_t* raw,
                                             const char* label) {
    UnicodeStringResult result;
    const std::string name(label);
    const std::uint16_t length = load_u16(raw + kUnicodeStringLengthOffset);
    const std::uint16_t maximum_length = load_u16(raw + kUnicodeStringMaximumLengthOffset);
    const std::uint64_t buffer = load_u64(raw + kUnicodeStringBufferOffset);
    if ((length % 2) != 0) {
        result.status = kStatusInvalidParameter;
        result.reason = name + ".Length " + hex64(length) + " is not an even number of UTF-16 code units";
        return result;
    }
    if (maximum_length < length) {
        result.status = kStatusInvalidParameter;
        result.reason =
            name + ".MaximumLength " + hex64(maximum_length) + " is smaller than Length " + hex64(length);
        return result;
    }
    if (length != 0) {
        if (buffer == 0) {
            result.status = kStatusAccessViolation;
            result.reason = name + " buffer is null with Length " + hex64(length);
            return result;
        }
        if (!memory.readable(buffer, static_cast<std::size_t>(length))) {
            result.status = kStatusAccessViolation;
            result.reason = name + " buffer " + hex64(buffer) + " is not readable for " + hex64(length) +
                            " bytes";
            return result;
        }
        if (!read_utf16(memory, buffer, static_cast<std::size_t>(length), result.text)) {
            result.status = kStatusAccessViolation;
            result.reason = name + " buffer " + hex64(buffer) + " could not be read";
            return result;
        }
    }
    result.ok = true;
    return result;
}

// ---- OBJECT_ATTRIBUTES validation ------------------------------------------

struct ObjectAttributesResult {
    bool ok = false;
    std::uint32_t status = 0;
    std::string reason;
    NtObjectAttributesSnapshot snapshot;
};

// NULL is accepted as "absent" (observed callers always pass both structures;
// the kernel treats the pointers as optional). A non-NULL pointer must expose
// a 0x30-byte OBJECT_ATTRIBUTES whose Length field says 0x30. Note that
// ObjectName / RootDirectory / SecurityDescriptor / SQOS are recorded raw and
// never dereferenced by this gate.
ObjectAttributesResult read_object_attributes(const ProcessCreationMemory& memory, std::uint64_t pointer,
                                             const char* label) {
    ObjectAttributesResult result;
    if (pointer == 0) {
        result.snapshot.present = false;
        result.ok = true;
        return result;
    }
    result.snapshot.present = true;
    std::uint8_t raw[kObjectAttributesSize] = {};
    if (!memory.read(pointer, raw, sizeof(raw))) {
        result.status = kStatusAccessViolation;
        result.reason = std::string(label) + " (0x30 bytes) at " + hex64(pointer) + " is not readable";
        return result;
    }
    result.snapshot.length = load_u32(raw + kObjectAttributesLengthOffset);
    result.snapshot.root_directory = load_u64(raw + kObjectAttributesRootDirectoryOffset);
    result.snapshot.object_name = load_u64(raw + kObjectAttributesObjectNameOffset);
    result.snapshot.attributes = load_u32(raw + kObjectAttributesAttributesOffset);
    result.snapshot.security_descriptor = load_u64(raw + kObjectAttributesSecurityDescriptorOffset);
    result.snapshot.security_quality_of_service = load_u64(raw + kObjectAttributesSecurityQualityOfServiceOffset);
    if (result.snapshot.length != kObjectAttributesSize) {
        result.status = kStatusInvalidParameter;
        result.reason = std::string(label) + ".Length is " + hex64(result.snapshot.length) + ", expected 0x30";
        return result;
    }
    result.ok = true;
    return result;
}

// ---- Diagnostic rendering ---------------------------------------------------

// Printable ASCII is kept verbatim (paths stay readable); quotes, control
// characters and non-ASCII code units are escaped.
std::string format_utf16(std::u16string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (const char16_t unit : text) {
        const std::uint16_t value = static_cast<std::uint16_t>(unit);
        if (value == u'"') {
            out += "\\\"";
        } else if (value == u'\t') {
            out += "\\t";
        } else if (value == u'\n') {
            out += "\\n";
        } else if (value == u'\r') {
            out += "\\r";
        } else if (value >= 0x20 && value < 0x7f) {
            out.push_back(static_cast<char>(value));
        } else {
            char buffer[8];
            std::snprintf(buffer, sizeof(buffer), "\\u%04x", static_cast<unsigned>(value));
            out += buffer;
        }
    }
    return out;
}

std::string quoted_utf16(const std::u16string& text) {
    return "\"" + format_utf16(text) + "\" (" + std::to_string(text.size()) + " chars)";
}

}  // namespace

// ---- Gate --------------------------------------------------------------------

NtCreateUserProcessDecode decode_nt_create_user_process(const NtCreateUserProcessArguments& arguments,
                                                        const ProcessCreationMemory& memory) {
    NtCreateUserProcessDecode decode{};
    decode.process_handle_pointer = arguments.process_handle;
    decode.thread_handle_pointer = arguments.thread_handle;
    decode.process_desired_access = arguments.process_desired_access;
    decode.thread_desired_access = arguments.thread_desired_access;
    decode.process_flags = static_cast<std::uint32_t>(arguments.process_flags);
    decode.thread_flags = static_cast<std::uint32_t>(arguments.thread_flags);
    decode.process_parameters_pointer = arguments.process_parameters;
    decode.create_info_pointer = arguments.create_info;
    decode.attribute_list_pointer = arguments.attribute_list;

    const auto reject = [&decode](std::uint32_t status, std::string reason) {
        decode.status = status;
        decode.accepted = false;
        decode.failure = std::move(reason);
        return decode;
    };

    // 1. The three stack-passed parameters (9th-11th arguments at
    //    [sp+0x00..sp+0x10]) must have been readable at the trap.
    if (!arguments.stack_arguments_readable) {
        return reject(kStatusAccessViolation,
                      "stack-passed arguments at [sp+0x00, sp+0x18) are not readable");
    }

    // 2. Output handle pointers: checked for write access now, never written
    //    by the gate (a later successful service owns those stores).
    if (arguments.process_handle == 0) {
        return reject(kStatusAccessViolation, "ProcessHandle output pointer is null");
    }
    if (!memory.writable(arguments.process_handle, sizeof(std::uint64_t))) {
        return reject(kStatusAccessViolation, "ProcessHandle output buffer " + hex64(arguments.process_handle) +
                                                  " is not writable");
    }
    if (arguments.thread_handle == 0) {
        return reject(kStatusAccessViolation, "ThreadHandle output pointer is null");
    }
    if (!memory.writable(arguments.thread_handle, sizeof(std::uint64_t))) {
        return reject(kStatusAccessViolation, "ThreadHandle output buffer " + hex64(arguments.thread_handle) +
                                                  " is not writable");
    }

    // 3. RTL_USER_PROCESS_PARAMETERS header. The trace's host-side [CREATE]
    //    dump is end-of-run memory after RtlDestroyProcessParameters; this
    //    gate only reads the live block at the trap.
    if (arguments.process_parameters == 0) {
        return reject(kStatusAccessViolation, "ProcessParameters is null");
    }
    std::uint8_t parameters_header[kProcessParametersMinimumHeaderSize] = {};
    if (!memory.read(arguments.process_parameters, parameters_header, sizeof(parameters_header))) {
        return reject(kStatusAccessViolation, "ProcessParameters header (0x88 bytes) at " +
                                                  hex64(arguments.process_parameters) + " is not readable");
    }
    decode.process_parameters_maximum_length = load_u32(parameters_header + kProcessParametersMaximumLengthOffset);
    decode.process_parameters_length = load_u32(parameters_header + kProcessParametersLengthOffset);
    decode.process_parameters_flags = load_u32(parameters_header + kProcessParametersFlagsOffset);
    decode.environment = load_u64(parameters_header + kProcessParametersEnvironmentOffset);

    // 4. PS_CREATE_INFO: input state only. The 0x58-byte block is fully read
    //    so a short mapping is reported as unreadable, then Size and State are
    //    enforced. InitFlags/AdditionalFileAccess are recorded, not interpreted.
    if (arguments.create_info == 0) {
        return reject(kStatusAccessViolation, "PS_CREATE_INFO is null");
    }
    std::uint8_t create_info[kPsCreateInfoSize] = {};
    if (!memory.read(arguments.create_info, create_info, sizeof(create_info))) {
        return reject(kStatusAccessViolation, "PS_CREATE_INFO (0x58 bytes) at " + hex64(arguments.create_info) +
                                                  " is not readable");
    }
    decode.create_info_size = load_u64(create_info);
    decode.create_info_state = load_u32(create_info + kPsCreateInfoStateOffset);
    decode.create_info_init_flags = load_u32(create_info + kPsCreateInfoInitFlagsOffset);
    decode.create_info_additional_file_access = load_u32(create_info + kPsCreateInfoAdditionalFileAccessOffset);
    if (decode.create_info_size != kPsCreateInfoSize) {
        return reject(kStatusInvalidParameter,
                      "PS_CREATE_INFO.Size is " + hex64(decode.create_info_size) + ", expected 0x58");
    }
    if (decode.create_info_state != kPsCreateInitialState) {
        return reject(kStatusInvalidParameter, "PS_CREATE_INFO.State is " + hex64(decode.create_info_state) +
                                                   ", not PsCreateInitialState (0)");
    }

    // 5. PS_ATTRIBUTE_LIST: TotalLength = 8 + N*32, bounded, fully readable.
    if (arguments.attribute_list == 0) {
        return reject(kStatusAccessViolation, "PS_ATTRIBUTE_LIST is null");
    }
    std::uint8_t attribute_list_header[kPsAttributeListHeaderSize] = {};
    if (!memory.read(arguments.attribute_list, attribute_list_header, sizeof(attribute_list_header))) {
        return reject(kStatusAccessViolation, "PS_ATTRIBUTE_LIST at " + hex64(arguments.attribute_list) +
                                                  " is not readable");
    }
    decode.attribute_list_total_length = load_u64(attribute_list_header + kPsAttributeListTotalLengthOffset);
    const std::uint64_t total_length = decode.attribute_list_total_length;
    if (total_length < kPsAttributeListHeaderSize) {
        return reject(kStatusInvalidParameter, "PS_ATTRIBUTE_LIST.TotalLength " + hex64(total_length) +
                                                   " is smaller than the 8-byte header");
    }
    if (total_length > kMaxAttributeListTotalLength) {
        return reject(kStatusInvalidParameter, "PS_ATTRIBUTE_LIST.TotalLength " + hex64(total_length) +
                                                   " exceeds the 0x1000-byte gate limit");
    }
    const std::uint64_t body_length = total_length - kPsAttributeListHeaderSize;
    if ((body_length % kPsAttributeEntrySize) != 0) {
        return reject(kStatusInvalidParameter, "PS_ATTRIBUTE_LIST.TotalLength " + hex64(total_length) +
                                                   " is not 8 + N*32");
    }
    if (!memory.readable(arguments.attribute_list, static_cast<std::size_t>(total_length))) {
        return reject(kStatusAccessViolation, "PS_ATTRIBUTE_LIST bytes at " + hex64(arguments.attribute_list) +
                                                  " are not readable through TotalLength " + hex64(total_length));
    }

    // 6. OBJECT_ATTRIBUTES for the process and the thread.
    {
        ObjectAttributesResult process_attributes =
            read_object_attributes(memory, arguments.process_object_attributes, "ProcessObjectAttributes");
        if (!process_attributes.ok) {
            return reject(process_attributes.status, std::move(process_attributes.reason));
        }
        decode.process_object_attributes = process_attributes.snapshot;
        ObjectAttributesResult thread_attributes =
            read_object_attributes(memory, arguments.thread_object_attributes, "ThreadObjectAttributes");
        if (!thread_attributes.ok) {
            return reject(thread_attributes.status, std::move(thread_attributes.reason));
        }
        decode.thread_object_attributes = thread_attributes.snapshot;
    }

    // 7. PS_ATTRIBUTE entries. Rules (see header):
    //    - Attribute bits above 31 must be clear; numbers are 0..32 (the
    //      gate's accept-range: known PS_ATTRIBUTE_NUMBER values through
    //      SveVectorLength = 0x20).
    //    - Flags = Thread(1) | Input(2) | Additive(4); ADDITIVE requires INPUT.
    //    - INPUT | ADDITIVE: scalar inline in Value, Size <= 8, not dereferenced.
    //    - INPUT: Size <= 0x10000; Size != 0 requires a readable Value buffer.
    //    - not INPUT: output; Size in [1, 0x10000]; Value must be a writable
    //      buffer of Size bytes (nothing is written).
    //    - ReturnLength, when non-zero, must be writable for a qword.
    //    - PsAttributeImageName: plain INPUT, even size, decoded and compared
    //      with ProcessParameters.ImagePathName.
    const std::uint64_t attribute_count = body_length / kPsAttributeEntrySize;
    decode.attributes.reserve(static_cast<std::size_t>(attribute_count));
    std::uint8_t entry[kPsAttributeEntrySize] = {};
    for (std::uint64_t index = 0; index < attribute_count; ++index) {
        const std::uint64_t entry_address =
            arguments.attribute_list + kPsAttributeListHeaderSize + index * kPsAttributeEntrySize;
        if (!memory.read(entry_address, entry, sizeof(entry))) {
            return reject(kStatusAccessViolation, "PS_ATTRIBUTE_LIST entry " + std::to_string(index) + " at " +
                                                      hex64(entry_address) + " is not readable");
        }
        NtCreateUserProcessAttribute attribute{};
        const std::uint64_t raw_attribute = load_u64(entry + 0x00);
        attribute.size = load_u64(entry + 0x08);
        attribute.value = load_u64(entry + 0x10);
        attribute.return_length = load_u64(entry + 0x18);
        const std::string prefix = "PS_ATTRIBUTE_LIST entry " + std::to_string(index) + ": ";
        if (raw_attribute > 0xFFFFFFFFull) {
            return reject(kStatusInvalidParameter,
                          prefix + "Attribute " + hex64(raw_attribute) + " has bits set above bit 31");
        }
        attribute.raw_number_and_flags = static_cast<std::uint32_t>(raw_attribute);
        attribute.number = attribute.raw_number_and_flags & kPsAttributeNumberMask;
        attribute.flags = (attribute.raw_number_and_flags >> 16) & 0xFFFFu;
        const bool is_input = (attribute.flags & (kPsAttributeInput >> 16)) != 0;
        const bool is_additive = (attribute.flags & (kPsAttributeAdditive >> 16)) != 0;
        if ((attribute.flags & ~(kPsAttributeFlagMask >> 16)) != 0) {
            return reject(kStatusInvalidParameter,
                          prefix + "unknown attribute flag bits " + hex64(attribute.flags));
        }
        if (attribute.number > kPsAttributeMaximumNumber) {
            return reject(kStatusInvalidParameter, prefix + "attribute number " + hex64(attribute.number) +
                                                       " is outside the gate's supported 0..32 range");
        }
        if (is_additive && !is_input) {
            return reject(kStatusInvalidParameter, prefix + "ADDITIVE is only defined together with INPUT");
        }
        if (attribute.number == kPsAttributeImageName && (!is_input || is_additive)) {
            // Observed as {0x20005, 0x38, buffer, 0}: a pointer to UTF-16 code
            // units, not an inline scalar. Anything else is not decodable here.
            return reject(kStatusInvalidParameter, prefix + "PsAttributeImageName must be a plain INPUT attribute");
        }
        if (is_input) {
            if (is_additive) {
                if (attribute.size > kMaxAttributeValueSize) {
                    return reject(kStatusInvalidParameter, prefix + "ADDITIVE inline value size " +
                                                               hex64(attribute.size) + " exceeds 8 bytes");
                }
            } else {
                if (attribute.size > kMaxAttributeBufferBytes) {
                    return reject(kStatusInvalidParameter, prefix + "INPUT buffer size " + hex64(attribute.size) +
                                                               " exceeds the 0x10000-byte gate limit");
                }
                if (attribute.size != 0) {
                    if (attribute.value == 0) {
                        return reject(kStatusAccessViolation, prefix + "INPUT value pointer is null for size " +
                                                                   hex64(attribute.size));
                    }
                    if (!memory.readable(attribute.value, static_cast<std::size_t>(attribute.size))) {
                        return reject(kStatusAccessViolation, prefix + "INPUT value buffer " +
                                                                   hex64(attribute.value) +
                                                                   " is not readable for " + hex64(attribute.size) +
                                                                   " bytes");
                    }
                }
            }
        } else {
            if (attribute.size == 0) {
                return reject(kStatusInvalidParameter, prefix + "output attribute has zero size");
            }
            if (attribute.size > kMaxAttributeBufferBytes) {
                return reject(kStatusInvalidParameter, prefix + "output buffer size " + hex64(attribute.size) +
                                                           " exceeds the 0x10000-byte gate limit");
            }
            if (attribute.value == 0) {
                return reject(kStatusAccessViolation, prefix + "output value pointer is null for size " +
                                                           hex64(attribute.size));
            }
            if (!memory.writable(attribute.value, static_cast<std::size_t>(attribute.size))) {
                return reject(kStatusAccessViolation, prefix + "output buffer " + hex64(attribute.value) +
                                                           " is not writable for " + hex64(attribute.size) +
                                                           " bytes");
            }
        }
        if (attribute.return_length != 0 && !memory.writable(attribute.return_length, sizeof(std::uint64_t))) {
            return reject(kStatusAccessViolation, prefix + "ReturnLength pointer " + hex64(attribute.return_length) +
                                                       " is not writable");
        }
        if (attribute.number == kPsAttributeImageName) {
            if ((attribute.size % 2) != 0) {
                return reject(kStatusInvalidParameter, prefix + "PsAttributeImageName size " +
                                                           hex64(attribute.size) +
                                                           " is not an even number of UTF-16 code units");
            }
            if (attribute.size > kMaxUnicodeStringBytes) {
                return reject(kStatusInvalidParameter, prefix + "PsAttributeImageName size " +
                                                           hex64(attribute.size) +
                                                           " exceeds the 0x10000-byte gate limit");
            }
            std::u16string text;
            if (attribute.size != 0 &&
                !read_utf16(memory, attribute.value, static_cast<std::size_t>(attribute.size), text)) {
                return reject(kStatusAccessViolation, prefix + "PsAttributeImageName buffer " +
                                                           hex64(attribute.value) + " could not be read");
            }
            decode.image_name_attribute_present = true;
            decode.image_name_attribute = std::move(text);
        }
        decode.attributes.push_back(attribute);
    }

    // 8. RTL_USER_PROCESS_PARAMETERS header invariants and embedded strings.
    //    Length/MaximumLength are the real block's own accounting fields; the
    //    0x88-byte lower bound is the part this gate reads. Strings are read
    //    live from the pointers they name.
    if (decode.process_parameters_maximum_length < kProcessParametersMinimumHeaderSize) {
        return reject(kStatusInvalidParameter, "ProcessParameters.MaximumLength " +
                                                   hex64(decode.process_parameters_maximum_length) +
                                                   " is below the 0x88-byte gate header");
    }
    if (decode.process_parameters_length > decode.process_parameters_maximum_length) {
        return reject(kStatusInvalidParameter, "ProcessParameters.Length " +
                                                   hex64(decode.process_parameters_length) +
                                                   " exceeds MaximumLength " +
                                                   hex64(decode.process_parameters_maximum_length));
    }
    if (decode.process_parameters_length < kProcessParametersMinimumHeaderSize) {
        return reject(kStatusInvalidParameter, "ProcessParameters.Length " +
                                                   hex64(decode.process_parameters_length) +
                                                   " is below the 0x88-byte gate header");
    }

    UnicodeStringResult image_path =
        read_gate_unicode_string(memory, parameters_header + kProcessParametersImagePathNameOffset,
                                 "ProcessParameters.ImagePathName");
    if (!image_path.ok) {
        return reject(image_path.status, std::move(image_path.reason));
    }
    decode.image_path = std::move(image_path.text);
    UnicodeStringResult command_line =
        read_gate_unicode_string(memory, parameters_header + kProcessParametersCommandLineOffset,
                                 "ProcessParameters.CommandLine");
    if (!command_line.ok) {
        return reject(command_line.status, std::move(command_line.reason));
    }
    decode.command_line = std::move(command_line.text);
    UnicodeStringResult current_directory =
        read_gate_unicode_string(memory, parameters_header + kProcessParametersCurrentDirectoryOffset,
                                 "ProcessParameters.CurrentDirectory.DosPath");
    if (!current_directory.ok) {
        return reject(current_directory.status, std::move(current_directory.reason));
    }
    decode.current_directory = std::move(current_directory.text);
    UnicodeStringResult dll_path = read_gate_unicode_string(
        memory, parameters_header + kProcessParametersDllPathOffset, "ProcessParameters.DllPath");
    if (!dll_path.ok) {
        return reject(dll_path.status, std::move(dll_path.reason));
    }
    decode.dll_path = std::move(dll_path.text);

    // 9. Image path completeness. A disagreement between PsAttributeImageName
    //    and ProcessParameters.ImagePathName is reported, not rejected: the
    //    real callers agree, and choosing which one a kernel would trust is
    //    process-creation semantics this gate does not own.
    if (decode.image_path.empty() && decode.image_name_attribute.empty()) {
        return reject(kStatusInvalidParameter,
                      "image path is empty: PsAttributeImageName and ProcessParameters.ImagePathName both have "
                      "zero length");
    }
    if (decode.image_name_attribute_present) {
        decode.image_name_matches_parameters =
            !decode.image_path.empty() && decode.image_name_attribute == decode.image_path;
    }

    // 10. Fail closed. Everything decodes, but no process-creation service
    //     exists; the gate never answers STATUS_SUCCESS.
    decode.accepted = true;
    decode.status = kStatusNotImplemented;
    decode.failure.clear();
    return decode;
}

// ---- Diagnostic text ---------------------------------------------------------

std::string format_nt_create_user_process_decode(const NtCreateUserProcessDecode& decode) {
    std::string text;
    const auto append = [&text](const std::string& line) {
        text += line;
        text.push_back('\n');
    };

    {
        std::string line = "[CREATE_DECODE] result: accepted=";
        line += decode.accepted ? "1" : "0";
        line += " status=" + hex64(decode.status);
        line += " reason=\"";
        if (decode.accepted) {
            line += "decoded; NtCreateUserProcess is not implemented (fail-closed, nothing written)";
        } else {
            line += decode.failure;
        }
        line += "\"";
        append(line);
    }
    append("[CREATE_DECODE] args: ProcessHandle=" + hex64(decode.process_handle_pointer) +
           " ThreadHandle=" + hex64(decode.thread_handle_pointer) + " ProcessAccess=" +
           hex64(decode.process_desired_access) + " ThreadAccess=" + hex64(decode.thread_desired_access) +
           " ProcessFlags=" + hex64(decode.process_flags) + " ThreadFlags=" + hex64(decode.thread_flags));

    if (!decode.accepted) {
        return text;
    }

    const auto append_object_attributes = [&append](const char* label, const NtObjectAttributesSnapshot& oa) {
        append(std::string("[CREATE_DECODE] ") + label + ": present=" + (oa.present ? "1" : "0") +
               " length=" + hex64(oa.length) + " attributes=" + hex64(oa.attributes) +
               " root_directory=" + hex64(oa.root_directory) + " object_name=" + hex64(oa.object_name) +
               " security_descriptor=" + hex64(oa.security_descriptor) +
               " security_quality_of_service=" + hex64(oa.security_quality_of_service));
    };
    append_object_attributes("ProcessObjectAttributes", decode.process_object_attributes);
    append_object_attributes("ThreadObjectAttributes", decode.thread_object_attributes);

    append("[CREATE_DECODE] PS_CREATE_INFO: ptr=" + hex64(decode.create_info_pointer) +
           " size=" + hex64(decode.create_info_size) + " state=" + hex64(decode.create_info_state) +
           " init_flags=" + hex64(decode.create_info_init_flags) +
           " additional_file_access=" + hex64(decode.create_info_additional_file_access));

    append("[CREATE_DECODE] PS_ATTRIBUTE_LIST: ptr=" + hex64(decode.attribute_list_pointer) +
           " total_length=" + hex64(decode.attribute_list_total_length) +
           " entries=" + std::to_string(decode.attributes.size()));
    for (std::size_t index = 0; index < decode.attributes.size(); ++index) {
        const NtCreateUserProcessAttribute& attribute = decode.attributes[index];
        append("[CREATE_DECODE]   entry[" + std::to_string(index) + "]: attribute=" +
               hex64(attribute.raw_number_and_flags) + " number=" + std::to_string(attribute.number) +
               " flags=" + hex64(attribute.flags) + " size=" + hex64(attribute.size) +
               " value=" + hex64(attribute.value) + " return_length=" + hex64(attribute.return_length));
    }

    append("[CREATE_DECODE] ProcessParameters: ptr=" + hex64(decode.process_parameters_pointer) +
           " maximum_length=" + hex64(decode.process_parameters_maximum_length) +
           " length=" + hex64(decode.process_parameters_length) +
           " flags=" + hex64(decode.process_parameters_flags) +
           " environment=" + hex64(decode.environment));
    append("[CREATE_DECODE]   ImagePathName: " + quoted_utf16(decode.image_path));
    append("[CREATE_DECODE]   CommandLine: " + quoted_utf16(decode.command_line));
    append("[CREATE_DECODE]   CurrentDirectory.DosPath: " + quoted_utf16(decode.current_directory));
    append("[CREATE_DECODE]   DllPath: " + quoted_utf16(decode.dll_path));
    append(std::string("[CREATE_DECODE]   PsAttributeImageName: present=") +
           (decode.image_name_attribute_present ? "1" : "0") +
           " matches_parameters=" + (decode.image_name_matches_parameters ? "1" : "0") +
           " text=" + quoted_utf16(decode.image_name_attribute));
    return text;
}

}  // namespace windroid
