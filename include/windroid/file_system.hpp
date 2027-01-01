// WinDroid file services: NT file objects over a pluggable storage backend.
//
// This is the M2/M3 file model. NtFileServices owns a handle table and exports
// the seven core file services by name so they can be bound into a
// SyscallTable:
//
//   NtCreateFile  NtOpenFile  NtReadFile  NtWriteFile
//   NtQueryInformationFile  NtQueryDirectoryFile  NtQueryDirectoryFileEx  NtClose
//
// Two backends ship with it:
//   * MemoryFileBackend    - a pure in-memory tree (no host files at all).
//   * HostDirectoryBackend - maps one drive letter (default C:) onto a host
//                            directory, e.g. an app-private directory on
//                            Android or a temp directory in the host tests.
//
// ---------------------------------------------------------------------------
// Guest memory model
// ---------------------------------------------------------------------------
// Like NtKernel, the handlers dereference guest pointers directly: guest and
// kernel share the process address space. Output pointers are checked for NULL
// (STATUS_ACCESS_VIOLATION); any non-NULL pointer is assumed to be valid host
// memory. There is no probing and no page-fault emulation. The services are
// single-threaded: one guest thread per NtFileServices instance.
//
// ---------------------------------------------------------------------------
// ARM64 syscall ABI and arguments 9+
// ---------------------------------------------------------------------------
// SyscallCall carries x0..x7 in arguments[0..7]. Windows ARM64 passes the 9th
// and later arguments on the guest stack at [sp], [sp+8], ... . NtFileServices
// therefore accepts an optional "extended argument reader" (see
// set_extended_argument_reader). read_guest_stack_argument is a ready-made
// reader: point its context at the TrapFrame::sp field and it serves stack
// arguments from guest memory. In NtKernel::dispatch the integration is:
//
//     const auto saved_reader = files_.extended_argument_reader();
//     void* const saved_context = files_.extended_argument_reader_context();
//     files_.set_extended_argument_reader(&read_guest_stack_argument, &frame.sp);
//     {
//         NtFileServices::Activation active(files_);
//         ... trap_.dispatch(frame, instruction) ...
//     }
//     files_.set_extended_argument_reader(saved_reader, saved_context);
//
// Saving and restoring through the two accessors keeps nested dispatches and
// early returns correct; with a single-threaded kernel the reader always
// points at the current TrapFrame::sp.
//
// Extended arguments used by the services:
//   NtCreateFile         [8] CreateOptions, [9] EaBuffer, [10] EaLength
//   NtQueryDirectoryFile [8] ReturnSingleEntry, [9] FileName (PUNICODE_STRING),
//                        [10] RestartScan
//   NtQueryDirectoryFileEx [8] QueryFlags (SL_RESTART_SCAN=1,
//                          SL_RETURN_SINGLE_ENTRY=2), [9] FileName (PUNICODE_STRING)
// When no reader is installed (or the reader reports the slot unavailable,
// e.g. sp == 0) the documented defaults apply:
//   NtCreateFile         CreateOptions = 0, EaBuffer = EaLength = 0
//   NtQueryDirectoryFile ReturnSingleEntry = FALSE, FileName = NULL,
//                        RestartScan = FALSE
//   NtQueryDirectoryFileEx QueryFlags = 0, FileName = NULL
// With a reader installed, a non-zero EaBuffer/EaLength is rejected with
// STATUS_NOT_SUPPORTED instead of being ignored. The extended arguments of
// NtReadFile/NtWriteFile (Key, [9]) are not read at all: they are documented as
// unsupported and do not influence the result.
//
// ---------------------------------------------------------------------------
// Handles
// ---------------------------------------------------------------------------
// File handles are allocated from NtFileServices::Options::first_handle
// (default 0x100) in steps of 4. A handle value is never reused within one
// NtFileServices instance, even after NtClose. Handles owned by this service
// are only accepted by these handlers; any other value (for example an object
// manager handle or the current-process pseudo handle) returns
// STATUS_INVALID_HANDLE. NtClose for this service must be dispatched here (a
// kernel that also has other handle kinds has to route NtClose across them;
// handle_is_open tells whether this service owns a handle).
//
// ---------------------------------------------------------------------------
// IOSB and NTSTATUS
// ---------------------------------------------------------------------------
// NtCreateFile/NtOpenFile/NtReadFile/NtWriteFile/NtQueryInformationFile/
// NtQueryDirectoryFile/NtQueryDirectoryFileEx take an IO_STATUS_BLOCK pointer (Status u32 at offset 0,
// Information u64 at offset 8). If the IOSB pointer is NULL the call returns
// STATUS_ACCESS_VIOLATION without touching anything. Once the IOSB pointer is
// non-NULL, every return path writes {Status, Information} to it, including
// failures that real Windows would report before reaching the I/O manager
// (invalid handle, bad parameters, ...). That makes error diagnosis simpler for
// the guest and is the one deliberate divergence from Windows' pre-IRP
// behaviour.
//
// STATUS_END_OF_FILE, STATUS_NO_MORE_FILES and STATUS_BUFFER_OVERFLOW are
// warnings (0x8xxxxxxx): the guest sees them in x0 and in the IOSB Status.
//
// ---------------------------------------------------------------------------
// Deliberate simplifications / unsupported (documented, never silently faked)
// ---------------------------------------------------------------------------
//   * FILE_DELETE_ON_CLOSE, EAs (non-empty EaBuffer/EaLength), reparse points,
//     oplocks/lease keys, byte-range locks (NtLockFile etc.), section
//     semantics and POSIX delete are not implemented. FILE_DELETE_ON_CLOSE and
//     non-empty EAs return STATUS_NOT_SUPPORTED.
//   * The DELETE access bit and FILE_SHARE_DELETE are recorded and take part
//     in the sharing check only for read/write (share delete is not enforced
//     because nothing deletes open files).
//   * Sharing is enforced only between handles of this service on the same
//     drive and canonical name: read/write sharing bits are checked; existing
//     handles opened with FILE_SHARE_DELETE are not tracked for deletes.
//   * Asynchronous I/O is not emulated: WriteFile/ReadFile complete inline and
//     the Event/ApcRoutine/ApcContext arguments are ignored. A handle counts
//     as synchronous when FILE_SYNCHRONOUS_IO_ALERT or
//     FILE_SYNCHRONOUS_IO_NONALERT was requested. Passing ByteOffset == NULL
//     requires a synchronous handle (STATUS_INVALID_PARAMETER otherwise).
//   * With an explicit non-NULL ByteOffset the handle's current position is
//     not modified; with ByteOffset == NULL the position advances by the
//     number of bytes transferred. Append-only handles (FILE_APPEND_DATA
//     without FILE_WRITE_DATA) ignore ByteOffset and always append at EOF.
//   * The memory backend caps a single file at 256 MiB (STATUS_NO_MEMORY);
//     this keeps a runaway guest from exhausting the host.
//   * The host backend derives FILE_ATTRIBUTE_* from host metadata; requested
//     creation attributes are only applied by the memory backend. It rejects
//     symbolic links inside the root (STATUS_ACCESS_DENIED) and verifies every
//     resolved path stays inside the configured root.
//   * NtQueryInformationFile supports FileBasicInformation,
//     FileStandardInformation, FileInternalInformation, FileEaInformation,
//     FileAccessInformation, FileNameInformation, FilePositionInformation,
//     FileModeInformation, FileAlignmentInformation, FileAllInformation,
//     FileEndOfFileInformation, FileNetworkOpenInformation and
//     FileAttributeTagInformation. Everything else returns
//     STATUS_INVALID_INFO_CLASS. NtSetInformationFile and
//     NtQueryVolumeInformationFile are not part of this service.
//   * NtQueryDirectoryFile supports FileDirectoryInformation and
//     FileBothDirectoryInformation. A query on a non-directory handle returns
//     STATUS_INVALID_PARAMETER. FileName is a DOS wildcard pattern ('*', '?',
//     ASCII case-insensitive); "." and ".." are enumerated like any other
//     entry and therefore only match patterns such as "*". An empty pattern
//     matches nothing. The pattern from the first query (or from a query that
//     re-specifies FileName / sets RestartScan) is reused until changed.
//   * NtOpenFile's disposition is always FILE_OPEN. Directories are opened when
//     FILE_DIRECTORY_FILE (or, for NtCreateFile, FILE_ATTRIBUTE_DIRECTORY) is
//     supplied, or when FILE_OPEN_FOR_BACKUP_INTENT targets an existing
//     directory. Opening an existing directory without any of those returns
//     STATUS_FILE_IS_A_DIRECTORY; opening a file with FILE_DIRECTORY_FILE
//     returns STATUS_NOT_A_DIRECTORY.
//   * The volume-relative name returned by FileNameInformation is "\\dir\\file"
//     (root is "\\").
//
// All code is C++20 with no third-party dependency and builds warning-free
// under MSVC /W4 /permissive- and GCC/Clang -Wall -Wextra -Wpedantic.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "windroid/nt_status.hpp"
#include "windroid/syscall_table.hpp"

namespace windroid {

// ---------------------------------------------------------------------------
// Additional NTSTATUS values used by the file services.
//
// nt_status.hpp is shared with NtKernel and is not edited by this module, so
// the file-specific values live here. They are stable Windows ABI values taken
// from the SDK's shared/ntstatus.h.
// ---------------------------------------------------------------------------
inline constexpr std::uint32_t kStatusInvalidDeviceRequest = 0xC0000010u;  // STATUS_INVALID_DEVICE_REQUEST
inline constexpr std::uint32_t kStatusEndOfFile = 0xC0000011u;              // STATUS_END_OF_FILE
inline constexpr std::uint32_t kStatusObjectTypeMismatch = 0xC0000024u;     // STATUS_OBJECT_TYPE_MISMATCH
inline constexpr std::uint32_t kStatusObjectPathInvalid = 0xC0000039u;      // STATUS_OBJECT_PATH_INVALID
inline constexpr std::uint32_t kStatusObjectPathNotFound = 0xC000003Au;     // STATUS_OBJECT_PATH_NOT_FOUND
inline constexpr std::uint32_t kStatusSharingViolation = 0xC0000043u;       // STATUS_SHARING_VIOLATION
inline constexpr std::uint32_t kStatusFileIsADirectory = 0xC00000BAu;       // STATUS_FILE_IS_A_DIRECTORY
inline constexpr std::uint32_t kStatusNotADirectory = 0xC0000103u;          // STATUS_NOT_A_DIRECTORY
inline constexpr std::uint32_t kStatusIoDeviceError = 0xC0000185u;          // STATUS_IO_DEVICE_ERROR
inline constexpr std::uint32_t kStatusBufferOverflow = 0x80000005u;         // STATUS_BUFFER_OVERFLOW  (warning)
inline constexpr std::uint32_t kStatusNoMoreFiles = 0x80000006u;            // STATUS_NO_MORE_FILES     (warning)

// ---------------------------------------------------------------------------
// ABI constants (values from the Windows SDK winnt.h / ntifs.h for ARM64).
// Prefixed kFile* so they cannot collide with constants from other services.
// ---------------------------------------------------------------------------
inline constexpr std::uint32_t kFileReadData = 0x00000001u;         // FILE_READ_DATA / FILE_LIST_DIRECTORY
inline constexpr std::uint32_t kFileListDirectory = 0x00000001u;
inline constexpr std::uint32_t kFileWriteData = 0x00000002u;        // FILE_WRITE_DATA / FILE_ADD_FILE
inline constexpr std::uint32_t kFileAppendData = 0x00000004u;       // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
inline constexpr std::uint32_t kFileReadEa = 0x00000008u;
inline constexpr std::uint32_t kFileWriteEa = 0x00000010u;
inline constexpr std::uint32_t kFileExecute = 0x00000020u;
inline constexpr std::uint32_t kFileDeleteChild = 0x00000040u;
inline constexpr std::uint32_t kFileReadAttributes = 0x00000080u;
inline constexpr std::uint32_t kFileWriteAttributes = 0x00000100u;
inline constexpr std::uint32_t kFileDelete = 0x00010000u;           // DELETE
inline constexpr std::uint32_t kFileReadControl = 0x00020000u;      // READ_CONTROL
inline constexpr std::uint32_t kFileSynchronize = 0x00100000u;      // SYNCHRONIZE
inline constexpr std::uint32_t kFileGenericRead = 0x80000000u;      // GENERIC_READ
inline constexpr std::uint32_t kFileGenericWrite = 0x40000000u;     // GENERIC_WRITE
inline constexpr std::uint32_t kFileGenericExecute = 0x20000000u;   // GENERIC_EXECUTE
inline constexpr std::uint32_t kFileGenericAll = 0x10000000u;       // GENERIC_ALL
inline constexpr std::uint32_t kFileMaximumAllowed = 0x02000000u;   // MAXIMUM_ALLOWED

// Mapped (specific) rights that GENERIC_* expand to (FILE_GENERIC_* in winnt.h).
inline constexpr std::uint32_t kFileGenericReadRights = 0x00120089u;
inline constexpr std::uint32_t kFileGenericWriteRights = 0x00120116u;
inline constexpr std::uint32_t kFileGenericExecuteRights = 0x001200A0u;
inline constexpr std::uint32_t kFileAllAccess = 0x001F01FFu;

// ShareAccess bits.
inline constexpr std::uint32_t kFileShareRead = 0x00000001u;
inline constexpr std::uint32_t kFileShareWrite = 0x00000002u;
inline constexpr std::uint32_t kFileShareDelete = 0x00000004u;
inline constexpr std::uint32_t kFileShareAll = 0x00000007u;

// CreateDisposition values (FILE_SUPERSEDE .. FILE_OVERWRITE_IF).
inline constexpr std::uint32_t kFileSupersede = 0u;
inline constexpr std::uint32_t kFileOpen = 1u;
inline constexpr std::uint32_t kFileCreate = 2u;
inline constexpr std::uint32_t kFileOpenIf = 3u;
inline constexpr std::uint32_t kFileOverwrite = 4u;
inline constexpr std::uint32_t kFileOverwriteIf = 5u;

enum class FileDisposition : std::uint32_t {
    Supersede = kFileSupersede,
    Open = kFileOpen,
    Create = kFileCreate,
    OpenIf = kFileOpenIf,
    Overwrite = kFileOverwrite,
    OverwriteIf = kFileOverwriteIf,
};

// CreateOptions / OpenOptions bits understood by the services.
inline constexpr std::uint32_t kFileDirectoryFile = 0x00000001u;
inline constexpr std::uint32_t kFileWriteThrough = 0x00000002u;
inline constexpr std::uint32_t kFileSynchronousIoAlert = 0x00000010u;
inline constexpr std::uint32_t kFileSynchronousIoNonAlert = 0x00000020u;
inline constexpr std::uint32_t kFileNonDirectoryFile = 0x00000040u;
inline constexpr std::uint32_t kFileDeleteOnClose = 0x00001000u;
inline constexpr std::uint32_t kFileOpenForBackupIntent = 0x00004000u;
inline constexpr std::uint32_t kFileSynchronousIo = kFileSynchronousIoAlert | kFileSynchronousIoNonAlert;

// FileAttributes bits.
inline constexpr std::uint32_t kFileAttributeReadOnly = 0x00000001u;
inline constexpr std::uint32_t kFileAttributeHidden = 0x00000002u;
inline constexpr std::uint32_t kFileAttributeSystem = 0x00000004u;
inline constexpr std::uint32_t kFileAttributeDirectory = 0x00000010u;
inline constexpr std::uint32_t kFileAttributeArchive = 0x00000020u;
inline constexpr std::uint32_t kFileAttributeNormal = 0x00000080u;

// ---------------------------------------------------------------------------
// Basic value types
// ---------------------------------------------------------------------------

// Metadata of one file or directory. Times are FILETIME values (100 ns ticks
// since 1601-01-01 UTC).
struct FileStat {
    bool is_directory = false;
    std::uint64_t size = 0;             // EndOfFile in bytes (0 for directories)
    std::uint64_t allocation_size = 0;  // 4096-byte clusters, 0 for directories
    std::uint64_t creation_time = 0;
    std::uint64_t last_access_time = 0;
    std::uint64_t last_write_time = 0;
    std::uint64_t change_time = 0;
    std::uint32_t attributes = 0;       // FILE_ATTRIBUTE_*
    std::uint64_t index_number = 0;     // FileInternalInformation
};

// One entry returned by directory enumeration. Names are UTF-8.
struct DirectoryEntry {
    std::string name;
    FileStat stat;
};

// A normalized path inside one drive namespace: an upper-case drive letter
// 'A'..'Z' plus UTF-8 components with no ".", "..", empty parts or separators.
struct FilePath {
    char drive = 'C';
    std::vector<std::string> components;

    // "a/b/c" (empty for the drive root). Backend namespace key.
    std::string relative() const;
    // "\\??\\C:\\a\\b\\c"; the drive root is "\\??\\C:\\".
    std::string nt_path() const;
};

// Result of resolving a path in a backend without opening it.
struct ResolvedPath {
    bool exists = false;
    bool is_directory = false;
    std::string canonical;  // backend-relative, '/'-separated, original case
    FileStat stat;
};

// What NtFileServices asks a backend to do. Access rights, sharing and path
// syntax have already been validated by NtFileServices.
struct OpenFileRequest {
    FileDisposition disposition = FileDisposition::Open;
    bool directory = false;       // the target must be a directory (or become one)
    bool non_directory = false;   // the target must not be a directory
    bool backup_intent = false;   // FILE_OPEN_FOR_BACKUP_INTENT: an existing directory may be opened
    std::uint32_t attributes = 0; // FILE_ATTRIBUTE_* requested for a newly created file
};

// How the backend resolved the target. The values equal the Information field
// that NtCreateFile/NtOpenFile write to the IOSB (FILE_SUPERSEDED ..
// FILE_OVERWRITTEN).
enum class OpenResult : std::uint32_t {
    Superseded = 0,
    Opened = 1,
    Created = 2,
    Overwritten = 3,
};

struct OpenOutcome {
    OpenResult result = OpenResult::Opened;
    bool is_directory = false;
    std::string canonical;  // backend-relative, original case
    FileStat stat;
};

// Decoded OBJECT_ATTRIBUTES (the 64-bit Windows layout, 48 bytes).
struct ObjectAttributes {
    std::uint32_t length = 0;
    std::uint64_t root_directory = 0;
    std::string object_name;  // UTF-8
    std::uint32_t attributes = 0;
};

// ---------------------------------------------------------------------------
// Path and attribute parsing helpers
// ---------------------------------------------------------------------------

// Converts UTF-16LE to UTF-8. Returns false (leaving `out` unspecified) when the
// byte count is odd. Unpaired surrogates become U+FFFD; U+FFFD is not a legal
// path separator, so such a name simply matches nothing.
bool utf16le_to_utf8(std::string_view utf16le, std::string& out) noexcept;

// Reads OBJECT_ATTRIBUTES and its embedded UNICODE_STRING from guest memory.
// OBJECT_ATTRIBUTES (48 bytes): Length u32@0, RootDirectory u64@8,
// ObjectName u64@16, Attributes u32@24. UNICODE_STRING (16 bytes):
// Length u16@0, MaximumLength u16@2, Buffer u64@8.
// Status: STATUS_SUCCESS; STATUS_INVALID_PARAMETER if Length != 48 or
// Length > MaximumLength; STATUS_ACCESS_VIOLATION for a NULL OBJECT_ATTRIBUTES,
// NULL ObjectName or NULL Buffer with a non-empty name; STATUS_OBJECT_NAME_INVALID
// for an odd or oversized name; INVALID_PARAMETER on a short read is impossible
// because guest memory is dereferenced directly.
std::uint32_t read_object_attributes(std::uint64_t guest_address, ObjectAttributes& out) noexcept;

// Normalizes a UTF-8 NT path into `out`.
//   * "\\??\\C:\\a\\b", "\\DosDevices\\C:\\a\\b", "\\\\?\\C:\\a\\b" and a bare
//     "C:\\a\\b" are drive-absolute.
//   * A single leading '\\' ("\\a\\b") is rooted at `base.drive`.
//   * Anything else is relative to `base` (which must be a directory path).
//   * Both '\\' and '/' separate components; repeated separators are collapsed;
//     "." is dropped and ".." pops a component. A ".." that would pop above the
//     drive root is rejected with STATUS_OBJECT_PATH_INVALID, so the resulting
//     path can never escape its drive namespace / host root.
//   * Names in an unsupported namespace (UNC "\\??\\UNC\\...", volume GUIDs,
//     device names, ...) yield STATUS_OBJECT_PATH_NOT_FOUND.
//   * Names with characters illegal on NT (< 0x20, ':', '*', '?', '"', '<',
//     '>', '|'), names longer than 255 bytes per component, or an empty raw
//     path yield STATUS_OBJECT_NAME_INVALID.
// `out.drive` is upper-case.
std::uint32_t normalize_nt_path(std::string_view raw_path, const FilePath& base, FilePath& out);

// ---------------------------------------------------------------------------
// Backend interfaces
// ---------------------------------------------------------------------------

// One open backend object. Implementations must stay valid while any handle
// refers to them; NtFileServices guarantees this by closing handles before a
// backend is replaced or destroyed.
class BackendFile {
public:
    virtual ~BackendFile() = default;

    virtual bool is_directory() const noexcept = 0;
    virtual std::uint32_t stat(FileStat& out) const = 0;

    // Reads up to `length` bytes at `offset`; bytes_read may be short only at
    // end of file. STATUS_SUCCESS with bytes_read == 0 means end of file.
    virtual std::uint32_t read(std::uint64_t offset, std::byte* buffer, std::size_t length,
                               std::size_t& bytes_read) = 0;

    // Writes at `offset`. Any gap between the old end of file and `offset` is
    // zero-filled. A short write is reported as an error by the service.
    virtual std::uint32_t write(std::uint64_t offset, const std::byte* buffer, std::size_t length,
                                std::size_t& bytes_written) = 0;

    // Full snapshot of the directory (including "." and ".."); empty vector or
    // STATUS_NOT_A_DIRECTORY for files.
    virtual std::uint32_t list_directory(std::vector<DirectoryEntry>& entries) const = 0;
};

// Storage namespace addressed by one drive letter.
class FileBackend {
public:
    virtual ~FileBackend() = default;

    // Upper-case 'A'..'Z'; NtFileServices routes paths by this letter.
    virtual char drive_letter() const noexcept = 0;

    // Resolves `path` case-insensitively without opening anything.
    //   * STATUS_SUCCESS: `out.exists` says whether the final entry exists.
    //     `out.canonical` is the resolved backend-relative path with original
    //     case; when the final entry is missing it is parent + requested name.
    //   * STATUS_OBJECT_PATH_NOT_FOUND: a non-final component is missing or is
    //     not a directory.
    //   * STATUS_OBJECT_PATH_NOT_FOUND for a path on another drive.
    virtual std::uint32_t resolve(const FilePath& path, ResolvedPath& out) const = 0;

    // Applies `request.disposition` to the target and opens it. On success
    // `file` is non-null and `outcome` describes the result.
    virtual std::uint32_t open(const FilePath& path, const OpenFileRequest& request,
                               std::unique_ptr<BackendFile>& file, OpenOutcome& outcome) = 0;
};

// ---------------------------------------------------------------------------
// MemoryFileBackend: pure in-memory tree, no host filesystem access
// ---------------------------------------------------------------------------
class MemoryFileBackend final : public FileBackend {
public:
    explicit MemoryFileBackend(char drive_letter = 'C');
    ~MemoryFileBackend() override;

    MemoryFileBackend(const MemoryFileBackend&) = delete;
    MemoryFileBackend& operator=(const MemoryFileBackend&) = delete;

    char drive_letter() const noexcept override;
    std::uint32_t resolve(const FilePath& path, ResolvedPath& out) const override;
    std::uint32_t open(const FilePath& path, const OpenFileRequest& request,
                       std::unique_ptr<BackendFile>& file, OpenOutcome& outcome) override;

    // Direct population helpers for tests and tools. Paths are backend-relative
    // with '/' or '\\' separators; lookups are ASCII case-insensitive.
    // add_directory creates missing parent directories. add_file creates
    // missing parent directories and replaces the content of an existing file.
    // Malformed paths (".", "..", illegal characters, empty) return
    // STATUS_OBJECT_NAME_INVALID; a path component that is already a file
    // returns STATUS_OBJECT_NAME_COLLISION.
    std::uint32_t add_directory(std::string_view relative_path);
    std::uint32_t add_file(std::string_view relative_path, std::string_view content,
                           std::uint32_t attributes = 0);
    bool contains(std::string_view relative_path) const;
    std::uint32_t read_file(std::string_view relative_path, std::string& out) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ---------------------------------------------------------------------------
// HostDirectoryBackend: one drive mapped onto a host directory
// ---------------------------------------------------------------------------
class HostDirectoryBackend final : public FileBackend {
public:
    // Maps `drive_letter` onto `host_root`. Missing root directories are
    // created. Every guest path below the drive maps to a path below
    // `host_root`; components are resolved by scanning directories
    // case-insensitively, and the final host path is verified to stay inside
    // `host_root`. Symbolic links inside the root are not followed
    // (STATUS_ACCESS_DENIED), so a guest path can never address anything
    // outside the configured root.
    explicit HostDirectoryBackend(const std::filesystem::path& host_root, char drive_letter = 'C');
    ~HostDirectoryBackend() override;

    HostDirectoryBackend(const HostDirectoryBackend&) = delete;
    HostDirectoryBackend& operator=(const HostDirectoryBackend&) = delete;

    char drive_letter() const noexcept override;
    std::uint32_t resolve(const FilePath& path, ResolvedPath& out) const override;
    std::uint32_t open(const FilePath& path, const OpenFileRequest& request,
                       std::unique_ptr<BackendFile>& file, OpenOutcome& outcome) override;

    const std::filesystem::path& host_root() const noexcept;
    // False when the root directory could not be created / accessed.
    bool valid() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ---------------------------------------------------------------------------
// NtFileServices: handle table + the seven NT file services
// ---------------------------------------------------------------------------
class NtFileServices {
public:
    struct Options {
        // Default drive for paths that carry no drive of their own. 0 means
        // "the drive of the first registered backend" (then 'C' if none).
        char default_drive = 0;
        // First handle value. Must be non-zero, 4-aligned and not -1; invalid
        // values fall back to 0x100. Handles grow by 4 and are never reused.
        std::uint64_t first_handle = 0x100;
    };

    // Reads guest argument `index` (8 = first stack argument). Must return
    // false when the slot is not available (the default is used then).
    using ExtendedArgumentReader = bool (*)(void* context, std::uint64_t index,
                                            std::uint64_t& value) noexcept;

    // Default construction is equivalent to NtFileServices(Options{}). Both
    // are spelled out (no default argument) so the nested Options aggregate
    // also compiles with Clang/libstdc++ and the Android NDK toolchain.
    NtFileServices();
    explicit NtFileServices(const Options& options);
    ~NtFileServices();
    NtFileServices(const NtFileServices&) = delete;
    NtFileServices& operator=(const NtFileServices&) = delete;

    // Takes ownership of `backend` and routes its drive letter to it. A
    // previously registered backend for the same drive is replaced; handles
    // that still refer to the old backend are closed first. If no default
    // drive has been chosen yet, the first backend's drive becomes the default.
    void add_backend(std::unique_ptr<FileBackend> backend);
    FileBackend* backend_for_drive(char drive) noexcept;
    const FileBackend* backend_for_drive(char drive) const noexcept;
    char default_drive() const noexcept;
    // `drive` must be 'A'..'Z' (lower-case accepted); any other value is ignored.
    void set_default_drive(char drive) noexcept;

    // Registers the eight handlers by export name. Returns how many were newly
    // registered (0 if this table already had all of them).
    std::size_t register_handlers(SyscallTable& table) noexcept;

    // Installs the reader for arguments 9+ (see top of file). Pass nullptr to
    // remove it and fall back to the documented defaults.
    void set_extended_argument_reader(ExtendedArgumentReader reader, void* context) noexcept;
    // Read back the installed reader / context (e.g. to save and restore them
    // around a nested dispatch). Both are const noexcept and never throw.
    ExtendedArgumentReader extended_argument_reader() const noexcept;
    void* extended_argument_reader_context() const noexcept;

    // Scopes the thread-local "current file service" used by the handlers
    // registered through register_handlers. The kernel integration wraps
    // SvcTrap::dispatch in one of these. Handlers invoked with no active
    // service return STATUS_NOT_IMPLEMENTED. Nested activations restore the
    // previous service. The Activation must not outlive the service.
    class Activation {
    public:
        explicit Activation(NtFileServices& services) noexcept;
        ~Activation();
        Activation(const Activation&) = delete;
        Activation& operator=(const Activation&) = delete;

    private:
        NtFileServices* previous_ = nullptr;
    };

    // Handle table introspection (tests and kernel diagnostics).
    std::size_t open_handle_count() const noexcept;
    bool handle_is_open(std::uint64_t handle) const noexcept;
    // Reads the full contents of an open non-directory file, independent of
    // its current position. Used by hosts that wire NtCreateSection's
    // FileHandle to this file service table.
    std::uint32_t read_file_contents(std::uint64_t handle,
                                     std::vector<std::uint8_t>& contents) const noexcept;

    // Closes every open handle. Also done by the destructor.
    void close_all() noexcept;

    // Direct handler entry points, with the same semantics as the registered
    // handlers. Callable without Activation (they operate on this instance).
    std::uint64_t nt_create_file(SyscallCall& call) noexcept;
    std::uint64_t nt_open_file(SyscallCall& call) noexcept;
    std::uint64_t nt_read_file(SyscallCall& call) noexcept;
    std::uint64_t nt_write_file(SyscallCall& call) noexcept;
    std::uint64_t nt_query_information_file(SyscallCall& call) noexcept;
    std::uint64_t nt_query_directory_file(SyscallCall& call) noexcept;
    std::uint64_t nt_query_directory_file_ex(SyscallCall& call) noexcept;
    std::uint64_t nt_close(SyscallCall& call) noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    std::uint64_t query_directory_impl(std::uint64_t handle, std::uint64_t iosb_ptr,
                                       std::uint64_t buffer, std::uint32_t length,
                                       std::uint32_t info_class, bool return_single,
                                       std::uint64_t file_name_ptr, bool restart) noexcept;
};

// Ready-made ExtendedArgumentReader for kernels that expose TrapFrame::sp.
// `context` must point to a std::uint64_t holding the guest stack pointer.
// For index >= 8 it reads the little-endian u64 at [sp + (index - 8) * 8] and
// returns true; it returns false when the stack pointer is 0 or index < 8.
bool read_guest_stack_argument(void* context, std::uint64_t index, std::uint64_t& value) noexcept;

}  // namespace windroid
