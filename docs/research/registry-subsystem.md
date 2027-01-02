# Registry subsystem: factoring the synthetic registry out of the host probe

Status: design proposal (research). Read-only analysis of `bringup/smss-real-image` at `4c79bcd`;
no source, build or test was changed for this report. Scope: the Windows registry support that
currently lives inside [`host/src/wnrealinit.cpp`](../../host/src/wnrealinit.cpp).

Bottom line:

- The in-tree "registry" is **35 handler matches + 11 static handle kinds embedded in the 3266-line
  host probe**. There is no key store, no tree, no hive reader, no generic handle table, no unit
  test, and zero registry code in `src/`, `include/windroid/` or `windroid_core`.
- The smss bring-up path only needs a **small, fixed namespace with real keys and real storage**:
  open `Session Manager` (and its five subkeys), query absent values, enumerate `DOS Devices` as
  empty, read three `CentralProcessor\0` strings, write `Environment` values, delete
  `SAFEBOOT_OPTION` as absent, and create a key. It does **not** need hives, ACLs, transactions or
  notifications.
- Proposed split: `windroid::RegistryKeyTree` (pure in-memory key tree) →
  `windroid::RegistryServices` (handle table, path resolution, NT syscall ABI, boot profile) behind
  one header [`include/windroid/registry.hpp`](../../include/windroid/registry.hpp). Only the C++
  standard library, `nt_status.hpp`, `syscall_table.hpp` and (for the Nt* ABI layer) the same
  direct-pointer memory model as `src/file_system.cpp`. No Android, no Microsoft binaries.
- One developer can deliver the entire module and its tests **without touching `wnrealinit.cpp`**.
  The probe switch-over is a separate, bounded change owned by whoever owns the probe; a
  compatibility plan is in §7.

Honesty finding (important for capability/status tracking): several documents already claim a
`RegistryHive` / offline hive parser and `NtEnumerateKey` support that **do not exist at this
commit** — see §1.4. This report labels what exists, what is newly proposed, and what is missing.

---

## 1. Current state and exact call sites

### 1.1 Where the code is

| Concern | Location | Notes |
| --- | --- | --- |
| Synthetic handle table, kinds, base | `wnrealinit.cpp:88-110` | `g_synthetic_handles` (`handle → kind`), `g_synthetic_handle_refs`, `g_next_synthetic_handle = 0x50000000` step 4. Kinds: `6` Environment, `7` Session Manager, `8` Memory Management, `9` DOS Devices, `10` KnownDlls, `26` "created key", `27` `CentralProcessor\0`, `28` SubSystems. `is_synthetic_registry_key(kind)` = `(kind >= 6 && kind <= 10) \|\| (kind >= 26 && kind <= 28)`. |
| `NtDuplicateObject` synthetic aliasing | `wnrealinit.cpp:671-675` | Duplicating a synthetic handle returns the same numeric value and bumps the refcount. |
| `NtClose` wrapper (`handle_close_file`) | `wnrealinit.cpp:806-841` | Decrements refcount, erases from `g_synthetic_handles`, then falls through to file aliases, `kernel->close_handle`, file services. Every registry handle is only kept coherent here. |
| `NtOpenKey` handler | `wnrealinit.cpp:848-953` | Comment at `843-847`. Decodes `OBJECT_ATTRIBUTES`, compares against a fixed string list, synthesises a kind. |
| `NtCreateKey` handler | `wnrealinit.cpp:955-983` | Validation only; allocates a standalone kind `26` handle. |
| `NtSetValueKey` handler | `wnrealinit.cpp:985-994` | Validation only, **returns success and stores nothing**. |
| `NtDeleteValueKey` handler | `wnrealinit.cpp:996-1004` | Validates the handle, then always returns `STATUS_OBJECT_NAME_NOT_FOUND`. |
| `NtQueryValueKey` handler | `wnrealinit.cpp:1006-1081` | Only kind `27` has values; only class `2`; everything else `STATUS_OBJECT_NAME_NOT_FOUND`. |
| `NtEnumerateValueKey` handler | `wnrealinit.cpp:1083-1099` | Validates the handle, then **always** returns `0x8000001A` (`STATUS_NO_MORE_ENTRIES`). |
| `NtSetSecurityObject` | `wnrealinit.cpp:1373-1381` | Accepts any synthetic handle, including registry handles. |
| `NtInitializeRegistry` | `wnrealinit.cpp:1391-1393` | Returns `STATUS_SUCCESS`; `BootCondition` ignored, nothing initialised. |
| Handler registration | `wnrealinit.cpp:2427`, `2458-2463` | `NtInitializeRegistry`, `NtOpenKey`, `NtCreateKey`, `NtSetValueKey`, `NtDeleteValueKey`, `NtQueryValueKey`, `NtEnumerateValueKey`. |
| Trace switch | `WN_TRACE_REGISTRY` (`[WNREG]`) | Only diagnostic; no trace is checked into the repository. |

Adjacent research-only smss workarounds, **not registry** and out of scope: `WN_BYPASS_SMSS_INIT`
(patches `smss.exe+0x14C70` to `mov w0,#0; ret`, bypasses zero-handle waits;
`wnrealinit.cpp:2499-2507`) and `WN_SYNC_TP` (patches ntdll `TpPostWork` at `+0xAC930` and
`TpWaitForWork` at `+0xACAE0`; `wnrealinit.cpp:2508-2519`). Initial `x0 = PEB` for native
subsystem processes is at `wnrealinit.cpp:2923-2927`.

### 1.2 What the existing handlers actually implement

All names are matched **exactly** (ASCII-lowercased for keys). `OBJECT_ATTRIBUTES` on 64-bit:
`RootDirectory` at `+8`, `ObjectName` at `+16`; `UNICODE_STRING`: `Length` (u16) at `+0`, `Buffer`
at `+8`.

**`NtOpenKey(KeyHandle, DesiredAccess, ObjectAttributes)`** (`args[0..2]`)

- `KeyHandle == 0` or `ObjectAttributes == 0` → `STATUS_INVALID_PARAMETER`.
- Name absent, buffer null, `Length < 2`, odd `Length`, or `Length > 2048` → `STATUS_OBJECT_NAME_INVALID`.
- Absolute keys (six exact strings, lowercased):
  - `\Registry\Machine\System\CurrentControlSet\Control\Session Manager` → kind 7
  - `...\Session Manager\Environment` → 6
  - `...\Session Manager\Memory Management` → 8
  - `...\Session Manager\DOS Devices` → 9
  - `...\Session Manager\KnownDlls` → 10
  - `\Registry\Machine\Hardware\Description\System\CentralProcessor\0` → 27
- Relative names are accepted only when `RootDirectory` is a live kind-7 handle and the name is
  exactly `environment`, `memory management`, `dos devices`, `knowndlls` or `subsystems`
  (→ 6, 8, 9, 10, 28). No other root kind, no relative path with a separator.
- Everything else → `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC0000034`).
- On success writes the 8-byte synthetic handle to `KeyHandle`.

**`NtCreateKey(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex, Class, CreateOptions, Disposition)`** (`args[0..6]`)

- `KeyHandle == 0` or `ObjectAttributes == 0` → `STATUS_INVALID_PARAMETER`.
- Root, name, class, title index and create options are ignored. A fresh kind-26 handle is always
  created, `Disposition` (if non-null) is set to `1` = `REG_CREATED_NEW_KEY`, even if the name
  already exists. The key is not linked to any name or parent.

**`NtSetValueKey(KeyHandle, ValueName, TitleIndex, Type, Data, DataSize)`** (`args[0..5]`)

- Requires a live synthetic registry handle, `ValueName != 0`, `Type != 0`, `Data != 0`; else
  `STATUS_INVALID_HANDLE` / `STATUS_INVALID_PARAMETER`. Returns `STATUS_SUCCESS` and stores nothing.

**`NtDeleteValueKey(KeyHandle, ValueName)`**: live registry handle required; otherwise always
`STATUS_OBJECT_NAME_NOT_FOUND`, never deletes.

**`NtQueryValueKey(KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength)`** (`args[0..5]`)

- Live registry handle required. Only class `2` (`KeyValuePartialInformation`) is supported; any
  other class → `STATUS_INVALID_INFO_CLASS`.
- Only kind `27` has values; a `ValueName` is compared case-sensitively against:
  - `Identifier` → `REG_SZ` `"ARMv8 (64-bit) Family 8 Model 0 Stepping 0"`
  - `VendorIdentifier` → `REG_SZ` `"ARM"`
  - `ProcessorNameString` → `REG_SZ` `"WinDroid Virtual ARM64 Processor"`
- Layout: 12-byte `KEY_VALUE_PARTIAL_INFORMATION` (`TitleIndex` at `+0` = 0, `Type` at `+4`,
  `DataLength` at `+8`) followed by UTF-16LE data at `+12`; total = `12 + data_bytes`.
  `ResultLength` gets total when non-null. `Length == 0` or `Length < total` →
  `STATUS_BUFFER_TOO_SMALL`; otherwise writes header + data and returns success.
- Any other value name (including the default/unnamed value) → `STATUS_OBJECT_NAME_NOT_FOUND`.

**`NtEnumerateValueKey(KeyHandle, Index, KeyValueInformationClass, KeyValueInformation, Length, ResultLength)`**:
live registry handle required; otherwise always `0x8000001A`
(`STATUS_NO_MORE_ENTRIES`), regardless of index, class or buffer.

Not present anywhere in the probe or core: `NtEnumerateKey`, `NtOpenKeyEx`, `NtQueryKey`,
`NtDeleteKey`, `NtFlushKey`, `NtNotifyChangeKey/Ex`, `NtLoadKey`, `NtUnloadKey`, `NtSaveKey`,
`NtRestoreKey`, `NtReplaceKey`, `NtRenameKey`, `NtSetInformationKey`, `NtQueryMultipleValueKey`,
`NtQueryOpenSubKeys`, transacted key APIs, `NtQueryLicenseValue`.

### 1.3 Core and tests

- `src/nt_kernel.cpp` has **no registry references**. `NtKernel::register_builtin_handlers`
  (`src/nt_kernel.cpp:107-133`) wires sync/section/file services; `NtKernel::handle_close`
  (`src/nt_kernel.cpp:176-202`) routes sync → section → file only.
- `NtFileServices` (`include/windroid/file_system.hpp`, `src/file_system.cpp`) is the closest
  pattern: nested `Options`, `Activation`, `register_handlers(SyscallTable&)`, per-family handle
  base, private `Impl`, thin syscall entry points decoding guest memory (e.g. `nt_create_file` at
  `src/file_system.cpp:2100`, handler trampolines at `1888-1941`, `register_handlers` at `2004`).
- `SyscallCall` / `SyscallHandler` are in `include/windroid/syscall_table.hpp:26-31`;
  `SyscallCall::arguments[8]` is the per-trap argument view and the handler returns `std::uint64_t`.
- `include/windroid/nt_status.hpp` uses `inline constexpr std::uint32_t kStatus*` constants (not an
  enum). It has `kStatusSuccess`, `kStatusInvalidHandle`, `kStatusInvalidParameter`,
  `kStatusObjectNameInvalid`, `kStatusObjectNameNotFound`, `kStatusInvalidInfoClass`,
  `kStatusBufferTooSmall`, `kStatusNotImplemented`, etc. It has **no** `STATUS_NO_MORE_ENTRIES`
  and no `STATUS_OBJECT_PATH_NOT_FOUND`.
- Handle spaces in use: sync `4` step 4; section `0x10000000`; file `0x40000000` (`first_handle`
  default `0x100` is overridden by `NtKernel`); probe synthetic `0x50000000`. `0x20000000` is free
  and reserved for registry in this design.
- Tests: **no registry test exists**. Framework is `WD_TEST`/`WD_CHECK` in `tests/framework.hpp`,
  auto-registered from `tests/*.cpp` (`tests/test_main.cpp`), built as `windroid_core_tests`
  (`CMakeLists.txt:32-34`). `tests/test_nt_kernel.cpp` shows the invocation style (`invoke`,
  `addr_of`, stack buffers, `SyscallCall`).

### 1.4 Documentation claims vs code

The following describe an offline hive parser (`RegistryHive`, `SYSTEM`/`SOFTWARE`/`SAM`/`SECURITY`/
`DEFAULT` hives, append-log/overlay) and `NtEnumerateKey` as if implemented in `windroid_core`:
[`README.md:46`](../../README.md), [`docs/architecture.md:138,144-145`](../architecture.md),
[`docs/roadmap.md:58`](../roadmap.md), [`host/README.md:47-48,66,214`](../../host/README.md),
[`docs/adr/0008-real-cmd-execution.md:13,16`](../adr/0008-real-cmd-execution.md). At `4c79bcd`
there is **no hive or registry source, header or test** in `include/`, `src/`, `tests/` or elsewhere
in `host/`; a history-wide `git grep` for registry file names and `RegistryHive` finds only those
documents. `README.md:198` itself says there is no registry service. Treat the claims as
aspirational/incorrect and do not count them in capability status until the module below exists.
Remediating the wording is a separate docs change; this report only records the gap.

---

## 2. What the smss path requires first

Requirements ordered by "needed before anything else". Evidence is the probe's own comments
(`wnrealinit.cpp:843-847`, `903-912`, `937-947`, `1040-1044`) plus the handler set; no per-call trace
is checked in, so the exact call order should be captured once with `WN_TRACE_REGISTRY` before
switch-over (§7).

| Order | Requirement | Current probe behaviour | Required by first slice |
| --- | --- | --- | --- |
| 1 | `NtInitializeRegistry(BootCondition)` | success, no-op | success, idempotent no-op; no hive load (still honest: returns success only because no hives are modelled — document as missing hive initialisation) |
| 2 | `NtOpenKey` of absolute `...\Control\Session Manager` | kind-7 handle | real key node, handle from registry table; without this handle no relative open or value query is reachable |
| 3 | Value queries on `Session Manager` via `RtlQueryRegistryValuesEx`: every name **absent** so caller defaults apply; `MiniNT`/`SafeBoot` probes report not found | `STATUS_OBJECT_NAME_NOT_FOUND` for every value | same: the seeded key has no values; query returns `NOT_FOUND`; no fabricated values |
| 4 | Relative opens from the Session Manager handle: `Environment`, `Memory Management`, `DOS Devices`, `KnownDlls`, `SubSystems` | kind 6/8/9/10/28 handles | child keys resolve under the opened root; handles are real |
| 5 | `NtEnumerateValueKey` on `DOS Devices`: empty namespace, ordinary end-of-enumeration (`0x8000001A`), **not** `STATUS_NOT_IMPLEMENTED` | always `NO_MORE_ENTRIES` | empty key → `NO_MORE_ENTRIES` for any class/index (short-circuit before class validation, preserving the probe contract) |
| 6 | `NtQueryValueKey` on `\Registry\Machine\Hardware\Description\System\CentralProcessor\0` for `Identifier`, `VendorIdentifier`, `ProcessorNameString` | three `REG_SZ` values, class 2 | same values/types, now real values on a real key; case-insensitive names |
| 7 | `NtSetValueKey` on `Environment` (e.g. `NUMBER_OF_PROCESSORS`) | success, discarded | success **and stored**; later query through another handle returns it; child-process environment is *not* rebuilt (no such claim) |
| 8 | `NtDeleteValueKey` of `SAFEBOOT_OPTION` on Session Manager | always `NOT_FOUND` | `NOT_FOUND` because the profile does not seed it; if present, it is actually deleted |
| 9 | `NtCreateKey` | always success, detached kind-26 handle, disposition always 1 | creates/opens a real key at its path/parent, disposition 1 or 2, handle usable for value operations |

Minimal vertical slice ("P0"): **key tree + real values + the six Nt handlers + `NtInitializeRegistry`,
seeded with the profile in §5.1**. Non-goals for P0: hives, ACL enforcement, transactions,
notifications, symlinks, key deletion/enumeration, user hives.

---

## 3. Target architecture

```
┌──────────────────────────── host probe (later) ────────────────────────────┐
│ wnrealinit.cpp: thin adapters only                                         │
│  probe handler(args[8]) ──► SyscallCall ──► RegistryServices::nt_*         │
│  NtClose / NtDuplicateObject / NtSetSecurityObject ──► registry handle ops │
└────────────────────────────────────────────────────────────────────────────┘
┌──────────────────────────── portable core (this design) ───────────────────┐
│ include/windroid/registry.hpp                                              │
│   RegistryKeyTree     pure key/value store, no handles, no guest memory    │
│   RegistryServices    tree + handle table + path resolution + boot profile │
│                       typed API + nt_* ABI layer + register_handlers       │
└────────────────────────────────────────────────────────────────────────────┘
┌──────────────────────────── tests ──────────────────────────────────────────┐
│ test_registry_tree.cpp / test_registry_services.cpp / test_registry_syscalls│
│ stack OBJECT_ATTRIBUTES / UNICODE_STRING / byte buffers; fake inputs only   │
└────────────────────────────────────────────────────────────────────────────┘
```

Dependency rule: `registry_tree.cpp` includes only the standard library and its header;
`registry_services.cpp` adds `nt_status.hpp` and `syscall_table.hpp`; `registry_syscalls.cpp` adds
the direct-pointer guest-memory helpers. Nothing in the module knows about Android, PE images,
the host probe or Microsoft binaries.

Two distinct handle/identity layers:

- `RegistryKeyId` (`std::uint32_t`, `0` invalid) — internal tree identity, stable for the tree
  lifetime (no key deletion in P0, so no tombstone reuse).
- Guest handle (`std::uint64_t`) — table in `RegistryServices`: `handle → { key, desired_access }`.
  Handles start at `Options::first_handle` (default `0x20000000`, step 4, aligned like
  `NtFileServices`), are never `RegistryKeyId`s, and are not the probe's old synthetic kinds.
  `duplicate_handle` allocates a **new** handle to the same key (real NT `NtDuplicateObject`
  semantics); closing each is independent. This intentionally replaces the probe's same-value alias
  quirk for registry handles; it is internal to the handler wrapper and not observable to smss.

### 3.1 Public header sketch (`include/windroid/registry.hpp`)

Names follow `NtFileServices`: PascalCase types, snake_case methods, `Options`, `Activation`,
`register_handlers(SyscallTable&)`, pimpl. Statuses are `std::uint32_t` `kStatus*` values; handlers
return `std::uint64_t`. Registry-local statuses live here following the "additional NTSTATUS values
used by the file services" precedent in `file_system.hpp`.

```cpp
#pragma once
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "windroid/nt_status.hpp"
#include "windroid/syscall_table.hpp"   // SyscallCall, SyscallTable

namespace windroid {

inline constexpr std::uint64_t kRegistryHandleBase = 0x20000000ull;
inline constexpr std::uint32_t kStatusNoMoreEntries      = 0x8000001Au; // warning
inline constexpr std::uint32_t kStatusObjectPathNotFound = 0xC000003Au;
inline constexpr std::uint32_t kRegistryCreatedNewKey    = 1;           // REG_CREATED_NEW_KEY
inline constexpr std::uint32_t kRegistryOpenedExistingKey = 2;          // REG_OPENED_EXISTING_KEY

using RegistryKeyId = std::uint32_t;
inline constexpr RegistryKeyId kInvalidRegistryKey = 0;

enum class RegistryKeyFlags : std::uint32_t { none = 0, volatile_key = 1 }; // REG_OPTION_VOLATILE

struct RegistryValue {
    std::uint32_t type = 0;        // REG_* type, preserved verbatim
    std::vector<std::byte> data;   // raw bytes, never coerced or expanded
};

struct RegistryKeyInfo {
    std::u16string name;           // original casing
    std::uint32_t flags = 0;       // RegistryKeyFlags bits
    std::size_t subkey_count = 0;
    std::size_t value_count = 0;
};

// Pure in-memory key tree. All names are UTF-16; lookups are ASCII case-insensitive.
class RegistryKeyTree {
public:
    RegistryKeyTree();
    ~RegistryKeyTree();
    RegistryKeyTree(RegistryKeyTree&&) noexcept;
    RegistryKeyTree& operator=(RegistryKeyTree&&) noexcept;
    RegistryKeyTree(const RegistryKeyTree&) = delete;
    RegistryKeyTree& operator=(const RegistryKeyTree&) = delete;

    RegistryKeyId root() const noexcept;                 // the "\Registry" key
    RegistryKeyId create_key(RegistryKeyId parent, std::u16string_view name,
                             RegistryKeyFlags flags = RegistryKeyFlags::none,
                             bool* created = nullptr);   // kInvalidRegistryKey on invalid input
    RegistryKeyId create_path(std::u16string_view absolute_path,
                              RegistryKeyFlags flags = RegistryKeyFlags::none); // intermediates too
    RegistryKeyId find_key(RegistryKeyId parent, std::u16string_view name) const noexcept;
    std::optional<RegistryKeyId> resolve_path(std::u16string_view absolute_path) const noexcept;

    bool set_value(RegistryKeyId key, std::u16string_view name, RegistryValue value);
    bool delete_value(RegistryKeyId key, std::u16string_view name) noexcept;
    const RegistryValue* find_value(RegistryKeyId key, std::u16string_view name) const noexcept;
    bool value_at(RegistryKeyId key, std::size_t index, std::u16string_view* name,
                  const RegistryValue** value) const noexcept;   // sorted by name
    std::size_t value_count(RegistryKeyId key) const noexcept;
    bool key_info(RegistryKeyId key, RegistryKeyInfo* info) const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class RegistryServices {
public:
    struct Options {
        std::uint64_t first_handle = kRegistryHandleBase;
        std::size_t max_name_bytes = 2048;       // guest UNICODE_STRING cap (probe-compatible)
        std::size_t max_value_bytes = 1u << 20;  // 1 MiB
        std::size_t max_key_depth = 32;          // path components below "\Registry"
        bool seed_smss_boot_profile = true;
    };

    explicit RegistryServices(const Options& options = {});
    ~RegistryServices();
    RegistryServices(RegistryServices&&) noexcept;
    RegistryServices& operator=(RegistryServices&&) noexcept;
    RegistryServices(const RegistryServices&) = delete;
    RegistryServices& operator=(const RegistryServices&) = delete;

    RegistryKeyTree& tree() noexcept;
    const RegistryKeyTree& tree() const noexcept;

    // Typed API. Handles are guest-visible numbers; out-params are written on success only.
    // root_directory == 0 means "absolute path". A relative path needs a live key handle.
    std::uint32_t open_key(std::uint64_t root_directory, std::u16string_view path,
                           std::uint32_t desired_access, std::uint64_t* handle);
    std::uint32_t create_key(std::uint64_t root_directory, std::u16string_view path,
                             std::uint32_t desired_access, std::uint32_t create_options,
                             std::uint64_t* handle, std::uint32_t* disposition);
    std::uint32_t set_value(std::uint64_t handle, std::u16string_view name,
                            std::uint32_t type, std::span<const std::byte> data);
    std::uint32_t delete_value(std::uint64_t handle, std::u16string_view name);
    // Returned pointers are valid until the next mutating call on this instance.
    std::uint32_t query_value(std::uint64_t handle, std::u16string_view name,
                              const RegistryValue** value) const noexcept;
    std::uint32_t enumerate_value(std::uint64_t handle, std::size_t index,
                                  std::u16string_view* name,
                                  const RegistryValue** value) const noexcept;
    bool duplicate_handle(std::uint64_t source, std::uint64_t* duplicate); // new value
    bool close_handle(std::uint64_t handle) noexcept;  // false if foreign/already closed
    bool is_handle(std::uint64_t handle) const noexcept;
    std::size_t handle_count() const noexcept;
    void close_all() noexcept;

    // NT syscall entry points; callable directly (probe adapter) or via Activation (SyscallTable).
    std::uint64_t nt_open_key(SyscallCall& call) noexcept;
    std::uint64_t nt_create_key(SyscallCall& call) noexcept;
    std::uint64_t nt_set_value_key(SyscallCall& call) noexcept;
    std::uint64_t nt_delete_value_key(SyscallCall& call) noexcept;
    std::uint64_t nt_query_value_key(SyscallCall& call) noexcept;
    std::uint64_t nt_enumerate_value_key(SyscallCall& call) noexcept;
    std::uint64_t nt_initialize_registry(SyscallCall& call) noexcept;

    std::size_t register_handlers(SyscallTable& table) noexcept;
    class Activation { /* thread-local current, nested restore; same shape as NtFileServices */ };
};

}  // namespace windroid
```

`activate`/`register_handlers` exist so the module can later become a built-in `NtKernel` service
exactly like `NtFileServices`; neither `nt_kernel.*` nor `wnrealinit.cpp` is touched by the module
deliverable itself.

### 3.2 Key tree model

- Root: single root named `Registry`. Absolute paths are `\Registry\...`; the leading `\` is
  required for absolute resolution (`Registry\Machine` without the backslash is relative and needs
  a root handle). Only `\Registry\Machine` is seeded; `\Registry\User` and all other branches are
  absent.
- Each key node: `parent` id, original-case `name`, `flags` (`volatile_key`), ordered subkey map,
  ordered value map. `create_key` only adds a direct child; `create_path` creates intermediates
  (seed/helpers only — `NtCreateKey` never auto-creates intermediates, matching Windows).
- Path rules (documented and tested): components separated by `\`; leading separator allowed only
  at the start; empty components (trailing `\`, `\\`), `.`/`..` and longer-than-`max_key_depth`
  paths are rejected; an absolute path must begin with `\Registry`. No other normalisation.
- Comparison: ASCII `A-Z` folded to `a-z`; every other code point exact. Stored names keep their
  original casing for enumeration and `RegistryKeyInfo::name`. (Full Unicode upcase is missing; see §8.)
- Enumeration order: lexicographic by UTF-16 code units for both values and subkeys. Windows
  leaves registry enumeration order unspecified (hash order); consumers must not rely on it. smss
  only enumerates the empty `DOS Devices`.
- Limits: single key component 1..255 UTF-16 units; value name 0..16383 units (0 = default/unnamed
  value); depth ≤ `Options::max_key_depth` components. Guest-supplied `UNICODE_STRING` byte length
  ≤ `Options::max_name_bytes` (2048, the probe's cap; stricter than Windows for value names and
  long paths). Value data ≤ `Options::max_value_bytes`. Violations fail without mutating the tree.
- No key deletion in P0 (`NtDeleteKey` absent); key ids are never reused. No concurrency: the
  instance is single-threaded like the rest of the prototype; no locking, no key-contention waits.

### 3.3 Values and types

`RegistryValue` is `{ uint32 type; vector<byte> data; }`. The type is stored verbatim and data is
stored verbatim: `REG_SZ`/`REG_EXPAND_SZ`/`REG_MULTI_SZ` are UTF-16 byte strings copied as-is (no
NUL validation, no expansion), `REG_DWORD` is 4 bytes and `REG_QWORD` 8 bytes only by convention,
`REG_BINARY` any bytes. No type coercion, no endianness conversion, no size validation against the
type (documented as missing type checks). Supported type constants for consumers/tests:
`REG_NONE 0`, `REG_SZ 1`, `REG_EXPAND_SZ 2`, `REG_BINARY 3`, `REG_DWORD 4`, `REG_DWORD_BIG_ENDIAN 5`,
`REG_LINK 6`, `REG_MULTI_SZ 7`, `REG_RESOURCE_LIST 8`, `REG_FULL_RESOURCE_DESCRIPTOR 9`,
`REG_RESOURCE_REQUIREMENTS_LIST 10`, `REG_QWORD 11`.

The unnamed value is the empty name (`name.empty()`), reachable via tree API and via
`ValueName == NULL` or zero-length `UNICODE_STRING` in query/set/delete. No default values are
seeded in the boot profile, so current query results are unchanged.

### 3.4 Name resolution in `RegistryServices`

```
resolve(root_directory, path):
  path empty                          -> OBJECT_NAME_INVALID (open) / INVALID_PARAMETER (value APIs)
  path[0] == '\\'                     -> start at tree root, consume components after leading '\\'
  otherwise                           -> root_directory must be live registry handle; start at its key
  walk components (split on '\\'):
      empty / "." / ".."              -> OBJECT_NAME_INVALID
      depth > max_key_depth           -> OBJECT_NAME_INVALID
      missing child                   -> OBJECT_NAME_NOT_FOUND
  return key id
```

- `open_key`: relative path with `root_directory == 0`, or with a handle that is not a live
  registry handle → `STATUS_OBJECT_NAME_NOT_FOUND` (matches the probe, which never returns a
  distinct "bad root" code; no smss reliance observed). Multi-component relative paths are allowed
  (widening over the probe's single-component list; real NT semantics).
- `create_key`: resolves the **parent** and creates/opens the last component. Missing parent or
  foreign/zero root for a relative path → `STATUS_OBJECT_PATH_NOT_FOUND` (new constant). Existing
  final component → handle to it, disposition `kRegistryOpenedExistingKey`; new → created,
  disposition `kRegistryCreatedNewKey`. `create_options` only records `REG_OPTION_VOLATILE` (0x1);
  other bits are accepted and ignored (labels below). `TitleIndex` and `Class` are ignored; keys
  have no class name in P0.
- Absolute paths ignore `root_directory`, as in the probe and Windows.

### 3.5 Nt* ABI mapping (first slice)

All six handlers plus `nt_initialize_registry` are methods returning `std::uint64_t`. They decode
`SyscallCall::arguments[]` with the same layouts the probe uses, then call the typed API and encode
the result. Guest memory is accessed with direct `memcpy` helpers under the project's M1 model
(`nt_kernel.hpp:14`; `src/file_system.cpp` does the same). Guest pointers are not probe-validated;
invalid pointers can fault the host exactly as today (inherited limitation, listed in §8).

| Nt function | Arguments used | Behaviour |
| --- | --- | --- |
| `NtOpenKey` | `[0]` out handle, `[1]` DesiredAccess, `[2]` OA | out/OA null → `INVALID_PARAMETER`; read OA+16 ObjectName, OA+8 RootDirectory; decode `UNICODE_STRING` (len u16 @+0, buf u64 @+8); null/empty/odd/`> max_name_bytes`/null buffer → `OBJECT_NAME_INVALID`; resolve; write 8-byte handle. DesiredAccess recorded on the handle, not enforced. |
| `NtCreateKey` | `[0]` out handle, `[1]` access, `[2]` OA, `[3]` TitleIndex, `[4]` Class, `[5]` CreateOptions, `[6]` Disposition | out/OA null → `INVALID_PARAMETER`; same name validation; resolve parent + create/open leaf; write handle and, if `[6] != 0`, the disposition. |
| `NtSetValueKey` | `[0]` handle, `[1]` ValueName, `[2]` TitleIndex, `[3]` Type, `[4]` Data, `[5]` DataSize | foreign/closed handle → `INVALID_HANDLE`; Name null → `INVALID_PARAMETER`; malformed name → `INVALID_PARAMETER`; `Data == 0 && DataSize > 0` → `INVALID_PARAMETER` (`Data == 0 && DataSize == 0` stores an empty value); `DataSize > max_value_bytes` → `INVALID_PARAMETER`; stores raw type+bytes and returns success. |
| `NtDeleteValueKey` | `[0]` handle, `[1]` ValueName | handle checks as above; null/malformed name → `INVALID_PARAMETER`; deletes if present; missing → `OBJECT_NAME_NOT_FOUND`. |
| `NtQueryValueKey` | `[0]` handle, `[1]` ValueName, `[2]` class, `[3]` buffer, `[4]` length, `[5]` ResultLength | handle checks; null/malformed name → empty (default) / `INVALID_PARAMETER`; value missing → `OBJECT_NAME_NOT_FOUND` with buffer and ResultLength untouched; supported classes `0` Basic, `1` Full, `2` Partial; other classes (incl. Align64 `3/4/5`) → `INVALID_INFO_CLASS`; computes required size, writes ResultLength (if non-null) even when too small, returns `BUFFER_TOO_SMALL` when buffer null/`length < required` **without touching the buffer**, else writes and returns success. |
| `NtEnumerateValueKey` | `[0]` handle, `[1]` index, `[2]` class, `[3]` buffer, `[4]` length, `[5]` ResultLength | handle checks; **if `index >= value_count` return `STATUS_NO_MORE_ENTRIES` before validating class** (keeps the empty-`DOS Devices` contract for whatever class smss passes); else supports classes `0` Basic and `1` Full (same encoders as query); others → `INVALID_INFO_CLASS`; size/`BUFFER_TOO_SMALL` handling as query. ResultLength gets the required/written size; on `NO_MORE_ENTRIES` it is not written. |
| `NtInitializeRegistry` | `[0]` BootCondition (ignored) | returns `STATUS_SUCCESS`; idempotent; loads no hives and does not reset the tree. |

Information-class layouts (all `ULONG` fields little-endian, `WCHAR` name bytes are UTF-16LE and
not NUL-terminated; `TitleIndex` always 0):

- Basic (`0`): `KEY_VALUE_BASIC_INFORMATION` = `TitleIndex(4) Type(4) NameLength(4)` + name bytes;
  `NameLength` in bytes; required = `12 + name_bytes`.
- Full (`1`): `KEY_VALUE_FULL_INFORMATION` = `TitleIndex(4) Type(4) DataOffset(4) DataLength(4)
  NameLength(4)` + name bytes, then data at `DataOffset`; `DataOffset = align_up(20 + name_bytes, 8)`;
  required = `DataOffset + data_bytes`. Consumers must use `DataOffset` (the field is authoritative).
- Partial (`2`, query only): `TitleIndex(4) Type(4) DataLength(4)` + data at `+12`; required =
  `12 + data_bytes`. This is byte-for-byte what the probe emits today.

`ResultLength` is written only when its pointer is non-null; on success it is the bytes written
(equal to required for these layouts). `NtEnumerateValueKey`'s exact Windows status ordering
(class check vs end-of-enumeration) is deliberately chosen to preserve the probe's empty-namespace
contract; pin it in tests and revisit only against a real trace.

Not registered in P0: `NtQueryKey`, `NtEnumerateKey`, `NtDeleteKey`, `NtFlushKey`, `NtOpenKeyEx`,
`NtQueryMultipleValueKey` (see §8). `register_handlers` registers the six handlers plus
`NtInitializeRegistry`; the probe's own registration currently shadows nothing because probe
handlers are installed explicitly in `wnrealinit.cpp` — do **not** add `RegistryServices` to
`NtKernel` built-ins until the probe stops registering its own copies.

### 3.6 Diagnostics

The portable module does not read environment variables. The probe keeps `[WNREG]` output in its
thin adapter (or a later optional trace hook in `Options`); `WN_TRACE_REGISTRY` behaviour can be
preserved there. `WN_BYPASS_SMSS_INIT` and `WN_SYNC_TP` remain probe research hacks, unrelated.

---

## 4. Suggested file layout

All new files. `CMakeLists.txt:11-15` globs `src/*.cpp` and `CMakeLists.txt:32-34` globs
`tests/*.cpp` with `CONFIGURE_DEPENDS`, so **no build-system edit is needed** if the sources are
placed directly in `src/` and `tests/` (headers under `include/windroid/` are already on the include
path for `windroid_core`). No files in `host/` are touched.

| Path | Contents | Est. size |
| --- | --- | --- |
| `include/windroid/registry.hpp` | Public API of §3.1: constants, `RegistryValue`, `RegistryKeyInfo`, `RegistryKeyFlags`, `RegistryKeyTree`, `RegistryServices` (+ `Options`, `Activation`). | ~200 lines |
| `src/registry_tree.cpp` | `RegistryKeyTree::Impl`: nodes, name folding, validated create/find/resolve, value map, sorted enumeration. | ~300 lines |
| `src/registry_services.cpp` | `RegistryServices::Impl`: handle table, open/create/query/enumerate/delete, duplicate, close, boot-profile seed (§5.1), idempotent initialise. | ~300 lines |
| `src/registry_syscalls.cpp` | `nt_*` decoding/encoding, `UNICODE_STRING`/`OBJECT_ATTRIBUTES` guest readers, info-class encoders, handler trampolines + `register_handlers`, `Activation`. | ~350 lines |
| `tests/test_registry_tree.cpp` | Tree/value/enumeration/profile tests (T1–T7 below). | ~250 lines |
| `tests/test_registry_services.cpp` | Handle/path/create/duplicate tests (S1–S8). | ~280 lines |
| `tests/test_registry_syscalls.cpp` | Stack-buffer ABI tests (A1–A6). | ~300 lines |

No Android-specific source, no PE fixtures, no Microsoft binaries, no new third-party dependency.
`RegistryServices` is constructed directly in tests and in the probe; tests run on any host that
builds `windroid_core_tests`, not only on the AArch64 host-probe targets.

---

## 5. Required behaviour and boot profile

### 5.1 Seeded tree (only this is openable initially)

```
\Registry
\Registry\Machine
\Registry\Machine\System
\Registry\Machine\System\CurrentControlSet
\Registry\Machine\System\CurrentControlSet\Control
\Registry\Machine\System\CurrentControlSet\Control\Session Manager          (no values)
    Environment                                                             (no values; writes stored)
    Memory Management                                                       (empty)
    DOS Devices                                                             (empty)
    KnownDlls                                                               (empty)
    SubSystems                                                              (empty)
\Registry\Machine\Hardware
\Registry\Machine\Hardware\Description
\Registry\Machine\Hardware\Description\System
\Registry\Machine\Hardware\Description\System\CentralProcessor
\Registry\Machine\Hardware\Description\System\CentralProcessor\0
    Identifier          REG_SZ  "ARMv8 (64-bit) Family 8 Model 0 Stepping 0"
    VendorIdentifier    REG_SZ  "ARM"
    ProcessorNameString REG_SZ  "WinDroid Virtual ARM64 Processor"
```

`\Registry\User`, `Software`, `CurrentControlSet\Services`, `Hardware\...\CentralProcessor\1` etc.
are absent → `OBJECT_NAME_NOT_FOUND`. Ancestor keys (`\Registry`, `\Registry\Machine`, …,
`Session Manager` itself, `CentralProcessor`) are openable (widening vs the probe's exact-leaf
whitelist; real Windows semantics). `SubSystems` is the only seeded child of Session Manager that
was previously reachable only via a relative open; it is now also reachable by absolute path.

The seed is data, defined in `registry_services.cpp` (not in the probe), so it is unit-testable
without guest execution and can be replaced by `Options{seed_smss_boot_profile = false}`.

### 5.2 Compatibility with the current probe

| Behaviour | Current probe | New subsystem | Verdict |
| --- | --- | --- | --- |
| Six absolute opens + five relative opens | succeed | succeed (real keys) | preserved |
| All other names | `OBJECT_NAME_NOT_FOUND` | same, except ancestors listed above now open | deliberate widening, Windows-correct |
| Name comparison | ASCII case-insensitive for keys; **value names and relative names case-sensitive** | ASCII case-insensitive for keys, relative components and value names | bug fix; makes `identifier` find `Identifier`; no observed smss reliance on failure |
| `NtQueryValueKey` class 2 on Processor 0 values | exact strings, 12-byte header, `BUFFER_TOO_SMALL`/ResultLength | identical bytes/status | preserved (pin with byte tests) |
| Missing value | `NOT_FOUND`, buffer/ResultLength untouched | same | preserved |
| `NtEnumerateValueKey` on empty DOS Devices | `NO_MORE_ENTRIES` any class/index | same (short-circuit before class check) | preserved |
| `NtEnumerateValueKey` on Processor 0 / Environment | always `NO_MORE_ENTRIES` | real entries for classes 0/1; `NO_MORE_ENTRIES` past the end | changed to Windows semantics; empty-key contract preserved |
| `NtSetValueKey` Environment | success, discarded | success, stored and queryable | fixes silent lie; no child-env rebuild claimed |
| `NtDeleteValueKey` | always `NOT_FOUND` | deletes if present; profile seeds none | trace-equivalent for `SAFEBOOT_OPTION` |
| `NtCreateKey` | detached kind-26 handle, always disposition 1 | real key; disposition 1/2; parent must exist; foreign/zero relative root → `OBJECT_PATH_NOT_FOUND` | **main migration risk** — see §7 gate |
| `NtQueryValueKey` with uppercase/absent/malformed names | uppercase → `NOT_FOUND`; malformed ignored | uppercase found; malformed → `INVALID_PARAMETER` | changed (Windows-correct; no known reliance) |
| Empty data + null Data pointer | `INVALID_PARAMETER` | allowed (empty value) | widening |
| DesiredAccess / CreateOptions / Class / TitleIndex | ignored | recorded/ignored as described; no enforcement | no behavioural delta |
| Handle values | `0x50000000` step 4 synthetic kinds | `0x20000000` step 4 opaque handles | opaque to the guest; only probe wrappers care |
| `NtInitializeRegistry` | success no-op | success, idempotent no-op | preserved |

### 5.3 Environment, symlinks, volatile, transactions

- **Environment**: only `...\Session Manager\Environment` as an ordinary key that now really stores
  values. No environment-block construction for child processes, no snapshot semantics, no
  `REG_EXPAND_SZ` expansion. A write is visible to later queries through the subsystem only.
- **Symlinks**: none exist today. `DOS Devices` is an ordinary empty key, not a link object.
  Registry symbolic links (`REG_LINK`, `REG_OPTION_CREATE_LINK`, `REG_OPTION_OPEN_LINK`) are not
  modelled; object-manager symlinks (`\??\`, `\DosDevices\`) belong to the object namespace and are
  outside this subsystem. `REG_LINK` values are stored as raw bytes only.
- **Volatile**: `REG_OPTION_VOLATILE` on create is recorded in `RegistryKeyFlags` and shown by
  `key_info`; because there is no hive/persistence layer at all, volatile and non-volatile keys
  behave identically across the instance lifetime. No volatile-key cleanup on hive unload exists.
- **Transactions**: none. No KTM/`NtCreateKeyTransacted`/enlistment, no rollback, no isolation.
  Writes are immediate in-memory mutations; failures validate before mutating so they never leave a
  partial entry.
- **Persistence boundary**: `RegistryKeyTree` is the single in-memory store; nothing reads or writes
  hive files. A future hive/overlay module would sit behind it; not part of P0.

### 5.4 NtInitializeRegistry

`nt_initialize_registry` returns `STATUS_SUCCESS`, loads nothing, and is idempotent: calling it
twice (or with any `BootCondition`) leaves seeded and written keys intact. This mirrors the probe
but must be labelled as "no hive initialisation", not as registry boot completion.

---

## 6. Behavioural unit tests to write

All are `WD_TEST` cases in the three test files; `tests/test_main.cpp` auto-runs them. No mocks of
Android or Windows; only stack structs/byte buffers and the module itself. `test_nt_kernel.cpp`'s
`addr_of`/argument style is the template for syscall tests. Assertions use `WD_CHECK`/`WD_CHECK_EQ`
against the `kStatus*` constants and exact byte layouts.

### Tree / values (`tests/test_registry_tree.cpp`)

| ID | Test name | Behaviour pinned |
| --- | --- | --- |
| T1 | `registry_tree_seeds_smss_boot_profile` | Default profile resolves all six absolute keys and five children; ancestors resolve; `CentralProcessor\0` holds exactly the three `REG_SZ` strings with exact bytes; `DOS Devices`/`Environment`/`Session Manager` have zero values; `\Registry\User` and `Software` are absent. |
| T2 | `registry_tree_creates_and_finds_keys_case_insensitively` | `create_path` creates each missing intermediate once; lookup with mixed case finds the same id; original casing preserved in `key_info`; second create reports `created == false`; `subkey_count` correct. |
| T3 | `registry_tree_rejects_malformed_and_missing_paths` | Relative path, empty path, trailing `\`, `\\`, `.`/`..` components, non-`\Registry` root, and unknown leaf all yield invalid/`nullopt` without mutating the tree. |
| T4 | `registry_tree_enforces_name_and_depth_limits` | Key component > 255 UTF-16 units, value name > 16383 units, depth > `max_key_depth`, and over-limit value data are rejected; existing keys/values unchanged; empty key component invalid; empty value name accepted as default value. |
| T5 | `registry_tree_round_trips_values_verbatim` | `REG_NONE`, `REG_SZ`, `REG_EXPAND_SZ`, `REG_BINARY`, `REG_DWORD`, `REG_QWORD`, `REG_MULTI_SZ` keep exact type and bytes (including embedded NULs and UTF-16 content); `REG_EXPAND_SZ` not expanded; lookup by different case; default (empty-name) value distinct from named values. |
| T6 | `registry_tree_value_enumeration_is_sorted_and_stable` | Values inserted out of order enumerate lexicographically by name; deleting one removes exactly it; deleting a missing name returns false and changes nothing; out-of-range `value_at` returns false. |
| T7 | `registry_tree_volatile_flag_is_recorded` | `create_key(..., volatile_key)` sets the flag in `key_info`; default is `none`; re-creating an existing key keeps its original flag and reports `created == false`. |

### Handles, resolution, creation (`tests/test_registry_services.cpp`)

| ID | Test name | Behaviour pinned |
| --- | --- | --- |
| S1 | `registry_services_open_key_returns_distinct_sequential_handles` | Opening two keys yields handles ≥ `first_handle`, step 4, distinct; `is_handle` true and `handle_count` accurate; close removes it and returns true; second close false; a failed open does not write the out-param or add a handle. |
| S2 | `registry_services_resolves_relative_names_under_root_handle` | From a Session Manager handle, `Environment`, `Memory Management`, `DOS Devices`, `KnownDlls`, `SubSystems` open; from a `\Registry\Machine` handle, multi-component `System\CurrentControlSet\Control\Session Manager` opens; previously opened handles see the same key; relative with root `0`, foreign handle or closed handle → `OBJECT_NAME_NOT_FOUND`. |
| S3 | `registry_services_open_ancestors_and_rejects_unseeded_branches` | `\Registry`, `\Registry\Machine`, `...\Control`, `CentralProcessor` open (new widening); `\Registry\Machine\Software`, `\Registry\User`, `CentralProcessor\1` → `OBJECT_NAME_NOT_FOUND`; `\Registry` root itself is openable. |
| S4 | `registry_services_create_key_reports_disposition_and_shares_state` | Creating a new child under a live root returns disposition 1; creating the same name again returns disposition 2 and reaches the same key; a value set through one handle is visible through the other and through a fresh `open_key`; a second `NtCreateKey` on an existing seeded key returns disposition 2; missing parent / zero or foreign root for relative create → `OBJECT_PATH_NOT_FOUND`; absolute create works and is then openable. |
| S5 | `registry_services_set_query_delete_value_round_trip` | Set `NUMBER_OF_PROCESSORS` (`REG_SZ`) on Environment; query through a second handle returns it; delete returns success; query then `NOT_FOUND`; deleting a missing name returns `NOT_FOUND`; set/query/delete on a closed or foreign handle return `INVALID_HANDLE`; reads through a duplicated handle see writes. |
| S6 | `registry_services_enforces_value_size_without_side_effects` | A value of `max_value_bytes + 1` bytes is rejected with `INVALID_PARAMETER` and leaves a pre-existing value of the same name intact; exactly `max_value_bytes` succeeds; null `handle` output to create/open is rejected without side effects. |
| S7 | `registry_services_duplicate_handle_allocates_independent_handles` | `duplicate_handle` returns a new, distinct numeric handle to the same key; closing the source leaves the duplicate usable for query/enumerate; closing the duplicate invalidates only it; duplicating a foreign/closed handle returns false; `handle_count` reflects both. |
| S8 | `registry_services_custom_handle_base_and_foreign_handles` | `Options{first_handle = 0x60000000, seed_smss_boot_profile = false}` issues handles from that base and an empty tree (`\Registry` only); values resembling file `0x40000000`, section `0x10000000`, probe synthetic `0x50000000` and zero are not handles; `close_handle` returns false for all of them and never affects the table. |

### Nt syscall ABI with stack buffers (`tests/test_registry_syscalls.cpp`)

| ID | Test name | Behaviour pinned |
| --- | --- | --- |
| A1 | `registry_syscalls_open_key_decodes_object_attributes` | Stack `OBJECT_ATTRIBUTES`/`UNICODE_STRING` for the Session Manager absolute name and for a relative child under an opened root both succeed and write a usable 8-byte handle; null out pointer / null OA → `INVALID_PARAMETER`; null ObjectName, zero-length, odd length, length > `max_name_bytes`, null buffer → `OBJECT_NAME_INVALID`; unknown name → `OBJECT_NAME_NOT_FOUND` and the out slot is untouched. |
| A2 | `registry_syscalls_query_value_key_writes_partial_information` | Class 2 on `Identifier`: buffer begins with `0,1,<data_len>` + UTF-16 bytes; `ResultLength` equals required; exact-fit buffer succeeds; `length == 0` and `length == required - 1` return `BUFFER_TOO_SMALL` with `ResultLength == required` and do not modify the buffer; unknown value → `NOT_FOUND` with buffer/ResultLength untouched; null `ResultLength` is accepted; closed handle → `INVALID_HANDLE`. |
| A3 | `registry_syscalls_query_value_key_supports_basic_full_and_rejects_align64` | Class 0 returns 12-byte header + UTF-16 name; class 1 returns 20-byte header + name + data at the advertised 8-aligned `DataOffset` with correct `DataLength`/`NameLength`; classes 3/4/5 and an unknown class return `INVALID_INFO_CLASS`. |
| A4 | `registry_syscalls_enumerate_value_key_reports_end_before_class_check` | Empty `DOS Devices`: index 0, 1 and any class (including an unsupported one) return `0x8000001A`, buffer untouched; Processor 0: class 0 and class 1 return three entries in the documented order and index 3 returns `NO_MORE_ENTRIES`; for a non-empty key an unsupported class returns `INVALID_INFO_CLASS`; too-small buffer returns `BUFFER_TOO_SMALL` + required length; Environment becomes enumerable after a set. |
| A5 | `registry_syscalls_set_and_delete_value_validate_arguments` | Full flow through `SyscallCall`: open Environment, set `NUMBER_OF_PROCESSORS` with UTF-16 bytes, query returns it, delete succeeds, query `NOT_FOUND`; null ValueName or malformed UNICODE_STRING → `INVALID_PARAMETER`; `Data == 0` with non-zero size → `INVALID_PARAMETER`; zero-size null data stores an empty value; foreign/closed handle → `INVALID_HANDLE`. |
| A6 | `registry_syscalls_create_key_reports_disposition_and_initialize_is_noop` | `NtCreateKey` with non-null Disposition writes 1 then 2 for the same name; null Disposition is allowed; missing parent → `OBJECT_PATH_NOT_FOUND`; the returned handle supports set/query; `NtInitializeRegistry` with arbitrary BootCondition returns success on first and second call and preserves seeded keys and written values. |

That is 7 + 8 + 6 = **21 behavioural tests**, intentionally above the requested minimum of 10. They
separate the pure model (tree) from handle/path policy (services) from ABI encoding (syscalls), so a
failure localises to one layer. T4/A4 encode the only intentionally quirky rules (name caps and the
end-of-enumeration-before-class-check order), making those decisions explicit rather than accidental.

Suggested run target: the existing `windroid_core_tests` binary (no new target, no CMake change).
No Microsoft binary or Android device is needed for any of these tests.

---

## 7. Migration steps (host probe stays green)

Every phase is independently committable; none is required to be done in one change. The module
(Phase 0) is invisible to the probe until Phase 1 flips handlers.

**Phase 0 — land the module and tests (no `wnrealinit.cpp` change).**
Add the header, three sources and three test files from §4. Build and run `windroid_core_tests`.
`host/` is untouched, so the probe's behaviour is bit-for-bit unchanged. Acceptance: 21 new tests
pass, existing tests unchanged. This is the whole single-developer deliverable (§9).

**Phase 1 gate — capture the real call profile before switching.**
Run the current smss bring-up with `WN_TRACE_REGISTRY` set and record the `[WNREG]` lines (or add
one trace line in `NtCreateKey` before switching). No trace is in-tree, and `NtCreateKey` is the one
handler whose current behaviour is far more permissive than real NT. Specifically confirm:
(a) whether `NtCreateKey` is called at all and with which `RootDirectory`/name/options (absolute
name, live handle, zero root, or a predefined `HKEY_*` constant); (b) `NtSetValueKey` /
`NtDeleteValueKey` names and data (is `Data` ever null with zero size?); (c) `NtQueryValueKey`
classes (only 2 is guaranteed today) and value names; (d) `NtEnumerateValueKey` classes passed
for `DOS Devices`. If `NtCreateKey` is called with a zero/foreign root and a relative name, or with
a predefined HKEY value, add the minimal mapping to the resolver (or keep a narrow fallback in the
probe adapter) *before* switching — do not let a working smss path regress on a status code that
was never exercised. The same gate decides whether ancestors becoming openable matters.

**Phase 1 — probe adapter only (bounded change in `wnrealinit.cpp`).**
Owner: probe developer. Create one static/owned `windroid::RegistryServices` with default options
(profile enabled) before handler registration. Then:
- Replace the bodies of the six handlers at `wnrealinit.cpp:2458-2463` (or the registered wrappers)
  with a tiny adapter: copy the probe's `args` into `SyscallCall::arguments[8]`, call
  `registry->nt_*`, return the status. Keep `[WNREG]` printing in the adapter if wanted.
- `handle_close_file` (`wnrealinit.cpp:806-841`): if `registry->is_handle(handle)`, call
  `registry->close_handle(handle)` and return; keep the existing synthetic/file paths for
  everything else. Do this before/independent of the `g_synthetic_handles` erase.
- `NtDuplicateObject` (`wnrealinit.cpp:671-675`): for `registry->is_handle(source)` call
  `registry->duplicate_handle` (new value, real NT semantics) instead of the same-value alias.
- `NtSetSecurityObject` (`wnrealinit.cpp:1373-1381`): accept `registry->is_handle(handle)` via the
  existing success path (or leave the generic synthetic check extended).
- `NtInitializeRegistry` (`wnrealinit.cpp:1391-1393` / registration `2427`): route to
  `nt_initialize_registry` (or leave the success stub for this phase; both return success).
- Delete the registry kinds from `is_synthetic_registry_key`/`g_synthetic_handles` only as the
  calls above are removed; the synthetic table must no longer see `6-10`, `26-28`.
- Leave `WN_BYPASS_SMSS_INIT`, `WN_SYNC_TP` and all non-registry handlers untouched.

Acceptance: `git diff --stat` shows only the adapter block in `wnrealinit.cpp`; the smss run reaches
the same boot point with the same boot output and the `[WNREG]` trace differs only in the deliberate
rows of §5.2 (values now stored, Processor 0 enumerable, ancestors openable). The host probe is an
AArch64 Linux/Android target and cannot be exercised on the x86_64 Windows workstation; that run
belongs to the probe owner.

**Phase 2 (optional, separate) — make it a kernel service.**
Add `RegistryServices` as an `NtKernel` member and call `register_handlers`; add a registry branch
in `handle_close` (`src/nt_kernel.cpp:176-202`) and an `Activation` in `dispatch` (mirroring the file
activation at `src/nt_kernel.cpp:138-139`). Only do this after Phase 1 has removed the probe's own
handlers, otherwise the probe wrappers shadow the built-ins. Phase 2 is what gives cmd.exe/other
programs registry access; it is not needed for the smss registry split.

**Rollback**: each phase is a separate commit on `bringup/smss-real-image`; reverting Phase 1
restores the old probe handlers and synthetic kinds with no effect on Phase 0's module or tests.
No persistent state (no hives, files) is written by any phase, so rollback has no data migration.

---

## 8. Explicitly missing Windows semantics (capability honesty)

Status vocabulary: **implemented (P0)** = in the first slice above; **partial** = only the stated
subset; **missing** = not modelled and not claimed.

| Area | Status | What is actually true / missing |
| --- | --- | --- |
| Hive files: SYSTEM/SOFTWARE/SAM/SECURITY/DEFAULT parsing, offline hive reading, append logs, overlays, dirty-vector, compression | **missing** | No hive code exists in-tree at `4c79bcd` (despite README/architecture/roadmap/host README/ADR-0008 wording, §1.4). P0 is an in-memory synthetic tree only; no file is read or written. `NtInitializeRegistry` loads nothing. |
| Persistence across runs / hives | **missing** | Everything lives in `RegistryServices` for the process/tree lifetime; `NtLoadKey`, `NtUnloadKey`, `NtSaveKey`, `NtSaveKeyEx`, `NtRestoreKey`, `NtReplaceKey` are absent/unimplemented. |
| Hive transactions (KTM), key transactions, rollback/isolation | **missing** | No transacted APIs (`NtCreateKeyTransacted`, `NtOpenKeyTransacted*`, etc.), no enlistments. Writes are immediate; per-call validation avoids partial mutation only. |
| Notifications / change callbacks | **missing** | `NtNotifyChangeKey`, `NtNotifyChangeMultipleKeys`, `RegNotifyChangeKeyValue` semantics, change stamps, `NtFlushKey` are absent. |
| ACLs, security descriptors, SACL/privileges | **missing** | Keys carry no security descriptor. `DesiredAccess` is recorded on the handle but **not enforced**; no `KEY_*` access checks, no `SeBackupPrivilege`/`SeRestorePrivilege`/`SeTakeOwnershipPrivilege`; `NtSetSecurityObject` on a key is only acknowledged by the probe, not applied. `STATUS_ACCESS_DENIED` is never produced by the registry module. |
| Registry symbolic links (`REG_LINK`, `REG_OPTION_CREATE_LINK/OPEN_LINK`) and object-manager `\??` links | **missing** | None exist. `DOS Devices` is an ordinary empty key. `REG_LINK` data is stored verbatim, never followed. |
| Predefined root handles (`HKEY_LOCAL_MACHINE` `0x80000002`, `HKEY_USERS`, `HKEY_CLASSES_ROOT`, …) | **missing** | Only handles issued by `open_key`/`create_key` are accepted as `RootDirectory`; absolute names work without a root. The probe behaves the same today. If the Phase-1 trace shows a `CreateKey` under a predefined HKEY constant, add an alias mapping (see §7 gate). |
| User hives / `\Registry\User`, `HKEY_CURRENT_USER`, per-user loaded hives | **missing** | Only `\Registry\Machine` is seeded; `\Registry\User` and all other branches return `OBJECT_NAME_NOT_FOUND`. |
| Key class name, `TitleIndex`, `CreateOptions` beyond `REG_OPTION_VOLATILE` | **missing/ignored** | `Class` is not stored or returned; `TitleIndex` ignored; `REG_OPTION_VOLATILE` is recorded; `REG_OPTION_CREATE_LINK`/`OPEN_LINK`/`BACKUP_RESTORE` ignored; `REG_OPTION_OPEN_LINK` not interpreted. |
| Volatile-key persistence semantics / cleanup on hive unload | **partial** | Flag recorded in `key_info`; no hive layer exists, so volatile vs non-volatile has no observable persistence difference. No cleanup. |
| Value type validation, expansion, coercion | **missing** | Type is a stored `REG_*` number and data is raw bytes. No check that `REG_DWORD` is 4 bytes or `REG_SZ` is valid/terminated UTF-16; `REG_EXPAND_SZ` is never expanded; `REG_MULTI_SZ` never parsed; `REG_DWORD_BIG_ENDIAN` never converted; size caps only (`max_value_bytes`, name caps). |
| Query classes | **partial** | Basic (`0`), Full (`1`), Partial (`2`) supported; Align64 variants (`3/4/5`) and the full-64 variants return `STATUS_INVALID_INFO_CLASS`. Query semantics beyond value read (e.g. `KeyValueFullInformation` name-length corner cases) are only as specified in §3.5 and pinned by tests, not verified against a Microsoft trace. |
| Subkey APIs: `NtQueryKey`, `NtEnumerateKey`, `NtDeleteKey`, `NtOpenKeyEx`, `NtQueryMultipleValueKey`, `NtQueryOpenSubKeys`, `NtRenameKey`, `NtSetInformationKey`, `NtLockRegistryKey` | **missing** | Not in probe, not in P0, not registered. `Docs` mention of `NtEnumerateKey` support is inaccurate (§1.4). `NtEnumerateValueKey` exists only as described. |
| Unicode: full case folding, normalization, Unicode key/value sorting | **partial** | Only ASCII `A-Z` case folding; non-ASCII compared code-unit-exact; stored casing preserved. Windows uses the upcase table; non-ASCII names with different case will miss. Enumeration order is lexicographic, **not** the Windows hash order (Windows leaves order unspecified). |
| Name/path normalisation | **partial** | Single `\` separators only; no `.`/`..`, no trailing or doubled separators, no alternate separators, no `\Registry` alias forms. Depth ≤ 32 (our bound, stricter than Windows). Guest names ≤ 2048 bytes (the probe's cap, stricter than the Windows 255-char key / 16383-char value limits; the tree enforces those Windows limits internally). |
| Environment block integration | **missing** | Values written under `Environment` are stored and queryable; no child-process environment is built, snapshotted or refreshed; `REG_EXPAND_SZ` expansion not provided. |
| Concurrency, key locking, thread safety | **missing** | Single-threaded, no locks, no contention/wait semantics; not safe to call from multiple threads. One active instance per guest is assumed (handle base is per instance). |
| Guest memory safety (M1 direct-pointer model) | **inherited limitation** | Syscall layer dereferences guest pointers with `memcpy` like `src/file_system.cpp`/`NtKernel` (`nt_kernel.hpp:14`); malformed guest pointers can fault the host instead of returning `STATUS_ACCESS_VIOLATION`. Structural validation (nulls, lengths, caps) happens before use, but pointers are not probed. |
| Trace / diagnostics | **partial** | Probe-side `WN_TRACE_REGISTRY` `[WNREG]` lines stay in the probe adapter; the portable module itself has no env-var-driven trace. |

---

## 9. Ownership split (one developer, no `wnrealinit.cpp` edits)

A single developer can own and land **all of Phase 0** with no overlap with the probe or core:

- `include/windroid/registry.hpp`
- `src/registry_tree.cpp`, `src/registry_services.cpp`, `src/registry_syscalls.cpp`
- `tests/test_registry_tree.cpp`, `tests/test_registry_services.cpp`,
  `tests/test_registry_syscalls.cpp`

They do **not** edit `host/src/wnrealinit.cpp`, `src/nt_kernel.cpp`,
`include/windroid/nt_kernel.hpp`, `CMakeLists.txt` or any existing source. The only integration
surface they must keep stable for the later probe change is §3.1's `nt_*` methods, `is_handle`,
`close_handle`, `duplicate_handle`, `Options::first_handle`, and the status codes in §5.2.

Follow-on work, owned by the probe owner after Phase 0 lands: the Phase 1 gate trace and the
`wnrealinit.cpp` adapter (~80–120 lines), then optionally Phase 2 (`NtKernel` wiring). The docs
wording fix for §1.4 is a separate docs-only change. The riskiest migration item is `NtCreateKey`
permissiveness (§5.2, §7 gate); everything else maps one-to-one onto tested behaviour.

---

## 10. Open questions to settle with a real trace (not assumed here)

1. Actual `NtCreateKey` calls in smss: root/name/options, and whether disposition is examined.
   The current handler's always-success behaviour means almost any strict rule could regress a
   path that until now never failed.
2. Exact `NtEnumerateValueKey` information class smss passes for `DOS Devices` (the design
   short-circuits on the empty key so any class works; still worth recording for a later
   Windows-accurate class-ordering decision).
3. Whether any smss path enumerates `CentralProcessor\0` or `Environment` (non-empty enumeration is
   the one deliberate semantic change on a seeded key).
4. Whether smss opens any key outside the current six leaves (ancestors, `\Registry\User`, etc.).
5. Whether any duplicated key handles occur (probe's old same-value alias vs new-handle duplicate).

None of these block Phase 0; they gate Phase 1 sign-off.

---

## 11. Source index

- Probe: [`host/src/wnrealinit.cpp`](../../host/src/wnrealinit.cpp) — handle table `88-110`;
  duplicate `671-675`; close `806-841`; open `843-953`; create `955-983`; set `985-994`;
  delete `996-1004`; query `1006-1081`; enumerate `1083-1099`; set-security `1373-1381`;
  initialize `1391-1393`; registration `2427`, `2458-2463`; smss workarounds `2499-2519`;
  entry `x0 = PEB` `2923-2927`.
- Core: [`src/nt_kernel.cpp`](../../src/nt_kernel.cpp) `107-133`, `176-202`;
  [`include/windroid/nt_kernel.hpp`](../../include/windroid/nt_kernel.hpp) `14`;
  [`include/windroid/syscall_table.hpp`](../../include/windroid/syscall_table.hpp) `26-31`;
  [`include/windroid/nt_status.hpp`](../../include/windroid/nt_status.hpp).
- Patterns to mirror: [`src/file_system.cpp`](../../src/file_system.cpp) `555` (guest
  `UNICODE_STRING` reader), `1888-1941` (trampolines), `2004` (`register_handlers`), `2100`
  (`nt_create_file`); [`tests/test_nt_kernel.cpp`](../../tests/test_nt_kernel.cpp) `19-72`
  (`bind_all`/`invoke`/`addr_of`); [`tests/test_main.cpp`](../../tests/test_main.cpp).
- Build globs: [`CMakeLists.txt`](../../CMakeLists.txt) `11-15` (core), `32-34` (tests).
- Capability wording gap: [`README.md`](../../README.md) `46`, `198`;
  [`docs/architecture.md`](../architecture.md) `138`, `144-145`; [`docs/roadmap.md`](../roadmap.md)
  `58`; [`host/README.md`](../../host/README.md) `47-48`, `66`, `214`;
  [`docs/adr/0008-real-cmd-execution.md`](../adr/0008-real-cmd-execution.md) `13`, `16`.
