// WinDroid M2: synchronization objects, the NT handle table and the NT
// synchronization services (NtCreateEvent ... NtWaitForSingleObject, NtClose).
//
// ObjectManager owns Event, Mutant and Semaphore objects and maps 4-aligned
// handles to them:
//   * Handles start at 4 and are multiples of 4. 0, 0xFFFFFFFF and any value
//     that is not zero-extended / 4-aligned are never manager handles; every
//     service answers them with STATUS_INVALID_HANDLE.
//   * Handles are allocated monotonically and are not reused until the 32-bit
//     handle space wraps (after more than a billion allocations), so a closed
//     or stale handle stays invalid instead of aliasing a newer object.
//   * A handle references an object; ObjectManager::duplicate() adds another
//     handle to the same object. The object lives until its last handle is
//     closed, at which point object_count() drops and the object is destroyed.
//   * All objects are unnamed (ObjectAttributes is ignored) and per-handle
//     access rights are not enforced (DesiredAccess is ignored).
//
// Threading model (single-threaded host):
//   * The host runs one guest thread. Mutants are owned by the sole thread id
//     ObjectManager::kSoleThreadId (== windroid::kSoleThreadId). A wait on a
//     mutant owned by that thread is a recursive acquisition and succeeds
//     immediately (NT semantics), so the only wait that can block is one on a
//     non-signaled Event or a zero-count Semaphore.
//   * NtWaitForSingleObject never blocks. It succeeds immediately when the
//     object is signaled or recursively acquirable. Otherwise:
//       - *Timeout == 0 (poll)            -> sync_status::kStatusTimeout
//       - Timeout == NULL, or *Timeout != 0
//                                         -> STATUS_NOT_IMPLEMENTED
//     A blocked wait (and a ready thread to wake it) is not simulated; the
//     guest can poll again later. Alertable is ignored: there is no APC model.
//   * Mutex abandonment on owner-thread exit is not modeled and no handler
//     ever returns STATUS_ABANDONED.
//
// Memory model: identical to nt_kernel.hpp. Guest pointers are dereferenced
// directly in the shared address space. Required output pointers are checked
// for NULL (STATUS_ACCESS_VIOLATION); optional output pointers accept NULL.
// Non-NULL invalid guest pointers are not fault-probed and must not be passed
// by the guest; fault probing belongs to the Android host layer.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>
#include <variant>
#include <unordered_map>

#include "windroid/syscall_table.hpp"

namespace windroid {

// NTSTATUS values used by the sync services but not present in nt_status.hpp.
// They live in their own namespace so they cannot collide with names other
// WinDroid headers may add to namespace windroid.
namespace sync_status {

inline constexpr std::uint32_t kStatusTimeout = 0x00000102u;
inline constexpr std::uint32_t kStatusObjectTypeMismatch = 0xC0000024u;
inline constexpr std::uint32_t kStatusMutantNotOwned = 0xC0000046u;
inline constexpr std::uint32_t kStatusSemaphoreLimitExceeded = 0xC0000047u;

}  // namespace sync_status

// Thread identity assumed for every handler call in the single-threaded host
// model. Thread id 0 is reserved to mean "no owner" and is never valid.
inline constexpr std::uint32_t kSoleThreadId = 1;

// EVENT_TYPE values accepted by NtCreateEvent (winnt.h).
enum class EventType : std::uint32_t {
    ManualReset = 0,  // NotificationEvent: waiters do not consume the signal
    AutoReset = 1,    // SynchronizationEvent: a successful wait clears it
};

// Kernel event object.
//   set()   -> signals the event; returns the previous signaled state.
//   reset() -> clears the event; returns the previous signaled state.
//   pulse() -> NT transient pulse (set then reset). In the single-threaded
//              model nobody can consume the transient signal, so the event is
//              left nonsignaled; returns the previous signaled state.
//   try_acquire() -> non-blocking wait. Returns true when signaled. A
//              successful wait on an auto-reset event clears it; a manual-reset
//              event stays signaled.
class Event {
public:
    Event(EventType type, bool initial_state) noexcept;

    EventType type() const noexcept { return type_; }
    bool is_manual_reset() const noexcept { return type_ == EventType::ManualReset; }
    bool is_auto_reset() const noexcept { return type_ == EventType::AutoReset; }
    bool is_signaled() const noexcept { return signaled_; }

    bool set() noexcept;
    bool reset() noexcept;
    bool pulse() noexcept;
    bool try_acquire() noexcept;

private:
    EventType type_;
    bool signaled_;
};

// Kernel mutant (mutex). signal_state() follows NT's signed dispatcher state:
//   1 = unowned (signaled), recursion 0
//   0 = owned once,        recursion 1
//  -1 = owned twice,       recursion 2, ...
// owner_thread() is kNoOwner when unowned. Thread id 0 is reserved.
class Mutant {
public:
    static constexpr std::uint32_t kNoOwner = 0;

    explicit Mutant(bool initial_owner, std::uint32_t owner_thread = kSoleThreadId) noexcept;

    bool is_signaled() const noexcept { return signal_state_ == 1; }
    bool is_owned() const noexcept { return signal_state_ != 1; }
    std::int32_t signal_state() const noexcept { return signal_state_; }
    std::uint32_t recursion_count() const noexcept;
    std::uint32_t owner_thread() const noexcept { return owner_; }

    // Wait attempt by thread_id. Succeeds (acquiring, or recursively acquiring
    // when already owned by thread_id) when the mutant is unowned or owned by
    // thread_id. Fails when it is owned by another thread or thread_id is 0.
    bool try_acquire(std::uint32_t thread_id) noexcept;

    // Releases one recursion level. On success writes the prior dispatcher
    // signal state to *previous_count when non-null (0 for the final release,
    // -1, -2, ... for recursive ownership) and returns true. Fails without
    // touching *previous_count when the mutant is unowned or owned by another
    // thread.
    bool release(std::uint32_t thread_id, std::int32_t* previous_count = nullptr) noexcept;

private:
    std::int32_t signal_state_ = 1;
    std::uint32_t owner_ = kNoOwner;
};

// Kernel semaphore object.
class Semaphore {
public:
    // NT's NtCreateSemaphore limit rules: maximum > 0 and 0 <= initial <= maximum.
    static bool valid_limits(std::int32_t initial_count, std::int32_t maximum_count) noexcept;

    // Precondition: valid_limits(initial_count, maximum_count).
    Semaphore(std::int32_t initial_count, std::int32_t maximum_count) noexcept;

    std::int32_t count() const noexcept { return count_; }
    std::int32_t maximum() const noexcept { return maximum_; }
    bool is_signaled() const noexcept { return count_ > 0; }

    // Non-blocking wait: consumes one count when the count is positive.
    bool try_acquire() noexcept;

    // Adds release_count to the count. Returns false, leaving both the count
    // and *previous_count untouched, when release_count <= 0 or the result
    // would exceed maximum() (including signed overflow). On success writes
    // the count before the addition to *previous_count when non-null.
    bool release(std::int32_t release_count, std::int32_t* previous_count = nullptr) noexcept;

private:
    std::int32_t count_ = 0;
    std::int32_t maximum_ = 0;
};

// Object categories managed by ObjectManager.
enum class ObjectType : std::uint8_t {
    Event,
    Mutant,
    Semaphore,
};

// Handle table and lifetime owner for synchronization objects.
// Not thread-safe: the host model is single-threaded.
class ObjectManager {
public:
    using Handle = std::uint32_t;
    static constexpr Handle kInvalidHandle = 0;
    static constexpr Handle kFirstHandle = 4;

    ObjectManager();
    ~ObjectManager();
    ObjectManager(const ObjectManager&) = delete;
    ObjectManager& operator=(const ObjectManager&) = delete;
    ObjectManager(ObjectManager&&) = delete;
    ObjectManager& operator=(ObjectManager&&) = delete;

    // Decodes a raw NT HANDLE-sized syscall argument. Accepts only values with
    // zero upper 32 bits whose low 32 bits are non-zero, 4-aligned and not
    // 0xFFFFFFFF. Returns false, leaving `handle` untouched, otherwise.
    static bool decode_handle(std::uint64_t raw, Handle& handle) noexcept;

    // Creation. Return the new handle, or kInvalidHandle (0) when the arguments
    // are invalid (create_semaphore limits, create_mutant thread id 0) or the
    // handle space is exhausted. Creation does not require an active
    // SyncServices instance.
    Handle create_event(EventType type, bool initial_state);
    Handle create_mutant(bool initial_owner, std::uint32_t owner_thread = kSoleThreadId);
    Handle create_semaphore(std::int32_t initial_count, std::int32_t maximum_count);

    // Adds another handle referencing the same object as `handle`. Returns
    // kInvalidHandle when `handle` is not an open handle.
    Handle duplicate(Handle handle);

    // Closes `handle`, returning true when it was open. The object is destroyed
    // when its last handle closes. Returns false for 0, 0xFFFFFFFF, unaligned,
    // never-allocated or already-closed handles. Never throws.
    bool close(Handle handle) noexcept;

    bool is_open(Handle handle) const noexcept;
    std::optional<ObjectType> type_of(Handle handle) const noexcept;

    // Typed accessors. Return nullptr when `handle` is not open or refers to a
    // different object type. Pointers stay valid until that object's last
    // handle is closed.
    Event* event(Handle handle) noexcept;
    const Event* event(Handle handle) const noexcept;
    Mutant* mutant(Handle handle) noexcept;
    const Mutant* mutant(Handle handle) const noexcept;
    Semaphore* semaphore(Handle handle) noexcept;
    const Semaphore* semaphore(Handle handle) const noexcept;

    // Open handles and live objects. object_count() <= handle_count().
    std::size_t handle_count() const noexcept { return handle_count_; }
    std::size_t object_count() const noexcept { return objects_.size(); }

    // Number of open handles referencing the object behind `handle`; 0 when
    // `handle` is not open.
    std::size_t reference_count(Handle handle) const noexcept;

private:
    struct Object {
        Object(ObjectType object_type, std::variant<Event, Mutant, Semaphore> object_payload)
            : type(object_type), payload(std::move(object_payload)) {}

        ObjectType type;
        std::variant<Event, Mutant, Semaphore> payload;
        std::size_t handle_references = 1;
    };

    Object* find_object(Handle handle) const noexcept;
    Handle allocate_handle() noexcept;
    Handle insert_object(ObjectType type, std::variant<Event, Mutant, Semaphore> payload);

    std::unordered_map<Handle, Object*> handles_;
    std::unordered_map<const Object*, std::unique_ptr<Object>> objects_;
    Handle next_handle_ = kFirstHandle;
    std::size_t handle_count_ = 0;
};

// NT synchronization services: the ten Nt* handlers backed by an ObjectManager.
//
// Parameter layout follows the Windows ARM64 NT ABI: x0..x7 map to
// SyscallCall::arguments[0..7] in prototype order and every handler returns
// NTSTATUS. The handlers use the same memory model as nt_kernel.cpp and write
// results straight through guest pointers.
//
//   NtCreateEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess,
//                 POBJECT_ATTRIBUTES ObjectAttributes, EVENT_TYPE EventType,
//                 BOOLEAN InitialState)
//   NtSetEvent(HANDLE EventHandle, PLONG PreviousState)
//   NtResetEvent(HANDLE EventHandle, PLONG PreviousState)
//   NtPulseEvent(HANDLE EventHandle, PLONG PreviousState)
//   NtCreateMutant(PHANDLE MutantHandle, ACCESS_MASK DesiredAccess,
//                  POBJECT_ATTRIBUTES ObjectAttributes, BOOLEAN InitialOwner)
//   NtReleaseMutant(HANDLE MutantHandle, PLONG PreviousCount)
//   NtCreateSemaphore(PHANDLE SemaphoreHandle, ACCESS_MASK DesiredAccess,
//                     POBJECT_ATTRIBUTES ObjectAttributes, LONG InitialCount,
//                     LONG MaximumCount)
//   NtReleaseSemaphore(HANDLE SemaphoreHandle, LONG ReleaseCount,
//                      PLONG PreviousCount)
//   NtWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable,
//                         PLARGE_INTEGER Timeout)
//   NtClose(HANDLE Handle)
//
// Parameter handling:
//   * DesiredAccess and ObjectAttributes are ignored: objects are unnamed and
//     per-handle access rights are not enforced.
//   * BOOLEAN arguments use their low byte; EVENT_TYPE uses the low 32 bits and
//     rejects anything other than 0 (NotificationEvent / manual reset) or
//     1 (SynchronizationEvent / auto reset) with STATUS_INVALID_PARAMETER.
//   * LONG arguments are the low 32 bits, interpreted as signed.
//   * Required output pointers (PHANDLE on the three NtCreate* calls): NULL
//     returns STATUS_ACCESS_VIOLATION before any object is created; the guest
//     variable is written only on success.
//   * Optional output pointers (PLONG PreviousState / PreviousCount): NULL is
//     accepted. On success they receive a 32-bit LONG: the previous signaled
//     state (0/1) for events, the prior dispatcher signal state for
//     NtReleaseMutant (0 for the final release, -1, -2, ... with recursive
//     ownership) and the count before the addition for NtReleaseSemaphore. On
//     failure they are left untouched.
//   * NtClose only closes handles from this service's ObjectManager. If the
//     kernel needs one NtClose spanning several managers, see "Integration"
//     below.
//
// Returned status values:
//   * Invalid, closed, unaligned or out-of-range handles (0, 0xFFFFFFFF, any
//     value with set upper 32 bits) -> STATUS_INVALID_HANDLE.
//   * A valid handle of the wrong object type -> sync_status::kStatusObjectTypeMismatch.
//   * NtReleaseMutant on an unowned mutant -> sync_status::kStatusMutantNotOwned.
//   * NtReleaseSemaphore ReleaseCount <= 0 -> STATUS_INVALID_PARAMETER; a
//     result above MaximumCount (or signed overflow) ->
//     sync_status::kStatusSemaphoreLimitExceeded.
//   * NtWaitForSingleObject: see the thread-model notes above.
//   * Handle space exhausted on NtCreate* -> STATUS_NO_MEMORY.
//
// Handler context: SyscallHandler is a plain function pointer without user
// context, so the handlers locate their SyncServices through a thread-local
// pointer installed by SyncServices::Activation (RAII, nestable). While no
// instance is active on the calling thread every handler returns
// STATUS_NOT_IMPLEMENTED and changes nothing.
//
// Integration with NtKernel:
//   1. Keep a SyncServices member after the SyscallTable member, e.g.
//      `SyncServices sync_services_;` initialized as `sync_services_(syscalls_)`
//      (registers all ten names), or default-construct it and call
//      `sync_services_.register_handlers(syscalls_)` later.
//   2. In NtKernel::dispatch, next to the existing kernel thread-local scope,
//      construct `SyncServices::Activation activation(sync_services_);` before
//      running SvcTrap::dispatch. The activation must outlive the dispatch.
//   3. SyscallTable refuses duplicate names. NtClose is shared with the file /
//      section services: if the kernel wants one kernel-wide NtClose, register
//      that handler BEFORE calling SyncServices::register_handlers. Names
//      already present are left untouched and reported in
//      HandlerRegistration::already_present. Such a kernel NtClose can close
//      sync handles with
//          ObjectManager::Handle handle = 0;
//          if (!ObjectManager::decode_handle(call.arguments[0], handle))
//              return kStatusInvalidHandle;
//          if (kernel->sync_services_.objects().close(handle)) return kStatusSuccess;
//      and then fall through to the other managers. If instead this service's
//      NtClose wins the name, it closes only synchronization-object handles;
//      HandlerRegistration::already_present tells the kernel which situation
//      it is in (10 registered = all services own their names).
class SyncServices {
public:
    struct HandlerRegistration {
        std::size_t registered = 0;       // names newly added to the table
        std::size_t already_present = 0;  // names already in the table, left untouched
    };

    // RAII guard making `services` the target of the sync handlers on the
    // calling thread until destruction. Nestable: the previous active instance
    // is restored. `services` must outlive the guard.
    class Activation {
    public:
        explicit Activation(SyncServices& services) noexcept;
        ~Activation();
        Activation(const Activation&) = delete;
        Activation& operator=(const Activation&) = delete;
        Activation(Activation&&) = delete;
        Activation& operator=(Activation&&) = delete;

    private:
        SyncServices* previous_ = nullptr;
    };

    // Owns an ObjectManager; handlers are not registered until
    // register_handlers() is called.
    SyncServices();
    // Owns an ObjectManager and registers all ten handlers on `table`.
    explicit SyncServices(SyscallTable& table);
    // Uses `objects` as the object manager (shared with the kernel or another
    // service) and registers all ten handlers on `table`.
    SyncServices(SyscallTable& table, ObjectManager& objects);
    ~SyncServices();
    SyncServices(const SyncServices&) = delete;
    SyncServices& operator=(const SyncServices&) = delete;
    SyncServices(SyncServices&&) = delete;
    SyncServices& operator=(SyncServices&&) = delete;

    // Registers the ten handlers by export name. Existing registrations with
    // the same name are left untouched and counted in already_present. Returns
    // a report of how many names were newly registered.
    HandlerRegistration register_handlers(SyscallTable& table);

    ObjectManager& objects() noexcept { return *objects_; }
    const ObjectManager& objects() const noexcept { return *objects_; }

private:
    static std::uint64_t nt_create_event(SyscallCall& call) noexcept;
    static std::uint64_t nt_set_event(SyscallCall& call) noexcept;
    static std::uint64_t nt_reset_event(SyscallCall& call) noexcept;
    static std::uint64_t nt_pulse_event(SyscallCall& call) noexcept;
    static std::uint64_t nt_create_mutant(SyscallCall& call) noexcept;
    static std::uint64_t nt_release_mutant(SyscallCall& call) noexcept;
    static std::uint64_t nt_create_semaphore(SyscallCall& call) noexcept;
    static std::uint64_t nt_release_semaphore(SyscallCall& call) noexcept;
    static std::uint64_t nt_wait_for_single_object(SyscallCall& call) noexcept;
    static std::uint64_t nt_close(SyscallCall& call) noexcept;

    std::unique_ptr<ObjectManager> owned_objects_;
    ObjectManager* objects_ = nullptr;
};

}  // namespace windroid
