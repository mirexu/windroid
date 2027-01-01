#include "windroid/object_manager.hpp"

#include <bit>
#include <cstring>
#include <limits>
#include <optional>
#include <utility>
#include <variant>

#include "windroid/nt_status.hpp"

namespace windroid {

// ---------------------------------------------------------------------------
// Guest memory helpers (same direct-access memory model as nt_kernel.cpp)
// ---------------------------------------------------------------------------

namespace {

bool read_guest_u64(std::uint64_t address, std::uint64_t& value) noexcept {
    if (address == 0) {
        return false;
    }
    std::memcpy(&value, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)),
                sizeof(value));
    return true;
}

bool write_guest_u64(std::uint64_t address, std::uint64_t value) noexcept {
    if (address == 0) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), &value,
                sizeof(value));
    return true;
}

// Writes a 32-bit LONG (PreviousState / PreviousCount) to guest memory.
bool write_guest_i32(std::uint64_t address, std::int32_t value) noexcept {
    if (address == 0) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), &value,
                sizeof(value));
    return true;
}

// Interprets the low 32 bits of a syscall argument as a signed LONG.
std::int32_t low_i32(std::uint64_t raw) noexcept {
    return std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(raw));
}

// Active SyncServices for the calling thread; see SyncServices::Activation.
thread_local SyncServices* g_active_services = nullptr;

}  // namespace

// ---------------------------------------------------------------------------
// Event
// ---------------------------------------------------------------------------

Event::Event(EventType type, bool initial_state) noexcept : type_(type), signaled_(initial_state) {}

bool Event::set() noexcept {
    const bool previous = signaled_;
    signaled_ = true;
    return previous;
}

bool Event::reset() noexcept {
    const bool previous = signaled_;
    signaled_ = false;
    return previous;
}

bool Event::pulse() noexcept {
    const bool previous = signaled_;
    // NT's NtPulseEvent sets the event and immediately resets it. In the
    // single-threaded host model no waiting thread exists to consume the
    // transient signal, so the event ends up nonsignaled; the previous state is
    // still reported to the caller.
    signaled_ = false;
    return previous;
}

bool Event::try_acquire() noexcept {
    if (!signaled_) {
        return false;
    }
    if (type_ == EventType::AutoReset) {
        signaled_ = false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Mutant
// ---------------------------------------------------------------------------

Mutant::Mutant(bool initial_owner, std::uint32_t owner_thread) noexcept {
    if (initial_owner && owner_thread != kNoOwner) {
        signal_state_ = 0;
        owner_ = owner_thread;
    }
}

std::uint32_t Mutant::recursion_count() const noexcept {
    if (signal_state_ == 1) {
        return 0;
    }
    // signal_state_ is 0 for recursion 1, -1 for recursion 2, ...
    return static_cast<std::uint32_t>(1 - static_cast<std::int64_t>(signal_state_));
}

bool Mutant::try_acquire(std::uint32_t thread_id) noexcept {
    if (thread_id == kNoOwner) {
        return false;
    }
    if (signal_state_ == 1) {
        signal_state_ = 0;
        owner_ = thread_id;
        return true;
    }
    if (owner_ != thread_id) {
        return false;
    }
    // Recursive acquisition by the owner; guard against signed overflow at
    // INT32_MIN (2^31 nested acquisitions).
    if (signal_state_ == std::numeric_limits<std::int32_t>::min()) {
        return false;
    }
    --signal_state_;
    return true;
}

bool Mutant::release(std::uint32_t thread_id, std::int32_t* previous_count) noexcept {
    if (thread_id == kNoOwner || signal_state_ == 1 || owner_ != thread_id) {
        return false;
    }
    if (previous_count != nullptr) {
        *previous_count = signal_state_;
    }
    ++signal_state_;
    if (signal_state_ == 1) {
        owner_ = kNoOwner;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Semaphore
// ---------------------------------------------------------------------------

bool Semaphore::valid_limits(std::int32_t initial_count, std::int32_t maximum_count) noexcept {
    return maximum_count > 0 && initial_count >= 0 && initial_count <= maximum_count;
}

Semaphore::Semaphore(std::int32_t initial_count, std::int32_t maximum_count) noexcept
    : count_(initial_count), maximum_(maximum_count) {}

bool Semaphore::try_acquire() noexcept {
    if (count_ <= 0) {
        return false;
    }
    --count_;
    return true;
}

bool Semaphore::release(std::int32_t release_count, std::int32_t* previous_count) noexcept {
    if (release_count <= 0) {
        return false;
    }
    // 64-bit addition so a large release count cannot wrap around to a small
    // value that would slip under maximum().
    const std::int64_t next = static_cast<std::int64_t>(count_) + static_cast<std::int64_t>(release_count);
    if (next > static_cast<std::int64_t>(maximum_)) {
        return false;
    }
    if (previous_count != nullptr) {
        *previous_count = count_;
    }
    count_ = static_cast<std::int32_t>(next);
    return true;
}

// ---------------------------------------------------------------------------
// ObjectManager
// ---------------------------------------------------------------------------

namespace {

constexpr std::uint32_t kHandleAlignment = 4;
// Number of valid handle values: 4, 8, ..., 0xFFFFFFFC.
constexpr std::uint32_t kHandleSlotCount = 0x3FFFFFFFu;

}  // namespace

ObjectManager::ObjectManager() = default;
ObjectManager::~ObjectManager() = default;

bool ObjectManager::decode_handle(std::uint64_t raw, Handle& handle) noexcept {
    if ((raw >> 32) != 0) {
        return false;
    }
    const Handle candidate = static_cast<Handle>(raw);
    if (candidate == kInvalidHandle || candidate == 0xFFFFFFFFu ||
        (candidate & (kHandleAlignment - 1)) != 0) {
        return false;
    }
    handle = candidate;
    return true;
}

ObjectManager::Object* ObjectManager::find_object(Handle handle) const noexcept {
    const auto it = handles_.find(handle);
    return it == handles_.end() ? nullptr : it->second;
}

ObjectManager::Handle ObjectManager::allocate_handle() noexcept {
    for (std::uint32_t attempt = 0; attempt < kHandleSlotCount; ++attempt) {
        const Handle candidate = next_handle_;
        next_handle_ += kHandleAlignment;
        if (next_handle_ < kFirstHandle) {
            // Wrapped past 0xFFFFFFFC back to 4.
            next_handle_ = kFirstHandle;
        }
        if (candidate == kInvalidHandle || candidate == 0xFFFFFFFFu ||
            (candidate & (kHandleAlignment - 1)) != 0) {
            continue;
        }
        if (handles_.find(candidate) == handles_.end()) {
            return candidate;
        }
    }
    return kInvalidHandle;
}

ObjectManager::Handle ObjectManager::insert_object(ObjectType type,
                                                   std::variant<Event, Mutant, Semaphore> payload) {
    const Handle handle = allocate_handle();
    if (handle == kInvalidHandle) {
        return kInvalidHandle;
    }
    auto object = std::make_unique<Object>(type, std::move(payload));
    Object* const raw = object.get();
    objects_.emplace(raw, std::move(object));
    try {
        handles_.emplace(handle, raw);
    } catch (...) {
        objects_.erase(raw);
        throw;
    }
    ++handle_count_;
    return handle;
}

ObjectManager::Handle ObjectManager::create_event(EventType type, bool initial_state) {
    return insert_object(ObjectType::Event, Event(type, initial_state));
}

ObjectManager::Handle ObjectManager::create_mutant(bool initial_owner, std::uint32_t owner_thread) {
    if (owner_thread == Mutant::kNoOwner) {
        return kInvalidHandle;
    }
    return insert_object(ObjectType::Mutant, Mutant(initial_owner, owner_thread));
}

ObjectManager::Handle ObjectManager::create_semaphore(std::int32_t initial_count,
                                                      std::int32_t maximum_count) {
    if (!Semaphore::valid_limits(initial_count, maximum_count)) {
        return kInvalidHandle;
    }
    return insert_object(ObjectType::Semaphore, Semaphore(initial_count, maximum_count));
}

ObjectManager::Handle ObjectManager::duplicate(Handle handle) {
    Object* const object = find_object(handle);
    if (object == nullptr) {
        return kInvalidHandle;
    }
    const Handle copy = allocate_handle();
    if (copy == kInvalidHandle) {
        return kInvalidHandle;
    }
    handles_.emplace(copy, object);
    ++object->handle_references;
    ++handle_count_;
    return copy;
}

bool ObjectManager::close(Handle handle) noexcept {
    const auto it = handles_.find(handle);
    if (it == handles_.end()) {
        return false;
    }
    Object* const object = it->second;
    handles_.erase(it);
    --handle_count_;
    if (--object->handle_references == 0) {
        objects_.erase(object);
    }
    return true;
}

bool ObjectManager::is_open(Handle handle) const noexcept {
    return find_object(handle) != nullptr;
}

std::optional<ObjectType> ObjectManager::type_of(Handle handle) const noexcept {
    const Object* const object = find_object(handle);
    if (object == nullptr) {
        return std::nullopt;
    }
    return object->type;
}

Event* ObjectManager::event(Handle handle) noexcept {
    Object* const object = find_object(handle);
    if (object == nullptr || object->type != ObjectType::Event) {
        return nullptr;
    }
    return std::get_if<Event>(&object->payload);
}

const Event* ObjectManager::event(Handle handle) const noexcept {
    const Object* const object = find_object(handle);
    if (object == nullptr || object->type != ObjectType::Event) {
        return nullptr;
    }
    return std::get_if<Event>(&object->payload);
}

Mutant* ObjectManager::mutant(Handle handle) noexcept {
    Object* const object = find_object(handle);
    if (object == nullptr || object->type != ObjectType::Mutant) {
        return nullptr;
    }
    return std::get_if<Mutant>(&object->payload);
}

const Mutant* ObjectManager::mutant(Handle handle) const noexcept {
    const Object* const object = find_object(handle);
    if (object == nullptr || object->type != ObjectType::Mutant) {
        return nullptr;
    }
    return std::get_if<Mutant>(&object->payload);
}

Semaphore* ObjectManager::semaphore(Handle handle) noexcept {
    Object* const object = find_object(handle);
    if (object == nullptr || object->type != ObjectType::Semaphore) {
        return nullptr;
    }
    return std::get_if<Semaphore>(&object->payload);
}

const Semaphore* ObjectManager::semaphore(Handle handle) const noexcept {
    const Object* const object = find_object(handle);
    if (object == nullptr || object->type != ObjectType::Semaphore) {
        return nullptr;
    }
    return std::get_if<Semaphore>(&object->payload);
}

std::size_t ObjectManager::reference_count(Handle handle) const noexcept {
    const Object* const object = find_object(handle);
    return object == nullptr ? 0 : object->handle_references;
}

// ---------------------------------------------------------------------------
// SyncServices
// ---------------------------------------------------------------------------

namespace {

// Resolves a raw syscall handle argument to a typed object. On failure returns
// nullptr and sets `status` to STATUS_INVALID_HANDLE (unknown/closed handle) or
// kStatusObjectTypeMismatch (open handle of another type).
template <typename T>
T* resolve_object(SyncServices& services, std::uint64_t raw_handle,
                  T* (ObjectManager::*accessor)(ObjectManager::Handle) noexcept,
                  std::uint32_t& status) noexcept {
    ObjectManager::Handle handle = 0;
    if (!ObjectManager::decode_handle(raw_handle, handle)) {
        status = kStatusInvalidHandle;
        return nullptr;
    }
    T* const object = (services.objects().*accessor)(handle);
    if (object != nullptr) {
        status = kStatusSuccess;
        return object;
    }
    status = services.objects().is_open(handle) ? sync_status::kStatusObjectTypeMismatch
                                                : kStatusInvalidHandle;
    return nullptr;
}

}  // namespace

SyncServices::SyncServices()
    : owned_objects_(std::make_unique<ObjectManager>()), objects_(owned_objects_.get()) {}

SyncServices::SyncServices(SyscallTable& table) : SyncServices() {
    (void)register_handlers(table);
}

SyncServices::SyncServices(SyscallTable& table, ObjectManager& objects)
    : owned_objects_(), objects_(&objects) {
    (void)register_handlers(table);
}

SyncServices::~SyncServices() = default;

SyncServices::HandlerRegistration SyncServices::register_handlers(SyscallTable& table) {
    struct Registration {
        const char* name;
        SyscallHandler handler;
    };
    static constexpr Registration kRegistrations[] = {
        {"NtCreateEvent", &SyncServices::nt_create_event},
        {"NtSetEvent", &SyncServices::nt_set_event},
        {"NtResetEvent", &SyncServices::nt_reset_event},
        {"NtPulseEvent", &SyncServices::nt_pulse_event},
        {"NtCreateMutant", &SyncServices::nt_create_mutant},
        {"NtReleaseMutant", &SyncServices::nt_release_mutant},
        {"NtCreateSemaphore", &SyncServices::nt_create_semaphore},
        {"NtReleaseSemaphore", &SyncServices::nt_release_semaphore},
        {"NtWaitForSingleObject", &SyncServices::nt_wait_for_single_object},
        {"NtClose", &SyncServices::nt_close},
    };

    HandlerRegistration report;
    for (const Registration& registration : kRegistrations) {
        if (table.register_handler(registration.name, registration.handler)) {
            ++report.registered;
        } else {
            ++report.already_present;
        }
    }
    return report;
}

SyncServices::Activation::Activation(SyncServices& services) noexcept
    : previous_(g_active_services) {
    g_active_services = &services;
}

SyncServices::Activation::~Activation() {
    g_active_services = previous_;
}

std::uint64_t SyncServices::nt_create_event(SyscallCall& call) noexcept {
    SyncServices* const services = g_active_services;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    const std::uint64_t out_pointer = call.arguments[0];
    if (out_pointer == 0) {
        return kStatusAccessViolation;
    }
    const std::uint32_t raw_type = static_cast<std::uint32_t>(call.arguments[3]);
    if (raw_type > static_cast<std::uint32_t>(EventType::AutoReset)) {
        return kStatusInvalidParameter;
    }
    const EventType type = raw_type == static_cast<std::uint32_t>(EventType::AutoReset)
                               ? EventType::AutoReset
                               : EventType::ManualReset;
    const bool initial_state = (call.arguments[4] & 0xFFu) != 0;
    const ObjectManager::Handle handle = services->objects().create_event(type, initial_state);
    if (handle == ObjectManager::kInvalidHandle) {
        return kStatusNoMemory;
    }
    (void)write_guest_u64(out_pointer, static_cast<std::uint64_t>(handle));
    return kStatusSuccess;
}

std::uint64_t SyncServices::nt_set_event(SyscallCall& call) noexcept {
    SyncServices* const services = g_active_services;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    std::uint32_t status = kStatusSuccess;
    Event* const event = resolve_object<Event>(*services, call.arguments[0], &ObjectManager::event, status);
    if (event == nullptr) {
        return status;
    }
    const bool previous = event->set();
    if (call.arguments[1] != 0) {
        (void)write_guest_i32(call.arguments[1], previous ? 1 : 0);
    }
    return kStatusSuccess;
}

std::uint64_t SyncServices::nt_reset_event(SyscallCall& call) noexcept {
    SyncServices* const services = g_active_services;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    std::uint32_t status = kStatusSuccess;
    Event* const event = resolve_object<Event>(*services, call.arguments[0], &ObjectManager::event, status);
    if (event == nullptr) {
        return status;
    }
    const bool previous = event->reset();
    if (call.arguments[1] != 0) {
        (void)write_guest_i32(call.arguments[1], previous ? 1 : 0);
    }
    return kStatusSuccess;
}

std::uint64_t SyncServices::nt_pulse_event(SyscallCall& call) noexcept {
    SyncServices* const services = g_active_services;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    std::uint32_t status = kStatusSuccess;
    Event* const event = resolve_object<Event>(*services, call.arguments[0], &ObjectManager::event, status);
    if (event == nullptr) {
        return status;
    }
    const bool previous = event->pulse();
    if (call.arguments[1] != 0) {
        (void)write_guest_i32(call.arguments[1], previous ? 1 : 0);
    }
    return kStatusSuccess;
}

std::uint64_t SyncServices::nt_create_mutant(SyscallCall& call) noexcept {
    SyncServices* const services = g_active_services;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    const std::uint64_t out_pointer = call.arguments[0];
    if (out_pointer == 0) {
        return kStatusAccessViolation;
    }
    const bool initial_owner = (call.arguments[3] & 0xFFu) != 0;
    const ObjectManager::Handle handle =
        services->objects().create_mutant(initial_owner, kSoleThreadId);
    if (handle == ObjectManager::kInvalidHandle) {
        return kStatusNoMemory;
    }
    (void)write_guest_u64(out_pointer, static_cast<std::uint64_t>(handle));
    return kStatusSuccess;
}

std::uint64_t SyncServices::nt_release_mutant(SyscallCall& call) noexcept {
    SyncServices* const services = g_active_services;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    std::uint32_t status = kStatusSuccess;
    Mutant* const mutant =
        resolve_object<Mutant>(*services, call.arguments[0], &ObjectManager::mutant, status);
    if (mutant == nullptr) {
        return status;
    }
    std::int32_t previous = 0;
    if (!mutant->release(kSoleThreadId, &previous)) {
        return sync_status::kStatusMutantNotOwned;
    }
    if (call.arguments[1] != 0) {
        (void)write_guest_i32(call.arguments[1], previous);
    }
    return kStatusSuccess;
}

std::uint64_t SyncServices::nt_create_semaphore(SyscallCall& call) noexcept {
    SyncServices* const services = g_active_services;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    const std::uint64_t out_pointer = call.arguments[0];
    if (out_pointer == 0) {
        return kStatusAccessViolation;
    }
    const std::int32_t initial_count = low_i32(call.arguments[3]);
    const std::int32_t maximum_count = low_i32(call.arguments[4]);
    if (!Semaphore::valid_limits(initial_count, maximum_count)) {
        return kStatusInvalidParameter;
    }
    const ObjectManager::Handle handle =
        services->objects().create_semaphore(initial_count, maximum_count);
    if (handle == ObjectManager::kInvalidHandle) {
        return kStatusNoMemory;
    }
    (void)write_guest_u64(out_pointer, static_cast<std::uint64_t>(handle));
    return kStatusSuccess;
}

std::uint64_t SyncServices::nt_release_semaphore(SyscallCall& call) noexcept {
    SyncServices* const services = g_active_services;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    std::uint32_t status = kStatusSuccess;
    Semaphore* const semaphore =
        resolve_object<Semaphore>(*services, call.arguments[0], &ObjectManager::semaphore, status);
    if (semaphore == nullptr) {
        return status;
    }
    const std::int32_t release_count = low_i32(call.arguments[1]);
    if (release_count <= 0) {
        return kStatusInvalidParameter;
    }
    std::int32_t previous = 0;
    if (!semaphore->release(release_count, &previous)) {
        return sync_status::kStatusSemaphoreLimitExceeded;
    }
    if (call.arguments[2] != 0) {
        (void)write_guest_i32(call.arguments[2], previous);
    }
    return kStatusSuccess;
}

std::uint64_t SyncServices::nt_wait_for_single_object(SyscallCall& call) noexcept {
    SyncServices* const services = g_active_services;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    ObjectManager::Handle handle = 0;
    if (!ObjectManager::decode_handle(call.arguments[0], handle)) {
        return kStatusInvalidHandle;
    }
    ObjectManager& objects = services->objects();
    const std::optional<ObjectType> type = objects.type_of(handle);
    if (!type.has_value()) {
        return kStatusInvalidHandle;
    }

    // Alertable (x1) is ignored: there is no APC/alert model.
    bool zero_timeout = false;
    const std::uint64_t timeout_pointer = call.arguments[2];
    if (timeout_pointer != 0) {
        std::uint64_t raw_timeout = 0;
        (void)read_guest_u64(timeout_pointer, raw_timeout);
        zero_timeout = raw_timeout == 0;
    }

    // Try to satisfy the wait without blocking. A successful attempt is the
    // only thing that changes state (auto-reset event consumption, mutant
    // acquisition, semaphore count decrement).
    bool satisfied = false;
    switch (*type) {
        case ObjectType::Event: {
            Event* const event = objects.event(handle);
            satisfied = event != nullptr && event->try_acquire();
            break;
        }
        case ObjectType::Mutant: {
            Mutant* const mutant = objects.mutant(handle);
            satisfied = mutant != nullptr && mutant->try_acquire(kSoleThreadId);
            break;
        }
        case ObjectType::Semaphore: {
            Semaphore* const semaphore = objects.semaphore(handle);
            satisfied = semaphore != nullptr && semaphore->try_acquire();
            break;
        }
    }
    if (satisfied) {
        return kStatusSuccess;
    }
    if (zero_timeout) {
        // Non-blocking poll: the object is not ready, report a real timeout.
        return sync_status::kStatusTimeout;
    }
    // Infinite or non-zero timeout would have to block this thread. The
    // single-threaded host does not simulate blocked waits, so report honestly
    // that the case is not implemented instead of faking success or timeout.
    return kStatusNotImplemented;
}

std::uint64_t SyncServices::nt_close(SyscallCall& call) noexcept {
    SyncServices* const services = g_active_services;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    ObjectManager::Handle handle = 0;
    if (!ObjectManager::decode_handle(call.arguments[0], handle)) {
        return kStatusInvalidHandle;
    }
    return services->objects().close(handle) ? kStatusSuccess : kStatusInvalidHandle;
}

}  // namespace windroid
