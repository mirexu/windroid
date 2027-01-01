// Tests for the M2 synchronization objects, handle table and NT sync services.
//
// The tests cover three layers:
//   1. Event / Mutant / Semaphore object semantics directly.
//   2. ObjectManager handle allocation, duplication, closing and lifetime.
//   3. SyncServices: name registration, binding, the NT handlers and the
//      SvcTrap end-to-end path.

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "framework.hpp"
#include "pe_fixture.hpp"
#include "trace_capture.hpp"
#include "windroid/nt_status.hpp"
#include "windroid/object_manager.hpp"
#include "windroid/svc_trap.hpp"
#include "windroid/syscall_table.hpp"

using namespace windroid;
using namespace windroid::test_fixture;
using namespace windroid::test_support;

namespace {

// Arbitrary, permuted service numbers: nothing in the service may assume
// Windows' real SSN layout.
constexpr std::uint16_t kSsnCreateEvent = 0x51;
constexpr std::uint16_t kSsnSetEvent = 0x40;
constexpr std::uint16_t kSsnResetEvent = 0x5A;
constexpr std::uint16_t kSsnPulseEvent = 0x41;
constexpr std::uint16_t kSsnCreateMutant = 0x58;
constexpr std::uint16_t kSsnReleaseMutant = 0x42;
constexpr std::uint16_t kSsnCreateSemaphore = 0x57;
constexpr std::uint16_t kSsnReleaseSemaphore = 0x43;
constexpr std::uint16_t kSsnWait = 0x55;
constexpr std::uint16_t kSsnClose = 0x44;

constexpr std::uint32_t encode_svc(std::uint16_t service) {
    return 0xD4000001u | (static_cast<std::uint32_t>(service) << 5);
}

std::uint64_t addr_of(const void* pointer) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(pointer));
}

std::vector<ServiceExport> all_sync_services() {
    return {
        {"NtCreateEvent", kSsnCreateEvent},
        {"NtSetEvent", kSsnSetEvent},
        {"NtResetEvent", kSsnResetEvent},
        {"NtPulseEvent", kSsnPulseEvent},
        {"NtCreateMutant", kSsnCreateMutant},
        {"NtReleaseMutant", kSsnReleaseMutant},
        {"NtCreateSemaphore", kSsnCreateSemaphore},
        {"NtReleaseSemaphore", kSsnReleaseSemaphore},
        {"NtWaitForSingleObject", kSsnWait},
        {"NtClose", kSsnClose},
    };
}

BindReport bind_sync(SyscallTable& table, std::string_view module_name = "ntdll.dll") {
    const auto image = make_service_image(all_sync_services(), module_name);
    if (!image) {
        return {};
    }
    return table.bind_image(*image, module_name);
}

// Calls the handler registered under `name` with x0..x7 = args. Fails the test
// and returns STATUS_NOT_IMPLEMENTED when the name is not bound.
std::uint64_t invoke_handler(SyscallTable& table, std::string_view name,
                             const std::array<std::uint64_t, 8>& args) {
    const SyscallEntry* const entry = table.find(name);
    if (entry == nullptr || entry->handler == nullptr) {
        test::fail(__FILE__, __LINE__, "handler not bound: " + std::string(name));
        return kStatusNotImplemented;
    }
    SyscallCall call;
    for (std::size_t i = 0; i < 8; ++i) {
        call.arguments[i] = args[i];
    }
    return entry->handler(call);
}

// Stand-in kernel-wide NtClose used to check that registration never
// overwrites an existing handler.
std::uint64_t sentinel_close(SyscallCall&) noexcept {
    return 0x1234u;
}

// Registers and binds all ten sync services and keeps an Activation alive for
// the duration of the test.
struct SyncHarness {
    SyscallTable table;
    SyncServices services;
    BindReport report;
    SyncServices::Activation activation;

    SyncHarness() : table(), services(table), report(bind_sync(table)), activation(services) {}
};

constexpr const char* kExpectedNames[] = {
    "NtCreateEvent",  "NtSetEvent",          "NtResetEvent",          "NtPulseEvent",
    "NtCreateMutant", "NtReleaseMutant",     "NtCreateSemaphore",     "NtReleaseSemaphore",
    "NtWaitForSingleObject", "NtClose",
};

}  // namespace

// ---------------------------------------------------------------------------
// Event
// ---------------------------------------------------------------------------

WD_TEST(objects_event_manual_reset_set_reset_pulse) {
    Event manual(EventType::ManualReset, false);
    WD_CHECK(manual.is_manual_reset());
    WD_CHECK(!manual.is_auto_reset());
    WD_CHECK(manual.type() == EventType::ManualReset);
    WD_CHECK(!manual.is_signaled());
    WD_CHECK(!manual.try_acquire());  // nonsignaled: wait fails, state unchanged
    WD_CHECK(!manual.reset());        // previous state was false
    WD_CHECK(!manual.set());          // previous state was false
    WD_CHECK(manual.is_signaled());
    WD_CHECK(manual.set());  // previous state was true
    WD_CHECK(manual.is_signaled());
    WD_CHECK(manual.try_acquire());  // manual reset: waiter does not consume
    WD_CHECK(manual.is_signaled());
    WD_CHECK(manual.try_acquire());
    WD_CHECK(manual.is_signaled());
    WD_CHECK(manual.reset());  // previous state was true
    WD_CHECK(!manual.is_signaled());
    WD_CHECK(!manual.reset());
    WD_CHECK(!manual.pulse());  // pulse of a nonsignaled event: previous false
    WD_CHECK(!manual.is_signaled());
    WD_CHECK(!manual.set());  // previous state was false, now signaled
    WD_CHECK(manual.pulse());  // previous true; the transient signal is not kept
    WD_CHECK(!manual.is_signaled());
    WD_CHECK(!manual.pulse());
    WD_CHECK(!manual.is_signaled());

    // Initial state TRUE.
    Event ready(EventType::ManualReset, true);
    WD_CHECK(ready.is_signaled());
    WD_CHECK(ready.try_acquire());
    WD_CHECK(ready.is_signaled());
    WD_CHECK(ready.reset());
    WD_CHECK(!ready.is_signaled());
}

WD_TEST(objects_event_auto_reset_consumed_by_wait) {
    Event auto_event(EventType::AutoReset, false);
    WD_CHECK(auto_event.is_auto_reset());
    WD_CHECK(!auto_event.is_manual_reset());
    WD_CHECK(auto_event.type() == EventType::AutoReset);
    WD_CHECK(!auto_event.is_signaled());
    WD_CHECK(!auto_event.try_acquire());
    WD_CHECK(!auto_event.set());  // previous state false, now signaled
    WD_CHECK(auto_event.is_signaled());
    WD_CHECK(auto_event.try_acquire());  // successful wait consumes the signal
    WD_CHECK(!auto_event.is_signaled());
    WD_CHECK(!auto_event.try_acquire());  // no second wake-up
    WD_CHECK(!auto_event.is_signaled());
    WD_CHECK(!auto_event.set());  // previous state false, now signaled
    WD_CHECK(auto_event.set());  // repeated sets do not accumulate
    WD_CHECK(auto_event.try_acquire());
    WD_CHECK(!auto_event.is_signaled());

    // Pulse: transient signal, cleared because no waiting thread can consume it.
    WD_CHECK(!auto_event.set());  // previous state false, now signaled
    WD_CHECK(auto_event.pulse());  // previous state true
    WD_CHECK(!auto_event.is_signaled());
    WD_CHECK(!auto_event.pulse());  // previous state false
    WD_CHECK(!auto_event.is_signaled());

    // Initial state TRUE.
    Event signaled_auto(EventType::AutoReset, true);
    WD_CHECK(signaled_auto.is_signaled());
    WD_CHECK(signaled_auto.try_acquire());
    WD_CHECK(!signaled_auto.is_signaled());
    WD_CHECK(!signaled_auto.try_acquire());
}

// ---------------------------------------------------------------------------
// Mutant
// ---------------------------------------------------------------------------

WD_TEST(objects_mutant_initial_ownership_recursion_and_release) {
    constexpr std::uint32_t kThreadA = 7;
    constexpr std::uint32_t kThreadB = 9;

    Mutant unowned(false, kThreadA);
    WD_CHECK(!unowned.is_owned());
    WD_CHECK(unowned.is_signaled());
    WD_CHECK_EQ(unowned.signal_state(), std::int32_t{1});
    WD_CHECK_EQ(unowned.recursion_count(), std::uint32_t{0});
    WD_CHECK_EQ(unowned.owner_thread(), Mutant::kNoOwner);
    std::int32_t previous = 0x12345;
    WD_CHECK(!unowned.release(kThreadA, &previous));  // free mutant cannot be released
    WD_CHECK_EQ(previous, std::int32_t{0x12345});     // untouched on failure
    WD_CHECK(!unowned.release(Mutant::kNoOwner, &previous));
    WD_CHECK(!unowned.try_acquire(Mutant::kNoOwner));  // thread 0 is never valid

    // Acquire by thread A: signal state 1 -> 0, recursion 1.
    WD_CHECK(unowned.try_acquire(kThreadA));
    WD_CHECK(unowned.is_owned());
    WD_CHECK(!unowned.is_signaled());
    WD_CHECK_EQ(unowned.owner_thread(), kThreadA);
    WD_CHECK_EQ(unowned.recursion_count(), std::uint32_t{1});
    WD_CHECK_EQ(unowned.signal_state(), std::int32_t{0});
    WD_CHECK(!unowned.try_acquire(kThreadB));  // owned by another thread
    previous = 0x12345;
    WD_CHECK(!unowned.release(kThreadB, &previous));  // non-owner cannot release
    WD_CHECK_EQ(previous, std::int32_t{0x12345});

    // Recursive acquisition by the owner: signal state 0 -> -1, recursion 2.
    WD_CHECK(unowned.try_acquire(kThreadA));
    WD_CHECK_EQ(unowned.recursion_count(), std::uint32_t{2});
    WD_CHECK_EQ(unowned.signal_state(), std::int32_t{-1});
    WD_CHECK_EQ(unowned.owner_thread(), kThreadA);

    // PreviousCount is NT's signal state, not the recursion depth: -1, then 0.
    WD_CHECK(unowned.release(kThreadA, &previous));
    WD_CHECK_EQ(previous, std::int32_t{-1});
    WD_CHECK_EQ(unowned.recursion_count(), std::uint32_t{1});
    WD_CHECK(unowned.is_owned());
    WD_CHECK_EQ(unowned.signal_state(), std::int32_t{0});
    WD_CHECK(unowned.release(kThreadA, &previous));
    WD_CHECK_EQ(previous, std::int32_t{0});
    WD_CHECK(!unowned.is_owned());
    WD_CHECK(unowned.is_signaled());
    WD_CHECK_EQ(unowned.recursion_count(), std::uint32_t{0});
    WD_CHECK_EQ(unowned.owner_thread(), Mutant::kNoOwner);
    WD_CHECK(!unowned.release(kThreadA, &previous));  // already free
    WD_CHECK_EQ(previous, std::int32_t{0});

    // Initial owner: owned by the given thread with recursion 1.
    Mutant owned(true, kThreadA);
    WD_CHECK(owned.is_owned());
    WD_CHECK(!owned.is_signaled());
    WD_CHECK_EQ(owned.owner_thread(), kThreadA);
    WD_CHECK_EQ(owned.recursion_count(), std::uint32_t{1});
    WD_CHECK_EQ(owned.signal_state(), std::int32_t{0});
    WD_CHECK(!owned.try_acquire(kThreadB));
    WD_CHECK(owned.try_acquire(kThreadA));  // recursive
    WD_CHECK_EQ(owned.signal_state(), std::int32_t{-1});
    WD_CHECK(owned.release(kThreadA, &previous));
    WD_CHECK_EQ(previous, std::int32_t{-1});
    WD_CHECK(owned.release(kThreadA, &previous));
    WD_CHECK_EQ(previous, std::int32_t{0});
    WD_CHECK(owned.is_signaled());
    WD_CHECK(!owned.is_owned());

    // NULL PreviousCount is accepted on success.
    WD_CHECK(unowned.try_acquire(kThreadA));
    WD_CHECK(unowned.release(kThreadA));
    WD_CHECK(unowned.is_signaled());

    // Thread 0 is reserved: an "initial owner" of 0 creates a free mutant.
    Mutant zero_owner(true, Mutant::kNoOwner);
    WD_CHECK(!zero_owner.is_owned());
    WD_CHECK(zero_owner.is_signaled());
    WD_CHECK_EQ(zero_owner.owner_thread(), Mutant::kNoOwner);
}

// ---------------------------------------------------------------------------
// Semaphore
// ---------------------------------------------------------------------------

WD_TEST(objects_semaphore_limits_acquire_and_release) {
    WD_CHECK(Semaphore::valid_limits(0, 1));
    WD_CHECK(Semaphore::valid_limits(3, 3));
    WD_CHECK(Semaphore::valid_limits(0, std::numeric_limits<std::int32_t>::max()));
    WD_CHECK(!Semaphore::valid_limits(-1, 1));
    WD_CHECK(!Semaphore::valid_limits(0, 0));
    WD_CHECK(!Semaphore::valid_limits(2, 1));
    WD_CHECK(!Semaphore::valid_limits(1, -5));
    WD_CHECK(!Semaphore::valid_limits(std::numeric_limits<std::int32_t>::min(), 1));

    Semaphore sem(2, 3);
    WD_CHECK_EQ(sem.count(), std::int32_t{2});
    WD_CHECK_EQ(sem.maximum(), std::int32_t{3});
    WD_CHECK(sem.is_signaled());
    WD_CHECK(sem.try_acquire());
    WD_CHECK_EQ(sem.count(), std::int32_t{1});
    WD_CHECK(sem.is_signaled());
    WD_CHECK(sem.try_acquire());
    WD_CHECK_EQ(sem.count(), std::int32_t{0});
    WD_CHECK(!sem.is_signaled());
    WD_CHECK(!sem.try_acquire());
    WD_CHECK_EQ(sem.count(), std::int32_t{0});

    std::int32_t previous = 0x5555;
    WD_CHECK(sem.release(1, &previous));
    WD_CHECK_EQ(previous, std::int32_t{0});
    WD_CHECK_EQ(sem.count(), std::int32_t{1});
    WD_CHECK(sem.is_signaled());
    WD_CHECK(sem.release(2, &previous));
    WD_CHECK_EQ(previous, std::int32_t{1});
    WD_CHECK_EQ(sem.count(), std::int32_t{3});

    // Exceeding the maximum fails without changing count or previous value.
    previous = 0x5555;
    WD_CHECK(!sem.release(1, &previous));
    WD_CHECK_EQ(previous, std::int32_t{0x5555});
    WD_CHECK_EQ(sem.count(), std::int32_t{3});
    // A release count large enough to overflow 32-bit addition must not wrap
    // around and slip under the maximum.
    WD_CHECK(!sem.release(std::numeric_limits<std::int32_t>::max(), &previous));
    WD_CHECK_EQ(previous, std::int32_t{0x5555});
    WD_CHECK_EQ(sem.count(), std::int32_t{3});
    // Non-positive release counts are invalid and change nothing.
    WD_CHECK(!sem.release(0, &previous));
    WD_CHECK(!sem.release(-1, &previous));
    WD_CHECK(!sem.release(std::numeric_limits<std::int32_t>::min(), &previous));
    WD_CHECK_EQ(previous, std::int32_t{0x5555});
    WD_CHECK_EQ(sem.count(), std::int32_t{3});

    // NULL PreviousCount is accepted on success.
    WD_CHECK(sem.try_acquire());
    WD_CHECK(sem.release(1));
    WD_CHECK_EQ(sem.count(), std::int32_t{3});

    // A zero-initial semaphore is not signaled until released.
    Semaphore empty(0, 2);
    WD_CHECK(!empty.is_signaled());
    WD_CHECK(!empty.try_acquire());
    WD_CHECK(empty.release(2, &previous));
    WD_CHECK_EQ(previous, std::int32_t{0});
    WD_CHECK_EQ(empty.count(), std::int32_t{2});
}

// ---------------------------------------------------------------------------
// ObjectManager
// ---------------------------------------------------------------------------

WD_TEST(objects_object_manager_handles_lifetime_and_duplicate) {
    ObjectManager manager;
    WD_CHECK_EQ(manager.handle_count(), std::size_t{0});
    WD_CHECK_EQ(manager.object_count(), std::size_t{0});

    const ObjectManager::Handle event_handle = manager.create_event(EventType::AutoReset, true);
    const ObjectManager::Handle mutant_handle = manager.create_mutant(true);
    const ObjectManager::Handle semaphore_handle = manager.create_semaphore(1, 4);
    WD_CHECK_EQ(event_handle, ObjectManager::Handle{4});
    WD_CHECK_EQ(mutant_handle, ObjectManager::Handle{8});
    WD_CHECK_EQ(semaphore_handle, ObjectManager::Handle{12});
    WD_CHECK_EQ(manager.handle_count(), std::size_t{3});
    WD_CHECK_EQ(manager.object_count(), std::size_t{3});

    WD_CHECK(manager.is_open(event_handle));
    WD_CHECK_EQ(manager.type_of(event_handle), std::optional<ObjectType>(ObjectType::Event));
    WD_CHECK_EQ(manager.type_of(mutant_handle), std::optional<ObjectType>(ObjectType::Mutant));
    WD_CHECK_EQ(manager.type_of(semaphore_handle),
                std::optional<ObjectType>(ObjectType::Semaphore));

    // Typed accessors refuse handles of another type.
    WD_CHECK(manager.event(mutant_handle) == nullptr);
    WD_CHECK(manager.event(semaphore_handle) == nullptr);
    WD_CHECK(manager.mutant(event_handle) == nullptr);
    WD_CHECK(manager.mutant(semaphore_handle) == nullptr);
    WD_CHECK(manager.semaphore(event_handle) == nullptr);
    WD_CHECK(manager.semaphore(mutant_handle) == nullptr);
    WD_CHECK(manager.event(event_handle) != nullptr);
    WD_CHECK(manager.event(event_handle)->is_auto_reset());
    WD_CHECK(manager.mutant(mutant_handle) != nullptr);
    WD_CHECK(manager.mutant(mutant_handle)->is_owned());
    WD_CHECK(manager.semaphore(semaphore_handle) != nullptr);
    WD_CHECK_EQ(manager.semaphore(semaphore_handle)->count(), std::int32_t{1});
    // const overloads resolve to the const object.
    const ObjectManager& const_manager = manager;
    WD_CHECK(const_manager.event(event_handle) != nullptr);
    WD_CHECK(const_manager.mutant(mutant_handle) != nullptr);
    WD_CHECK(const_manager.semaphore(semaphore_handle) != nullptr);
    WD_CHECK_EQ(const_manager.reference_count(event_handle), std::size_t{1});

    // Duplicate adds another handle referencing the SAME object.
    const ObjectManager::Handle event_copy = manager.duplicate(event_handle);
    WD_CHECK_EQ(event_copy, ObjectManager::Handle{16});
    WD_CHECK_EQ(manager.handle_count(), std::size_t{4});
    WD_CHECK_EQ(manager.object_count(), std::size_t{3});
    WD_CHECK_EQ(manager.reference_count(event_handle), std::size_t{2});
    WD_CHECK_EQ(manager.reference_count(event_copy), std::size_t{2});
    WD_CHECK(manager.event(event_copy) == manager.event(event_handle));

    // Closing one handle keeps the object alive through the other handle.
    WD_CHECK(manager.close(event_handle));
    WD_CHECK(!manager.is_open(event_handle));
    WD_CHECK(manager.event(event_handle) == nullptr);
    WD_CHECK_EQ(manager.reference_count(event_handle), std::size_t{0});
    WD_CHECK_EQ(manager.handle_count(), std::size_t{3});
    WD_CHECK_EQ(manager.object_count(), std::size_t{3});
    WD_CHECK_EQ(manager.reference_count(event_copy), std::size_t{1});
    WD_CHECK(manager.event(event_copy) != nullptr);
    WD_CHECK(manager.event(event_copy)->is_signaled());  // initial state was true
    WD_CHECK(manager.event(event_copy)->try_acquire());   // state is shared, not per handle
    WD_CHECK(!manager.event(event_copy)->is_signaled());

    // Closing the last reference destroys the object.
    WD_CHECK(manager.close(event_copy));
    WD_CHECK_EQ(manager.object_count(), std::size_t{2});
    WD_CHECK_EQ(manager.handle_count(), std::size_t{2});
    WD_CHECK(!manager.close(event_copy));
    WD_CHECK(manager.event(event_copy) == nullptr);

    // A fresh event gets a fresh handle and never aliases the closed ones.
    const ObjectManager::Handle fresh = manager.create_event(EventType::ManualReset, false);
    WD_CHECK_EQ(fresh, ObjectManager::Handle{20});
    WD_CHECK(fresh > event_copy);
    WD_CHECK(!manager.is_open(event_handle));
    WD_CHECK(!manager.is_open(event_copy));
    WD_CHECK(!manager.close(event_handle));  // stale close still fails
    WD_CHECK(manager.event(fresh) != nullptr);
    WD_CHECK(manager.event(fresh)->is_manual_reset());

    // Unknown handles are rejected by every accessor.
    WD_CHECK(manager.event(0) == nullptr);
    WD_CHECK(manager.mutant(0xFFFFFFFFu) == nullptr);
    WD_CHECK(manager.semaphore(2) == nullptr);
    WD_CHECK(!manager.is_open(0));
    WD_CHECK(!manager.type_of(0).has_value());
    WD_CHECK_EQ(manager.reference_count(0), std::size_t{0});

    // Close everything that is left.
    WD_CHECK(manager.close(mutant_handle));
    WD_CHECK(manager.close(semaphore_handle));
    WD_CHECK(manager.close(fresh));
    WD_CHECK_EQ(manager.handle_count(), std::size_t{0});
    WD_CHECK_EQ(manager.object_count(), std::size_t{0});
}

WD_TEST(objects_object_manager_duplicate_shares_mutant_and_semaphore) {
    ObjectManager manager;
    const ObjectManager::Handle mutant = manager.create_mutant(false);
    const ObjectManager::Handle mutant_copy = manager.duplicate(mutant);
    WD_CHECK_EQ(manager.object_count(), std::size_t{1});
    WD_CHECK_EQ(manager.reference_count(mutant), std::size_t{2});

    WD_CHECK(manager.mutant(mutant)->try_acquire(kSoleThreadId));
    WD_CHECK(manager.mutant(mutant_copy)->is_owned());  // same object through the copy
    WD_CHECK_EQ(manager.mutant(mutant_copy)->owner_thread(), kSoleThreadId);
    // Releasing through the copy frees the object seen through the original.
    WD_CHECK(manager.mutant(mutant_copy)->release(kSoleThreadId));
    WD_CHECK(!manager.mutant(mutant)->is_owned());
    WD_CHECK(manager.mutant(mutant)->is_signaled());

    const ObjectManager::Handle semaphore = manager.create_semaphore(1, 2);
    const ObjectManager::Handle semaphore_copy = manager.duplicate(semaphore);
    WD_CHECK_EQ(manager.object_count(), std::size_t{2});
    WD_CHECK(manager.semaphore(semaphore)->try_acquire());
    WD_CHECK_EQ(manager.semaphore(semaphore_copy)->count(), std::int32_t{0});
    WD_CHECK(manager.semaphore(semaphore_copy)->release(1));
    WD_CHECK_EQ(manager.semaphore(semaphore)->count(), std::int32_t{1});
    WD_CHECK_EQ(manager.semaphore(semaphore_copy)->maximum(), std::int32_t{2});

    // Closing one handle of each pair leaves the objects reachable via the copy.
    WD_CHECK(manager.close(mutant));
    WD_CHECK(manager.close(semaphore));
    WD_CHECK_EQ(manager.object_count(), std::size_t{2});
    WD_CHECK_EQ(manager.handle_count(), std::size_t{2});
    WD_CHECK(manager.mutant(mutant) == nullptr);
    WD_CHECK(manager.semaphore(semaphore) == nullptr);
    WD_CHECK(manager.mutant(mutant_copy) != nullptr);
    WD_CHECK(manager.semaphore(semaphore_copy) != nullptr);
    WD_CHECK(manager.close(mutant_copy));
    WD_CHECK(manager.close(semaphore_copy));
    WD_CHECK_EQ(manager.object_count(), std::size_t{0});
    WD_CHECK_EQ(manager.handle_count(), std::size_t{0});
}

WD_TEST(objects_object_manager_bad_handles_and_invalid_creation) {
    ObjectManager manager;

    // Handle decoding: only zero-extended, non-zero, 4-aligned 32-bit values
    // other than 0xFFFFFFFF are well-formed.
    ObjectManager::Handle decoded = 0;
    WD_CHECK(ObjectManager::decode_handle(4, decoded));
    WD_CHECK_EQ(decoded, ObjectManager::Handle{4});
    WD_CHECK(ObjectManager::decode_handle(0xFFFFFFFCull, decoded));
    WD_CHECK_EQ(decoded, ObjectManager::Handle{0xFFFFFFFCu});
    const std::uint64_t bad_values[] = {
        0,           2,           3,           6,           0xFFFFFFFFull,
        0x1FFFFFFFFull, 0x100000004ull, 0xFFFFFFFFFFFFFFFFull, 0x100000000ull,
    };
    for (const std::uint64_t bad : bad_values) {
        decoded = 0x5A5A5A5Au;
        WD_CHECK(!ObjectManager::decode_handle(bad, decoded));
        WD_CHECK_EQ(decoded, ObjectManager::Handle{0x5A5A5A5Au});  // untouched on failure
    }

    // Invalid creation attempts return 0 and create nothing.
    WD_CHECK_EQ(manager.create_semaphore(-1, 1), ObjectManager::kInvalidHandle);
    WD_CHECK_EQ(manager.create_semaphore(0, 0), ObjectManager::kInvalidHandle);
    WD_CHECK_EQ(manager.create_semaphore(2, 1), ObjectManager::kInvalidHandle);
    WD_CHECK_EQ(manager.create_semaphore(1, -1), ObjectManager::kInvalidHandle);
    WD_CHECK_EQ(manager.create_mutant(false, 0), ObjectManager::kInvalidHandle);
    WD_CHECK_EQ(manager.create_mutant(true, 0), ObjectManager::kInvalidHandle);
    WD_CHECK_EQ(manager.handle_count(), std::size_t{0});
    WD_CHECK_EQ(manager.object_count(), std::size_t{0});

    // Bad handles are rejected by every operation and never allocated.
    WD_CHECK(!manager.close(0));
    WD_CHECK(!manager.close(0xFFFFFFFFu));
    WD_CHECK(!manager.close(2));
    WD_CHECK(!manager.close(4));
    WD_CHECK_EQ(manager.duplicate(0), ObjectManager::kInvalidHandle);
    WD_CHECK_EQ(manager.duplicate(2), ObjectManager::kInvalidHandle);
    WD_CHECK_EQ(manager.duplicate(4), ObjectManager::kInvalidHandle);
    WD_CHECK(!manager.is_open(0));
    WD_CHECK(!manager.is_open(2));
    WD_CHECK(!manager.is_open(4));
    WD_CHECK(!manager.type_of(4).has_value());
    WD_CHECK_EQ(manager.reference_count(4), std::size_t{0});
    WD_CHECK(manager.event(4) == nullptr);
    WD_CHECK(manager.mutant(4) == nullptr);
    WD_CHECK(manager.semaphore(4) == nullptr);
    WD_CHECK_EQ(manager.handle_count(), std::size_t{0});
    WD_CHECK_EQ(manager.object_count(), std::size_t{0});

    // Valid creations after the failures start at the first handle.
    const ObjectManager::Handle semaphore = manager.create_semaphore(0, 1);
    WD_CHECK_EQ(semaphore, ObjectManager::Handle{4});
    WD_CHECK(manager.semaphore(semaphore)->is_signaled() == false);
    const ObjectManager::Handle free_mutant = manager.create_mutant(false);
    WD_CHECK_EQ(free_mutant, ObjectManager::Handle{8});
    WD_CHECK(manager.mutant(free_mutant)->is_signaled());
    WD_CHECK(manager.mutant(free_mutant)->owner_thread() == Mutant::kNoOwner);

    // Wrong-type access is refused, yet the handle can still be closed.
    WD_CHECK(manager.event(free_mutant) == nullptr);
    WD_CHECK(manager.semaphore(free_mutant) == nullptr);
    WD_CHECK(manager.close(free_mutant));
    WD_CHECK(!manager.close(free_mutant));  // double close is rejected
    WD_CHECK_EQ(manager.object_count(), std::size_t{1});
    WD_CHECK_EQ(manager.handle_count(), std::size_t{1});
    WD_CHECK(manager.semaphore(semaphore) != nullptr);
}

// ---------------------------------------------------------------------------
// SyncServices registration and activation
// ---------------------------------------------------------------------------

WD_TEST(objects_sync_services_register_handlers_by_name) {
    SyscallTable table;
    SyncServices services;  // owns a manager, registers nothing yet
    WD_CHECK_EQ(table.handler_count(), std::size_t{0});
    WD_CHECK_EQ(services.objects().object_count(), std::size_t{0});

    const SyncServices::HandlerRegistration first = services.register_handlers(table);
    WD_CHECK_EQ(first.registered, std::size_t{10});
    WD_CHECK_EQ(first.already_present, std::size_t{0});
    WD_CHECK_EQ(table.handler_count(), std::size_t{10});
    // Names are registered, not bound: find() only sees bound services.
    WD_CHECK_EQ(table.bound_count(), std::size_t{0});
    for (const char* const name : kExpectedNames) {
        WD_CHECK(table.find(name) == nullptr);
    }

    // A second registration does not duplicate or overwrite the names.
    const SyncServices::HandlerRegistration second = services.register_handlers(table);
    WD_CHECK_EQ(second.registered, std::size_t{0});
    WD_CHECK_EQ(second.already_present, std::size_t{10});
    WD_CHECK_EQ(table.handler_count(), std::size_t{10});

    // Another service instance on the same table registers nothing new.
    SyncServices other(table);
    const SyncServices::HandlerRegistration third = other.register_handlers(table);
    WD_CHECK_EQ(third.registered, std::size_t{0});
    WD_CHECK_EQ(third.already_present, std::size_t{10});
    WD_CHECK_EQ(table.handler_count(), std::size_t{10});

    // Binding the synthetic ntdll exports resolves every name to a handler.
    const BindReport bound = bind_sync(table);
    WD_CHECK_EQ(bound.bound, std::size_t{10});
    WD_CHECK_EQ(bound.already_bound, std::size_t{0});
    WD_CHECK_EQ(bound.ignored, std::size_t{0});
    WD_CHECK_EQ(bound.issues.size(), std::size_t{0});
    WD_CHECK_EQ(table.bound_count(), std::size_t{10});
    for (const char* const name : kExpectedNames) {
        const SyscallEntry* const entry = table.find(name);
        WD_CHECK(entry != nullptr);
        if (entry != nullptr) {
            WD_CHECK(entry->handler != nullptr);
            WD_CHECK_EQ(entry->name, std::string(name));
            WD_CHECK_EQ(entry->module, std::string("ntdll.dll"));
        }
    }
    WD_CHECK(table.find("NtDoesNotExist") == nullptr);
}

WD_TEST(objects_sync_handlers_require_active_services_and_nesting) {
    SyscallTable table;
    SyncServices first(table);
    SyncServices second;  // separate manager, not registered on `table`
    const BindReport bound = bind_sync(table);
    WD_CHECK_EQ(bound.bound, std::size_t{10});
    WD_CHECK_EQ(bound.issues.size(), std::size_t{0});

    const SyscallEntry* const create_entry = table.find("NtCreateEvent");
    const SyscallEntry* const set_entry = table.find("NtSetEvent");
    WD_CHECK(create_entry != nullptr);
    WD_CHECK(set_entry != nullptr);
    if (create_entry == nullptr || create_entry->handler == nullptr || set_entry == nullptr ||
        set_entry->handler == nullptr) {
        return;
    }

    // Without an active SyncServices the handlers are honest NOT_IMPLEMENTED
    // and create nothing.
    std::uint64_t out = 0xDEADBEEFDEADBEEF;
    {
        SyscallCall call;
        call.arguments[0] = addr_of(&out);
        call.arguments[3] = 1;  // SynchronizationEvent
        WD_CHECK_EQ(create_entry->handler(call), std::uint64_t(kStatusNotImplemented));
        WD_CHECK_EQ(out, std::uint64_t{0xDEADBEEFDEADBEEF});
        WD_CHECK_EQ(first.objects().object_count(), std::size_t{0});
        WD_CHECK_EQ(second.objects().object_count(), std::size_t{0});
    }

    std::uint64_t first_handle = 0;
    {
        SyncServices::Activation active_first(first);
        SyscallCall call;
        call.arguments[0] = addr_of(&first_handle);
        call.arguments[3] = 1;  // auto reset
        call.arguments[4] = 0;
        WD_CHECK_EQ(create_entry->handler(call), std::uint64_t(kStatusSuccess));
        WD_CHECK_EQ(first_handle, std::uint64_t{4});
        WD_CHECK_EQ(first.objects().object_count(), std::size_t{1});
        WD_CHECK_EQ(second.objects().object_count(), std::size_t{0});

        // A nested activation redirects the same handler to `second`.
        {
            SyncServices::Activation active_second(second);
            std::uint64_t second_handle = 0;
            SyscallCall nested;
            nested.arguments[0] = addr_of(&second_handle);
            nested.arguments[3] = 0;  // manual reset
            WD_CHECK_EQ(create_entry->handler(nested), std::uint64_t(kStatusSuccess));
            WD_CHECK_EQ(second_handle, std::uint64_t{4});  // per-manager numbering
            WD_CHECK_EQ(second.objects().object_count(), std::size_t{1});
            WD_CHECK(first.objects().object_count() == std::size_t{1});
            WD_CHECK(first.objects().event(4)->is_auto_reset());
            WD_CHECK(second.objects().event(4)->is_manual_reset());

            // Both managers happen to use handle 4; the active one receives
            // the NtSetEvent call and the other object stays untouched.
            SyscallCall set_call;
            set_call.arguments[0] = first_handle;  // 4
            WD_CHECK_EQ(set_entry->handler(set_call), std::uint64_t(kStatusSuccess));
            WD_CHECK(second.objects().event(4)->is_signaled());
            WD_CHECK(!first.objects().event(4)->is_signaled());
        }

        // Inner activation ended: calls reach `first` again.
        WD_CHECK_EQ(first.objects().object_count(), std::size_t{1});
        WD_CHECK_EQ(second.objects().object_count(), std::size_t{1});
        std::uint64_t next_handle = 0;
        SyscallCall next;
        next.arguments[0] = addr_of(&next_handle);
        next.arguments[3] = 0;
        WD_CHECK_EQ(create_entry->handler(next), std::uint64_t(kStatusSuccess));
        WD_CHECK_EQ(next_handle, std::uint64_t{8});  // first already handed out 4
        WD_CHECK_EQ(first.objects().object_count(), std::size_t{2});
        WD_CHECK_EQ(second.objects().object_count(), std::size_t{1});
    }

    // After every activation ended the handlers are inactive again.
    {
        SyscallCall call;
        call.arguments[0] = addr_of(&out);
        call.arguments[3] = 0;
        WD_CHECK_EQ(create_entry->handler(call), std::uint64_t(kStatusNotImplemented));
        WD_CHECK_EQ(out, std::uint64_t{0xDEADBEEFDEADBEEF});
    }
    WD_CHECK_EQ(first.objects().object_count(), std::size_t{2});
    WD_CHECK_EQ(second.objects().object_count(), std::size_t{1});
}

WD_TEST(objects_sync_services_pre_existing_close_is_preserved) {
    // The kernel registers its own NtClose first (one close spanning several
    // managers). SyncServices must leave that name untouched and report it.
    SyscallTable table;
    WD_CHECK(table.register_handler("NtClose", &sentinel_close));
    WD_CHECK_EQ(table.handler_count(), std::size_t{1});

    SyncServices services(table);
    WD_CHECK_EQ(table.handler_count(), std::size_t{10});
    const SyncServices::HandlerRegistration again = services.register_handlers(table);
    WD_CHECK_EQ(again.registered, std::size_t{0});
    WD_CHECK_EQ(again.already_present, std::size_t{10});

    const BindReport bound = bind_sync(table);
    WD_CHECK_EQ(bound.bound, std::size_t{10});
    WD_CHECK_EQ(bound.ignored, std::size_t{0});
    WD_CHECK_EQ(bound.issues.size(), std::size_t{0});
    const SyscallEntry* const close_entry = table.find("NtClose");
    WD_CHECK(close_entry != nullptr);
    if (close_entry != nullptr) {
        WD_CHECK(close_entry->handler == &sentinel_close);  // not overwritten
        SyscallCall call;
        call.arguments[0] = 4;
        WD_CHECK_EQ(close_entry->handler(call), std::uint64_t{0x1234});
    }

    // The remaining nine handlers are registered and usable; the kernel-level
    // close is expected to reach the manager explicitly.
    SyncServices::Activation activation(services);
    std::uint64_t handle = 0;
    WD_CHECK_EQ(invoke_handler(table, "NtCreateEvent", {addr_of(&handle), 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(handle, std::uint64_t{4});
    WD_CHECK_EQ(invoke_handler(table, "NtSetEvent", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(services.objects().event(4)->is_signaled());
    ObjectManager::Handle decoded = 0;
    WD_CHECK(ObjectManager::decode_handle(handle, decoded));
    WD_CHECK(services.objects().close(decoded));
    WD_CHECK_EQ(services.objects().object_count(), std::size_t{0});
    WD_CHECK_EQ(invoke_handler(table, "NtSetEvent", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusInvalidHandle));
}

// ---------------------------------------------------------------------------
// Event handlers
// ---------------------------------------------------------------------------

WD_TEST(objects_event_handlers_create_modify_and_previous_state) {
    SyncHarness h;
    WD_CHECK_EQ(h.report.bound, std::size_t{10});
    WD_CHECK_EQ(h.report.issues.size(), std::size_t{0});

    // Required PHANDLE is checked first; nothing is created on failure.
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateEvent", {0, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusAccessViolation));
    WD_CHECK_EQ(h.services.objects().object_count(), std::size_t{0});

    // Invalid EVENT_TYPE values are rejected and leave the out value untouched.
    // Only the low 32 bits are the EVENT_TYPE: 0 is ManualReset, 1 is AutoReset.
    std::uint64_t handle = 0xDEADBEEFDEADBEEF;
    for (const std::uint64_t bad_type :
         {std::uint64_t{2}, std::uint64_t{3}, std::uint64_t{0xFFFFFFFFull}}) {
        WD_CHECK_EQ(invoke_handler(h.table, "NtCreateEvent",
                                   {addr_of(&handle), 0, 0, bad_type, 0, 0, 0, 0}),
                    std::uint64_t(kStatusInvalidParameter));
        WD_CHECK_EQ(handle, std::uint64_t{0xDEADBEEFDEADBEEF});
    }
    WD_CHECK_EQ(h.services.objects().object_count(), std::size_t{0});

    // Manual-reset event (type 0), initially signaled. DesiredAccess and
    // ObjectAttributes are ignored; BOOLEAN InitialState uses its low byte
    // (0x101 -> true).
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateEvent",
                               {addr_of(&handle), 0x1F0003, 0, 0, 0x101, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(handle, std::uint64_t{4});
    WD_CHECK_EQ(h.services.objects().handle_count(), std::size_t{1});
    Event* const event = h.services.objects().event(static_cast<ObjectManager::Handle>(handle));
    WD_CHECK(event != nullptr);
    if (event == nullptr) {
        return;
    }
    WD_CHECK(event->is_manual_reset());
    WD_CHECK(event->is_signaled());

    // NtSetEvent: previous state 1, remains signaled.
    std::int32_t previous = -1;
    WD_CHECK_EQ(invoke_handler(h.table, "NtSetEvent", {handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{1});
    WD_CHECK(event->is_signaled());

    // PreviousState may be NULL.
    WD_CHECK_EQ(invoke_handler(h.table, "NtSetEvent", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));

    // NtResetEvent: previous state 1, now nonsignaled.
    previous = -1;
    WD_CHECK_EQ(invoke_handler(h.table, "NtResetEvent", {handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{1});
    WD_CHECK(!event->is_signaled());
    // NtResetEvent again: previous state 0.
    previous = -1;
    WD_CHECK_EQ(invoke_handler(h.table, "NtResetEvent", {handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{0});
    WD_CHECK(!event->is_signaled());

    // NtPulseEvent from nonsignaled: previous 0, stays nonsignaled.
    previous = -1;
    WD_CHECK_EQ(invoke_handler(h.table, "NtPulseEvent", {handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{0});
    WD_CHECK(!event->is_signaled());
    // NtPulseEvent from signaled: previous 1, transient signal is not kept.
    WD_CHECK_EQ(invoke_handler(h.table, "NtSetEvent", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    previous = -1;
    WD_CHECK_EQ(invoke_handler(h.table, "NtPulseEvent", {handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{1});
    WD_CHECK(!event->is_signaled());
    // NULL PreviousState is accepted on reset and pulse as well.
    WD_CHECK_EQ(invoke_handler(h.table, "NtResetEvent", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(invoke_handler(h.table, "NtPulseEvent", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));

    // Auto-reset event (type 1), initially nonsignaled. NtSetEvent reports the
    // previous state and leaves the signal for a waiting call to consume.
    std::uint64_t auto_handle = 0;
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateEvent",
                               {addr_of(&auto_handle), 0, 0, 1, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(auto_handle, std::uint64_t{8});
    Event* const auto_event =
        h.services.objects().event(static_cast<ObjectManager::Handle>(auto_handle));
    WD_CHECK(auto_event != nullptr);
    if (auto_event != nullptr) {
        WD_CHECK(auto_event->is_auto_reset());
        WD_CHECK(!auto_event->is_signaled());
        previous = -1;
        WD_CHECK_EQ(
            invoke_handler(h.table, "NtSetEvent", {auto_handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
            std::uint64_t(kStatusSuccess));
        WD_CHECK_EQ(previous, std::int32_t{0});
        WD_CHECK(auto_event->is_signaled());
        previous = -1;
        WD_CHECK_EQ(
            invoke_handler(h.table, "NtSetEvent", {auto_handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
            std::uint64_t(kStatusSuccess));
        WD_CHECK_EQ(previous, std::int32_t{1});
        WD_CHECK(auto_event->is_signaled());
        // Pulse on an auto-reset event: previous 1, cleared because no waiter
        // can consume the transient signal.
        previous = -1;
        WD_CHECK_EQ(invoke_handler(h.table, "NtPulseEvent",
                                   {auto_handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
                    std::uint64_t(kStatusSuccess));
        WD_CHECK_EQ(previous, std::int32_t{1});
        WD_CHECK(!auto_event->is_signaled());
    }
    // EVENT_TYPE uses only the low 32 bits: 0x1_00000001 is AutoReset and is
    // accepted, with the high word ignored.
    std::uint64_t high_word_handle = 0;
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateEvent",
                               {addr_of(&high_word_handle), 0, 0, 0x100000001ull, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(high_word_handle, std::uint64_t{12});
    WD_CHECK(h.services.objects().event(12) != nullptr);
    if (h.services.objects().event(12) != nullptr) {
        WD_CHECK(h.services.objects().event(12)->is_auto_reset());
    }
    WD_CHECK_EQ(h.services.objects().object_count(), std::size_t{3});
    WD_CHECK_EQ(h.services.objects().handle_count(), std::size_t{3});
}

WD_TEST(objects_auto_reset_event_wait_consumes_signal) {
    SyncHarness h;
    WD_CHECK_EQ(h.report.bound, std::size_t{10});
    std::uint64_t handle = 0;
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateEvent", {addr_of(&handle), 0, 0, 1, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(handle, std::uint64_t{4});
    Event* const event = h.services.objects().event(4);
    WD_CHECK(event != nullptr);
    if (event == nullptr) {
        return;
    }
    WD_CHECK(event->is_auto_reset());
    WD_CHECK(!event->is_signaled());

    const std::int64_t zero_timeout = 0;
    const std::int64_t relative_timeout = 10000;   // 1 ms relative: would block
    const std::int64_t absolute_timeout = -10000;  // absolute time: would block

    // Nonsignaled + zero timeout: honest poll timeout; nothing is consumed.
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&zero_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(sync_status::kStatusTimeout));
    WD_CHECK(!event->is_signaled());

    // Nonsignaled + infinite or non-zero timeout: the wait would have to block,
    // which the single-threaded host does not implement. Honest NOT_IMPLEMENTED,
    // never a fake success or timeout.
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&relative_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&absolute_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusNotImplemented));
    WD_CHECK(!event->is_signaled());

    // Signaled + infinite timeout: succeeds immediately and consumes the signal.
    WD_CHECK_EQ(invoke_handler(h.table, "NtSetEvent", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(event->is_signaled());
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(!event->is_signaled());

    // The signal is gone: a second poll must time out.
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&zero_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(sync_status::kStatusTimeout));

    // Signaled + non-zero timeout also succeeds immediately and consumes.
    WD_CHECK_EQ(invoke_handler(h.table, "NtSetEvent", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&relative_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(!event->is_signaled());

    // Signaled + zero timeout poll consumes too; Alertable is ignored.
    WD_CHECK_EQ(invoke_handler(h.table, "NtSetEvent", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 1, addr_of(&zero_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(!event->is_signaled());
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 1, addr_of(&zero_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(sync_status::kStatusTimeout));
}

WD_TEST(objects_manual_reset_event_wait_does_not_consume) {
    SyncHarness h;
    std::uint64_t handle = 0;
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateEvent", {addr_of(&handle), 0, 0, 0, 1, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(handle, std::uint64_t{4});
    Event* const event = h.services.objects().event(4);
    WD_CHECK(event != nullptr);
    if (event == nullptr) {
        return;
    }
    WD_CHECK(event->is_manual_reset());

    const std::int64_t zero_timeout = 0;
    const std::int64_t one_ms = 10000;

    // Signaled manual-reset event: every wait succeeds and none consumes it.
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(event->is_signaled());
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&zero_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(event->is_signaled());

    // Reset: a poll times out and blocking forms are not implemented.
    WD_CHECK_EQ(invoke_handler(h.table, "NtResetEvent", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(!event->is_signaled());
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&zero_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(sync_status::kStatusTimeout));
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&one_ms), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusNotImplemented));
    WD_CHECK(!event->is_signaled());

    // Set again: the wait succeeds and the event remains signaled.
    WD_CHECK_EQ(invoke_handler(h.table, "NtSetEvent", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(event->is_signaled());
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&one_ms), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(event->is_signaled());
}

// ---------------------------------------------------------------------------
// Mutant handlers
// ---------------------------------------------------------------------------

WD_TEST(objects_mutant_handlers_acquire_recursive_release_and_errors) {
    SyncHarness h;

    // Required PHANDLE is checked first.
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateMutant", {0, 0, 0, 1, 0, 0, 0, 0}),
                std::uint64_t(kStatusAccessViolation));
    WD_CHECK_EQ(h.services.objects().object_count(), std::size_t{0});

    // InitialOwner TRUE (low byte of x3): owned by the sole thread, recursion 1.
    std::uint64_t handle = 0xDEADBEEFDEADBEEF;
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateMutant", {addr_of(&handle), 0x1F0001, 0, 1, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(handle, std::uint64_t{4});
    Mutant* const mutant = h.services.objects().mutant(static_cast<ObjectManager::Handle>(handle));
    WD_CHECK(mutant != nullptr);
    if (mutant == nullptr) {
        return;
    }
    WD_CHECK(mutant->is_owned());
    WD_CHECK(!mutant->is_signaled());
    WD_CHECK_EQ(mutant->owner_thread(), kSoleThreadId);
    WD_CHECK_EQ(mutant->recursion_count(), std::uint32_t{1});
    WD_CHECK_EQ(mutant->signal_state(), std::int32_t{0});

    // First release: PreviousCount is the prior signal state 0; mutant is free.
    std::int32_t previous = 0x5555;
    WD_CHECK_EQ(
        invoke_handler(h.table, "NtReleaseMutant", {handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
        std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{0});
    WD_CHECK(!mutant->is_owned());
    WD_CHECK(mutant->is_signaled());

    // Releasing a free mutant fails and leaves PreviousCount untouched.
    previous = 0x5555;
    WD_CHECK_EQ(
        invoke_handler(h.table, "NtReleaseMutant", {handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
        std::uint64_t(sync_status::kStatusMutantNotOwned));
    WD_CHECK_EQ(previous, std::int32_t{0x5555});
    // NULL PreviousCount is accepted even on failure.
    WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseMutant", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(sync_status::kStatusMutantNotOwned));
    WD_CHECK(!mutant->is_owned());

    // Waiting on a free mutant acquires it; this is not a blocking wait even
    // with an "infinite" timeout.
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(mutant->is_owned());
    WD_CHECK_EQ(mutant->recursion_count(), std::uint32_t{1});
    WD_CHECK_EQ(mutant->signal_state(), std::int32_t{0});

    // Waiting again while the sole thread owns it is a recursive acquisition,
    // so it also succeeds immediately (with any timeout, including a poll).
    const std::int64_t zero_timeout = 0;
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&zero_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(mutant->recursion_count(), std::uint32_t{2});
    WD_CHECK_EQ(mutant->signal_state(), std::int32_t{-1});
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(mutant->recursion_count(), std::uint32_t{3});
    WD_CHECK_EQ(mutant->signal_state(), std::int32_t{-2});

    // Three releases report previous signal states -2, -1, 0; only the final
    // release frees the mutant.
    previous = 0x5555;
    WD_CHECK_EQ(
        invoke_handler(h.table, "NtReleaseMutant", {handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
        std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{-2});
    WD_CHECK(mutant->is_owned());
    WD_CHECK_EQ(mutant->recursion_count(), std::uint32_t{2});
    WD_CHECK_EQ(
        invoke_handler(h.table, "NtReleaseMutant", {handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
        std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{-1});
    WD_CHECK(mutant->is_owned());
    WD_CHECK_EQ(mutant->recursion_count(), std::uint32_t{1});
    WD_CHECK_EQ(
        invoke_handler(h.table, "NtReleaseMutant", {handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
        std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{0});
    WD_CHECK(!mutant->is_owned());
    WD_CHECK(mutant->is_signaled());

    // InitialOwner FALSE: created free. BOOLEAN uses the low byte, so 0x100
    // means FALSE.
    std::uint64_t free_handle = 0;
    WD_CHECK_EQ(
        invoke_handler(h.table, "NtCreateMutant", {addr_of(&free_handle), 0, 0, 0x100, 0, 0, 0, 0}),
        std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(free_handle, std::uint64_t{8});
    Mutant* const free_mutant = h.services.objects().mutant(8);
    WD_CHECK(free_mutant != nullptr);
    if (free_mutant != nullptr) {
        WD_CHECK(!free_mutant->is_owned());
        WD_CHECK(free_mutant->is_signaled());
        // Free mutant + non-zero timeout: acquisition is immediate, no blocking.
        const std::int64_t one_ms = 10000;
        WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                                   {free_handle, 0, addr_of(&one_ms), 0, 0, 0, 0, 0}),
                    std::uint64_t(kStatusSuccess));
        WD_CHECK(free_mutant->is_owned());
        WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseMutant", {free_handle, 0, 0, 0, 0, 0, 0, 0}),
                    std::uint64_t(kStatusSuccess));
        WD_CHECK(free_mutant->is_signaled());
    }
    WD_CHECK_EQ(h.services.objects().object_count(), std::size_t{2});
}

// ---------------------------------------------------------------------------
// Semaphore handlers
// ---------------------------------------------------------------------------

WD_TEST(objects_semaphore_handlers_limits_release_and_wait) {
    SyncHarness h;

    // Required PHANDLE is checked first; nothing is created on failure.
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateSemaphore", {0, 0, 0, 0, 1, 0, 0, 0}),
                std::uint64_t(kStatusAccessViolation));
    WD_CHECK_EQ(h.services.objects().object_count(), std::size_t{0});

    // Invalid limits: maximum must be > 0 and 0 <= initial <= maximum.
    const std::pair<std::uint64_t, std::uint64_t> bad_limits[] = {
        {0xFFFFFFFFFFFFFFFFull, 1},  // initial -1
        {0, 0},                      // maximum 0
        {2, 1},                      // initial > maximum
        {1, 0},                      // maximum 0
        {1, 0xFFFFFFFFFFFFFFFFull},  // maximum -1
        {0x100000000ull, 1},         // low 32 bits of initial are 0 -> would be valid
    };
    std::uint64_t out = 0xDEADBEEFDEADBEEF;
    for (const auto& limits : bad_limits) {
        if (limits.first == 0x100000000ull) {
            continue;  // handled below as a valid low-word case
        }
        out = 0xDEADBEEFDEADBEEF;
        WD_CHECK_EQ(invoke_handler(h.table, "NtCreateSemaphore",
                                   {addr_of(&out), 0, 0, limits.first, limits.second, 0, 0, 0}),
                    std::uint64_t(kStatusInvalidParameter));
        WD_CHECK_EQ(out, std::uint64_t{0xDEADBEEFDEADBEEF});
    }
    WD_CHECK_EQ(h.services.objects().object_count(), std::size_t{0});

    // Only the low 32 bits of InitialCount/MaximumCount are significant:
    // 0x1_00000000 is initial 0 and is valid with maximum 1.
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateSemaphore",
                               {addr_of(&out), 0, 0, 0x100000000ull, 1, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(out, std::uint64_t{4});
    WD_CHECK_EQ(h.services.objects().semaphore(4)->count(), std::int32_t{0});
    WD_CHECK(!h.services.objects().semaphore(4)->is_signaled());
    WD_CHECK(h.services.objects().close(4));
    WD_CHECK_EQ(h.services.objects().object_count(), std::size_t{0});

    // Valid: initial 1, maximum 2. DesiredAccess and ObjectAttributes ignored.
    std::uint64_t handle = 0;
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateSemaphore",
                               {addr_of(&handle), 0x1F0003, 0, 1, 2, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(handle, std::uint64_t{8});
    Semaphore* const semaphore = h.services.objects().semaphore(8);
    WD_CHECK(semaphore != nullptr);
    if (semaphore == nullptr) {
        return;
    }
    WD_CHECK_EQ(semaphore->count(), std::int32_t{1});
    WD_CHECK_EQ(semaphore->maximum(), std::int32_t{2});

    // Release 1: PreviousCount 1, count 2.
    std::int32_t previous = -1;
    WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseSemaphore",
                               {handle, 1, addr_of(&previous), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{1});
    WD_CHECK_EQ(semaphore->count(), std::int32_t{2});

    // Exceeding the maximum fails; count and PreviousCount stay untouched.
    previous = 0x1234;
    WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseSemaphore",
                               {handle, 1, addr_of(&previous), 0, 0, 0, 0, 0}),
                std::uint64_t(sync_status::kStatusSemaphoreLimitExceeded));
    WD_CHECK_EQ(previous, std::int32_t{0x1234});
    WD_CHECK_EQ(semaphore->count(), std::int32_t{2});
    // A huge ReleaseCount must not wrap the addition around below the maximum.
    WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseSemaphore",
                               {handle, 0x7FFFFFFFull, addr_of(&previous), 0, 0, 0, 0, 0}),
                std::uint64_t(sync_status::kStatusSemaphoreLimitExceeded));
    WD_CHECK_EQ(previous, std::int32_t{0x1234});
    WD_CHECK_EQ(semaphore->count(), std::int32_t{2});

    // Non-positive ReleaseCount (low 32 bits, signed) is an invalid parameter.
    for (const std::uint64_t bad_count : {std::uint64_t{0}, std::uint64_t{0xFFFFFFFFFFFFFFFFull},
                                          std::uint64_t{0x100000000ull},
                                          std::uint64_t{0x80000000ull}}) {
        WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseSemaphore",
                                   {handle, bad_count, addr_of(&previous), 0, 0, 0, 0, 0}),
                    std::uint64_t(kStatusInvalidParameter));
        WD_CHECK_EQ(previous, std::int32_t{0x1234});
        WD_CHECK_EQ(semaphore->count(), std::int32_t{2});
    }

    // Waits consume one count each.
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(semaphore->count(), std::int32_t{1});
    const std::int64_t zero_timeout = 0;
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&zero_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(semaphore->count(), std::int32_t{0});

    // Empty semaphore: poll times out; blocking forms are not implemented and
    // leave the count at zero.
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&zero_timeout), 0, 0, 0, 0, 0}),
                std::uint64_t(sync_status::kStatusTimeout));
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusNotImplemented));
    const std::int64_t one_ms = 10000;
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                               {handle, 0, addr_of(&one_ms), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(semaphore->count(), std::int32_t{0});

    // Release 2 from zero with NULL PreviousCount: accepted, count becomes 2.
    WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseSemaphore", {handle, 2, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(semaphore->count(), std::int32_t{2});
    // NULL PreviousCount is accepted on an invalid ReleaseCount too.
    previous = -1;
    WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseSemaphore",
                               {handle, 0, addr_of(&previous), 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusInvalidParameter));
    WD_CHECK_EQ(previous, std::int32_t{-1});
    WD_CHECK_EQ(semaphore->count(), std::int32_t{2});
}

// ---------------------------------------------------------------------------
// Cross-type errors and invalid handles
// ---------------------------------------------------------------------------

WD_TEST(objects_wait_and_release_type_mismatch) {
    SyncHarness h;
    std::uint64_t event_handle = 0;
    std::uint64_t mutant_handle = 0;
    std::uint64_t semaphore_handle = 0;
    // Manual-reset event, initially signaled.
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateEvent", {addr_of(&event_handle), 0, 0, 0, 1, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    // Free mutant.
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateMutant", {addr_of(&mutant_handle), 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    // Semaphore with count 1.
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateSemaphore",
                               {addr_of(&semaphore_handle), 0, 0, 1, 1, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(event_handle, std::uint64_t{4});
    WD_CHECK_EQ(mutant_handle, std::uint64_t{8});
    WD_CHECK_EQ(semaphore_handle, std::uint64_t{12});

    std::int32_t previous = 0x2468;
    // Event operations on a mutant or a semaphore handle: type mismatch, and
    // PreviousState stays untouched.
    for (const std::uint64_t wrong : {mutant_handle, semaphore_handle}) {
        for (const char* const name : {"NtSetEvent", "NtResetEvent", "NtPulseEvent"}) {
            WD_CHECK_EQ(invoke_handler(h.table, name, {wrong, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
                        std::uint64_t(sync_status::kStatusObjectTypeMismatch));
            WD_CHECK_EQ(previous, std::int32_t{0x2468});
        }
    }
    // Release operations on a handle of another type are type mismatches too:
    // a semaphore handle cannot release a mutant, and a mutant handle cannot
    // release a semaphore.
    WD_CHECK_EQ(
        invoke_handler(h.table, "NtReleaseMutant", {semaphore_handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
        std::uint64_t(sync_status::kStatusObjectTypeMismatch));
    WD_CHECK_EQ(previous, std::int32_t{0x2468});
    WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseSemaphore",
                               {mutant_handle, 1, addr_of(&previous), 0, 0, 0, 0, 0}),
                std::uint64_t(sync_status::kStatusObjectTypeMismatch));
    WD_CHECK_EQ(previous, std::int32_t{0x2468});
    // Release operations on an event handle are type mismatches as well.
    WD_CHECK_EQ(
        invoke_handler(h.table, "NtReleaseMutant", {event_handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
        std::uint64_t(sync_status::kStatusObjectTypeMismatch));
    WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseSemaphore",
                               {event_handle, 1, addr_of(&previous), 0, 0, 0, 0, 0}),
                std::uint64_t(sync_status::kStatusObjectTypeMismatch));
    WD_CHECK_EQ(previous, std::int32_t{0x2468});

    // None of the rejected calls modified the objects.
    WD_CHECK(h.services.objects().event(4)->is_signaled());
    WD_CHECK(!h.services.objects().mutant(8)->is_owned());
    WD_CHECK_EQ(h.services.objects().semaphore(12)->count(), std::int32_t{1});

    // Every valid object type is waitable.
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {event_handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(h.services.objects().event(4)->is_signaled());  // manual: not consumed
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {mutant_handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(h.services.objects().mutant(8)->is_owned());  // free mutant acquired
    WD_CHECK_EQ(
        invoke_handler(h.table, "NtWaitForSingleObject", {semaphore_handle, 0, 0, 0, 0, 0, 0, 0}),
        std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(h.services.objects().semaphore(12)->count(), std::int32_t{0});
    WD_CHECK_EQ(h.services.objects().object_count(), std::size_t{3});
}

WD_TEST(objects_handlers_reject_invalid_handles_and_close_semantics) {
    SyncHarness h;
    std::uint64_t event_handle = 0;
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateEvent", {addr_of(&event_handle), 0, 0, 0, 1, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(event_handle, std::uint64_t{4});
    Event* const event = h.services.objects().event(4);
    WD_CHECK(event != nullptr);
    if (event == nullptr) {
        return;
    }
    WD_CHECK(event->is_signaled());

    // 0, -1, unaligned values, high bits set and never-allocated aligned
    // values are all invalid handles for every handle-taking handler.
    std::int32_t previous = 0x4321;
    const std::int64_t zero_timeout = 0;
    const std::uint64_t bad_handles[] = {
        0,
        2,
        6,
        0xFFFFFFFFull,
        0xFFFFFFFFFFFFFFFFull,
        0x100000004ull,
        0xFFFFFFFCull,
    };
    for (const std::uint64_t bad : bad_handles) {
        WD_CHECK_EQ(invoke_handler(h.table, "NtSetEvent", {bad, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
                    std::uint64_t(kStatusInvalidHandle));
        WD_CHECK_EQ(
            invoke_handler(h.table, "NtResetEvent", {bad, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
            std::uint64_t(kStatusInvalidHandle));
        WD_CHECK_EQ(
            invoke_handler(h.table, "NtPulseEvent", {bad, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
            std::uint64_t(kStatusInvalidHandle));
        WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseMutant",
                                   {bad, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
                    std::uint64_t(kStatusInvalidHandle));
        WD_CHECK_EQ(invoke_handler(h.table, "NtReleaseSemaphore",
                                   {bad, 1, addr_of(&previous), 0, 0, 0, 0, 0}),
                    std::uint64_t(kStatusInvalidHandle));
        WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject",
                                   {bad, 0, addr_of(&zero_timeout), 0, 0, 0, 0, 0}),
                    std::uint64_t(kStatusInvalidHandle));
        WD_CHECK_EQ(invoke_handler(h.table, "NtClose", {bad, 0, 0, 0, 0, 0, 0, 0}),
                    std::uint64_t(kStatusInvalidHandle));
    }
    WD_CHECK_EQ(previous, std::int32_t{0x4321});
    WD_CHECK(event->is_signaled());
    WD_CHECK_EQ(h.services.objects().handle_count(), std::size_t{1});

    // Valid close, then repeated close and every stale use are rejected.
    WD_CHECK_EQ(invoke_handler(h.table, "NtClose", {event_handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(h.services.objects().object_count(), std::size_t{0});
    WD_CHECK_EQ(h.services.objects().handle_count(), std::size_t{0});
    WD_CHECK_EQ(invoke_handler(h.table, "NtClose", {event_handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusInvalidHandle));
    WD_CHECK_EQ(
        invoke_handler(h.table, "NtSetEvent", {event_handle, addr_of(&previous), 0, 0, 0, 0, 0, 0}),
        std::uint64_t(kStatusInvalidHandle));
    WD_CHECK_EQ(invoke_handler(h.table, "NtWaitForSingleObject", {event_handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusInvalidHandle));
    WD_CHECK_EQ(previous, std::int32_t{0x4321});

    // A newly created event gets a fresh handle and never revives the stale one.
    std::uint64_t fresh = 0;
    WD_CHECK_EQ(invoke_handler(h.table, "NtCreateEvent", {addr_of(&fresh), 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(fresh, std::uint64_t{8});
    WD_CHECK(fresh > event_handle);
    WD_CHECK_EQ(invoke_handler(h.table, "NtSetEvent", {event_handle, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusInvalidHandle));
    WD_CHECK_EQ(invoke_handler(h.table, "NtSetEvent", {fresh, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusSuccess));
    WD_CHECK(h.services.objects().event(8)->is_signaled());

    // NtClose also rejects a raw value whose high bits are set: it must not
    // alias the zero-extended low bits.
    WD_CHECK_EQ(invoke_handler(h.table, "NtClose", {0x100000000ull | fresh, 0, 0, 0, 0, 0, 0, 0}),
                std::uint64_t(kStatusInvalidHandle));
    WD_CHECK(h.services.objects().is_open(static_cast<ObjectManager::Handle>(fresh)));
    WD_CHECK_EQ(h.services.objects().object_count(), std::size_t{1});
}

// ---------------------------------------------------------------------------
// End-to-end: PE export binding + SvcTrap dispatch
// ---------------------------------------------------------------------------

WD_TEST(objects_sync_end_to_end_via_svc_trap) {
    SyscallTable table;
    SyncServices services(table);
    WD_CHECK_EQ(table.handler_count(), std::size_t{10});
    WD_CHECK_EQ(table.bound_count(), std::size_t{0});

    const auto image = make_service_image(all_sync_services(), "ntdll.dll");
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }
    const BindReport bound = table.bind_image(*image, "ntdll.dll");
    WD_CHECK_EQ(bound.bound, std::size_t{10});
    WD_CHECK_EQ(bound.already_bound, std::size_t{0});
    WD_CHECK_EQ(bound.ignored, std::size_t{0});
    WD_CHECK_EQ(bound.issues.size(), std::size_t{0});
    WD_CHECK_EQ(table.bound_count(), std::size_t{10});

    TraceCapture capture;
    const SvcTrap trap(table, capture_sink, &capture);
    SyncServices::Activation activation(services);

    struct Invocation {
        TrapOutcome outcome{};
        TrapFrame frame{};
    };
    const auto dispatch = [&trap](std::uint16_t service, const std::array<std::uint64_t, 8>& args,
                                  std::uint64_t pc) {
        Invocation invocation;
        for (int i = 0; i < 8; ++i) {
            invocation.frame.x[i] = args[static_cast<std::size_t>(i)];
        }
        invocation.frame.x[30] = 0xAB000000u;
        invocation.frame.pc = pc;
        invocation.outcome = trap.dispatch(invocation.frame, encode_svc(service));
        return invocation;
    };

    // 1. NtCreateEvent(manual reset, initially signaled) through the SVC stub.
    std::uint64_t event_handle = 0;
    Invocation invocation = dispatch(kSsnCreateEvent, {addr_of(&event_handle), 0, 0, 0, 1, 0, 0, 0},
                                     0x400000);
    WD_CHECK(invocation.outcome.is_svc);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK(invocation.outcome.entry != nullptr);
    WD_CHECK_EQ(invocation.outcome.service, kSsnCreateEvent);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(invocation.frame.x[0], std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(invocation.frame.pc, std::uint64_t{0x400004});
    WD_CHECK_EQ(event_handle, std::uint64_t{4});
    if (invocation.outcome.entry != nullptr) {
        WD_CHECK_EQ(invocation.outcome.entry->name, std::string("NtCreateEvent"));
    }
    WD_CHECK_EQ(capture.count, 0);

    // 2. NtResetEvent: previous state 1.
    std::int32_t previous = -1;
    invocation = dispatch(kSsnResetEvent, {event_handle, addr_of(&previous), 0, 0, 0, 0, 0, 0},
                          0x400004);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(invocation.frame.pc, std::uint64_t{0x400008});
    WD_CHECK_EQ(previous, std::int32_t{1});
    WD_CHECK(!services.objects().event(4)->is_signaled());

    // 3. NtSetEvent: previous state 0.
    previous = -1;
    invocation = dispatch(kSsnSetEvent, {event_handle, addr_of(&previous), 0, 0, 0, 0, 0, 0},
                          0x400008);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{0});
    WD_CHECK(services.objects().event(4)->is_signaled());

    // 4. NtPulseEvent: previous state 1, transient signal cleared.
    previous = -1;
    invocation = dispatch(kSsnPulseEvent, {event_handle, addr_of(&previous), 0, 0, 0, 0, 0, 0},
                          0x40000C);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{1});
    WD_CHECK(!services.objects().event(4)->is_signaled());

    // 5. NtCreateMutant(initial owner) -> handle 8; NtReleaseMutant -> previous 0.
    std::uint64_t mutant_handle = 0;
    invocation = dispatch(kSsnCreateMutant, {addr_of(&mutant_handle), 0, 0, 1, 0, 0, 0, 0},
                          0x400010);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(mutant_handle, std::uint64_t{8});
    WD_CHECK(services.objects().mutant(8)->is_owned());
    previous = -1;
    invocation = dispatch(kSsnReleaseMutant, {mutant_handle, addr_of(&previous), 0, 0, 0, 0, 0, 0},
                          0x400014);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{0});
    WD_CHECK(services.objects().mutant(8)->is_signaled());

    // 6. NtCreateSemaphore(initial 2, max 3) -> handle 12; release +1 -> prev 2.
    std::uint64_t semaphore_handle = 0;
    invocation = dispatch(kSsnCreateSemaphore, {addr_of(&semaphore_handle), 0, 0, 2, 3, 0, 0, 0},
                          0x400018);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(semaphore_handle, std::uint64_t{12});
    WD_CHECK_EQ(services.objects().semaphore(12)->count(), std::int32_t{2});
    previous = -1;
    invocation = dispatch(kSsnReleaseSemaphore,
                          {semaphore_handle, 1, addr_of(&previous), 0, 0, 0, 0, 0}, 0x40001C);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(previous, std::int32_t{2});
    WD_CHECK_EQ(services.objects().semaphore(12)->count(), std::int32_t{3});
    // Releasing once more would exceed the maximum: honest limit error.
    previous = 0x1234;
    invocation = dispatch(kSsnReleaseSemaphore,
                          {semaphore_handle, 1, addr_of(&previous), 0, 0, 0, 0, 0}, 0x400020);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(sync_status::kStatusSemaphoreLimitExceeded));
    WD_CHECK_EQ(previous, std::int32_t{0x1234});
    WD_CHECK_EQ(services.objects().semaphore(12)->count(), std::int32_t{3});

    // 7. NtWaitForSingleObject on the signaled semaphore: count 3 -> 2.
    invocation = dispatch(kSsnWait, {semaphore_handle, 0, 0, 0, 0, 0, 0, 0}, 0x400024);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(services.objects().semaphore(12)->count(), std::int32_t{2});
    if (invocation.outcome.entry != nullptr) {
        WD_CHECK_EQ(invocation.outcome.entry->name, std::string("NtWaitForSingleObject"));
    }
    // Poll on the nonsignaled manual-reset event: a real STATUS_TIMEOUT, not traced.
    const std::int64_t zero_timeout = 0;
    invocation = dispatch(kSsnWait, {event_handle, 0, addr_of(&zero_timeout), 0, 0, 0, 0, 0},
                          0x400028);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(sync_status::kStatusTimeout));
    WD_CHECK_EQ(invocation.frame.x[0], std::uint64_t(sync_status::kStatusTimeout));
    WD_CHECK_EQ(capture.count, 0);

    // Blocking wait on the nonsignaled event: honest STATUS_NOT_IMPLEMENTED,
    // and SvcTrap records the not-implemented handler in its trace.
    invocation = dispatch(kSsnWait, {event_handle, 0, 0, 0, 0, 0, 0, 0}, 0x40002C);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(invocation.frame.x[0], std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(capture.count, 1);
    WD_CHECK_EQ(capture.pc, std::uint64_t{0x40002C});
    WD_CHECK_EQ(capture.service, kSsnWait);
    WD_CHECK(capture.bound);
    WD_CHECK(!capture.implemented);
    WD_CHECK_EQ(capture.name, std::string("NtWaitForSingleObject"));
    WD_CHECK_EQ(capture.result, std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(capture.arguments[0], event_handle);

    // Unbound SSN is reported as unbound and traced; no handler runs.
    invocation = dispatch(0x7E, {0, 0, 0, 0, 0, 0, 0, 0}, 0x400030);
    WD_CHECK(invocation.outcome.is_svc);
    WD_CHECK(!invocation.outcome.dispatched);
    WD_CHECK(invocation.outcome.entry == nullptr);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(invocation.frame.x[0], std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(invocation.frame.pc, std::uint64_t{0x400034});
    WD_CHECK_EQ(capture.count, 2);
    WD_CHECK(!capture.bound);
    WD_CHECK(!capture.implemented);
    WD_CHECK_EQ(capture.service, std::uint16_t{0x7E});
    WD_CHECK_EQ(capture.result, std::uint64_t(kStatusNotImplemented));

    // 8. NtClose: closes the event handle; repeat close and stale use fail.
    invocation = dispatch(kSsnClose, {event_handle, 0, 0, 0, 0, 0, 0, 0}, 0x400034);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusSuccess));
    if (invocation.outcome.entry != nullptr) {
        WD_CHECK_EQ(invocation.outcome.entry->name, std::string("NtClose"));
    }
    WD_CHECK(!services.objects().is_open(4));
    invocation = dispatch(kSsnClose, {event_handle, 0, 0, 0, 0, 0, 0, 0}, 0x400038);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusInvalidHandle));
    invocation = dispatch(kSsnSetEvent, {event_handle, 0, 0, 0, 0, 0, 0, 0}, 0x40003C);
    WD_CHECK(invocation.outcome.dispatched);
    WD_CHECK_EQ(invocation.outcome.result, std::uint64_t(kStatusInvalidHandle));
    WD_CHECK_EQ(services.objects().handle_count(), std::size_t{2});
    WD_CHECK_EQ(services.objects().object_count(), std::size_t{2});
    WD_CHECK_EQ(capture.count, 2);
}
