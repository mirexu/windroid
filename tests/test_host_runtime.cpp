// Portable unit tests for the W1 host trap-runtime foundation.
//
// These tests build and run on the ordinary host test target (Windows/MSVC or
// Linux): they cover the header-only parts that do not need an AArch64 signal
// frame or the NDK.  The per-thread trampoline assembly, alt-stack manager and
// seccomp TSYNC helper are compiled for arm64-v8a and validated separately
// (see docs/research/threadpool-path.md, stage W1).
#include "framework.hpp"

#include "../host/src/fpsimd_state.hpp"
#include "../host/src/thread_runtime.hpp"

#include <cstddef>
#include <cstdint>
#include <thread>
#include <vector>

namespace {

using windroid::host::FpsimdState;
using windroid::host::kFpsimdHeaderSize;
using windroid::host::kFpsimdMagic;
using windroid::host::kFpsimdRecordSize;
using windroid::host::kFpsimdVregsOffset;
using windroid::host::kSignalRecordAreaSize;

void put32(std::uint8_t* p, std::uint32_t value) {
    p[0] = static_cast<std::uint8_t>(value);
    p[1] = static_cast<std::uint8_t>(value >> 8);
    p[2] = static_cast<std::uint8_t>(value >> 16);
    p[3] = static_cast<std::uint8_t>(value >> 24);
}

void put64(std::uint8_t* p, std::uint64_t value) {
    put32(p, static_cast<std::uint32_t>(value));
    put32(p + 4, static_cast<std::uint32_t>(value >> 32));
}

void put_record_header(std::uint8_t* p, std::uint32_t magic, std::uint32_t size) {
    put32(p, magic);
    put32(p + 4, size);
}

FpsimdState make_state() {
    FpsimdState state;
    state.valid = true;
    state.fpsr = 0xdeadbeefu;
    state.fpcr = 0x00c00000u;
    for (std::size_t i = 0; i < 64; ++i) {
        state.v[i] = 0x0123456789abcdefULL ^ (static_cast<std::uint64_t>(i) * 0x1111111111111111ULL);
    }
    return state;
}

}  // namespace

WD_TEST(host_runtime_trampoline_slot_is_per_thread) {
    auto& main_slot = windroid::host::trampoline_slot();
    main_slot.host_x18 = 0x1111222233334444ULL;
    main_slot.host_sp = 0x5555666677778888ULL;

    WD_CHECK_EQ(reinterpret_cast<std::uintptr_t>(&main_slot) % 16, std::uintptr_t{0});

    void* worker_slot_address = nullptr;
    std::uint64_t worker_initial_x18 = 1;
    std::uint64_t worker_initial_sp = 1;
    std::uint64_t worker_slot_sp = 0;
    std::uint64_t worker_slot_x18 = 0;

    std::thread worker([&] {
        auto& slot = windroid::host::trampoline_slot();
        worker_slot_address = &slot;
        worker_initial_x18 = slot.host_x18;
        worker_initial_sp = slot.host_sp;
        slot.host_x18 = 0x9999aaaabbbbccccULL;
        slot.host_sp = 0xddddeeeeffff0000ULL;
        worker_slot_x18 = slot.host_x18;
        worker_slot_sp = slot.host_sp;
    });
    worker.join();

    WD_CHECK(worker_slot_address != nullptr);
    WD_CHECK(worker_slot_address != static_cast<void*>(&main_slot));
    // A fresh thread starts from zeroed state, not from the creator's slot.
    WD_CHECK_EQ(worker_initial_x18, std::uint64_t{0});
    WD_CHECK_EQ(worker_initial_sp, std::uint64_t{0});
    WD_CHECK_EQ(worker_slot_x18, std::uint64_t{0x9999aaaabbbbccccULL});
    WD_CHECK_EQ(worker_slot_sp, std::uint64_t{0xddddeeeeffff0000ULL});
    // The creator's slot is untouched by the worker.
    WD_CHECK_EQ(main_slot.host_x18, std::uint64_t{0x1111222233334444ULL});
    WD_CHECK_EQ(main_slot.host_sp, std::uint64_t{0x5555666677778888ULL});
}

WD_TEST(host_runtime_pending_context_is_per_thread) {
    auto& main_pending = windroid::host::pending_trap_context();
    main_pending.set = true;
    main_pending.frame.x[0] = 0x1234;
    main_pending.frame.pc = 0xfeedface;

    bool worker_initial_set = true;
    std::uint64_t worker_initial_x0 = 1;
    std::uint64_t worker_initial_pc = 1;

    std::thread worker([&] {
        auto& pending = windroid::host::pending_trap_context();
        worker_initial_set = pending.set;
        worker_initial_x0 = pending.frame.x[0];
        worker_initial_pc = pending.frame.pc;
        pending.set = true;
        pending.frame.x[0] = 0x99;
        pending.frame.pc = 0xabcd;
    });
    worker.join();

    WD_CHECK(!worker_initial_set);
    WD_CHECK_EQ(worker_initial_x0, std::uint64_t{0});
    WD_CHECK_EQ(worker_initial_pc, std::uint64_t{0});
    // The creator's pending context is not affected by the worker's writes.
    WD_CHECK(main_pending.set);
    WD_CHECK_EQ(main_pending.frame.x[0], std::uint64_t{0x1234});
    WD_CHECK_EQ(main_pending.frame.pc, std::uint64_t{0xfeedface});
}

WD_TEST(host_runtime_fpsimd_record_roundtrip) {
    const FpsimdState state = make_state();
    std::vector<std::uint8_t> encoded(kFpsimdRecordSize + 16, 0xAAu);
    WD_CHECK(windroid::host::encode_fpsimd_record(state, encoded.data(), kFpsimdRecordSize));

    // Header and field layout: magic, size, fpsr, fpcr, vregs.
    WD_CHECK_EQ(windroid::host::detail::load_le32(encoded.data()), kFpsimdMagic);
    WD_CHECK_EQ(windroid::host::detail::load_le32(encoded.data() + 4),
                static_cast<std::uint32_t>(kFpsimdRecordSize));
    WD_CHECK_EQ(windroid::host::detail::load_le32(encoded.data() + 8), state.fpsr);
    WD_CHECK_EQ(windroid::host::detail::load_le32(encoded.data() + 12), state.fpcr);
    // Trailing bytes outside the record must not be written.
    for (std::size_t i = kFpsimdRecordSize; i < encoded.size(); ++i) {
        WD_CHECK_EQ(encoded[i], std::uint8_t{0xAAu});
    }

    FpsimdState decoded;
    WD_CHECK(windroid::host::decode_fpsimd_record(encoded.data(), kFpsimdRecordSize, decoded));
    WD_CHECK(decoded.valid);
    WD_CHECK_EQ(decoded.fpsr, state.fpsr);
    WD_CHECK_EQ(decoded.fpcr, state.fpcr);
    for (std::size_t i = 0; i < 64; ++i) {
        WD_CHECK(decoded.v[i] == state.v[i]);
    }

    // Re-encoding the decoded record reproduces the exact byte image.
    std::vector<std::uint8_t> again(kFpsimdRecordSize, 0);
    WD_CHECK(windroid::host::encode_fpsimd_record(decoded, again.data(), again.size()));
    for (std::size_t i = 0; i < kFpsimdRecordSize; ++i) {
        WD_CHECK_EQ(again[i], encoded[i]);
    }
}

WD_TEST(host_runtime_fpsimd_rejects_invalid_records) {
    const FpsimdState state = make_state();
    std::vector<std::uint8_t> buffer(kFpsimdRecordSize, 0x5Au);

    // An invalid state must never be encoded (and must not touch the buffer).
    FpsimdState invalid;
    WD_CHECK(!windroid::host::encode_fpsimd_record(invalid, buffer.data(), buffer.size()));
    for (std::size_t i = 0; i < buffer.size(); ++i) {
        WD_CHECK_EQ(buffer[i], std::uint8_t{0x5Au});
    }
    WD_CHECK(!windroid::host::encode_fpsimd_record(state, buffer.data(), kFpsimdRecordSize - 1));
    WD_CHECK(!windroid::host::encode_fpsimd_record(state, nullptr, kFpsimdRecordSize));

    WD_CHECK(windroid::host::encode_fpsimd_record(state, buffer.data(), buffer.size()));
    FpsimdState decoded;
    WD_CHECK(windroid::host::decode_fpsimd_record(buffer.data(), buffer.size(), decoded));
    WD_CHECK(decoded.valid);

    // Wrong magic.
    std::vector<std::uint8_t> bad = buffer;
    put_record_header(bad.data(), kFpsimdMagic ^ 1u, static_cast<std::uint32_t>(kFpsimdRecordSize));
    WD_CHECK(!windroid::host::decode_fpsimd_record(bad.data(), bad.size(), decoded));
    WD_CHECK(!decoded.valid);

    // Wrong record size in the header.
    bad = buffer;
    put_record_header(bad.data(), kFpsimdMagic, static_cast<std::uint32_t>(kFpsimdRecordSize - 16));
    WD_CHECK(!windroid::host::decode_fpsimd_record(bad.data(), bad.size(), decoded));

    // Truncated buffer.
    WD_CHECK(!windroid::host::decode_fpsimd_record(buffer.data(), kFpsimdRecordSize - 1, decoded));
    WD_CHECK(!windroid::host::decode_fpsimd_record(nullptr, kFpsimdRecordSize, decoded));
}

WD_TEST(host_runtime_fpsimd_scanner_walks_record_chain) {
    const FpsimdState state = make_state();
    std::vector<std::uint8_t> area(kSignalRecordAreaSize, 0);

    // A valid fpsimd_context at offset 0.
    WD_CHECK(windroid::host::encode_fpsimd_record(state, area.data(), area.size()));
    std::size_t offset = 99;
    FpsimdState found;
    WD_CHECK(windroid::host::find_fpsimd_record(area.data(), area.size(), offset, found));
    WD_CHECK_EQ(offset, std::size_t{0});
    WD_CHECK(found.valid);
    WD_CHECK_EQ(found.fpsr, state.fpsr);
    WD_CHECK_EQ(found.v[63], state.v[63]);

    // Zero magic terminates the chain: a valid record after a terminator is
    // not discovered.
    area.assign(kSignalRecordAreaSize, 0);
    WD_CHECK(windroid::host::encode_fpsimd_record(state, area.data() + 32, area.size() - 32));
    WD_CHECK(!windroid::host::find_fpsimd_record(area.data(), area.size(), offset, found));
    WD_CHECK(!found.valid);

    // Walk over a preceding extension record (ESR context: magic 0x45535201,
    // size 16) to reach the fpsimd_context at offset 16.
    area.assign(kSignalRecordAreaSize, 0);
    put_record_header(area.data(), 0x45535201u, 16);
    WD_CHECK(windroid::host::encode_fpsimd_record(state, area.data() + 16, area.size() - 16));
    offset = 99;
    WD_CHECK(windroid::host::find_fpsimd_record(area.data(), area.size(), offset, found));
    WD_CHECK_EQ(offset, std::size_t{16});
    WD_CHECK_EQ(found.fpsr, state.fpsr);

    // A chain entry that claims to extend past the area is rejected.
    area.assign(kSignalRecordAreaSize, 0);
    put_record_header(area.data(), 0x45535201u, static_cast<std::uint32_t>(kSignalRecordAreaSize));
    WD_CHECK(!windroid::host::find_fpsimd_record(area.data(), area.size(), offset, found));

    // A header claiming the fpsimd magic with a bad size is rejected.
    area.assign(kSignalRecordAreaSize, 0);
    put_record_header(area.data(), kFpsimdMagic, 4096);
    WD_CHECK(!windroid::host::find_fpsimd_record(area.data(), area.size(), offset, found));
}
