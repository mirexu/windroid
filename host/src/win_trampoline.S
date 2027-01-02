// Host <-> guest entry bridge for AArch64.
//
// The host registers that must not leak into guest code are x18 (the Windows
// platform register; not callee-saved in the host ABI) and sp (guest code runs
// on its own stack).  They are saved in a per-thread TrampolineSlot obtained
// from wn_trampoline_slot(); see thread_runtime.hpp and ucontext_bridge.cpp.
// The slot is touched from host code (this file and the SIGSYS handler), never
// from guest code, so the thread_local accessor cannot fault inside the
// seccomp trap window.
//
// int64_t wn_call_windows(void* fn, uint64_t arg0, uint64_t arg1, uint64_t arg2,
//                         uint64_t guest_teb, uint64_t guest_stack_top);
//   x0 = fn, x1 = arg0, x2 = arg1, x3 = arg2, x4 = guest_teb, x5 = stack top.
// Returns fn's x0.  On entry sp is 16-byte aligned; a 0xB0-byte frame keeps
// the C call and the guest entry aligned.
    .text
    .align  2
    .global wn_call_windows
    .type   wn_call_windows, %function
wn_call_windows:
    sub     sp, sp, #0xB0
    stp     x19, x20, [sp, #0x00]
    stp     x21, x22, [sp, #0x10]
    stp     x23, x24, [sp, #0x20]
    stp     x25, x26, [sp, #0x30]
    stp     x27, x28, [sp, #0x40]
    stp     x29, x30, [sp, #0x50]
    stp     x0, x1, [sp, #0x60]
    stp     x2, x3, [sp, #0x70]
    stp     x4, x5, [sp, #0x80]

    // Resolve this thread's slot.  x19 holds the host x18 across the call;
    // x20 (callee-saved) will hold the slot pointer across guest execution.
    mov     x19, x18
    bl      wn_trampoline_slot
    mov     x20, x0
    add     x10, sp, #0xB0          // pre-entry host sp
    stp     x19, x10, [x20]         // host_x18, host_sp

    ldp     x0, x1, [sp, #0x60]
    ldp     x2, x3, [sp, #0x70]
    ldp     x4, x5, [sp, #0x80]

    mov     x16, x0                 // x16/x17 are call-clobbered by the host ABI
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    mov     x18, x4
    mov     sp, x5
    blr     x16

    // Back from guest code.  The guest may have changed x18/sp arbitrarily;
    // x20 still points at the slot because x19-x28 are callee-saved.
    ldp     x18, x10, [x20]
    sub     sp, x10, #0xB0
    ldp     x19, x20, [sp, #0x00]
    ldp     x21, x22, [sp, #0x10]
    ldp     x23, x24, [sp, #0x20]
    ldp     x25, x26, [sp, #0x30]
    ldp     x27, x28, [sp, #0x40]
    ldp     x29, x30, [sp, #0x50]
    mov     sp, x10
    ret
    .size   wn_call_windows, .-wn_call_windows

// Restores the host x18 from the calling thread's slot.  Called from C/
// signal-handler code to undo guest x18 before touching host TLS.
    .global wn_restore_host_x18
    .type   wn_restore_host_x18, %function
wn_restore_host_x18:
    stp     x29, x30, [sp, #-16]!
    bl      wn_trampoline_slot
    ldr     x18, [x0, #0]
    ldp     x29, x30, [sp], #16
    ret
    .size   wn_restore_host_x18, .-wn_restore_host_x18

// Sets the current x18 (kept for existing callers; no longer used to restore
// the host register, which now goes through the per-thread slot).
    .global wn_set_x18
    .type   wn_set_x18, %function
wn_set_x18:
    mov     x18, x0
    ret
    .size   wn_set_x18, .-wn_set_x18
