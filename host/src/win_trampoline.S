// Switch from the Linux/Android host context into a Windows ARM64 guest
// context: set x18 (Windows TEB), switch SP to the guest stack and branch to
// the guest entry with Windows-style arguments. If the guest returns normally
// (it should not once NtContinue jumps to the process entry), restore the
// host stack and callee-saved registers and return to the C caller.
//
// int64_t wn_call_windows(void* fn, uint64_t arg0, uint64_t arg1, uint64_t arg2,
//                         uint64_t teb, uint64_t guest_stack_top);
    .text
    .global wn_call_windows
    .type wn_call_windows, %function
wn_call_windows:
    adrp    x9, wn_trampoline_saved
    add     x9, x9, :lo12:wn_trampoline_saved
    mov     x10, sp
    stp     x18, x10, [x9, #0x00]      // host x18 and host sp
    sub     sp, sp, #0x60
    stp     x19, x20, [sp, #0x00]
    stp     x21, x22, [sp, #0x10]
    stp     x23, x24, [sp, #0x20]
    stp     x25, x26, [sp, #0x30]
    stp     x27, x28, [sp, #0x40]
    stp     x29, x30, [sp, #0x50]
    // Incoming: x0=fn x1=arg0 x2=arg1 x3=arg2 x4=teb x5=guest_sp
    mov     x16, x0
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    mov     x18, x4
    mov     sp, x5
    blr     x16
    // Normal return from guest code: restore host state.
    adrp    x9, wn_trampoline_saved
    add     x9, x9, :lo12:wn_trampoline_saved
    ldp     x18, x10, [x9, #0x00]
    sub     sp, x10, #0x60
    ldp     x19, x20, [sp, #0x00]
    ldp     x21, x22, [sp, #0x10]
    ldp     x23, x24, [sp, #0x20]
    ldp     x25, x26, [sp, #0x30]
    ldp     x27, x28, [sp, #0x40]
    ldp     x29, x30, [sp, #0x50]
    mov     sp, x10
    ret
    .size wn_call_windows, .-wn_call_windows

// Restore the host x18 after a siglongjmp out of Windows guest code.
    .text
    .global wn_restore_host_x18
    .type wn_restore_host_x18, %function
wn_restore_host_x18:
    adrp    x9, wn_trampoline_saved
    add     x9, x9, :lo12:wn_trampoline_saved
    ldr     x18, [x9, #0x00]
    ret
    .size wn_restore_host_x18, .-wn_restore_host_x18

// Set x18 (Windows TEB) immediately before returning to guest code.
    .text
    .global wn_set_x18
    .type wn_set_x18, %function
wn_set_x18:
    mov     x18, x0
    ret
    .size wn_set_x18, .-wn_set_x18

    .bss
    .align 4
    .global wn_trampoline_saved
    .type wn_trampoline_saved, %object
wn_trampoline_saved:
    .zero 16
    .size wn_trampoline_saved, 16
