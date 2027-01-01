// WinDroid guest hello: a minimal ARM64 Windows PE executable.
//
// It is linked against an import library for a synthetic ntdll.dll and calls
// four NT services through its IAT only:
//
//   NtCreateFile(&h, GENERIC_WRITE|SYNCHRONIZE, &oa, &iosb, 0,
//                FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ|WRITE|DELETE,
//                FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE|FILE_SYNCHRONOUS_IO_NONALERT,
//                0, 0)                    -> creates C:\windroid-hello.txt
//   NtWriteFile(h, 0, 0, 0, &iosb, message, 33, 0, 0)
//   NtClose(h)
//   NtTerminateProcess(CurrentProcess, 0)
//
// Non-zero statuses terminate with distinct exit codes so the host harness can
// tell which step failed. The frame is 16-byte aligned per the Windows ARM64
// ABI; stack-passed arguments live at [sp, #0..] (arguments 8+).

    .text
    .globl entry
    .p2align 2
entry:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    sub sp, sp, #0x100

    // UNICODE_STRING at [sp, #0x58]: "\??\C:\windroid-hello.txt" (25 chars, 50 bytes + NUL)
    mov w9, #50
    mov w10, #52
    strh w9, [sp, #0x58]
    strh w10, [sp, #0x5A]
    str wzr, [sp, #0x5C]
    adr x11, path
    str x11, [sp, #0x60]

    // OBJECT_ATTRIBUTES at [sp, #0x68]: Length=48, ObjectName=&UNICODE_STRING,
    // Attributes=OBJ_CASE_INSENSITIVE (0x40).
    mov w9, #48
    str w9, [sp, #0x68]
    str wzr, [sp, #0x6C]
    str xzr, [sp, #0x70]
    add x9, sp, #0x58
    str x9, [sp, #0x78]
    mov w9, #0x40
    str w9, [sp, #0x80]
    str wzr, [sp, #0x84]
    str xzr, [sp, #0x88]
    str xzr, [sp, #0x90]

    // IO_STATUS_BLOCK at [sp, #0x48], handle out at [sp, #0x40].
    stp xzr, xzr, [sp, #0x48]
    str xzr, [sp, #0x40]

    // Extended arguments for NtCreateFile: CreateOptions at [sp, #0],
    // EaBuffer at [sp, #8], EaLength at [sp, #16].
    mov w9, #0x60               // FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
    str x9, [sp, #0]
    str xzr, [sp, #8]
    str xzr, [sp, #16]

    add x0, sp, #0x40           // PHANDLE FileHandle
    mov w1, #0x00100000         // DesiredAccess = GENERIC_WRITE | SYNCHRONIZE
    movk w1, #0x4000, lsl #16
    add x2, sp, #0x68           // POBJECT_ATTRIBUTES
    add x3, sp, #0x48           // PIO_STATUS_BLOCK
    str xzr, [sp, #0x20]        // SecurityDescriptor (arg 4) = 0 (kept as local, not stack)
    mov x4, #0
    mov w5, #0x80               // FILE_ATTRIBUTE_NORMAL
    mov w6, #7                  // FILE_SHARE_READ | WRITE | DELETE
    mov w7, #5                  // FILE_OVERWRITE_IF
    // The prototype path sets x8=18 in the guest. The real-ntdll gate variant
    // poisons x8 with an unused Linux syscall number instead, so only a
    // rewritten real Windows stub (`movz x8,#18; svc #ssn; ret`) can trap.
#ifdef WINDROID_REAL_NTDLL_GATE
    movz x8, #0xFFFF
#else
    mov w8, #18                 // WinDroid trap contract: Linux syscall nr 18 in x8
#endif
    adrp x16, __imp_NtCreateFile
    ldr x16, [x16, :lo12:__imp_NtCreateFile]
    blr x16
    cbnz x0, fail_create
    ldr x19, [sp, #0x40]        // handle

    // NtWriteFile(h, 0, 0, 0, &iosb, message, 33, 0, Key=0 at [sp])
    stp xzr, xzr, [sp, #0x48]
    str xzr, [sp, #0]
    mov x0, x19
    mov x1, #0
    mov x2, #0
    mov x3, #0
    add x4, sp, #0x48
    adr x5, message
    mov w6, #33
    mov x7, #0
#ifdef WINDROID_REAL_NTDLL_GATE
    movz x8, #0xFFFF
#else
    mov w8, #18
#endif
    adrp x16, __imp_NtWriteFile
    ldr x16, [x16, :lo12:__imp_NtWriteFile]
    blr x16
    cbnz x0, fail_write
    ldr x9, [sp, #0x50]         // iosb.Information
    cmp x9, #33
    b.ne fail_write

    // NtClose(h)
    mov x0, x19
#ifdef WINDROID_REAL_NTDLL_GATE
    movz x8, #0xFFFF
#else
    mov w8, #18
#endif
    adrp x16, __imp_NtClose
    ldr x16, [x16, :lo12:__imp_NtClose]
    blr x16
    cbnz x0, fail_close

    // NtTerminateProcess(CurrentProcess, 0); the SIGSYS handler longjmps back
    // to the host harness before this returns.
    mov x0, #-1
    mov x1, #0
#ifdef WINDROID_REAL_NTDLL_GATE
    movz x8, #0xFFFF
#else
    mov w8, #18
#endif
    adrp x16, __imp_NtTerminateProcess
    ldr x16, [x16, :lo12:__imp_NtTerminateProcess]
    blr x16
    mov w1, #0xFE
    b fail_exit

fail_create:
    mov w1, #0xE1
    b fail_exit
fail_write:
    mov w1, #0xE2
    b fail_exit
fail_close:
    mov w1, #0xE3
    b fail_exit
fail_exit:
#ifdef WINDROID_REAL_NTDLL_GATE
    // A failed real-stub call must not try to terminate through the same gate
    // again (a failed gate would loop forever). Return a distinct exit code to
    // the host harness instead. Success never reaches here because
    // NtTerminateProcess longjmps back to the harness in the SIGSYS handler.
    mov x0, x1
    add sp, sp, #0x100
    ldp x29, x30, [sp], #16
    ret
#else
    mov x0, #-1
    mov w8, #18
    adrp x16, __imp_NtTerminateProcess
    ldr x16, [x16, :lo12:__imp_NtTerminateProcess]
    blr x16
1:  b 1b
#endif

    .section .rdata,"dr"
    .p2align 3
path:
    // NOTE: never end a // comment in this file with a backslash: the
    // assembler runs the C preprocessor and a trailing backslash would splice
    // the following line into the comment (and silently drop path characters).
    .short 0x005C, 0x003F, 0x003F, 0x005C          // \\??\\ namespace prefix
    .short 0x0043, 0x003A, 0x005C                  // C colon backslash
    .short 0x0077, 0x0069, 0x006E, 0x0064, 0x0072, 0x006F, 0x0069, 0x0064  // windroid
    .short 0x002D, 0x0068, 0x0065, 0x006C, 0x006C, 0x006F                   // -hello
    .short 0x002E, 0x0074, 0x0078, 0x0074                                   // .txt
    .short 0x0000
message:
    .ascii "Hello from ARM64 PE in WinDroid!\n"
