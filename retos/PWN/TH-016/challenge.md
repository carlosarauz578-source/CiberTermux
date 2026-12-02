# TH-016 — Keyforge

**Category:** PWN / Reverse Engineering  
**Status:** Solved  
**Flag:** `TH{s4lt4nd0_3l_r3l0j}`

## Challenge objective

The `keyforge` executable forges a key and decrypts a flag, but waits seven days before performing the decryption. The task is to use a debugger to reach the decryption routine without waiting for the full delay.

## Binary analysis

The original artifact is preserved at [`retos/TH-016/keyforge`](../../TH-016/keyforge).

The file is a dynamically linked 64-bit x86-64 ELF PIE executable. The Android test device runs ARM64, so the binary was executed through QEMU user-mode x86-64 inside Ubuntu 24.04 under `proot-distro`, with GDB multiarch attached to QEMU's gdbstub.

Relevant disassembly:

| Item | Address / value |
|---|---:|
| `main` | `0x1607` |
| `decrypt` | `0x12af` |
| Instruction setting the delay argument | `0x165c` |
| `sleep@plt` call | `0x1661` |
| Instruction immediately after the call | `0x1666` |
| Delay argument | `0x93a80` = 604,800 seconds |

The delay is exactly seven days. After the sleep call, `main` prepares the cipher and output buffer, then calls `decrypt` at `0x167c`.

## Reproduction

Start QEMU with its GDB server and the system library prefix:

```bash
qemu-x86_64 -L /usr -g 1236 /tmp/keyforge
```

Attach GDB multiarch:

```gdb
set architecture i386:x86-64
file /tmp/keyforge
target remote :1236
break *(main+0x55)
continue
```

The breakpoint is at `main+0x55`, immediately before the instructions that invoke `sleep`. Since the executable is PIE, use symbol-relative offsets rather than assuming a fixed runtime address.

Skip the sleep call by setting the x86-64 instruction pointer to the instruction after it:

```gdb
set $pc = main+0x5f
continue
```

Execution then follows the program's original path into `decrypt`. The inferior exits normally and the decrypted value is printed.

## Confirmed flag

```text
TH{s4lt4nd0_3l_r3l0j}
```

## Lessons

- Use a debugger to inspect and control runtime execution.
- The x86-64 instruction pointer is `RIP`; GDB exposes it as `$pc` for this target.
- Symbol-relative breakpoints are useful with PIE binaries and ASLR.
- QEMU user-mode can run a foreign-architecture Linux executable when its dynamic loader and target libraries are available.
- A local time delay is not a reliable security boundary when the user controls the executable process.
