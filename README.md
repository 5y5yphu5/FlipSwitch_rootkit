# FlipSwitch: x86_64 Kernel 6.9+ Syscall Redirection Rootkit

**Author:** 5y5_yphu5
**Architecture:** x86_64
**Target:** Linux Kernel 6.9+ (Tested on 6.17)

## Abstract
FlipSwitch is an offensive security research project demonstrating kernel-mode execution flow subversion on modern Linux architectures. With the removal of the exportable `sys_call_table` and the introduction of the compiled `x64_sys_call` dispatch mechanism in Kernel 6.9, traditional hooking methods are obsolete. FlipSwitch utilizes dynamic symbol resolution via Kprobes and inline `.text` segment instruction patching to bypass `CR0.WP` protections and hijack syscall execution.

## Features
* **Dispatcher Patching:** Heuristic scanning of the `do_syscall_64` dispatcher to locate and overwrite relative `CALL` (0xE8) offsets.
* **Privilege Escalation:** Intercepts `sys_kill` to evaluate magic signals (`kill -64 1`) for immediate `uid=0` credential assignment.
* **Process & File Hiding:** Intercepts `sys_getdents64` to parse and filter `linux_dirent64` structures in memory, rendering specific prefixes invisible to userland utilities.
* **Linked-List Cloaking:** Dynamically unlinks the `struct module` from the kernel's global module list, bypassing `lsmod` and `/proc/modules`. Includes an emergency restoration signal for safe `rmmod` unloading during testing.

## Technical Architecture
1.  **Resolution:** Bypasses unexported symbol restrictions by registering a temporary `kprobe` to acquire the memory address of `kallsyms_lookup_name`.
2.  **Scanning:** Iterates through the dispatcher's compiled machine code, calculating target addresses using `IP + 5 + Offset`.
3.  **Patching:** Disables the Write-Protect (WP) bit in the `CR0` control register using virtualization-safe `paravirt` operations, allowing modification of the `RX` kernel text segment.

## Deployment & Usage

### 1. Build Requirements
Compile the module against the exact kernel headers of the target system.
```bash
sudo apt update
sudo apt install build-essential linux-headers-$(uname -r)
make
```

### 2. Loading
```bash
sudo insmod flipswitch.ko
```
Note: Upon loading, the module immediately unlinks itself from /proc/modules. It will not be visible via standard enumeration.

### 3. Capabilities
* **Get Root:** `kill -64 1`
* **Hide Files:** Prepend files or directories with `flipswitch` (e.g., `touch flipswitch_payload.bin`).
* **Reveal Module (For Unloading):** `kill -65 1` This re-links the module to allow `rmmod flipswitch`.

### Disclaimer
This codebase is developed strictly for educational purposes, ethical hacking, and authorized Red Team operations. The author is not responsible for misuse or deployment in unauthorized environments. Modifying kernel `.text` segments carries a high risk of kernel panics.



