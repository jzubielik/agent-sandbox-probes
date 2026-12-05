"""Reads the seccomp filters attached to a process and lists the syscalls they can let through.

The result describes the filter programs only. The kernel additionally lets uretprobe and
uprobe through on the native entry point without consulting the filters.
"""

import ctypes
import errno
import json
import os
import struct
import sys

PTRACE_DETACH, PTRACE_SEIZE, PTRACE_INTERRUPT = 17, 0x4206, 0x4207
PTRACE_SECCOMP_GET_FILTER = 0x420C
PTRACE_EVENT_STOP = 128
PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG = 0x4211
AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_I386 = 0x40000003
ALLOW = 0x7FFF0000
UNKNOWN = None
X32_BIT = 0x40000000
NUMBERS = 1024  # the kernel rejects anything above its table; 1024 is beyond every table so far

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
seccomp = ctypes.CDLL("libseccomp.so.2")
seccomp.seccomp_syscall_resolve_num_arch.restype = ctypes.c_void_p


def ptrace(request, pid, addr=0, data=None):
    ret = libc.ptrace(request, pid, addr, data)
    if ret == -1:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return ret


def filters(pid):
    """Seccomp programs attached to the thread, newest first, as lists of (code, jt, jf, k), and
    whether Syscall User Dispatch is on for it.

    With Syscall User Dispatch on, the kernel turns a system call made outside an exempt region
    of code into a signal, before seccomp and before the call is traced or handled.
    """
    ptrace(PTRACE_SEIZE, pid)
    ptrace(PTRACE_INTERRUPT, pid)
    _, status = os.waitpid(pid, 0x40000000)  # __WALL
    # A stop caused by a signal on its way to the thread, not by the interrupt: the signal is
    # handed back on detach instead of being discarded.
    pending = 0 if status >> 16 == PTRACE_EVENT_STOP else os.WSTOPSIG(status)
    out = []
    try:
        while True:
            try:
                n = ptrace(PTRACE_SECCOMP_GET_FILTER, pid, len(out))
            except OSError as e:
                # ENOENT: no filter at this index. EINVAL on the first one: the process is not
                # in filter mode. Anything else is a failed read, not an absent filter.
                if e.errno == errno.ENOENT or (e.errno == errno.EINVAL and not out):
                    break
                raise
            buf = ctypes.create_string_buffer(8 * n)
            ptrace(PTRACE_SECCOMP_GET_FILTER, pid, len(out), buf)
            out.append(list(struct.iter_unpack("<HBBI", buf.raw)))
        # struct ptrace_sud_config: mode, selector, offset, len; mode 0 is PR_SYS_DISPATCH_OFF.
        config = ctypes.create_string_buffer(32)
        ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid, len(config), config)
        mode, selector, _, exempt_bytes = struct.unpack("<4Q", config.raw)
        dispatch = {"on": mode != 0, "selector": selector != 0, "exempt_bytes": exempt_bytes}
    finally:
        ptrace(PTRACE_DETACH, pid, 0, pending)
    return out, dispatch


def actions(prog, arch, nr):
    """Every action the program can return for this syscall number, whatever the arguments."""
    seen, found, todo = set(), set(), [(0, UNKNOWN, UNKNOWN, ())]
    while todo:
        state = todo.pop()
        if state in seen:
            continue
        seen.add(state)
        pc, a, x, mem = state
        code, jt, jf, k = prog[pc]
        cls, mem_d = code & 0x07, dict(mem)
        src = x if code & 0x08 else k
        if cls == 0x00:  # LD
            mode = code & 0xE0
            if mode == 0x20:
                a = {0: nr, 4: arch}.get(k, UNKNOWN)
            elif mode == 0x00:
                a = k
            elif mode == 0x60:
                a = mem_d.get(k, UNKNOWN)
            else:
                a = UNKNOWN
        elif cls == 0x01:  # LDX
            mode = code & 0xE0
            x = k if mode == 0x00 else mem_d.get(k, UNKNOWN) if mode == 0x60 else UNKNOWN
        elif cls == 0x02:  # ST
            mem_d[k] = a
        elif cls == 0x03:  # STX
            mem_d[k] = x
        elif cls == 0x04:  # ALU
            op = code & 0xF0
            if op == 0x80:
                a = UNKNOWN if a is UNKNOWN else (-a) & 0xFFFFFFFF
            elif a is UNKNOWN or src is UNKNOWN:
                a = UNKNOWN
            else:
                a = {
                    0x00: a + src, 0x10: a - src, 0x20: a * src, 0x40: a | src, 0x50: a & src,
                    0x60: a << (src & 31), 0x70: a >> (src & 31), 0xA0: a ^ src,
                    0x30: a // src if src else 0, 0x90: a % src if src else 0,
                }[op] & 0xFFFFFFFF  # fmt: skip
        elif cls == 0x05:  # JMP
            op = code & 0xF0
            if op == 0x00:
                todo.append((pc + 1 + k, a, x, mem))
                continue
            if a is UNKNOWN or src is UNKNOWN:
                taken = (True, False)
            else:
                taken = ({0x10: a == src, 0x20: a > src, 0x30: a >= src, 0x40: bool(a & src)}[op],)
            todo.extend((pc + 1 + (jt if t else jf), a, x, mem) for t in taken)
            continue
        elif cls == 0x06:  # RET
            found.add(UNKNOWN if code & 0x18 == 0x10 else k & 0xFFFF0000)
            continue
        elif cls == 0x07:  # MISC: TAX, TXA
            if code & 0xF8 == 0x00:
                x = a
            else:
                a = x
        todo.append((pc + 1, a, x, tuple(sorted(mem_d.items()))))
    return found


def verdict(progs, arch, nr):
    """'always', 'never' or 'depends'; the kernel runs every filter.

    'depends': the filter reads something besides the number and the architecture, which is an
    argument or the address of the instruction that made the call.
    """
    per_filter = [actions(p, arch, nr) for p in progs]
    if any(ALLOW not in acts for acts in per_filter):
        return "never"
    return "always" if all(acts == {ALLOW} for acts in per_filter) else "depends"


# Every way a 64-bit kernel accepts a syscall: native, x32 (flag in the number) and 32-bit.
ABIS = [
    ("", AUDIT_ARCH_X86_64, 0),
    ("x32:", AUDIT_ARCH_X86_64, X32_BIT),
    ("i386:", AUDIT_ARCH_I386, 0),
]


def name(arch, nr):
    """Name from libseccomp; numbers it does not know stay numbers."""
    resolved = seccomp.seccomp_syscall_resolve_num_arch(arch, nr)
    return ctypes.string_at(resolved).decode() if resolved else str(nr)


def describe(tid, runs_pod_code):
    progs, dispatch = filters(tid)
    out = {
        "comm": open(f"/proc/{tid}/comm").read().strip(),
        "cmdline": open(f"/proc/{tid}/cmdline").read().split("\0")[0],
        "runs_pod_code": runs_pod_code,
        "filters": len(progs),
        "user_dispatch": dispatch["on"],
        # A selector lets the thread switch dispatch off itself; the exempt region is the code
        # from which calls are not dispatched.
        "user_dispatch_selector": dispatch["selector"],
        "user_dispatch_exempt_bytes": dispatch["exempt_bytes"],
        "always": [],
        "depends": [],
        "always_nr": [],
        "depends_nr": [],
    }
    for prefix, arch, flag in ABIS if progs else []:
        for nr in range(NUMBERS):
            result = verdict(progs, arch, nr | flag)
            if result != "never":
                out[result].append(prefix + name(arch, nr))
                if not prefix:
                    out[f"{result}_nr"].append(nr)
    return out


def main():
    """Usage: seccomp_filter.py POD_CODE_TID PID...

    Prints one JSON object per distinct result among the threads of the given processes.
    """
    pod_code = int(sys.argv[1])
    seen = {}
    for pid in sys.argv[2:]:
        for tid in map(int, os.listdir(f"/proc/{pid}/task")):
            result = describe(tid, tid == pod_code)
            seen.setdefault(json.dumps(result, sort_keys=True), result)
    print(json.dumps(list(seen.values()), indent=1))


if __name__ == "__main__":
    main()
