"""Trusted launcher. Enter the sandbox before running the deterministic caller."""
import ctypes
import os
import socket
import sys


def caller():
    os.write(1, b"PERFORM\n")
    os.close(1)
    reply = b""
    while len(reply) < 13:
        chunk = os.read(0, 13 - len(reply))
        if not chunk:
            break
        reply += chunk
    if not reply:
        os._exit(10)
    os._exit(0 if reply in (b"HEALTHY\n", b"UNHEALTHY\n", b"DENIED\n", b"UNAVAILABLE\n") else 1)


def linux_sandbox():
    if os.uname().machine not in ("x86_64", "aarch64") or ctypes.sizeof(ctypes.c_void_p) != 8:
        os._exit(2)
    lib = ctypes.CDLL("libseccomp.so.2")
    ptr, uint, integer = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int
    lib.seccomp_init.argtypes = [uint]
    lib.seccomp_init.restype = ptr
    lib.seccomp_attr_set.argtypes = [ptr, integer, uint]
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add.argtypes = [ptr, uint, integer, uint]
    lib.seccomp_load.argtypes = [ptr]
    lib.seccomp_release.argtypes = [ptr]
    lib.seccomp_release.restype = None
    # libseccomp ABI: EPERM by default, NO_NEW_PRIVS and thread synchronization.
    ctx = lib.seccomp_init(0x00050001)
    if not ctx or lib.seccomp_attr_set(ctx, 3, 1) or lib.seccomp_attr_set(ctx, 4, 1):
        os._exit(2)
    for name in (b"read", b"write", b"close", b"exit", b"exit_group", b"rt_sigreturn",
                 b"brk", b"mmap", b"munmap", b"mremap", b"futex"):
        nr = lib.seccomp_syscall_resolve_name(name)
        if nr < 0 or lib.seccomp_rule_add(ctx, 0x7FFF0000, nr, 0):
            os._exit(2)
    if lib.seccomp_load(ctx):
        os._exit(2)
    lib.seccomp_release(ctx)


try:
    if sys.platform == "linux":
        linux_sandbox()
    elif sys.platform == "darwin":
        sandbox = ctypes.CDLL("/usr/lib/libsandbox.dylib")
        if sandbox.sandbox_init(b"(version 1)(deny default)", 0, None):
            os._exit(2)
    else:
        os._exit(2)
except (OSError, AttributeError):
    os._exit(2)
try:
    os.open(__file__, os.O_RDONLY)
except PermissionError:
    pass
else:
    os._exit(2)
try:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
except PermissionError:
    pass
else:
    os._exit(2)
if __name__ == "__main__":
    caller()
