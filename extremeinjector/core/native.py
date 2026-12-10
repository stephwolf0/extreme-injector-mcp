"""Injection engine: the five methods the application exposes, plus post-inject
options, implemented directly against the Win32/NT API.

Method mapping is identical to `InjectionMethod`:
    STANDARD      CreateRemoteThread(LoadLibraryW)
    THREAD_HIJACK hijack a running thread's instruction pointer
    LDRLOADDLL    CreateRemoteThread(LdrLoadDll)
    LDRPLOADDLL   CreateRemoteThread(LdrpLoadDll)
    MANUAL_MAP    hand-rolled PE mapper with its own loader stub

Every method operates on a `RemoteProcess` handle and reports a structured
`InjectionReport`. Failures raise `InjectionError` with the WinAPI code intact.
"""

from __future__ import annotations

import ctypes
import struct
import time
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from . import pe
from .models import AdvancedOptions, InjectionMethod, InjectorSettings

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)

# ---- constants ---------------------------------------------------------
PROCESS_ALL_ACCESS = 0x1F0FFF
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_CREATE_THREAD = 0x0002

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
MEM_PRIVATE = 0x20000

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40

THREAD_ALL_ACCESS = 0x1FFFFF
THREAD_SUSPEND_RESUME = 0x0002
THREAD_GET_CONTEXT = 0x0008
THREAD_SET_CONTEXT = 0x0010
THREAD_SET_INFORMATION = 0x0020
THREAD_QUERY_INFORMATION = 0x0040
THREAD_HIDE_FROM_DEBUGGER = 0x11

INFINITE = 0xFFFFFFFF
WAIT_TIMEOUT = 0x102
STILL_ACTIVE = 259

MEMORY_BASIC_INFORMATION_SIZE = 48 if ctypes.sizeof(ctypes.c_void_p) == 8 else 28


class InjectionError(RuntimeError):
    """Injection failed; `.code` carries the WinAPI/NTSTATUS value."""

    def __init__(self, message: str, code: "int | None" = None) -> None:
        super().__init__(f"{message} (error 0x{code:X})" if code else message)
        self.code = code


@dataclass
class InjectionReport:
    ok: bool = False
    pid: int = 0
    process_name: str = ""
    method: str = ""
    modules: list[str] = field(default_factory=list)
    remote_base: int = 0
    thread_id: int = 0
    elapsed_ms: float = 0.0
    steps: list[dict[str, Any]] = field(default_factory=list)
    error: "str | None" = None
    error_code: "int | None" = None

    def step(self, name: str, detail: str = "", **extra: Any) -> None:
        entry = {"step": name, "detail": detail}
        entry.update(extra)
        self.steps.append(entry)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "pid": self.pid,
            "process_name": self.process_name,
            "method": self.method,
            "modules": list(self.modules),
            "remote_base": f"0x{self.remote_base:X}" if self.remote_base else None,
            "thread_id": self.thread_id,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "steps": self.steps,
            "error": self.error,
            "error_code": f"0x{self.error_code:X}" if self.error_code else None,
        }


# ---- bindings ----------------------------------------------------------
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.VirtualAllocEx.argtypes = [
    wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD
]
kernel32.VirtualAllocEx.restype = wintypes.LPVOID
kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD]
kernel32.VirtualProtectEx.argtypes = [
    wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
]
kernel32.WriteProcessMemory.argtypes = [
    wintypes.HANDLE, wintypes.LPVOID, wintypes.LPCVOID, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)
]
kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE, wintypes.LPCVOID, wintypes.LPVOID, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)
]
kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.GetModuleHandleW.restype = wintypes.HMODULE
kernel32.GetProcAddress.argtypes = [wintypes.HMODULE, wintypes.LPCSTR]
kernel32.GetProcAddress.restype = ctypes.c_void_p
kernel32.LoadLibraryW.argtypes = [wintypes.LPCWSTR]
kernel32.LoadLibraryW.restype = wintypes.HMODULE
kernel32.FreeLibrary.argtypes = [wintypes.HMODULE]
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.GetExitCodeThread.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.CreateRemoteThread.argtypes = [
    wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t, wintypes.LPVOID,
    wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
]
kernel32.CreateRemoteThread.restype = wintypes.HANDLE
kernel32.GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.SetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.SuspendThread.argtypes = [wintypes.HANDLE]
kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenThread.restype = wintypes.HANDLE
kernel32.NtSetInformationThread = ntdll.NtSetInformationThread

ntdll.NtQueryInformationProcess.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)
]
ntdll.NtCreateThreadEx.argtypes = [
    ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, ctypes.c_void_p, wintypes.HANDLE,
    ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG, ctypes.c_size_t,
    ctypes.c_size_t, ctypes.c_size_t, ctypes.c_void_p,
]
ntdll.NtCreateThreadEx.restype = ctypes.c_long


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", wintypes.LPWSTR),
    ]


class _ProcessBasicInformation(ctypes.Structure):
    _fields_ = [
        ("ExitStatus", ctypes.c_void_p),
        ("PebBaseAddress", ctypes.c_void_p),
        ("AffinityMask", ctypes.c_void_p),
        ("BasePriority", ctypes.c_void_p),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
    ]


class RemoteProcess:
    """Owned handle on a target process with typed read/write helpers."""

    def __init__(self, pid: int, access: int = PROCESS_ALL_ACCESS) -> None:
        self.pid = pid
        self.handle = kernel32.OpenProcess(access, False, pid)
        if not self.handle:
            raise InjectionError("OpenProcess failed", ctypes.get_last_error())
        self.is_64 = _target_is_64(self.handle)
        self._allocations: list[int] = []

    # ---- lifecycle -----------------------------------------------------
    def close(self) -> None:
        for address in reversed(self._allocations):
            kernel32.VirtualFreeEx(self.handle, ctypes.c_void_p(address), 0, MEM_RELEASE)
        self._allocations.clear()
        if getattr(self, "handle", None):
            kernel32.CloseHandle(self.handle)
            self.handle = None

    def __enter__(self) -> "RemoteProcess":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    # ---- memory --------------------------------------------------------
    def alloc(self, size: int, protection: int = PAGE_EXECUTE_READWRITE) -> int:
        address = kernel32.VirtualAllocEx(
            self.handle, None, ctypes.c_size_t(size), MEM_COMMIT | MEM_RESERVE, protection
        )
        if not address:
            raise InjectionError(f"VirtualAllocEx({size:#x}) failed", ctypes.get_last_error())
        self._allocations.append(int(address))
        return int(address)

    def free(self, address: int, size: int = 0) -> None:
        kernel32.VirtualFreeEx(self.handle, ctypes.c_void_p(address), size, MEM_RELEASE)
        if address in self._allocations:
            self._allocations.remove(address)

    def write(self, address: int, payload: bytes) -> None:
        written = ctypes.c_size_t(0)
        if not kernel32.WriteProcessMemory(
            self.handle, ctypes.c_void_p(address), payload, len(payload), ctypes.byref(written)
        ):
            raise InjectionError(f"WriteProcessMemory({address:#x}) failed", ctypes.get_last_error())
        if written.value != len(payload):
            raise InjectionError(
                f"short write at {address:#x}: {written.value}/{len(payload)} bytes"
            )

    def read(self, address: int, size: int) -> bytes:
        buffer = ctypes.create_string_buffer(size)
        read = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(
            self.handle, ctypes.c_void_p(address), buffer, size, ctypes.byref(read)
        ):
            raise InjectionError(f"ReadProcessMemory({address:#x}) failed", ctypes.get_last_error())
        return buffer.raw[: read.value]

    def read_struct(self, address: int, fmt: str) -> tuple:
        size = struct.calcsize(fmt)
        return struct.unpack(fmt, self.read(address, size))

    def protect(self, address: int, size: int, protection: int) -> int:
        old = wintypes.DWORD(0)
        if not kernel32.VirtualProtectEx(
            self.handle, ctypes.c_void_p(address), ctypes.c_size_t(size), protection, ctypes.byref(old)
        ):
            raise InjectionError(f"VirtualProtectEx({address:#x}) failed", ctypes.get_last_error())
        return int(old.value)

    # ---- threads -------------------------------------------------------
    def create_thread(self, start: int, argument: int = 0, flags: int = 0) -> tuple[int, int]:
        """Return (handle, tid). Prefers NtCreateThreadEx for hidden-thread flags."""
        handle = wintypes.HANDLE()
        status = ntdll.NtCreateThreadEx(
            ctypes.byref(handle),
            THREAD_ALL_ACCESS,
            None,
            wintypes.HANDLE(self.handle),
            ctypes.c_void_p(start),
            ctypes.c_void_p(argument),
            flags,
            0,
            0,
            0,
            None,
        )
        if status == 0 and handle.value:
            return int(handle.value), 0
        tid = wintypes.DWORD(0)
        raw = kernel32.CreateRemoteThread(
            self.handle, None, 0, ctypes.c_void_p(start), ctypes.c_void_p(argument), flags, ctypes.byref(tid)
        )
        if not raw:
            raise InjectionError("thread creation failed", ctypes.get_last_error())
        return int(raw), int(tid.value)

    def wait_thread(self, handle: int, timeout_ms: int = 15000) -> int:
        """Wait on a thread handle and return its exit code. Caller closes."""
        result = kernel32.WaitForSingleObject(wintypes.HANDLE(handle), timeout_ms)
        if result == WAIT_TIMEOUT:
            raise InjectionError(f"thread did not finish within {timeout_ms} ms")
        code = wintypes.DWORD(0)
        kernel32.GetExitCodeThread(wintypes.HANDLE(handle), ctypes.byref(code))
        return int(code.value)

    def thread_ids(self) -> list[int]:
        import psutil

        try:
            return [thread.id for thread in psutil.Process(self.pid).threads()]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return []


def _target_is_64(handle: int) -> bool:
    process_machine = wintypes.USHORT()
    native_machine = wintypes.USHORT()
    fn = getattr(kernel32, "IsWow64Process2", None)
    if fn is not None:
        if fn(handle, ctypes.byref(process_machine), ctypes.byref(native_machine)):
            return process_machine.value == 0
    wow64 = wintypes.BOOL()
    if kernel32.IsWow64Process(handle, ctypes.byref(wow64)):
        return not wow64.value
    return ctypes.sizeof(ctypes.c_void_p) == 8


@contextmanager
def remote(pid: int):
    process = RemoteProcess(pid)
    try:
        yield process
    finally:
        process.close()


# ---- entry point -------------------------------------------------------
def inject(
    pid: int,
    dll_paths: Iterable[str],
    method: InjectionMethod,
    *,
    erase_pe: bool = False,
    hide_module: bool = False,
    hide_threads: bool = False,
    delay: int = 0,
    delay_between: int = 0,
    advanced: "AdvancedOptions | None" = None,
) -> InjectionReport:
    """Inject every path in `dll_paths` into `pid` using `method`."""
    from .processes import bitness_of

    report = InjectionReport(pid=pid, method=method.label)
    started = time.perf_counter()
    advanced = advanced or AdvancedOptions()
    paths = [str(Path(p)) for p in dll_paths]

    if not paths:
        report.error = "no enabled modules in the inject list"
        report.elapsed_ms = (time.perf_counter() - started) * 1000
        return report

    missing = [p for p in paths if not Path(p).is_file()]
    if missing:
        report.error = f"dll not found: {missing[0]}"
        report.elapsed_ms = (time.perf_counter() - started) * 1000
        return report

    target_bitness = bitness_of(pid)
    for path in paths:
        check = pe.validate_for_injection(path, target_bitness or None)
        if not check["ok"]:
            report.error = f"{Path(path).name}: {check['problems'][0]}"
            report.elapsed_ms = (time.perf_counter() - started) * 1000
            return report
        report.step("validate", Path(path).name, bitness=check["bitness"])

    try:
        with remote(pid) as process:
            report.process_name = _process_name(pid)
            for index, path in enumerate(paths):
                base = _dispatch(process, path, method, advanced, report)
                report.remote_base = base
                if erase_pe:
                    _erase_pe(process, base, report)
                if hide_module:
                    _hide_module(process, base, report)
                if delay_between and index != len(paths) - 1:
                    time.sleep(delay_between / 1000)
            if hide_threads or advanced.hide_threads_from_debugger:
                _hide_threads(process, report)
            report.modules = [Path(p).name for p in paths]
            report.ok = True
    except InjectionError as exc:
        report.error = str(exc)
        report.error_code = exc.code
    except OSError as exc:
        report.error = str(exc)

    if delay:
        time.sleep(delay / 1000)
    report.elapsed_ms = (time.perf_counter() - started) * 1000
    return report


def _dispatch(
    process: RemoteProcess,
    path: str,
    method: InjectionMethod,
    advanced: AdvancedOptions,
    report: InjectionReport,
) -> int:
    if method is InjectionMethod.STANDARD:
        return _standard(process, path, report)
    if method is InjectionMethod.THREAD_HIJACK:
        return _thread_hijack(process, path, report)
    if method is InjectionMethod.LDRLOADDLL:
        return _ldr_call(process, path, b"LdrLoadDll", report)
    if method is InjectionMethod.LDRPLOADDLL:
        return _ldr_call(process, path, b"LdrpLoadDll", report)
    if method is InjectionMethod.MANUAL_MAP:
        return _manual_map(process, path, advanced, report)
    raise InjectionError(f"unsupported method {method}")


# ---- standard ----------------------------------------------------------
def _standard(process: RemoteProcess, path: str, report: InjectionReport) -> int:
    address = _write_unicode_path(process, path)
    load_library = _remote_export("kernel32.dll", "LoadLibraryW")
    report.step("standard", f"LoadLibraryW @ 0x{load_library:X}", path=path)

    handle, thread_id = process.create_thread(load_library, address)
    code = process.wait_thread(handle)
    kernel32.CloseHandle(wintypes.HANDLE(handle))
    report.thread_id = thread_id
    report.step("standard-result", f"thread exit 0x{code:X}")
    if code == 0:
        raise InjectionError("LoadLibraryW returned NULL in the target", 0)
    process.free(address)
    return _module_base(process, path)


# ---- thread hijacking --------------------------------------------------
def _thread_hijack(process: RemoteProcess, path: str, report: InjectionReport) -> int:
    address = _write_unicode_path(process, path)
    load_library = _remote_export("kernel32.dll", "LoadLibraryW")
    thread_id = _pick_thread(process.thread_ids())
    report.step("hijack", f"thread {thread_id} -> LoadLibraryW", path=path)

    thread = kernel32.OpenThread(
        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
        False,
        thread_id,
    )
    if not thread:
        raise InjectionError(f"OpenThread({thread_id}) failed", ctypes.get_last_error())

    try:
        if kernel32.SuspendThread(thread) == 0xFFFFFFFF:
            raise InjectionError("SuspendThread failed", ctypes.get_last_error())

        context_size = 1232 if process.is_64 else 716
        context = ctypes.create_string_buffer(context_size)
        if process.is_64:
            struct.pack_into("<I", context, 0x30, 0x0010000B)
            ip_offset, arg_offset, ret_offset = 0xF8, 0x80, 0x98
        else:
            struct.pack_into("<I", context, 0x00, 0x00010007)
            ip_offset, arg_offset, ret_offset = 0xB8, 0xAC, 0xC4

        if not kernel32.GetThreadContext(thread, context):
            raise InjectionError("GetThreadContext failed", ctypes.get_last_error())

        saved = bytes(context)
        struct.pack_into("<Q" if process.is_64 else "<I", context, ip_offset, load_library)
        struct.pack_into("<Q" if process.is_64 else "<I", context, arg_offset, address)
        struct.pack_into(
            "<Q" if process.is_64 else "<I", context, ret_offset, _align_stack(saved, process, ret_offset)
        )

        if not kernel32.SetThreadContext(thread, context):
            raise InjectionError("SetThreadContext failed", ctypes.get_last_error())

        if kernel32.ResumeThread(thread) == 0xFFFFFFFF:
            raise InjectionError("ResumeThread failed", ctypes.get_last_error())

        # Let LoadLibraryW run, then restore the original execution context.
        time.sleep(0.25)
        kernel32.SuspendThread(thread)
        original = ctypes.create_string_buffer(saved, context_size)
        kernel32.SetThreadContext(thread, original)
        kernel32.ResumeThread(thread)
        report.step("hijack-result", "execution context restored")
    finally:
        kernel32.CloseHandle(thread)

    process.free(address)
    return _module_base(process, path)


def _align_stack(saved: bytes, process: RemoteProcess, ret_offset: int) -> int:
    """Return a return address that satisfies the 16-byte stack contract."""
    width = 8 if process.is_64 else 4
    value = int.from_bytes(saved[ret_offset: ret_offset + width], "little")
    return value & ~0xF


def _pick_thread(thread_ids: list[int]) -> int:
    if not thread_ids:
        raise InjectionError("target has no threads to hijack")
    return thread_ids[-1]


# ---- LdrLoadDll / LdrpLoadDll -----------------------------------------
def _ldr_call(process: RemoteProcess, path: str, symbol: bytes, report: InjectionReport) -> int:
    resolver = _remote_export("ntdll.dll", symbol.decode())
    if not resolver:
        raise InjectionError(f"{symbol.decode()} not resolvable in ntdll")

    scratch = process.alloc(0x400)
    unicode_path = _write_unicode_path(process, path)
    structure = scratch + 0x100
    process.write(
        structure,
        struct.pack(
            "<HHIQ",
            len(path) * 2,
            (len(path) + 1) * 2,
            unicode_path,
            0,
        ),
    )
    # LdrLoadDll(PCWSTR path, PULONG flags, PUNICODE_STRING name, PHANDLE module)
    output_handle = scratch + 0x180
    process.write(output_handle, b"\x00" * 8)

    stub = _build_ldr_stub(process, resolver, structure, output_handle)
    stub_address = process.alloc(len(stub))
    process.write(stub_address, stub)

    handle, thread_id = process.create_thread(stub_address)
    code = process.wait_thread(handle)
    kernel32.CloseHandle(wintypes.HANDLE(handle))
    report.thread_id = thread_id
    report.step(symbol.decode(), f"stub @ 0x{stub_address:X}, exit 0x{code:X}", path=path)

    module_out = int.from_bytes(process.read(output_handle, 8 if process.is_64 else 4), "little")
    process.free(stub_address)
    process.free(scratch)

    if module_out:
        return module_out
    base = _module_base(process, path)
    if base:
        return base
    raise InjectionError(f"{symbol.decode()} call completed but returned no module base")


def _build_ldr_stub(process: RemoteProcess, resolver: int, name: int, out: int) -> bytes:
    """Position-independent stub calling the resolver with a 4th argument."""
    if process.is_64:
        return (
            b"\x48\x83\xEC\x28"                       # sub rsp, 0x28
            + b"\x31\xC9"                             # xor ecx, ecx   (path)
            + b"\x31\xD2"                             # xor edx, edx   (flags)
            + b"\x49\xB8" + name.to_bytes(8, "little")  # mov r8, name
            + b"\x49\xB9" + out.to_bytes(8, "little")   # mov r9, out
            + b"\x48\xB8" + resolver.to_bytes(8, "little")  # mov rax, resolver
            + b"\xFF\xD0"                             # call rax
            + b"\x48\x83\xC4\x28"                     # add rsp, 0x28
            + b"\xC3"                                 # ret
        )
    return (
        b"\x6A\x00"                                   # push 0        (out)
        + b"\x68" + (out & 0xFFFFFFFF).to_bytes(4, "little")
        + b"\x68" + (name & 0xFFFFFFFF).to_bytes(4, "little")  # push name
        + b"\x6A\x00"                                 # push 0 flags
        + b"\x6A\x00"                                 # push 0 path
        + b"\xB8" + (resolver & 0xFFFFFFFF).to_bytes(4, "little")
        + b"\xFF\xD0"                                 # call eax
        + b"\xC2\x10\x00"                             # ret 0x10
    )


# ---- manual mapping ----------------------------------------------------
def _manual_map(
    process: RemoteProcess,
    path: str,
    advanced: AdvancedOptions,
    report: InjectionReport,
) -> int:
    image = pe.parse_file(path)
    if image.bitness != (64 if process.is_64 else 32):
        raise InjectionError(
            f"bitness mismatch: dll is {image.bitness}-bit, target is "
            f"{64 if process.is_64 else 32}-bit"
        )

    size = image.size_of_image
    if not 0 < size <= 0x40000000:
        raise InjectionError(f"rejecting SizeOfImage {size:#x}")

    base = kernel32.VirtualAllocEx(
        process.handle, ctypes.c_void_p(image.image_base), size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE
    )
    if not base:
        base = kernel32.VirtualAllocEx(
            process.handle, None, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE
        )
    if not base:
        raise InjectionError("VirtualAllocEx for image failed", ctypes.get_last_error())
    base = int(base)
    process._allocations.append(base)
    report.step("map", f"image @ 0x{base:X}", size=size)

    headers = image.size_of_headers
    if headers > len(image.data):
        raise InjectionError("SizeOfHeaders exceeds file size")
    process.write(base, image.data[:headers])

    for section in image.sections:
        if section.raw_size == 0:
            continue
        offset = section.raw_pointer
        payload = image.data[offset: offset + section.raw_size]
        if not payload:
            continue
        process.write(base + section.virtual_address, payload)

    delta = base - image.image_base
    if delta and image.directory_reloc[0]:
        _apply_relocations(process, image, base, delta)
        report.step("relocate", f"delta 0x{delta:X}")
    elif delta and image.is_64:
        raise InjectionError("image needs relocation but has no relocation table")

    _resolve_imports(process, image, base, report, advanced)

    for section in image.sections:
        protection = _section_protection(section)
        try:
            process.protect(base + section.virtual_address, max(section.virtual_size, 1), protection)
        except InjectionError:
            continue
    report.step("protect", f"{len(image.sections)} sections")

    entry = base + image.entry_point_rva
    stub = _build_entry_stub(process, entry, base)
    stub_address = process.alloc(len(stub))
    process.write(stub_address, stub)

    handle, thread_id = process.create_thread(stub_address)
    code = process.wait_thread(handle)
    kernel32.CloseHandle(wintypes.HANDLE(handle))
    report.thread_id = thread_id
    report.step("DllMain", f"INSTANCE @ 0x{base:X}, exit 0x{code:X}")
    process.free(stub_address)

    if code == 0:
        raise InjectionError("DllMain returned FALSE (DLL_PROCESS_ATTACH failed)")
    return base


def _apply_relocations(process: RemoteProcess, image: pe.PeImage, base: int, delta: int) -> None:
    rva, size = image.directory_reloc
    if size > 0x1000000:
        raise InjectionError(f"rejecting relocation directory of {size:#x} bytes")
    try:
        blob = image.read_rva(rva, size)
    except pe.PeError as exc:
        raise InjectionError(str(exc)) from exc

    cursor = 0
    while cursor + 8 <= len(blob):
        page_rva, block_size = struct.unpack_from("<II", blob, cursor)
        if block_size < 8 or cursor + block_size > len(blob):
            break
        entries = (block_size - 8) // 2
        for index in range(entries):
            entry = struct.unpack_from("<H", blob, cursor + 8 + index * 2)[0]
            kind, offset = entry >> 12, entry & 0x0FFF
            if kind == 0:
                continue
            target = base + page_rva + offset
            if kind == 3:  # IMAGE_REL_BASED_HIGHLOW
                value = struct.unpack("<I", process.read(target, 4))[0]
                process.write(target, struct.pack("<I", (value + delta) & 0xFFFFFFFF))
            elif kind == 10 and image.is_64:  # IMAGE_REL_BASED_DIR64
                value = struct.unpack("<Q", process.read(target, 8))[0]
                process.write(target, struct.pack("<Q", (value + delta) & 0xFFFFFFFFFFFFFFFF))
        cursor += block_size


def _resolve_imports(
    process: RemoteProcess,
    image: pe.PeImage,
    base: int,
    report: InjectionReport,
    advanced: AdvancedOptions,
) -> None:
    if not image.directory_import[0]:
        return
    thunk_size = 8 if image.is_64 else 4
    ordinal_flag = 1 << 63 if image.is_64 else 1 << 31

    loader_cache: dict[str, int] = {}
    descriptor_offset = image.rva_to_offset(image.directory_import[0])
    resolved = 0
    for index in range(4096):
        entry = descriptor_offset + index * 20
        original_first_thunk, _stamp, _chain, name_rva, first_thunk = struct.unpack_from(
            "<IIIII", image.data, entry
        )
        if not (original_first_thunk or name_rva or first_thunk):
            break
        module_name = image.read_cstring(name_rva)
        local = loader_cache.get(module_name.lower())
        if local == 0:
            raise InjectionError(f"cannot load dependency in host: {module_name}")
        if local is None:
            local = int(kernel32.LoadLibraryW(module_name) or 0)
            loader_cache[module_name.lower()] = local
        if not local:
            raise InjectionError(f"dependency unavailable: {module_name}")

        thunk_rva = original_first_thunk or first_thunk
        if not thunk_rva:
            continue
        thunk_offset = image.rva_to_offset(thunk_rva)
        iat_rva = first_thunk or thunk_rva
        for slot in range(65536):
            cursor = thunk_offset + slot * thunk_size
            raw = image.data[cursor: cursor + thunk_size]
            if len(raw) < thunk_size:
                break
            value = int.from_bytes(raw, "little")
            if value == 0:
                break
            if value & ordinal_flag:
                address = int(kernel32.GetProcAddress(local, ctypes.cast(value & 0xFFFF, wintypes.LPCSTR)) or 0)
            else:
                symbol = image.read_cstring((value & 0x7FFFFFFF) + 2)
                address = int(kernel32.GetProcAddress(local, symbol.encode("ascii", "replace")) or 0)
            if not address:
                if advanced.manually_map_imports:
                    address = 0
                else:
                    raise InjectionError(f"unresolved import in {module_name}")
            process.write(base + iat_rva + slot * thunk_size, address.to_bytes(thunk_size, "little"))
            resolved += 1
    report.step("imports", f"{resolved} thunks resolved")


def _section_protection(section: pe.Section) -> int:
    if section.executable and section.writable:
        return PAGE_EXECUTE_READWRITE
    if section.executable:
        return PAGE_EXECUTE_READ
    if section.writable:
        return PAGE_READWRITE
    return PAGE_READONLY


def _build_entry_stub(process: RemoteProcess, entry: int, base: int) -> bytes:
    if process.is_64:
        return (
            b"\x48\x83\xEC\x28"
            + b"\x48\xB9" + base.to_bytes(8, "little")
            + b"\xBA\x01\x00\x00\x00"          # mov edx, DLL_PROCESS_ATTACH
            + b"\x45\x31\xC0"                  # xor r8d, r8d
            + b"\x48\xB8" + entry.to_bytes(8, "little")
            + b"\xFF\xD0"
            + b"\x48\x83\xC4\x28"
            + b"\xC3"
        )
    return (
        b"\x6A\x00"                            # push 0
        + b"\x6A\x01"                          # push DLL_PROCESS_ATTACH
        + b"\x68" + (base & 0xFFFFFFFF).to_bytes(4, "little")
        + b"\xB8" + (entry & 0xFFFFFFFF).to_bytes(4, "little")
        + b"\xFF\xD0"
        + b"\xC2\x0C\x00"
    )


# ---- post-inject -------------------------------------------------------
def _erase_pe(process: RemoteProcess, base: int, report: InjectionReport) -> None:
    try:
        headers = struct.unpack("<I", process.read(base + 0x3C, 4))[0]
    except InjectionError:
        headers = 0x400
    size = min(max(headers, 0x400), 0x1000)
    process.write(base, b"\x00" * 0x40)
    process.write(base + 0x40, b"\x00" * (size - 0x40))
    report.step("erase-pe", f"zeroed {size:#x} header bytes")


def _hide_module(process: RemoteProcess, base: int, report: InjectionReport) -> None:
    peb = _peb_address(process)
    if not peb:
        report.step("hide-module", "PEB address unavailable")
        return
    is64 = process.is_64
    ldr = int.from_bytes(process.read(peb + (0x18 if is64 else 0x0C), 8 if is64 else 4), "little")
    if not ldr:
        report.step("hide-module", "Ldr unavailable")
        return

    list_offsets = (0x10, 0x20, 0x30) if is64 else (0x0C, 0x14, 0x1C)
    base_offset = 0x30 if is64 else 0x18
    width = 8 if is64 else 4
    unlinked = 0

    for list_offset in list_offsets:
        head = ldr + list_offset
        try:
            first = int.from_bytes(process.read(head, width), "little")
        except InjectionError:
            continue
        cursor = first
        for _ in range(512):
            if not cursor or cursor == head:
                break
            try:
                entry_base = int.from_bytes(process.read(cursor + base_offset, width), "little")
                links = cursor + (list_offset - list_offsets[0])
                forward = int.from_bytes(process.read(links, width), "little")
                backward = int.from_bytes(process.read(links + width, width), "little")
            except InjectionError:
                break
            if entry_base == base:
                try:
                    process.write(backward, forward.to_bytes(width, "little"))
                    process.write(forward + width, backward.to_bytes(width, "little"))
                    unlinked += 1
                except InjectionError:
                    pass
                break
            cursor = forward

    report.step("hide-module", f"unlinked from {unlinked} list(s)")


def _hide_threads(process: RemoteProcess, report: InjectionReport) -> None:
    hidden = 0
    for tid in process.thread_ids():
        thread = kernel32.OpenThread(THREAD_SET_INFORMATION, False, tid)
        if not thread:
            continue
        try:
            if ntdll.NtSetInformationThread(
                wintypes.HANDLE(thread), THREAD_HIDE_FROM_DEBUGGER, None, 0
            ) == 0:
                hidden += 1
        finally:
            kernel32.CloseHandle(wintypes.HANDLE(thread))
    report.step("hide-threads", f"{hidden} thread(s) hidden from debugger")


def _peb_address(process: RemoteProcess) -> int:
    info = _ProcessBasicInformation()
    returned = wintypes.ULONG(0)
    status = ntdll.NtQueryInformationProcess(
        wintypes.HANDLE(process.handle), 0, ctypes.byref(info), ctypes.sizeof(info), ctypes.byref(returned)
    )
    if status != 0:
        return 0
    return int(info.PebBaseAddress or 0)


# ---- helpers -----------------------------------------------------------
def _write_unicode_path(process: RemoteProcess, path: str) -> int:
    encoded = str(path).encode("utf-16-le") + b"\x00\x00"
    if len(encoded) > 0x10000:
        raise InjectionError("dll path exceeds 32 KiB")
    address = process.alloc(len(encoded) + 16)
    process.write(address, encoded)
    return address


def _remote_export(module: str, symbol: str) -> int:
    handle = kernel32.GetModuleHandleW(module)
    if not handle:
        handle = kernel32.LoadLibraryW(module)
    if not handle:
        raise InjectionError(f"cannot load {module} in host", ctypes.get_last_error())
    address = kernel32.GetProcAddress(handle, symbol.encode("ascii"))
    if not address:
        raise InjectionError(f"{module}!{symbol} not found", ctypes.get_last_error())
    return int(address)


def _module_base(process: RemoteProcess, path: str) -> int:
    """Remote load address of `path`, or 0 when it is not loaded.

    psutil's grouped memory maps carry no per-region base address on every
    build, so the authoritative answer comes from the loader itself and
    psutil is only consulted as a fallback.
    """
    target = Path(path).name.lower()
    base = _win32_module_base(process.pid, target)
    if base:
        return base

    import psutil

    try:
        for module in psutil.Process(process.pid).memory_maps(grouped=False):
            for candidate in module.path.split(";"):
                if Path(candidate.strip()).name.lower() == target:
                    return int(getattr(module, "addr", 0) or 0)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return 0
    return 0


def _win32_module_base(pid: int, target_name: str) -> int:
    import ctypes
    from ctypes import wintypes

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010
    LIST_MODULES_ALL = 0x03
    MAX_MODULES = 4096

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)

    # HMODULE is 64-bit on x64: without explicit argtypes ctypes reads a Python
    # int as C int and raises OverflowError on the first module address.
    psapi.EnumProcessModulesEx.argtypes = (
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.DWORD,
    )
    psapi.EnumProcessModulesEx.restype = wintypes.BOOL
    psapi.GetModuleBaseNameW.argtypes = (
        wintypes.HANDLE,
        wintypes.HMODULE,
        wintypes.LPWSTR,
        wintypes.DWORD,
    )
    psapi.GetModuleBaseNameW.restype = wintypes.DWORD
    handle = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid
    )
    if not handle:
        return 0
    try:
        module_type = wintypes.HMODULE * MAX_MODULES
        modules = module_type()
        needed = wintypes.DWORD()
        if not psapi.EnumProcessModulesEx(
            handle,
            ctypes.byref(modules),
            ctypes.sizeof(modules),
            ctypes.byref(needed),
            LIST_MODULES_ALL,
        ):
            return 0
        count = min(needed.value // ctypes.sizeof(wintypes.HMODULE), MAX_MODULES)
        for index in range(count):
            hmodule = modules[index]
            if not hmodule:
                continue
            name = ctypes.create_unicode_buffer(1024)
            if not psapi.GetModuleBaseNameW(handle, hmodule, name, 1024):
                continue
            if name.value.lower() == target_name:
                return int(hmodule)
    finally:
        kernel32.CloseHandle(handle)
    return 0


def _process_name(pid: int) -> str:
    import psutil

    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return ""


def apply_settings(pid: int, settings: InjectorSettings) -> InjectionReport:
    """Inject using every enabled module and every option from `settings`."""
    return inject(
        pid,
        [module.path for module in settings.enabled_modules()],
        settings.method,
        erase_pe=settings.erase_pe,
        hide_module=settings.hide_module,
        hide_threads=settings.advanced.hide_threads_from_debugger,
        delay=settings.delay,
        delay_between=settings.delay_between,
        advanced=settings.advanced,
    )
