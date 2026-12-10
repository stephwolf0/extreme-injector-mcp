"""Process enumeration and target selection mirroring the app's Select dialog."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

import psutil


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str
    exe: str | None
    bitness: int          # 32 or 64; 0 when unknown
    session_id: int | None

    def to_dict(self) -> dict:
        return {
            "pid": self.pid,
            "name": self.name,
            "exe": self.exe,
            "bitness": self.bitness,
            "session_id": self.session_id,
        }

    @property
    def label(self) -> str:
        return f"{self.name} (PID: 0x{self.pid:X})"


def bitness_of(pid: int) -> int:
    """Resolve 32/64-bit for a live process; 0 when the process is gone.

    `IsWow64Process2` is used when present, because it also answers for ARM64
    targets that WOW64 alone reports as native-x64.
    """
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return 0
    try:
        is_wow64 = wintypes.BOOL()
        fn = getattr(kernel32, "IsWow64Process2", None)
        if fn is not None:
            process_machine = wintypes.USHORT()
            native_machine = wintypes.USHORT()
            if fn(handle, ctypes.byref(process_machine), ctypes.byref(native_machine)):
                # 0x014c = I386, 0xAA64 = ARM64
                return 32 if process_machine.value == 0x014C else 64
        if kernel32.IsWow64Process(handle, ctypes.byref(is_wow64)):
            return 32 if is_wow64.value else 64
        return 0
    finally:
        kernel32.CloseHandle(handle)


def list_processes(name_filter: "str | None" = None, limit: int = 200) -> list[ProcessInfo]:
    needle = (name_filter or "").strip().lower()
    results: list[ProcessInfo] = []
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            name = proc.info.get("name") or ""
            if needle and needle not in name.lower():
                continue
            results.append(
                ProcessInfo(
                    pid=proc.info["pid"],
                    name=name,
                    exe=proc.info.get("exe"),
                    bitness=0,
                    session_id=None,
                )
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        if len(results) >= limit:
            break
    results.sort(key=lambda item: item.name.lower())
    return results


def resolve_target(name: "str | None" = None, pid: "int | None" = None) -> list[ProcessInfo]:
    """Return every live process matching `pid` or `name` (exact, then loose)."""
    if pid:
        try:
            proc = psutil.Process(pid)
            return [
                ProcessInfo(
                    pid=pid,
                    name=proc.name(),
                    exe=_safe_exe(proc),
                    bitness=bitness_of(pid),
                    session_id=_safe_session(proc),
                )
            ]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return []

    wanted = (name or "").strip().lower()
    if not wanted:
        return []

    exact: list[ProcessInfo] = []
    loose: list[ProcessInfo] = []
    for info in list_processes(limit=4096):
        target = info.name.lower()
        if target == wanted or target == f"{wanted}.exe":
            exact.append(
                ProcessInfo(
                    pid=info.pid,
                    name=info.name,
                    exe=info.exe,
                    bitness=bitness_of(info.pid),
                    session_id=_win32_session(info.pid),
                )
            )
        elif wanted in target:
            loose.append(info)
    return exact or loose


def module_list(pid: int) -> list[dict]:
    return module_list_status(pid)["modules"]


def module_list_status(pid: int) -> dict:
    """Module list plus the reason when the target cannot be read.

    psutil answers an unreadable process and a process with no modules the same
    way, so the caller gets an explicit error instead of a silent empty list.
    """
    try:
        proc = psutil.Process(pid)
    except psutil.NoSuchProcess:
        return {"ok": False, "modules": [], "error": "process not found"}
    except psutil.AccessDenied:
        return {"ok": False, "modules": [], "error": "access denied opening the process"}

    try:
        rows = [
            {"path": module.path, "rss": getattr(module, "rss", 0)}
            for module in proc.memory_maps(grouped=False)
        ]
    except psutil.AccessDenied:
        return {
            "ok": False,
            "modules": [],
            "error": "access denied reading the module list (target runs elevated)",
        }
    except (psutil.NoSuchProcess, NotImplementedError):
        return {"ok": False, "modules": [], "error": "module enumeration unavailable"}

    if not rows:
        return {"ok": False, "modules": [], "error": "no modules reported"}
    return {"ok": True, "modules": rows, "error": None}


def _safe_exe(proc: psutil.Process) -> "str | None":
    try:
        return proc.exe()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


def _safe_session(proc: psutil.Process) -> "int | None":
    """Session id for a live process.

    psutil dropped `Process.session_id` on some builds, so the probe is
    capability-tested and falls back to the documented Win32 call.
    """
    try:
        probe = getattr(proc, "session_id", None)
        if callable(probe):
            return probe()
        if probe is not None:
            return int(probe)
        return _win32_session(proc.pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


def _win32_session(pid: int) -> "int | None":
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    session = wintypes.DWORD()
    if kernel32.ProcessIdToSessionId(wintypes.DWORD(pid), ctypes.byref(session)):
        return int(session.value)
    return None
