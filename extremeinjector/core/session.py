"""Persistent, lock-protected session state with undo/redo.

State is a JSON document holding the full `InjectorSettings` plus the app the
toolkit is bound to. Writes are atomic (temp file + replace) and serialised with
an OS-level lock file so two agents cannot corrupt the same session.
"""

from __future__ import annotations

import json
import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable

from .models import InjectorSettings

DEFAULT_APP_DIR = Path("C:/Users/DOMAINE/Desktop/X-Alpha/Files/Extreme Injector v3")
HISTORY_LIMIT = 100


class SessionError(RuntimeError):
    """Raised for session I/O and lock failures."""


def default_session_path() -> Path:
    override = os.environ.get("EXTREMEINJECTOR_SESSION")
    if override:
        return Path(override)
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "extremeinjector" / "session.json"


@contextmanager
def _file_lock(path: Path, timeout: float = 10.0):
    """Exclusive lock over `path` using msvcrt on Windows, fcntl elsewhere."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(path, "a+b")
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise SessionError(f"could not acquire session lock: {path}")
                time.sleep(0.05)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()


class SessionStore:
    """Bound session with linear undo/redo over immutable state snapshots."""

    def __init__(self, path: "str | Path | None" = None, app_dir: "str | Path | None" = None) -> None:
        self.path = Path(path) if path else default_session_path()
        self.app_dir = Path(app_dir) if app_dir else DEFAULT_APP_DIR
        self._state = InjectorSettings()
        self._undo: list[dict[str, Any]] = []
        self._redo: list[dict[str, Any]] = []

    # ---- persistence ---------------------------------------------------
    def load(self) -> InjectorSettings:
        if not self.path.is_file():
            self._state = InjectorSettings()
            return self._state
        with _file_lock(self.path.with_suffix(".lock")):
            try:
                payload = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise SessionError(f"cannot read session {self.path}: {exc}") from exc
        self._state = InjectorSettings.from_dict(payload.get("settings", {}))
        self.app_dir = Path(payload.get("app_dir", self.app_dir))
        self._undo = list(payload.get("undo", []))[-HISTORY_LIMIT:]
        self._redo = list(payload.get("redo", []))[-HISTORY_LIMIT:]
        return self._state

    def save(self) -> Path:
        payload = {
            "version": 1,
            "app_dir": str(self.app_dir),
            "settings": self._state.to_dict(),
            "undo": self._undo[-HISTORY_LIMIT:],
            "redo": self._redo[-HISTORY_LIMIT:],
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(".tmp")
        with _file_lock(self.path.with_suffix(".lock")):
            temp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.replace(temp, self.path)
        return self.path

    # ---- state ---------------------------------------------------------
    @property
    def state(self) -> InjectorSettings:
        return self._state

    def reset(self, settings: "InjectorSettings | None" = None) -> InjectorSettings:
        self._push_undo()
        self._state = settings or InjectorSettings()
        self._redo.clear()
        return self._state

    def apply(self, mutator: Callable[[InjectorSettings], InjectorSettings]) -> InjectorSettings:
        """Apply `mutator` to a clone; the original stays on the undo stack."""
        candidate = mutator(self._state.clone())
        if candidate.to_dict() == self._state.to_dict():
            return self._state
        self._push_undo()
        self._state = candidate
        self._redo.clear()
        return self._state

    def _push_undo(self) -> None:
        self._undo.append(self._state.to_dict())
        if len(self._undo) > HISTORY_LIMIT:
            self._undo.pop(0)

    def can_undo(self) -> bool:
        return bool(self._undo)

    def can_redo(self) -> bool:
        return bool(self._redo)

    def undo(self) -> InjectorSettings:
        if not self._undo:
            raise SessionError("nothing to undo")
        self._redo.append(self._state.to_dict())
        self._state = InjectorSettings.from_dict(self._undo.pop())
        return self._state

    def redo(self) -> InjectorSettings:
        if not self._redo:
            raise SessionError("nothing to redo")
        self._undo.append(self._state.to_dict())
        self._state = InjectorSettings.from_dict(self._redo.pop())
        return self._state

    # ---- app binding ---------------------------------------------------
    @property
    def settings_xml(self) -> Path:
        return self.app_dir / "settings.xml"

    @property
    def executable(self) -> Path:
        return self.app_dir / "Extreme Injector v3.exe"

    def history_summary(self) -> dict[str, Any]:
        return {
            "session_path": str(self.path),
            "app_dir": str(self.app_dir),
            "undo_depth": len(self._undo),
            "redo_depth": len(self._redo),
        }
