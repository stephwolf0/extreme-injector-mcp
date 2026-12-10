"""MCP server exposing Extreme Injector v3 to agents.

Transport: stdio. Every tool returns a JSON-serialisable dict; mutating tools
persist the session exactly like the CLI does. `inject_run` is guarded — it
executes code inside a live process, so it demands `confirm=True`.
"""

from __future__ import annotations

import functools
import json
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..core import native, pe, scramble as scramble_core
from ..core.models import (
    AdvancedOptions,
    InjectModule,
    InjectionMethod,
    InjectorSettings,
    NAMED_COLORS,
    ScrambleOptions,
)
from ..core.processes import (
    bitness_of,
    list_processes as _list_processes,
    module_list_status,
    resolve_target,
)
from ..core.session import SessionError, SessionStore
from ..core.settings_xml import SettingsXmlError, discover_root_tag, read_settings, write_settings

mcp = FastMCP(
    "extremeinjector",
    instructions=(
        "Drive Extreme Injector v3 headlessly. Workflow: set_target -> add_modules -> "
        "configure method/options -> validate_injection -> run_injection(confirm=True). "
        "Session state persists between calls. Every tool returns JSON."
    ),
)

_store: SessionStore | None = None


def store() -> SessionStore:
    global _store
    if _store is None:
        _store = SessionStore()
        try:
            _store.load()
        except SessionError:
            _store = SessionStore()
    return _store


def tool(fn):
    """Wrap a tool body so exceptions become structured JSON errors.

    The transport is shared with every other call in the session, so a tool
    body that raises must not be allowed to end the process: an AttributeError
    or OverflowError from a ctypes path used to exit the server with code 1
    and take the whole namespace with it.
    """

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            return fn(*args, **kwargs)
        except (ValueError, SessionError, SettingsXmlError, pe.PeError) as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        except OSError as exc:
            return {"ok": False, "error": f"OSError: {exc}"}
        except Exception as exc:  # noqa: BLE001 - a tool fault must not kill stdio
            return {
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
                "crash": True,
            }

    return mcp.tool()(wrapper)


def _commit(mutator) -> InjectorSettings:
    session = store()
    session.apply(mutator)
    session.save()
    return session.state
@tool
def list_processes(name_filter: str | None = None, limit: int = 50) -> dict[str, Any]:
    """List running processes, optionally filtered by name substring."""
    rows = [p.to_dict() for p in _list_processes(name_filter, max(1, min(limit, 500)))]
    return {"ok": True, "count": len(rows), "processes": rows}


@tool
def resolve_process(name: str | None = None, pid: int | None = None) -> dict[str, Any]:
    """Resolve a target the way the Select dialog does (exact name, then loose)."""
    matches = resolve_target(name=name, pid=pid)
    return {"ok": bool(matches), "count": len(matches), "matches": [m.to_dict() for m in matches]}


@tool
def process_info(pid: int) -> dict[str, Any]:
    """Identity and bitness for a live PID."""
    matches = resolve_target(pid=pid)
    return {
        "ok": bool(matches),
        "pid": pid,
        "bitness": bitness_of(pid),
        "process": matches[0].to_dict() if matches else None,
    }


@tool
def process_modules(pid: int) -> dict[str, Any]:
    """Modules loaded in a process, with an explicit reason when unreadable."""
    report = module_list_status(pid)
    return {
        "ok": report["ok"],
        "pid": pid,
        "count": len(report["modules"]),
        "modules": report["modules"],
        "error": report["error"],
    }
@tool
def get_session() -> dict[str, Any]:
    """Full session state plus persistence paths."""
    session = store()
    return {
        "ok": True,
        "settings": session.state.to_dict(),
        **session.history_summary(),
        "settings_xml": str(session.settings_xml),
        "settings_xml_exists": session.settings_xml.is_file(),
        "executable_exists": session.executable.is_file(),
    }


@tool
def reset_session() -> dict[str, Any]:
    """Clear the session back to application defaults."""
    session = store()
    session.reset()
    session.save()
    return {"ok": True, "settings": session.state.to_dict()}


@tool
def undo() -> dict[str, Any]:
    """Undo the last mutation."""
    session = store()
    settings = session.undo()
    session.save()
    return {"ok": True, "settings": settings.to_dict()}


@tool
def redo() -> dict[str, Any]:
    """Redo the last undone mutation."""
    session = store()
    settings = session.redo()
    session.save()
    return {"ok": True, "settings": settings.to_dict()}
@tool
def set_target(process_name: str) -> dict[str, Any]:
    """Set the Process Name field (the app accepts `name.exe`)."""
    name = process_name.strip()
    if not name:
        raise ValueError("process_name must not be empty")
    settings = _commit(lambda s: _assign(s, process_name=name))
    return {
        "ok": True,
        "process_name": settings.process_name,
        "running": bool(resolve_target(name=name)),
    }


def _assign(settings: InjectorSettings, **changes: Any) -> InjectorSettings:
    for key, value in changes.items():
        setattr(settings, key, value)
    return settings
@tool
def inject_list() -> dict[str, Any]:
    """Show the Inject List grid: order, tick state, DLL paths."""
    return {"ok": True, "modules": [m.to_dict() for m in store().state.modules]}


@tool
def add_modules(paths: list[str], enable: bool = True) -> dict[str, Any]:
    """Add DLLs to the Inject List. Existing paths are replaced, not duplicated."""
    resolved: list[str] = []
    for raw in paths:
        path = Path(raw).expanduser()
        if not path.is_file():
            raise ValueError(f"dll not found: {path}")
        resolved.append(str(path))

    def mutate(settings: InjectorSettings) -> InjectorSettings:
        for path in resolved:
            settings = settings.with_module(InjectModule(path=path, enable=enable))
        return settings

    settings = _commit(mutate)
    return {"ok": True, "added": resolved, "modules": [m.to_dict() for m in settings.modules]}


@tool
def remove_module(selector: str) -> dict[str, Any]:
    """Remove one row by index or path/name."""
    index = _index_of(store().state, selector)
    removed = store().state.modules[index].path
    _commit(lambda s: _drop(s, index))
    return {"ok": True, "removed": removed}


def _drop(settings: InjectorSettings, index: int) -> InjectorSettings:
    settings.modules.pop(index)
    return settings


@tool
def set_module_enabled(selector: str, enable: bool) -> dict[str, Any]:
    """Tick or clear one row's checkbox."""
    index = _index_of(store().state, selector)
    _commit(lambda s: _toggle(s, index, enable))
    return {"ok": True, "selector": selector, "enable": enable}


def _toggle(settings: InjectorSettings, index: int, value: bool) -> InjectorSettings:
    settings.modules[index].enable = value
    return settings


@tool
def clear_modules() -> dict[str, Any]:
    """Empty the Inject List."""
    _commit(lambda s: _assign(s, modules=[]))
    return {"ok": True, "modules": []}


def _index_of(settings: InjectorSettings, selector: str) -> int:
    if selector.isdigit():
        index = int(selector)
        if not 0 <= index < len(settings.modules):
            raise ValueError(f"index {index} out of range")
        return index
    needle = selector.lower()
    for index, module in enumerate(settings.modules):
        if module.path.lower() == needle or module.name.lower() == needle:
            return index
    for index, module in enumerate(settings.modules):
        if needle in module.path.lower():
            return index
    raise ValueError(f"no module matches {selector!r}")
@tool
def set_method(method: str) -> dict[str, Any]:
    """Injection Method: standard | thread_hijacking | ldrloaddll | ldrploaddll | manual_map."""
    parsed = InjectionMethod.parse(int(method) if method.isdigit() else method)
    _commit(lambda s: _assign(s, method=parsed))
    return {"ok": True, "value": int(parsed), "label": parsed.label}


@tool
def set_options(
    auto_inject: bool | None = None,
    close_on_inject: bool | None = None,
    stealth_inject: bool | None = None,
    erase_pe: bool | None = None,
    hide_module: bool | None = None,
    inject_delay: int | None = None,
    delay_between: int | None = None,
) -> dict[str, Any]:
    """Injection Options and Post-Inject Options in one call. None leaves a field alone."""
    changes: dict[str, Any] = {}
    for key, value in {
        "auto_inject": auto_inject,
        "close_on_inject": close_on_inject,
        "stealth_inject": stealth_inject,
        "erase_pe": erase_pe,
        "hide_module": hide_module,
    }.items():
        if value is not None:
            changes[key] = bool(value)
    if inject_delay is not None:
        changes["delay"] = max(0, int(inject_delay))
    if delay_between is not None:
        changes["delay_between"] = max(0, int(delay_between))

    settings = _commit(lambda s: _assign(s, **changes))
    return {"ok": True, "settings": settings.to_dict()}


@tool
def set_scramble(
    preset: str | None = None,
    enable: list[str] | None = None,
    disable: list[str] | None = None,
) -> dict[str, Any]:
    """Scrambling Options. Preset: none | basic | standard | extreme | custom.

    Individual flags use snake_case names: scramble_header_fields, remove_useless_data,
    insert_extra_sections, shift_section_data, modify_assembly_code, rename_sections,
    shift_section_memory, strip_section_characteristics, create_new_entrypoint,
    modify_import_table, remove_debug_data, move_relocation_table,
    create_fake_debug_directory.
    """

    def mutate(settings: InjectorSettings) -> InjectorSettings:
        if preset:
            settings.scramble = ScrambleOptions.from_preset(preset)
        for name in enable or []:
            setattr(settings.scramble, _flag(name), True)
        for name in disable or []:
            setattr(settings.scramble, _flag(name), False)
        return settings

    settings = _commit(mutate)
    return {
        "ok": True,
        "preset": settings.scramble.preset,
        "flags": settings.scramble.to_dict(),
    }


def _flag(name: str) -> str:
    key = name.replace("-", "_").lower()
    if key not in ScrambleOptions.FLAGS:
        raise ValueError(f"unknown scramble flag {name!r}")
    return key


@tool
def set_advanced(
    hide_threads_from_debugger: bool | None = None,
    manually_map_imports: bool | None = None,
    disable_exception_support: bool | None = None,
    disable_seh_handler_validation: bool | None = None,
) -> dict[str, Any]:
    """Advanced Settings dialog: debugger hiding and manual-map behaviour."""

    def mutate(settings: InjectorSettings) -> InjectorSettings:
        advanced = settings.advanced
        if hide_threads_from_debugger is not None:
            advanced.hide_threads_from_debugger = bool(hide_threads_from_debugger)
        if manually_map_imports is not None:
            advanced.manually_map_imports = bool(manually_map_imports)
        if disable_exception_support is not None:
            advanced.disable_exception_support = bool(disable_exception_support)
        if disable_seh_handler_validation is not None:
            advanced.disable_seh_handler_validation = bool(disable_seh_handler_validation)
        return settings

    settings = _commit(mutate)
    return {"ok": True, "advanced": settings.advanced.to_dict()}


@tool
def set_theme(text_color: str | None = None, background1: str | None = None,
              background2: str | None = None) -> dict[str, Any]:
    """Theme Options: .NET colour names (White, DodgerBlue, DeepSkyBlue, ...)."""
    changes: dict[str, str] = {}
    for key, value in {
        "text_color": text_color,
        "background1": background1,
        "background2": background2,
    }.items():
        if value:
            match = next((c for c in NAMED_COLORS if c.lower() == value.lower()), None)
            if match is None:
                raise ValueError(f"unknown colour {value!r}")
            changes[key] = match
    settings = _commit(lambda s: _assign(s, **changes))
    return {
        "ok": True,
        "theme": {
            "text_color": settings.text_color,
            "background1": settings.background1,
            "background2": settings.background2,
        },
    }
@tool
def validate_injection(pid: int | None = None, process_name: str | None = None) -> dict[str, Any]:
    """Preflight: target running, bitness match, every DLL loadable."""
    settings = store().state
    target = process_name or settings.process_name
    matches = resolve_target(name=target, pid=pid)
    problems: list[str] = []
    if not matches:
        problems.append(f"target not running: {target or '<unset>'}")
    if not settings.enabled_modules():
        problems.append("inject list is empty or fully unticked")

    bitness = matches[0].bitness if matches else 0
    checks = [pe.validate_for_injection(m.path, bitness or None) for m in settings.enabled_modules()]
    for check in checks:
        problems.extend(f"{Path(check['path']).name}: {p}" for p in check["problems"])

    return {
        "ok": not problems,
        "target": target,
        "target_running": bool(matches),
        "target_bitness": bitness,
        "modules": checks,
        "problems": problems,
    }


@tool
def plan_injection(pid: int | None = None, process_name: str | None = None) -> dict[str, Any]:
    """Exactly what run_injection would do, without touching the target."""
    settings = store().state
    target = process_name or settings.process_name
    matches = resolve_target(name=target, pid=pid)
    return {
        "ok": bool(matches) and bool(settings.enabled_modules()),
        "method": settings.method.label,
        "pid": matches[0].pid if matches else None,
        "process": matches[0].name if matches else None,
        "bitness": matches[0].bitness if matches else None,
        "modules": [m.path for m in settings.enabled_modules()],
        "erase_pe": settings.erase_pe,
        "hide_module": settings.hide_module,
        "hide_threads": settings.advanced.hide_threads_from_debugger,
        "delay": settings.delay,
        "delay_between": settings.delay_between,
    }


@tool
def run_injection(
    confirm: bool = False,
    pid: int | None = None,
    process_name: str | None = None,
) -> dict[str, Any]:
    """Inject every ticked DLL. Requires confirm=True because it executes code
    inside the target process."""
    if not confirm:
        return {
            "ok": False,
            "error": "refused: pass confirm=True to execute the inject list",
            "plan": plan_injection(pid=pid, process_name=process_name),
        }

    settings = store().state
    target = process_name or settings.process_name
    matches = resolve_target(name=target, pid=pid)
    if not matches:
        raise ValueError(f"target not running: {target or '<unset>'}")
    if len(matches) > 1 and not pid:
        raise ValueError(f"{len(matches)} processes named {target}; disambiguate with pid")

    report = native.apply_settings(matches[0].pid, settings)
    return report.to_dict()
@tool
def inspect_dll(path: str) -> dict[str, Any]:
    """Parse a PE: architecture, sections, imports, directories."""
    return {"ok": True, "image": pe.parse_file(path).summary()}


@tool
def scramble_dll(source: str, output: str | None = None, preset: str | None = None,
                 seed: int | None = None) -> dict[str, Any]:
    """Apply the app's scrambling options to a DLL and write a new file."""
    options = ScrambleOptions.from_preset(preset) if preset else store().state.scramble
    target = output or str(
        Path(source).with_name(Path(source).stem + ".scrambled" + Path(source).suffix)
    )
    return scramble_core.scramble_file(source, target, options, seed=seed).to_dict()


@tool
def describe_scramble() -> dict[str, Any]:
    """Every scramble flag, whether it is enabled, and its effect."""
    return {
        "ok": True,
        "preset": store().state.scramble.preset,
        "flags": scramble_core.preview_transforms(store().state.scramble),
    }
@tool
def import_settings_xml(path: str | None = None) -> dict[str, Any]:
    """Load the app's real settings.xml into the session."""
    session = store()
    source = Path(path) if path else session.settings_xml
    settings = read_settings(source)
    session.reset(settings)
    session.save()
    return {"ok": True, "source": str(source), "settings": settings.to_dict()}


@tool
def export_settings_xml(path: str | None = None) -> dict[str, Any]:
    """Write the session into a settings.xml the application will read on launch."""
    session = store()
    target = Path(path) if path else session.settings_xml
    tag = discover_root_tag(target)
    write_settings(session.state, target, root_tag=tag)
    return {"ok": True, "path": str(target), "root_tag": tag}
@tool
def preview_state() -> dict[str, Any]:
    """Window-level snapshot: process field, inject list, method, theme."""
    settings = store().state
    return {
        "ok": True,
        "window": "Extreme Injector v3.7.3",
        "process_name": settings.process_name,
        "inject_list": [
            {"index": index, "enable": module.enable, "name": module.name}
            for index, module in enumerate(settings.modules)
        ],
        "method": settings.method.label,
        "scramble_preset": settings.scramble.preset,
        "post_inject": {"erase_pe": settings.erase_pe, "hide_module": settings.hide_module},
        "theme": {
            "text_color": settings.text_color,
            "background1": settings.background1,
            "background2": settings.background2,
        },
    }


def main() -> None:
    """Run the stdio transport and leave with a clean status.

    The client owns the pipe: once it closes, interpreter teardown can raise on
    the dead stream, so the process exits directly instead of unwinding.
    """
    import logging
    import os

    logging.getLogger("mcp").setLevel(logging.WARNING)
    try:
        mcp.run(transport="stdio")
    except (BrokenPipeError, ConnectionResetError, EOFError, KeyboardInterrupt):
        pass
    finally:
        os._exit(0)


if __name__ == "__main__":  # pragma: no cover
    main()
