"""Command-line interface for Extreme Injector v3.

One-shot subcommands for agents, a stateful REPL for humans, `--json` on every
path. Mutations auto-save the session; `--dry-run` reports without touching it.
"""

from __future__ import annotations

import json
import os
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import click

from .core import native, pe, scramble as scramble_core
from .core.models import (
    BOOL_FIELDS,
    INT_FIELDS,
    AdvancedOptions,
    InjectModule,
    InjectionMethod,
    InjectorSettings,
    NAMED_COLORS,
    ScrambleOptions,
)
from .core.processes import list_processes, module_list, resolve_target
from .core.session import SessionError, SessionStore
from .core.settings_xml import SettingsXmlError, discover_root_tag, read_settings, write_settings
from .utils.repl_skin import Skin

VERSION = "1.0.6"
SKIN = Skin(name="extremeinjector", version=VERSION)


@dataclass
class Context:
    store: SessionStore
    json_output: bool = False
    dry_run: bool = False
    last_result: dict[str, Any] = field(default_factory=dict)


def _ctx() -> Context:
    ctx = click.get_current_context()
    return ctx.ensure_object(Context)


def emit(payload: dict[str, Any], title: str = "", rows: "list[tuple[str, Any]] | None" = None) -> None:
    """Print JSON or a human table depending on `--json`."""
    ctx = _ctx()
    if ctx.json_output:
        click.echo(json.dumps(payload, indent=2, default=str))
        return
    if title and rows:
        SKIN.table(title, ["field", "value"], rows)
    elif title:
        SKIN.print(title)


def fail(message: str, code: int = 1) -> None:
    ctx = _ctx()
    if ctx.json_output:
        click.echo(json.dumps({"ok": False, "error": message}, indent=2))
    else:
        SKIN.error(message)
    raise SystemExit(code)


def _settings() -> InjectorSettings:
    return _ctx().store.state


def _commit(mutator: Callable[[InjectorSettings], InjectorSettings]) -> InjectorSettings:
    ctx = _ctx()
    if ctx.dry_run:
        return mutator(ctx.store.state.clone())
    store = ctx.store
    store.apply(mutator)
    store.save()
    return store.state


@click.group(
    invoke_without_command=True,
    context_settings={"help_option_names": ["-h", "--help"]},
)
@click.option("--session", "session_path", type=click.Path(dir_okay=False), default=None,
              help="Session JSON path (default: %LOCALAPPDATA%).")
@click.option("--app-dir", "app_dir", type=click.Path(file_okay=False), default=None,
              help="Directory holding Extreme Injector v3.exe and settings.xml.")
@click.option("--json", "json_output", is_flag=True, help="Machine-readable output.")
@click.option("--dry-run", "dry_run", is_flag=True, help="Report changes without persisting.")
@click.version_option(VERSION, prog_name="extremeinjector")
@click.pass_context
def cli(ctx: click.Context, session_path: str | None, app_dir: str | None,
        json_output: bool, dry_run: bool) -> None:
    """Drive Extreme Injector v3 from an agent: stateful, JSON-capable, headless."""
    store = SessionStore(path=session_path, app_dir=app_dir)
    try:
        store.load()
    except SessionError as exc:
        if json_output:
            click.echo(json.dumps({"ok": False, "error": str(exc)}))
            raise SystemExit(1)
        SKIN.error(str(exc))
        raise SystemExit(1)
    ctx.obj = Context(store=store, json_output=json_output, dry_run=dry_run)
    if ctx.invoked_subcommand is None:
        repl.callback()  # type: ignore[attr-defined]


@cli.group()
def session() -> None:
    """Session lifecycle: state, persistence, undo/redo, settings.xml bridge."""


@session.command("show")
def session_show() -> None:
    """Print the full session state."""
    settings = _settings()
    store = _ctx().store
    payload = {
        "ok": True,
        "settings": settings.to_dict(),
        **store.history_summary(),
        "settings_xml": str(store.settings_xml),
        "settings_xml_exists": store.settings_xml.is_file(),
        "executable_exists": store.executable.is_file(),
    }
    if _ctx().json_output:
        click.echo(json.dumps(payload, indent=2, default=str))
        return
    SKIN.key_value(
        "state",
        [
            ("session", store.path),
            ("app dir", store.app_dir),
            ("target", settings.process_name or "<none>"),
            ("method", settings.method.label),
            ("modules", f"{len(settings.enabled_modules())}/{len(settings.modules)} enabled"),
            ("undo/redo", f"{store.history_summary()['undo_depth']}/"
                          f"{store.history_summary()['redo_depth']}"),
        ],
    )
    SKIN.table(
        "inject list",
        ["on", "dll"],
        [(("x" if m.enable else " "), m.path) for m in settings.modules] or [("-", "<empty>")],
    )


@session.command("reset")
def session_reset() -> None:
    """Clear the session back to defaults."""
    store = _ctx().store
    if not _ctx().dry_run:
        store.reset()
        store.save()
    emit({"ok": True, "reset": True, "dry_run": _ctx().dry_run}, "session reset")


@session.command("save")
def session_save() -> None:
    """Persist the current session."""
    path = _ctx().store.save()
    emit({"ok": True, "path": str(path)}, f"saved to {path}")


@session.command("import-xml")
@click.option("--path", "xml_path", type=click.Path(dir_okay=False), default=None)
def session_import_xml(xml_path: str | None) -> None:
    """Load the application's real settings.xml into the session."""
    store = _ctx().store
    source = Path(xml_path) if xml_path else store.settings_xml
    try:
        settings = read_settings(source)
    except SettingsXmlError as exc:
        fail(str(exc))
        return
    if not _ctx().dry_run:
        store.reset(settings)
        store.save()
    emit({"ok": True, "source": str(source), "settings": settings.to_dict()},
         f"imported {source}")


@session.command("export-xml")
@click.option("--path", "xml_path", type=click.Path(dir_okay=False), default=None)
def session_export_xml(xml_path: str | None) -> None:
    """Write the session into a settings.xml the application can read."""
    store = _ctx().store
    target = Path(xml_path) if xml_path else store.settings_xml
    tag = discover_root_tag(target)
    write_settings(store.state, target, root_tag=tag)
    emit({"ok": True, "path": str(target), "root_tag": tag}, f"wrote {target}")


@session.command("undo")
def session_undo() -> None:
    """Step the session back one mutation."""
    store = _ctx().store
    try:
        settings = store.undo()
    except SessionError as exc:
        fail(str(exc))
        return
    if not _ctx().dry_run:
        store.save()
    emit({"ok": True, "settings": settings.to_dict()}, "undo")


@session.command("redo")
def session_redo() -> None:
    """Step the session forward one mutation."""
    store = _ctx().store
    try:
        settings = store.redo()
    except SessionError as exc:
        fail(str(exc))
        return
    if not _ctx().dry_run:
        store.save()
    emit({"ok": True, "settings": settings.to_dict()}, "redo")


@cli.group()
def process() -> None:
    """Process discovery and target selection."""


@process.command("list")
@click.option("--filter", "name_filter", default=None, help="Substring match on process name.")
@click.option("--limit", default=50, show_default=True)
def process_list(name_filter: str | None, limit: int) -> None:
    """List candidate target processes."""
    rows = [p.to_dict() for p in list_processes(name_filter, limit)]
    if _ctx().json_output:
        click.echo(json.dumps({"ok": True, "count": len(rows), "processes": rows}, indent=2))
        return
    SKIN.table("processes", ["pid", "name", "exe"],
               [(r["pid"], r["name"], r["exe"] or "") for r in rows])


@process.command("find")
@click.argument("name")
def process_find(name: str) -> None:
    """Resolve a process name (or PID) the way the Select dialog does."""
    matches = resolve_target(name=name)
    if not matches and name.isdigit():
        matches = resolve_target(pid=int(name))
    rows = [m.to_dict() for m in matches]
    emit({"ok": bool(rows), "count": len(rows), "matches": rows}, f"{len(rows)} match(es)")


@process.command("modules")
@click.argument("pid", type=int)
def process_modules(pid: int) -> None:
    """List modules loaded in a live process."""
    rows = module_list(pid)
    emit({"ok": True, "pid": pid, "count": len(rows), "modules": rows}, f"{len(rows)} modules")


@process.command("info")
@click.argument("pid", type=int)
def process_info(pid: int) -> None:
    """Bitness and identity for a PID."""
    from .core.processes import bitness_of

    matches = resolve_target(pid=pid)
    payload = {
        "ok": bool(matches),
        "pid": pid,
        "bitness": bitness_of(pid),
        "process": matches[0].to_dict() if matches else None,
    }
    emit(payload, f"pid {pid}")


@cli.group(name="module")
def module_group() -> None:
    """Inject-list management: what the grid holds and which rows are ticked."""


@module_group.command("list")
def module_list_cmd() -> None:
    """Show the inject list."""
    modules = [m.to_dict() for m in _settings().modules]
    emit({"ok": True, "count": len(modules), "modules": modules}, "inject list")


@module_group.command("add")
@click.argument("paths", nargs=-1, required=True, type=click.Path())
@click.option("--disabled", is_flag=True, help="Add rows with the checkbox cleared.")
def module_add(paths: tuple[str, ...], disabled: bool) -> None:
    """Add one or more DLLs to the inject list."""
    added = []

    def mutate(settings: InjectorSettings) -> InjectorSettings:
        for raw in paths:
            path = str(Path(raw).expanduser())
            if not Path(path).is_file():
                raise click.ClickException(f"dll not found: {path}")
            settings = settings.with_module(InjectModule(path=path, enable=not disabled))
            added.append(path)
        return settings

    _commit(mutate)
    emit({"ok": True, "added": added}, f"added {len(added)} module(s)")


@module_group.command("remove")
@click.argument("selector")
def module_remove(selector: str) -> None:
    """Remove a row by index or path/name."""
    state = _settings()
    index = _match_index(state, selector)
    path = state.modules[index].path

    def mutate(settings: InjectorSettings) -> InjectorSettings:
        settings.modules.pop(index)
        return settings

    _commit(mutate)
    emit({"ok": True, "removed": path}, f"removed {path}")


@module_group.command("enable")
@click.argument("selector")
def module_enable(selector: str) -> None:
    """Tick a row."""
    _set_enabled(selector, True)


@module_group.command("disable")
@click.argument("selector")
def module_disable(selector: str) -> None:
    """Clear a row's checkbox."""
    _set_enabled(selector, False)


def _set_enabled(selector: str, value: bool) -> None:
    state = _settings()
    index = _match_index(state, selector)
    path = state.modules[index].path

    def mutate(settings: InjectorSettings) -> InjectorSettings:
        settings.modules[index].enable = value
        return settings

    _commit(mutate)
    emit({"ok": True, "path": path, "enable": value}, f"{'ticked' if value else 'cleared'} {path}")


@module_group.command("clear")
def module_clear() -> None:
    """Empty the inject list."""

    def mutate(settings: InjectorSettings) -> InjectorSettings:
        settings.modules = []
        return settings

    _commit(mutate)
    emit({"ok": True, "cleared": True}, "inject list cleared")


def _match_index(settings: InjectorSettings, selector: str) -> int:
    if selector.isdigit():
        index = int(selector)
        if 0 <= index < len(settings.modules):
            return index
        fail(f"index {index} out of range (0..{len(settings.modules) - 1})")
    needle = selector.lower()
    for index, module in enumerate(settings.modules):
        if module.path.lower() == needle or module.name.lower() == needle:
            return index
    for index, module in enumerate(settings.modules):
        if needle in module.path.lower():
            return index
    fail(f"no module matches {selector!r}")
    raise SystemExit(1)


@cli.group()
def config() -> None:
    """Injection method, injection options, post-inject options, theme."""


@config.command("show")
def config_show() -> None:
    """Dump every setting the Settings dialog exposes."""
    settings = _settings()
    payload = settings.to_dict()
    if _ctx().json_output:
        click.echo(json.dumps({"ok": True, "settings": payload}, indent=2))
        return
    SKIN.table(
        "settings",
        ["group", "option", "value"],
        [
            ("Injection Method", "method", settings.method.label),
            ("Injection Options", "auto inject", settings.auto_inject),
            ("Injection Options", "close on inject", settings.close_on_inject),
            ("Injection Options", "stealth inject", settings.stealth_inject),
            ("Injection Options", "inject delay", f"{settings.delay} ms"),
            ("Injection Options", "delay between", f"{settings.delay_between} ms"),
            ("Post-Inject", "erase PE", settings.erase_pe),
            ("Post-Inject", "hide module", settings.hide_module),
            ("Scrambling", "preset", settings.scramble.preset),
            ("Advanced", "hide threads from debugger", settings.advanced.hide_threads_from_debugger),
            ("Advanced", "manually map imports", settings.advanced.manually_map_imports),
            ("Advanced", "disable exception support", settings.advanced.disable_exception_support),
            ("Advanced", "disable SEH validation", settings.advanced.disable_seh_handler_validation),
            ("Theme", "text colour", settings.text_color),
            ("Theme", "background 1", settings.background1),
            ("Theme", "background 2", settings.background2),
        ],
    )


@config.command("set")
@click.argument("key")
@click.argument("value")
def config_set(key: str, value: str) -> None:
    """Set one option: auto_inject, close_on_inject, stealth_inject, erase_pe,
    hide_module, delay, delay_between, process_name, or a theme colour."""
    key = key.replace("-", "_").lower()
    if key not in INT_FIELDS | BOOL_FIELDS | {"process_name", "text_color", "background1", "background2"}:
        fail(f"unknown key {key!r}")
        return

    def mutate(settings: InjectorSettings) -> InjectorSettings:
        if key in BOOL_FIELDS:
            setattr(settings, key, _as_bool(value))
        elif key in INT_FIELDS:
            setattr(settings, key, max(0, int(value)))
        elif key in {"text_color", "background1", "background2"}:
            setattr(settings, key, _colour(value))
        else:
            settings.process_name = value
        return settings

    settings = _commit(mutate)
    emit({"ok": True, "key": key, "value": getattr(settings, key)}, f"{key} = {value}")


@config.command("method")
@click.argument("method")
def config_method(method: str) -> None:
    """Select the injection method by name, alias or 0-4."""
    try:
        parsed = InjectionMethod.parse(int(method) if method.isdigit() else method)
    except ValueError as exc:
        fail(str(exc))
        return
    settings = _commit(lambda current: _replace(current, method=parsed))
    emit({"ok": True, "method": int(parsed), "label": parsed.label}, f"method = {parsed.label}")


@config.command("scramble")
@click.option("--preset", default=None, help="none | basic | standard | extreme | custom")
@click.option("--enable", "enable", multiple=True, help="Enable one scramble flag.")
@click.option("--disable", "disable", multiple=True, help="Disable one scramble flag.")
@click.option("--list", "list_flags", is_flag=True, help="List every scramble flag.")
def config_scramble(preset: "str | None", enable: tuple[str, ...],
                    disable: tuple[str, ...], list_flags: bool) -> None:
    """Scrambling Options, including the 13 Advanced flags."""
    if list_flags:
        rows = scramble_core.preview_transforms(_settings().scramble)
        emit({"ok": True, "flags": rows}, "scramble flags")
        return

    def mutate(settings: InjectorSettings) -> InjectorSettings:
        if preset:
            settings.scramble = ScrambleOptions.from_preset(preset)
        for name in enable:
            key = _flag(name)
            setattr(settings.scramble, key, True)
        for name in disable:
            key = _flag(name)
            setattr(settings.scramble, key, False)
        return settings

    settings = _commit(mutate)
    emit(
        {"ok": True, "preset": settings.scramble.preset, "flags": settings.scramble.to_dict()},
        f"scramble preset = {settings.scramble.preset}",
    )


@config.command("advanced")
@click.option("--hide-from-debugger", "hide", flag_value=True, default=None)
@click.option("--no-hide-from-debugger", "hide", flag_value=False)
@click.option("--map-imports", "imports", flag_value=True, default=None)
@click.option("--no-map-imports", "imports", flag_value=False)
@click.option("--disable-exceptions", "exceptions", flag_value=True, default=None)
@click.option("--enable-exceptions", "exceptions", flag_value=False)
@click.option("--disable-seh", "seh", flag_value=True, default=None)
@click.option("--enable-seh", "seh", flag_value=False)
def config_advanced(hide: "bool | None", imports: "bool | None",
                    exceptions: "bool | None", seh: "bool | None") -> None:
    """Advanced Settings dialog: debugger hiding and manual-map behaviour."""

    def mutate(settings: InjectorSettings) -> InjectorSettings:
        advanced = settings.advanced
        if hide is not None:
            advanced.hide_threads_from_debugger = hide
        if imports is not None:
            advanced.manually_map_imports = imports
        if exceptions is not None:
            advanced.disable_exception_support = exceptions
        if seh is not None:
            advanced.disable_seh_handler_validation = seh
        return settings

    settings = _commit(mutate)
    emit({"ok": True, "advanced": settings.advanced.to_dict()}, "advanced updated")


@config.command("theme")
@click.option("--text", default=None)
@click.option("--bg1", default=None)
@click.option("--bg2", default=None)
def config_theme(text: "str | None", bg1: "str | None", bg2: "str | None") -> None:
    """Theme Options: text colour and the two background colours."""

    def mutate(settings: InjectorSettings) -> InjectorSettings:
        if text:
            settings.text_color = _colour(text)
        if bg1:
            settings.background1 = _colour(bg1)
        if bg2:
            settings.background2 = _colour(bg2)
        return settings

    settings = _commit(mutate)
    emit(
        {
            "ok": True,
            "text_color": settings.text_color,
            "background1": settings.background1,
            "background2": settings.background2,
        },
        "theme updated",
    )


def _replace(settings: InjectorSettings, **changes: Any) -> InjectorSettings:
    for key, value in changes.items():
        setattr(settings, key, value)
    return settings


def _flag(name: str) -> str:
    key = name.replace("-", "_").lower()
    if key not in ScrambleOptions.FLAGS:
        fail(f"unknown scramble flag {name!r}; run `config scramble --list`")
        raise SystemExit(1)
    return key


def _as_bool(value: str) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on", "y"}


def _colour(value: str) -> str:
    for name in NAMED_COLORS:
        if name.lower() == value.lower():
            return name
    fail(f"unknown colour {value!r}; expected a .NET colour name such as White or DodgerBlue")
    raise SystemExit(1)


@cli.group()
def inject() -> None:
    """Preflight and execution."""


@inject.command("validate")
@click.option("--pid", type=int, default=None)
@click.option("--name", "process_name", default=None)
def inject_validate(pid: "int | None", process_name: "str | None") -> None:
    """Check target bitness and every DLL in the inject list."""
    settings = _settings()
    target_name = process_name or settings.process_name
    matches = resolve_target(name=target_name, pid=pid)
    problems: list[str] = []
    if not matches:
        problems.append(f"target not running: {target_name or '<unset>'}")
    target_bitness = matches[0].bitness if matches else 0

    checks = []
    for module in settings.enabled_modules():
        checks.append(pe.validate_for_injection(module.path, target_bitness or None))
    if not settings.enabled_modules():
        problems.append("inject list is empty or fully unticked")
    for check in checks:
        problems.extend(f"{Path(check['path']).name}: {p}" for p in check["problems"])

    payload = {
        "ok": not problems,
        "target": target_name,
        "target_running": bool(matches),
        "target_bitness": target_bitness,
        "matches": [m.to_dict() for m in matches],
        "modules": checks,
        "problems": problems,
    }
    if _ctx().json_output:
        click.echo(json.dumps(payload, indent=2, default=str))
        return
    SKIN.table(
        "validation",
        ["dll", "arch", "bitness", "entry", "ok"],
        [
            (
                Path(c["path"]).name,
                c.get("architecture", "?"),
                c.get("bitness", "?"),
                c.get("entry_point_rva", "?"),
                c["ok"],
            )
            for c in checks
        ],
    )
    for problem in problems:
        SKIN.error(problem)


@inject.command("run")
@click.option("--pid", type=int, default=None)
@click.option("--name", "process_name", default=None)
@click.option("--dry-run", "dry", is_flag=True, help="Print the plan without injecting.")
def inject_run(pid: "int | None", process_name: "str | None", dry: bool) -> None:
    """Inject every ticked DLL into the target."""
    settings = _settings()
    target_name = process_name or settings.process_name
    matches = resolve_target(name=target_name, pid=pid)

    if dry or _ctx().dry_run:
        emit(
            {
                "ok": bool(matches) and bool(settings.enabled_modules()),
                "dry_run": True,
                "plan": _build_plan(settings, matches, target_name),
            },
            "plan",
        )
        return

    if not matches:
        fail(f"target not running: {target_name or '<unset>'}")
        return
    if len(matches) > 1:
        fail(f"{len(matches)} processes named {target_name}; narrow with --pid")
        return

    target = matches[0]
    report = native.apply_settings(target.pid, settings)
    _ctx().last_result = report.to_dict()
    if _ctx().json_output:
        click.echo(json.dumps(report.to_dict(), indent=2, default=str))
    else:
        SKIN.table(
            "injection",
            ["step", "detail"],
            [(s["step"], s["detail"]) for s in report.steps],
        )
        if report.ok:
            SKIN.success(f"injected {len(report.modules)} module(s) into {target.name} "
                         f"in {report.elapsed_ms:.0f} ms")
        else:
            SKIN.error(report.error or "injection failed")
    if not report.ok:
        raise SystemExit(1)


def _build_plan(settings: InjectorSettings, matches: list, target_name: str) -> dict[str, Any]:
    return {
        "target": target_name or "<unset>",
        "target_running": bool(matches),
        "pid": matches[0].pid if matches else None,
        "process": matches[0].name if matches else None,
        "bitness": matches[0].bitness if matches else None,
        "method": settings.method.label,
        "modules": [m.path for m in settings.enabled_modules()],
        "erase_pe": settings.erase_pe,
        "hide_module": settings.hide_module,
        "hide_threads": settings.advanced.hide_threads_from_debugger,
        "delay": settings.delay,
        "delay_between": settings.delay_between,
    }


@inject.command("plan")
@click.option("--pid", type=int, default=None)
@click.option("--name", "process_name", default=None)
def inject_plan(pid: "int | None", process_name: "str | None") -> None:
    """Everything `inject run` would do, without touching the target."""
    settings = _settings()
    target_name = process_name or settings.process_name
    matches = resolve_target(name=target_name, pid=pid)
    plan = _build_plan(settings, matches, target_name)
    payload_out = {
        "ok": bool(matches) and bool(settings.enabled_modules()),
        "dry_run": True,
        "plan": plan,
    }
    if _ctx().json_output:
        click.echo(json.dumps(payload_out, indent=2, default=str))
        return
    SKIN.key_value(
        "plan",
        [
            ("target", plan["target"]),
            ("running", plan["target_running"]),
            ("method", plan["method"]),
            ("modules", len(plan["modules"])),
        ],
    )


@cli.group()
def scramble() -> None:
    """DLL scrambling â€” the app's 13 PE transforms."""


@scramble.command("explain")
def scramble_explain() -> None:
    """Show every scramble flag and its effect."""
    rows = scramble_core.preview_transforms(_settings().scramble)
    emit({"ok": True, "flags": rows}, "scramble flags")


@scramble.command("run")
@click.argument("source", type=click.Path(dir_okay=False))
@click.argument("output", required=False, type=click.Path(dir_okay=False))
@click.option("--preset", default=None)
@click.option("--seed", type=int, default=None)
def scramble_run(source: str, output: "str | None", preset: "str | None", seed: "int | None") -> None:
    """Apply the selected scrambling options to a DLL."""
    options = ScrambleOptions.from_preset(preset) if preset else _settings().scramble
    target = output or str(Path(source).with_name(Path(source).stem + ".scrambled" + Path(source).suffix))
    try:
        result = scramble_core.scramble_file(source, target, options, seed=seed)
    except (ValueError, pe.PeError) as exc:
        fail(str(exc))
        return
    emit(result.to_dict(), f"wrote {target}")


@scramble.command("preview")
@click.argument("source", type=click.Path(dir_okay=False))
def scramble_preview(source: str) -> None:
    """Inspect the PE a scramble would operate on."""
    try:
        image = pe.parse_file(source)
    except pe.PeError as exc:
        fail(str(exc))
        return
    payload = image.summary()
    if _ctx().json_output:
        click.echo(json.dumps({"ok": True, "image": payload}, indent=2))
        return
    SKIN.table("sections", ["name", "va", "vsize", "raw"],
               [(s["name"], f"0x{s['virtual_address']:X}", s["virtual_size"], s["raw_size"])
                for s in payload["sections"]])
    SKIN.info(f"{payload['architecture']} | base {payload['image_base']} | "
              f"entry {payload['entry_point_rva']} | {len(payload['imports'])} imports")


@cli.command("preview")
def preview() -> None:
    """Snapshot of the application window state: list, tick boxes, settings."""
    settings = _settings()
    payload = {
        "ok": True,
        "window": "Extreme Injector v3.7.3",
        "process_name": settings.process_name,
        "inject_list": [
            {"index": index, "enable": module.enable, "name": module.name}
            for index, module in enumerate(settings.modules)
        ],
        "methods": [{"value": int(m), "label": m.label} for m in InjectionMethod],
        "method": settings.method.label,
        "scramble_preset": settings.scramble.preset,
        "post_inject": {"erase_pe": settings.erase_pe, "hide_module": settings.hide_module},
        "theme": {
            "text_color": settings.text_color,
            "background1": settings.background1,
            "background2": settings.background2,
        },
    }
    if _ctx().json_output:
        click.echo(json.dumps(payload, indent=2))
        return
    SKIN.table(
        "inject list",
        ["#", "on", "dll"],
        [(item["index"], "x" if item["enable"] else " ", item["name"])
         for item in payload["inject_list"]] or [("-", "-", "<empty>")],
    )
    SKIN.info(f"process: {settings.process_name or '<unset>'} | method: {settings.method.label} | "
              f"scramble: {settings.scramble.preset}")


@cli.command("info")
def info() -> None:
    """Paths and capabilities of this toolkit."""
    store = _ctx().store
    payload = {
        "ok": True,
        "version": VERSION,
        "session": str(store.path),
        "app_dir": str(store.app_dir),
        "executable": str(store.executable),
        "executable_exists": store.executable.is_file(),
        "settings_xml": str(store.settings_xml),
        "settings_xml_exists": store.settings_xml.is_file(),
        "methods": [{"value": int(m), "label": m.label} for m in InjectionMethod],
        "scramble_flags": list(ScrambleOptions.FLAGS),
        "advanced": list(AdvancedOptions().__dict__),
        "python": sys.version.split()[0],
    }
    if _ctx().json_output:
        click.echo(json.dumps(payload, indent=2))
        return
    SKIN.key_value("runtime", [(k, v) for k, v in payload.items() if k != "ok"])


@cli.command("repl")
def repl() -> None:
    """Interactive shell. Every command is available without the prefix."""
    SKIN.print(SKIN.banner())
    history: list[str] = []
    while True:
        try:
            line = input(SKIN.prompt(_settings().method.label.split()[0].lower()))
        except (EOFError, KeyboardInterrupt):
            SKIN.print()
            return
        command = line.strip()
        if not command:
            continue
        if command in {"exit", "quit", "q"}:
            return
        if command in {"help", "?"}:
            SKIN.table(
                "commands",
                ["command"],
                [[name] for name in sorted(cli.commands)],
            )
            continue
        if command == "again":
            command = history[-1] if history else ""
            if not command:
                continue
        history.append(command)
        try:
            cli.main(
                args=shlex.split(command),
                prog_name="extremeinjector",
                standalone_mode=False,
                obj=_ctx(),
            )
        except SystemExit:
            continue
        except click.ClickException as exc:
            SKIN.error(exc.format_message())
        except Exception as exc:  # noqa: BLE001 - REPL must survive a bad command
            SKIN.error(f"{type(exc).__name__}: {exc}")


def main(argv: "list[str] | None" = None) -> None:
    cli.main(args=argv if argv is not None else sys.argv[1:], prog_name="extremeinjector")


if __name__ == "__main__":  # pragma: no cover
    main()
