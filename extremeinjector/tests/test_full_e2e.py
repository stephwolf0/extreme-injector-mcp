"""End-to-end coverage: drives the real CLI through subprocesses."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from extremeinjector.core import pe
from extremeinjector.core.settings_xml import read_settings
from extremeinjector.tests._fixture import build_minimal_dll

WINDOWS = sys.platform == "win32"
CONSOLE_SCRIPT = "extremeinjector"
APP_DIR = Path(r"C:\Users\DOMAINE\Desktop\X-Alpha\Files\Extreme Injector v3")
SHIPPED_SETTINGS = APP_DIR / "settings.xml"


def _resolve_cli() -> list[str]:
    force = os.environ.get("EXTREMEINJECTOR_FORCE_INSTALLED") == "1"
    if force:
        found = shutil.which(CONSOLE_SCRIPT)
        assert found, "EXTREMEINJECTOR_FORCE_INSTALLED=1 but the console script is not on PATH"
        return [found]
    found = shutil.which(CONSOLE_SCRIPT)
    if found:
        return [found]
    return [sys.executable, "-m", "extremeinjector"]


def run_cli(args: list[str], session: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["EXTREMEINJECTOR_SESSION"] = str(session)
    command = _resolve_cli() + ["--json"] + args
    return subprocess.run(command, capture_output=True, text=True, env=env, timeout=180)


def payload(result: subprocess.CompletedProcess) -> dict:
    assert result.stdout.strip(), f"no stdout; stderr={result.stderr}"
    return json.loads(result.stdout)


@pytest.fixture()
def session(tmp_path: Path) -> Path:
    return tmp_path / "state" / "session.json"


@pytest.fixture()
def workspace(tmp_path: Path) -> Path:
    return tmp_path


# ---- basics ------------------------------------------------------------
def test_info_reports_shipped_application(session):
    data = payload(run_cli(["info"], session))
    assert data["ok"] is True
    if APP_DIR.is_dir():
        assert data["executable_exists"] is True
        assert data["settings_xml_exists"] is True
    assert len(data["methods"]) == 5
    assert len(data["scramble_flags"]) == 13


@pytest.mark.skipif(not SHIPPED_SETTINGS.is_file(), reason="shipped settings.xml not present")
def test_import_shipped_settings(session):
    data = payload(run_cli(["session", "import-xml"], session))
    assert data["ok"] is True
    assert data["settings"]["process_name"] == "HD-Player.exe"
    assert len(data["settings"]["modules"]) >= 1
    assert data["settings"]["method_label"] == "Standard Injection"


def test_method_persists(session):
    data = payload(run_cli(["config", "method", "manual_map"], session))
    assert data["method"] == 4
    shown = payload(run_cli(["config", "show"], session))
    assert shown["settings"]["method_label"] == "Manual Map"


def test_scramble_preset_persists(session):
    data = payload(run_cli(["config", "scramble", "--preset", "extreme"], session))
    assert data["preset"] == "Extreme"
    assert all(data["flags"].values())


def test_options_and_theme(session):
    payload(run_cli(["config", "set", "erase_pe", "true"], session))
    payload(run_cli(["config", "set", "delay", "250"], session))
    payload(run_cli(["config", "theme", "--text", "Gold", "--bg1", "MidnightBlue"], session))
    shown = payload(run_cli(["config", "show"], session))["settings"]
    assert shown["erase_pe"] is True
    assert shown["delay"] == 250
    assert shown["text_color"] == "Gold"
    assert shown["background1"] == "MidnightBlue"


def test_module_add_and_list(session, workspace):
    dll = workspace / "sample.dll"
    dll.write_bytes(build_minimal_dll())
    added = payload(run_cli(["module", "add", str(dll)], session))
    assert added["added"] == [str(dll)]

    listed = payload(run_cli(["module", "list"], session))
    assert listed["count"] == 1
    assert listed["modules"][0]["enable"] is True

    payload(run_cli(["module", "disable", "0"], session))
    assert payload(run_cli(["module", "list"], session))["modules"][0]["enable"] is False

    payload(run_cli(["module", "remove", "0"], session))
    assert payload(run_cli(["module", "list"], session))["count"] == 0


def test_module_add_rejects_missing_file(session, workspace):
    result = run_cli(["module", "add", str(workspace / "nope.dll")], session)
    assert result.returncode != 0


# ---- settings.xml bridge ----------------------------------------------
def test_export_settings_xml(session, workspace):
    payload(run_cli(["config", "method", "thread_hijacking"], session))
    payload(run_cli(["config", "set", "process_name", "HD-Player.exe"], session))
    target = workspace / "out" / "settings.xml"
    data = payload(run_cli(["session", "export-xml", "--path", str(target)], session))
    assert data["ok"] is True
    restored = read_settings(target)
    assert restored.process_name == "HD-Player.exe"
    assert int(restored.method) == 1


# ---- scrambling --------------------------------------------------------
def test_scramble_run_produces_valid_pe(session, workspace):
    source = workspace / "in.dll"
    source.write_bytes(build_minimal_dll())
    target = workspace / "out.dll"
    data = payload(
        run_cli(
            ["scramble", "run", str(source), str(target), "--preset", "standard", "--seed", "5"],
            session,
        )
    )
    assert data["applied"]
    assert Path(data["output"]).is_file()
    image = pe.parse_file(target)
    assert image.sections


def test_scramble_preview(session, workspace):
    source = workspace / "in.dll"
    source.write_bytes(build_minimal_dll())
    data = payload(run_cli(["scramble", "preview", str(source)], session))
    assert data["image"]["architecture"] == "x86"
    assert data["image"]["sections"]


# ---- injection preflight ----------------------------------------------
def test_validate_without_target_reports_reason(session):
    data = payload(run_cli(["inject", "validate"], session))
    assert data["ok"] is False
    assert data["problems"]
    assert "not running" in data["problems"][0]


def test_plan_lists_modules(session, workspace):
    dll = workspace / "sample.dll"
    dll.write_bytes(build_minimal_dll())
    payload(run_cli(["module", "add", str(dll)], session))
    data = payload(run_cli(["inject", "plan"], session))
    assert dll.as_posix() in [Path(p).as_posix() for p in data["plan"]["modules"]]


# ---- session history ---------------------------------------------------
def test_undo_reverts_last_mutation(session):
    payload(run_cli(["config", "set", "delay", "900"], session))
    assert payload(run_cli(["config", "show"], session))["settings"]["delay"] == 900
    payload(run_cli(["session", "undo"], session))
    assert payload(run_cli(["config", "show"], session))["settings"]["delay"] == 0


def test_preview_snapshot(session, workspace):
    dll = workspace / "sample.dll"
    dll.write_bytes(build_minimal_dll())
    payload(run_cli(["module", "add", str(dll)], session))
    data = payload(run_cli(["preview"], session))
    assert data["window"].startswith("Extreme Injector")
    assert data["inject_list"][0]["name"] == "sample.dll"
