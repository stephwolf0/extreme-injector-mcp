"""Unit coverage for the core engine."""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

import pytest

from extremeinjector.core import pe, scramble
from extremeinjector.core.models import (
    AdvancedOptions,
    InjectModule,
    InjectionMethod,
    InjectorSettings,
    ScrambleOptions,
)
from extremeinjector.core.processes import resolve_target
from extremeinjector.core.session import SessionError, SessionStore
from extremeinjector.core.settings_xml import read_settings, write_settings
from extremeinjector.tests._fixture import build_minimal_dll

WINDOWS = sys.platform == "win32"
SYSTEM_DLL = Path(r"C:\Windows\System32\version.dll")


# ---- models ------------------------------------------------------------
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("standard", InjectionMethod.STANDARD),
        ("Standard Injection", InjectionMethod.STANDARD),
        ("thread hijacking", InjectionMethod.THREAD_HIJACK),
        ("LdrLoadDll Stub", InjectionMethod.LDRLOADDLL),
        ("ldrploaddll", InjectionMethod.LDRPLOADDLL),
        ("manual_map", InjectionMethod.MANUAL_MAP),
        (4, InjectionMethod.MANUAL_MAP),
    ],
)
def test_method_parsing(value, expected):
    assert InjectionMethod.parse(value) is expected


def test_method_rejects_junk():
    with pytest.raises(ValueError):
        InjectionMethod.parse("teleport")


def test_scramble_presets():
    assert ScrambleOptions.from_preset("none").preset == "None"
    assert ScrambleOptions.from_preset("basic").preset == "Basic"
    assert ScrambleOptions.from_preset("standard").preset == "Standard"
    extreme = ScrambleOptions.from_preset("extreme")
    assert extreme.preset == "Extreme"
    assert all(getattr(extreme, name) for name in ScrambleOptions.FLAGS)
    assert len(ScrambleOptions.FLAGS) == 13

    custom = ScrambleOptions.from_preset("none")
    custom.rename_sections = True
    assert custom.preset == "Custom"


def test_settings_round_trip():
    settings = InjectorSettings(
        process_name="HD-Player.exe",
        method=InjectionMethod.MANUAL_MAP,
        delay=120,
        erase_pe=True,
        hide_module=True,
        advanced=AdvancedOptions(hide_threads_from_debugger=True, manually_map_imports=True),
        modules=[InjectModule(path=r"C:\x\a.dll", enable=False)],
    )
    restored = InjectorSettings.from_dict(json.loads(json.dumps(settings.to_dict())))
    assert restored.to_dict() == settings.to_dict()


def test_with_module_replaces_same_path():
    settings = InjectorSettings()
    settings = settings.with_module(InjectModule(path=r"C:\x\a.dll", enable=True))
    settings = settings.with_module(InjectModule(path=r"C:\X\A.DLL", enable=False))
    assert len(settings.modules) == 1
    assert settings.modules[0].enable is False


# ---- settings.xml ------------------------------------------------------
def test_settings_xml_round_trip(tmp_path):
    settings = InjectorSettings(
        process_name="HD-Player.exe",
        method=InjectionMethod.LDRPLOADDLL,
        delay=250,
        delay_between=50,
        stealth_inject=True,
        erase_pe=True,
        advanced=AdvancedOptions(disable_seh_handler_validation=True),
        modules=[InjectModule(path=r"C:\dlls\test.dll", enable=True)],
    )
    settings.scramble = ScrambleOptions.from_preset("standard")
    target = tmp_path / "settings.xml"
    write_settings(settings, target, root_tag="RandomisedRoot")
    restored = read_settings(target)
    assert restored.to_dict() == settings.to_dict()


def test_settings_xml_rejects_garbage(tmp_path):
    broken = tmp_path / "broken.xml"
    broken.write_bytes(b"not xml at all")
    with pytest.raises(Exception):
        read_settings(broken)


# ---- PE parser ---------------------------------------------------------
@pytest.mark.skipif(not WINDOWS, reason="needs a Windows system DLL")
def test_parse_system_dll():
    image = pe.parse_file(SYSTEM_DLL)
    assert image.architecture == "x64"
    assert image.bitness == 64
    assert image.sections
    assert image.imports


def test_parse_rejects_non_pe(tmp_path):
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"MZ" + b"\x00" * 200)
    with pytest.raises(pe.PeError):
        pe.parse_file(junk)


def test_parse_fixture_export():
    image = pe.parse_bytes(build_minimal_dll())
    assert image.architecture == "x86"
    assert image.directory_export[0] == 0x1000
    assert len(image.sections) == 1
    assert image.sections[0].executable


# ---- scrambler ---------------------------------------------------------
def test_scramble_all_options_on_fixture(tmp_path):
    source = tmp_path / "fixture.dll"
    source.write_bytes(build_minimal_dll())
    target = tmp_path / "out.dll"
    options = ScrambleOptions.from_preset("extreme")

    result = scramble.scramble_file(source, target, options, seed=1234)
    assert result.applied, result.skipped
    assert target.is_file()

    image = pe.parse_file(target)
    assert image.sections
    assert image.directory_import[0] != 0
    assert image.entry_point_rva >= 0x1000
    assert all(not s.name.startswith(".") for s in image.sections)


def test_scramble_is_deterministic_with_seed(tmp_path):
    source = tmp_path / "fixture.dll"
    source.write_bytes(build_minimal_dll())
    first = tmp_path / "a.dll"
    second = tmp_path / "b.dll"
    options = ScrambleOptions.from_preset("standard")
    scramble.scramble_file(source, first, options, seed=7)
    scramble.scramble_file(source, second, options, seed=7)
    assert first.read_bytes() == second.read_bytes()


@pytest.mark.skipif(not WINDOWS, reason="needs a Windows system DLL")
def test_shift_refuses_resource_images(tmp_path):
    source = tmp_path / "version.dll"
    source.write_bytes(SYSTEM_DLL.read_bytes())
    target = tmp_path / "shifted.dll"
    options = ScrambleOptions(shift_section_memory=True)

    result = scramble.scramble_file(source, target, options, seed=3)
    assert result.skipped
    assert result.skipped[0]["option"] == "shift_section_memory"
    assert "resource" in result.skipped[0]["reason"]
    pe.parse_file(target)


def test_scramble_writes_valid_imports_on_fixture(tmp_path):
    source = tmp_path / "fixture.dll"
    source.write_bytes(build_minimal_dll())
    target = tmp_path / "imp.dll"
    options = ScrambleOptions(modify_import_table=True, rename_sections=True)
    scramble.scramble_file(source, target, options, seed=11)
    image = pe.parse_file(target)
    import_rva, import_size = image.directory_import
    assert import_rva != 0
    descriptors = image.read_rva(import_rva, import_size)
    assert len(descriptors) >= 20


# ---- session -----------------------------------------------------------
def test_session_undo_redo(tmp_path):
    store = SessionStore(path=tmp_path / "state.json")
    store.apply(lambda s: _set_delay(s, 500))
    assert store.state.delay == 500
    store.undo()
    assert store.state.delay == 0
    store.redo()
    assert store.state.delay == 500


def test_session_undo_empty_raises(tmp_path):
    store = SessionStore(path=tmp_path / "state.json")
    with pytest.raises(SessionError):
        store.undo()


def test_session_persists(tmp_path):
    path = tmp_path / "state.json"
    store = SessionStore(path=path)
    store.apply(lambda s: _set_delay(s, 42))
    store.save()
    assert path.is_file()

    reloaded = SessionStore(path=path)
    reloaded.load()
    assert reloaded.state.delay == 42


def _set_delay(settings: InjectorSettings, value: int) -> InjectorSettings:
    settings.delay = value
    return settings


# ---- processes ---------------------------------------------------------
@pytest.mark.skipif(not WINDOWS, reason="needs Windows")
def test_resolve_live_process():
    matches = resolve_target(name="explorer.exe")
    assert matches
    assert matches[0].bitness in (32, 64)
