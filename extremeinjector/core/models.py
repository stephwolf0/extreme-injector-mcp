"""Canonical state model for Extreme Injector v3.

Every field maps 1:1 onto a control or a `settings.xml` node observed in the
shipped application (v3.7.3). The enum order below is the combo-box order, which
is also the integer written into `<Method>`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields, replace
from enum import IntEnum
from typing import Any, ClassVar, Iterable

METHOD_LABELS: dict[int, str] = {
    0: "Standard Injection",
    1: "Thread Hijacking",
    2: "LdrLoadDll Stub",
    3: "LdrpLoadDll Stub",
    4: "Manual Map",
}

# .NET named colours used by the theme controls, resolved to previewable RGB.
NAMED_COLORS: dict[str, tuple[int, int, int]] = {
    "White": (255, 255, 255),
    "Black": (0, 0, 0),
    "DodgerBlue": (30, 144, 255),
    "DeepSkyBlue": (0, 191, 255),
    "RoyalBlue": (65, 105, 225),
    "SteelBlue": (70, 130, 180),
    "MidnightBlue": (25, 25, 112),
    "DarkSlateGray": (47, 79, 79),
    "DimGray": (105, 105, 105),
    "Gray": (128, 128, 128),
    "LightGray": (211, 211, 211),
    "Gold": (255, 215, 0),
    "Orange": (255, 165, 0),
    "Red": (255, 0, 0),
    "Crimson": (220, 20, 60),
    "Lime": (0, 255, 0),
    "Green": (0, 128, 0),
    "Teal": (0, 128, 128),
    "Cyan": (0, 255, 255),
    "Magenta": (255, 0, 255),
    "Purple": (128, 0, 128),
    "Navy": (0, 0, 128),
    "Maroon": (128, 0, 0),
    "Olive": (128, 128, 0),
}


class InjectionMethod(IntEnum):
    """`Settings -> Injection Method` combo, persisted as `<Method>` int."""

    STANDARD = 0
    THREAD_HIJACK = 1
    LDRLOADDLL = 2
    LDRPLOADDLL = 3
    MANUAL_MAP = 4

    @property
    def label(self) -> str:
        return METHOD_LABELS[int(self)]

    @classmethod
    def parse(cls, value: "str | int | InjectionMethod") -> "InjectionMethod":
        if isinstance(value, InjectionMethod):
            return value
        if isinstance(value, int):
            return cls(value)
        key = str(value).strip().lower().replace("-", "_").replace(" ", "_")
        aliases = {
            "standard": cls.STANDARD,
            "standard_injection": cls.STANDARD,
            "thread_hijack": cls.THREAD_HIJACK,
            "thread_hijacking": cls.THREAD_HIJACK,
            "hijack": cls.THREAD_HIJACK,
            "ldrloaddll": cls.LDRLOADDLL,
            "ldrloaddll_stub": cls.LDRLOADDLL,
            "ldrpldlldll": cls.LDRPLOADDLL,
            "ldrpldlldll_stub": cls.LDRPLOADDLL,
            "ldrploaddll": cls.LDRPLOADDLL,
            "ldrploaddll_stub": cls.LDRPLOADDLL,
            "ldrpldll": cls.LDRPLOADDLL,
            "manual": cls.MANUAL_MAP,
            "manual_map": cls.MANUAL_MAP,
            "manualmap": cls.MANUAL_MAP,
        }
        if key not in aliases:
            raise ValueError(
                f"unknown injection method {value!r}; expected one of "
                f"{sorted(aliases)}"
            )
        return aliases[key]


@dataclass
class ScrambleOptions:
    """`Scrambling Options -> Advanced` (Advanced Scramble Settings dialog)."""

    scramble_header_fields: bool = False   # Header Options
    remove_useless_data: bool = False      # Header Options
    insert_extra_sections: bool = False    # Section Options
    shift_section_data: bool = False       # Section Options
    modify_assembly_code: bool = False     # Section Options
    rename_sections: bool = False          # Section Options
    shift_section_memory: bool = False     # Section Options
    strip_section_characteristics: bool = False  # Section Options
    create_new_entrypoint: bool = False    # Section Options (app gates this)
    modify_import_table: bool = False      # Directory Options
    remove_debug_data: bool = False        # Directory Options
    move_relocation_table: bool = False    # Directory Options (app gates this)
    create_fake_debug_directory: bool = False  # Directory Options (gated)

    # settings.xml key -> model attribute
    XML_MAP: ClassVar[dict[str, str]] = {
        "ScrambleHeaderFields": "scramble_header_fields",
        "RemoveUselessData": "remove_useless_data",
        "InsertExtraSections": "insert_extra_sections",
        "ShiftSectionData": "shift_section_data",
        "ModifyAssemblyCode": "modify_assembly_code",
        "RenameSections": "rename_sections",
        "ShiftSectionMemory": "shift_section_memory",
        "StripSectionCharacteristics": "strip_section_characteristics",
        "CreateNewEntryPoint": "create_new_entrypoint",
        "ModifyImportTable": "modify_import_table",
        "RemoveDebugData": "remove_debug_data",
        "MoveRelocationTable": "move_relocation_table",
        "CreateFakeDebugDirectory": "create_fake_debug_directory",
    }

    FLAGS: ClassVar[tuple[str, ...]] = (
        "scramble_header_fields",
        "remove_useless_data",
        "insert_extra_sections",
        "shift_section_data",
        "modify_assembly_code",
        "rename_sections",
        "shift_section_memory",
        "strip_section_characteristics",
        "create_new_entrypoint",
        "modify_import_table",
        "remove_debug_data",
        "move_relocation_table",
        "create_fake_debug_directory",
    )

    @property
    def preset(self) -> str:
        active = {name for name in self.FLAGS if getattr(self, name)}
        if not active:
            return "None"
        if active == _PRESETS["Basic"]:
            return "Basic"
        if active == _PRESETS["Standard"]:
            return "Standard"
        if active == _PRESETS["Extreme"]:
            return "Extreme"
        return "Custom"

    @classmethod
    def from_preset(cls, preset: "str | None") -> "ScrambleOptions":
        key = (preset or "none").strip().lower()
        if key == "none":
            return cls()
        if key == "custom":
            return cls()
        match = {k.lower(): v for k, v in _PRESETS.items()}
        if key not in match:
            raise ValueError(
                f"unknown scramble preset {preset!r}; expected none/basic/"
                f"standard/extreme/custom"
            )
        return cls(**{name: True for name in match[key]})

    def enabled_flags(self) -> list[str]:
        return [name for name in self.FLAGS if getattr(self, name)]

    def to_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.FLAGS}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScrambleOptions":
        allowed = {name: bool(data.get(name, False)) for name in cls.FLAGS}
        return cls(**allowed)


_PRESETS: dict[str, frozenset[str]] = {
    "Basic": frozenset({"remove_debug_data", "remove_useless_data"}),
    "Standard": frozenset(
        {
            "remove_debug_data",
            "remove_useless_data",
            "scramble_header_fields",
            "rename_sections",
        }
    ),
    "Extreme": frozenset(ScrambleOptions.FLAGS),
}


@dataclass
class AdvancedOptions:
    """`Injection Method -> Advanced` (Advanced Settings dialog)."""

    hide_threads_from_debugger: bool = False     # General
    manually_map_imports: bool = False           # Manual Map Options
    disable_exception_support: bool = False      # Manual Map Options
    disable_seh_handler_validation: bool = False  # Manual Map Options

    XML_MAP: ClassVar[dict[str, str]] = {
        "HideFromDebugger": "hide_threads_from_debugger",
        "ManualResolveImports": "manually_map_imports",
        "DisableExceptionSupport": "disable_exception_support",
        "DisableSEHValidation": "disable_seh_handler_validation",
    }

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InjectModule:
    """One row in the `Inject List` grid."""

    path: str
    enable: bool = True
    export: "str | None" = None
    parameters: "str | None" = None

    @property
    def name(self) -> str:
        return self.path.replace("\\", "/").rsplit("/", 1)[-1]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InjectorSettings:
    """Complete observable application state."""

    process_name: str = ""
    method: InjectionMethod = InjectionMethod.STANDARD
    delay: int = 0                 # Inject delay, ms
    delay_between: int = 0         # Delay between, ms
    auto_inject: bool = False
    close_on_inject: bool = False
    stealth_inject: bool = False
    erase_pe: bool = False         # Post-Inject
    hide_module: bool = False      # Post-Inject
    text_color: str = "White"      # Theme Options
    background1: str = "DodgerBlue"
    background2: str = "DeepSkyBlue"
    scramble: ScrambleOptions = field(default_factory=ScrambleOptions)
    advanced: AdvancedOptions = field(default_factory=AdvancedOptions)
    modules: list[InjectModule] = field(default_factory=list)
    warnings: dict[str, bool] = field(
        default_factory=lambda: {
            "LdrpLoadDll": False,
            "ManualMap": False,
            "Scramble": False,
        }
    )

    def clone(self) -> "InjectorSettings":
        return InjectorSettings.from_dict(self.to_dict())

    def enabled_modules(self) -> list[InjectModule]:
        return [m for m in self.modules if m.enable]

    def to_dict(self) -> dict[str, Any]:
        return {
            "process_name": self.process_name,
            "method": int(self.method),
            "method_label": self.method.label,
            "delay": self.delay,
            "delay_between": self.delay_between,
            "auto_inject": self.auto_inject,
            "close_on_inject": self.close_on_inject,
            "stealth_inject": self.stealth_inject,
            "erase_pe": self.erase_pe,
            "hide_module": self.hide_module,
            "text_color": self.text_color,
            "background1": self.background1,
            "background2": self.background2,
            "scramble": self.scramble.to_dict(),
            "scramble_preset": self.scramble.preset,
            "advanced": self.advanced.to_dict(),
            "modules": [m.to_dict() for m in self.modules],
            "warnings": dict(self.warnings),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "InjectorSettings":
        modules = [
            InjectModule(
                path=item["path"],
                enable=bool(item.get("enable", True)),
                export=item.get("export"),
                parameters=item.get("parameters"),
            )
            for item in data.get("modules", [])
            if isinstance(item, dict) and item.get("path")
        ]
        advanced_raw = data.get("advanced", {}) or {}
        known_advanced = {f.name for f in fields(AdvancedOptions)}
        advanced = AdvancedOptions(
            **{
                key: bool(value)
                for key, value in advanced_raw.items()
                if key in known_advanced
            }
        )
        return cls(
            process_name=str(data.get("process_name", "")),
            method=InjectionMethod.parse(data.get("method", 0)),
            delay=_clamp_int(data.get("delay", 0), 0, 600_000),
            delay_between=_clamp_int(data.get("delay_between", 0), 0, 600_000),
            auto_inject=bool(data.get("auto_inject", False)),
            close_on_inject=bool(data.get("close_on_inject", False)),
            stealth_inject=bool(data.get("stealth_inject", False)),
            erase_pe=bool(data.get("erase_pe", False)),
            hide_module=bool(data.get("hide_module", False)),
            text_color=str(data.get("text_color", "White")),
            background1=str(data.get("background1", "DodgerBlue")),
            background2=str(data.get("background2", "DeepSkyBlue")),
            scramble=ScrambleOptions.from_dict(data.get("scramble", {}) or {}),
            advanced=advanced,
            modules=modules,
            warnings=dict(data.get("warnings", {}) or {}),
        )

    def with_module(self, module: InjectModule) -> "InjectorSettings":
        """Return a copy with `module` appended or replaced by path."""
        updated = self.clone()
        key = module.path.lower()
        for index, existing in enumerate(updated.modules):
            if existing.path.lower() == key:
                updated.modules[index] = module
                return updated
        updated.modules.append(module)
        return updated


def _clamp_int(value: Any, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return low
    return max(low, min(high, number))


SETTINGS_FIELDS: tuple[str, ...] = (
    "delay",
    "delay_between",
    "auto_inject",
    "close_on_inject",
    "stealth_inject",
    "erase_pe",
    "hide_module",
    "text_color",
    "background1",
    "background2",
    "process_name",
)

BOOL_FIELDS: frozenset[str] = frozenset(
    {
        "auto_inject",
        "close_on_inject",
        "stealth_inject",
        "erase_pe",
        "hide_module",
    }
)

INT_FIELDS: frozenset[str] = frozenset({"delay", "delay_between"})
