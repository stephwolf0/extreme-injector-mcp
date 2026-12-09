"""Reader/writer for the application's real `settings.xml`.

The shipped app randomises the root element name on every save. The name is a
random 48-character run of escape-sequence identifiers, so it is never stable and
must be discovered from the document rather than hard-coded.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from .models import (
    AdvancedOptions,
    InjectModule,
    InjectorSettings,
    InjectionMethod,
    ScrambleOptions,
)

ROOT_TAG = "Settings"


class SettingsXmlError(RuntimeError):
    """Raised when the document is not a recognisable Extreme Injector settings file."""


def read_settings(path: "str | Path") -> InjectorSettings:
    source = Path(path)
    if not source.is_file():
        raise SettingsXmlError(f"settings file not found: {source}")
    try:
        root = ET.parse(source).getroot()
    except ET.ParseError as exc:
        raise SettingsXmlError(f"malformed settings XML: {exc}") from exc
    return _from_root(root)


def _from_root(root: ET.Element) -> InjectorSettings:
    options = root.find("Options")
    if options is None:
        raise SettingsXmlError("document has no <Options> node")

    process_name = (root.findtext("ProcessName") or "").strip()

    advanced = AdvancedOptions()
    advanced_node = options.find("Advanced")
    if advanced_node is not None:
        kwargs = {}
        for xml_key, attr in AdvancedOptions().XML_MAP.items():
            kwargs[attr] = _as_bool(advanced_node.findtext(xml_key))
        advanced = AdvancedOptions(**kwargs)

    scramble = ScrambleOptions()
    scramble_node = options.find("Scramble")
    if scramble_node is not None:
        flags = {}
        for xml_key, attr in scramble.XML_MAP.items():
            flags[attr] = _as_bool(scramble_node.findtext(xml_key))
        scramble = ScrambleOptions(**flags)

    modules = []
    modules_node = root.find("Modules")
    if modules_node is not None:
        for node in list(modules_node):
            path_text = (node.findtext("Path") or "").strip()
            if not path_text:
                continue
            export = _text_or_none(node.find("Export"))
            parameters = _text_or_none(node.find("Parameters"))
            modules.append(
                InjectModule(
                    path=path_text,
                    enable=_as_bool(node.findtext("Enable"), default=True),
                    export=export,
                    parameters=parameters,
                )
            )

    warnings = {}
    warnings_node = root.find("Warnings")
    if warnings_node is not None:
        warnings = {child.tag: _as_bool(child.text) for child in list(warnings_node)}

    return InjectorSettings(
        process_name=process_name,
        method=InjectionMethod.parse(int(options.findtext("Method") or 0)),
        delay=_as_int(options.findtext("Delay")),
        delay_between=_as_int(options.findtext("DelayBetween")),
        auto_inject=_as_bool(options.findtext("AutoInject")),
        close_on_inject=_as_bool(options.findtext("CloseOnInject")),
        stealth_inject=_as_bool(options.findtext("StealthInject")),
        erase_pe=_as_bool(options.findtext("ErasePE")),
        hide_module=_as_bool(options.findtext("HideModule")),
        text_color=(options.findtext("TextColor") or "White").strip(),
        background1=(options.findtext("Background1") or "DodgerBlue").strip(),
        background2=(options.findtext("Background2") or "DeepSkyBlue").strip(),
        scramble=scramble,
        advanced=advanced,
        modules=modules,
        warnings=warnings
        or {"LdrpLoadDll": False, "ManualMap": False, "Scramble": False},
    )


def write_settings(settings: InjectorSettings, path: "str | Path", root_tag: str = ROOT_TAG) -> Path:
    """Serialise `settings` to disk in the app's own schema."""
    target = Path(path)
    root = ET.Element(root_tag)
    root.set("xmlns:i", "http://www.w3.org/2001/XMLSchema-instance")

    ET.SubElement(root, "LastUpdateCheck").text = _utc_now()

    modules_node = ET.SubElement(root, "Modules")
    for module in settings.modules:
        node = ET.SubElement(modules_node, "Module")
        ET.SubElement(node, "Enable").text = "true" if module.enable else "false"
        if module.export is None:
            export = ET.SubElement(node, "Export")
            export.set("i:nil", "true")
        else:
            ET.SubElement(node, "Export").text = module.export
        if module.parameters is None:
            params = ET.SubElement(node, "Parameters")
            params.set("i:nil", "true")
        else:
            ET.SubElement(node, "Parameters").text = module.parameters
        ET.SubElement(node, "Path").text = module.path

    options = ET.SubElement(root, "Options")
    advanced = ET.SubElement(options, "Advanced")
    ET.SubElement(advanced, "DisableExceptionSupport").text = _b(settings.advanced.disable_exception_support)
    ET.SubElement(advanced, "DisableSEHValidation").text = _b(settings.advanced.disable_seh_handler_validation)
    ET.SubElement(advanced, "HideFromDebugger").text = _b(settings.advanced.hide_threads_from_debugger)
    ET.SubElement(advanced, "ManualResolveImports").text = _b(settings.advanced.manually_map_imports)
    ET.SubElement(options, "AutoInject").text = _b(settings.auto_inject)
    ET.SubElement(options, "Background1").text = settings.background1
    ET.SubElement(options, "Background2").text = settings.background2
    ET.SubElement(options, "CloseOnInject").text = _b(settings.close_on_inject)
    ET.SubElement(options, "Delay").text = str(settings.delay)
    ET.SubElement(options, "DelayBetween").text = str(settings.delay_between)
    ET.SubElement(options, "ErasePE").text = _b(settings.erase_pe)
    ET.SubElement(options, "HideModule").text = _b(settings.hide_module)
    ET.SubElement(options, "Method").text = str(int(settings.method))
    scramble = ET.SubElement(options, "Scramble")
    for xml_key, attr in settings.scramble.XML_MAP.items():
        ET.SubElement(scramble, xml_key).text = _b(getattr(settings.scramble, attr))
    ET.SubElement(options, "StealthInject").text = _b(settings.stealth_inject)
    ET.SubElement(options, "TextColor").text = settings.text_color

    ET.SubElement(root, "ProcessName").text = settings.process_name
    warnings = ET.SubElement(root, "Warnings")
    for key in ("LdrpLoadDll", "ManualMap", "Scramble"):
        ET.SubElement(warnings, key).text = _b(settings.warnings.get(key, False))

    _indent(root)
    tree = ET.ElementTree(root)
    target.parent.mkdir(parents=True, exist_ok=True)
    tree.write(target, encoding="utf-8", xml_declaration=True)
    return target


def discover_root_tag(path: "str | Path") -> str:
    """Return the live root tag of an existing settings file, else `Settings`."""
    try:
        return ET.parse(path).getroot().tag
    except (ET.ParseError, OSError):
        return ROOT_TAG


def _indent(element: ET.Element, level: int = 0) -> None:
    pad = "\n" + "  " * level
    if len(element):
        if not element.text or not element.text.strip():
            element.text = pad + "  "
        for child in element:
            _indent(child, level + 1)
        if not child.tail or not child.tail.strip():
            child.tail = pad
    if level and (not element.tail or not element.tail.strip()):
        element.tail = pad


def _as_bool(value: "str | None", default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"true", "1", "yes"}


def _as_int(value: "str | None", default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _text_or_none(node: "ET.Element | None") -> "str | None":
    if node is None:
        return None
    if node.get("i:nil") in {"true", "1"}:
        return None
    text = (node.text or "").strip()
    return text or None


def _b(value: bool) -> str:
    return "true" if value else "false"


def _utc_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="seconds")
