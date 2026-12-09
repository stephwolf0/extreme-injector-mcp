"""Terminal rendering helpers."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from typing import Any, Iterable

try:
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    _HAS_RICH = True
except ImportError:  # pragma: no cover - rich is a hard dependency, kept optional
    _HAS_RICH = False


@dataclass
class Skin:
    name: str
    version: str
    accent: str = "cyan"
    secondary: str = "magenta"
    glyph: str = "::"

    def __post_init__(self) -> None:
        self.console = Console() if _HAS_RICH else None

    # ---- chrome --------------------------------------------------------
    def width(self) -> int:
        return shutil.get_terminal_size((100, 24)).columns

    def banner(self) -> str:
        rule = "=" * min(self.width(), 72)
        lines = [
            rule,
            f" {self.name} v{self.version}".ljust(60) + "injector toolkit",
            f" {self.glyph} type `help` for commands, `exit` to leave",
            rule,
        ]
        return "\n".join(lines)

    def prompt(self, context: str = "") -> str:
        suffix = f"[{context}]" if context else ""
        return f"{self.name}{suffix} {self.glyph} "

    # ---- output --------------------------------------------------------
    def print(self, message: str = "") -> None:
        if self.console:
            self.console.print(message)
        else:
            print(message)

    def error(self, message: str) -> None:
        if self.console:
            self.console.print(f"[bold red]error:[/] {message}")
        else:
            print(f"error: {message}")

    def success(self, message: str) -> None:
        if self.console:
            self.console.print(f"[bold green]ok:[/] {message}")
        else:
            print(f"ok: {message}")

    def info(self, message: str) -> None:
        if self.console:
            self.console.print(f"[dim]{message}[/]")
        else:
            print(message)

    def table(self, title: str, columns: Iterable[str], rows: Iterable[Iterable[Any]]) -> None:
        columns = list(columns)
        rows = [list(row) for row in rows]
        if not _HAS_RICH or self.console is None:
            print(title)
            print(" | ".join(columns))
            for row in rows:
                print(" | ".join(str(cell) for cell in row))
            return
        table = Table(title=title, show_lines=False, header_style=f"bold {self.accent}")
        for column in columns:
            table.add_column(column, overflow="fold")
        for row in rows:
            table.add_row(*[str(cell) for cell in row])
        self.console.print(table)

    def key_value(self, title: str, pairs: Iterable[tuple[str, Any]]) -> None:
        self.table(title, ["field", "value"], [(key, value) for key, value in pairs])

    def status(self, fields: dict[str, Any]) -> str:
        return "  ".join(f"{key}={value}" for key, value in fields.items())
