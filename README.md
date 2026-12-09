# Extreme Injector v3 — toolkit

Command-line and MCP control for **Extreme Injector v3.7.3**. Everything the
application's windows expose is reachable from a shell or an agent: the inject
list, the five injection methods, the injection and post-inject options, the
thirteen scrambling transforms, the theme, and the `settings.xml` it reads at
startup.

<p align="center">
  <img src="assets/preview.png" alt="Extreme Injector v3 main window" width="400" />
</p>

Five injection methods are implemented directly against the Win32/NT API, so the
injector does not have to be running and no GUI automation is involved.

```
pip install .
pip install ".[mcp]"      # for the MCP server
```

## Why

The application is a Windows Forms program: every change goes through a modal
dialog and nothing is scriptable. This package keeps the same state, in a JSON
file you can read and diff, and exposes it as one-shot commands with `--json`
output or as an MCP server that an agent can call.

State is the whole point. A command mutates the session, writes it atomically
through a lock file, and records undo history — so a build script can set up a
target, a method and a module list once and reuse it.

## Quick start

```powershell
pip install .

extremeinjector --json info
extremeinjector --json process find notepad.exe
extremeinjector --json config set process_name notepad.exe
extremeinjector --json module add .\plugin.dll
extremeinjector --json config method manual_map
extremeinjector --json inject validate
extremeinjector --json inject run
```

`inject plan` prints the exact action without touching the target.

## Injection methods

| Value | Name | Mechanism |
|---|---|---|
| 0 | Standard | `CreateRemoteThread(LoadLibraryW)` |
| 1 | Thread Hijacking | suspend a live thread, redirect its instruction pointer, restore the saved context |
| 2 | LdrLoadDll Stub | call `ntdll!LdrLoadDll` through a generated stub with a `UNICODE_STRING` |
| 3 | LdrpLoadDll Stub | same, through `ntdll!LdrpLoadDll` |
| 4 | Manual Map | own PE mapper: map sections, apply relocations, resolve the IAT, set per-section protections, call `DllMain` |

## Options

Injection options: `auto_inject`, `close_on_inject`, `stealth_inject`, `delay`,
`delay_between`.

Post-inject: `erase_pe`, `hide_module`.

Advanced: `hide_threads_from_debugger`, `manually_map_imports`,
`disable_exception_support`, `disable_seh_handler_validation`.

Theme: `text_color`, `background1`, `background2` — .NET colour names.

Scrambling has `None / Basic / Standard / Extreme / Custom` presets over thirteen
individual transforms. Full table in [docs/OPTIONS.md](docs/OPTIONS.md).

```powershell
extremeinjector --json config scramble --preset extreme
extremeinjector --json config scramble --enable rename_sections --disable remove_debug_data
extremeinjector --json config scramble --list
```

## Scrambling a DLL

The transforms are a real PE rebuilder, not a set of flags recorded for later.
The image is parsed, edited and re-emitted, then parsed again before the file is
kept — a rebuild that would produce an unreadable image is rejected rather than
written.

```powershell
extremeinjector --json scramble preview .\in.dll
extremeinjector --json scramble run .\in.dll .\out.dll --preset standard
extremeinjector --json scramble explain
```

`--seed` makes a run reproducible.

## settings.xml

The application writes a document whose root element name is a random run of
escape identifiers, regenerated every save. This package reads whatever tag is
present and reuses it on write, so an exported file loads without complaint.

```powershell
extremeinjector --json session import-xml
extremeinjector --json session export-xml
```

Export while the application is closed — it rewrites the file from memory when
it exits and would discard an export made underneath it.

## MCP server

```powershell
extremeinjector-mcp
```

Stdio transport, 28 tools covering process discovery, the inject list, every
option group, preflight and execution, the PE inspector and the scrambler.

```json
{
  "mcpServers": {
    "extremeinjector": {
      "command": "extremeinjector-mcp"
    }
  }
}
```

`run_injection` refuses unless called with `confirm: true`. Every other tool
only reads state or edits the session file.

## REPL

```powershell
extremeinjector repl
```

Every command is available without the prefix; `help` and `again` work as you'd
expect.

## Tests

```powershell
pip install ".[dev]"
python -m pytest -q
```

Thirty-eight tests over the settings model, the PE parser, the scrambling
pipeline, session history and the command surface end to end. The scrambler and
settings tests run against a synthetic PE fixture and a copy of a system DLL, so
nothing is written inside the application's directory.

## Limits

- `shift_section_memory` refuses images carrying resource, exception or TLS
  directories: those hold RVAs the walker does not renumber, so moving sections
  would corrupt them. The other twelve transforms still apply and the refusal is
  reported per-option.
- Manual mapping resolves imports against the calling process, so a dependency
  that cannot load there cannot be resolved into the target.
- Thread hijacking restores the saved context after a short dwell; a thread that
  returns into code with a different stack contract is not recovered.
- Cross-bitness injection is refused rather than attempted.

## License

MIT.
