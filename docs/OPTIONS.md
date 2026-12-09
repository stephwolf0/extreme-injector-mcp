# Option reference

Every control in Extreme Injector v3.7.3, mapped to the field that holds it.

## Main window

| Control | Field | Notes |
|---|---|---|
| Process Name | `process_name` | free text, `name.exe` |
| Select | — | process picker; `process find` resolves the same way |
| Inject List | `modules[]` | checkbox, DLL name, path |
| Add DLL | `module add` | appends a row |
| Enable / Disable | `module enable` / `module disable` | toggles the checkbox |
| Remove | `module remove` | deletes one row |
| Clear | `module clear` | empties the list |
| About | — | build string |
| Settings | `config` | see below |
| Inject | `inject run` | executes the list |

## Injection method

Persisted as `<Method>` in `settings.xml`.

| Value | Label |
|---|---|
| 0 | Standard Injection |
| 1 | Thread Hijacking |
| 2 | LdrLoadDll Stub |
| 3 | LdrpLoadDll Stub |
| 4 | Manual Map |

## Injection options

| Control | Field | Meaning |
|---|---|---|
| Auto Inject | `auto_inject` | inject when the named process starts |
| Close on inject | `close_on_inject` | exit the injector after a successful run |
| Stealth Inject | `stealth_inject` | combine header erase with thread hiding |
| Inject delay | `delay` | milliseconds to wait before injecting |
| Delay between | `delay_between` | milliseconds between successive DLLs |

## Post-inject options

| Control | Field | Meaning |
|---|---|---|
| Erase PE | `erase_pe` | zero the mapped headers after mapping |
| Hide Module | `hide_module` | unlink the module from the PEB loader lists |

## Scrambling options

Presets select fixed flag sets. Anything that is not one of the four named sets
is reported as `Custom`.

| Preset | Flags |
|---|---|
| None | — |
| Basic | `remove_debug_data`, `remove_useless_data` |
| Standard | Basic + `scramble_header_fields`, `rename_sections` |
| Extreme | all thirteen |
| Custom | any other combination |

### Header options

| Flag | Effect |
|---|---|
| `scramble_header_fields` | randomise the timestamp, OS and subsystem versions; blank the Rich header |
| `remove_useless_data` | clear the bound-import table, COFF symbol table and debug directory |

### Section options

| Flag | Effect |
|---|---|
| `insert_extra_sections` | append one to three sections with random payloads |
| `shift_section_data` | re-lay raw section data with random padding |
| `modify_assembly_code` | randomise code padding past `VirtualSize` |
| `rename_sections` | replace every section name with a random string |
| `shift_section_memory` | move all sections by a common delta and renumber imports, exports, relocations and directories |
| `strip_section_characteristics` | drop discardable and alignment flags |
| `create_new_entrypoint` | append a jump stub and redirect `AddressOfEntryPoint` |

`shift_section_memory` declines images that carry resource, exception or TLS
data. Those directories hold RVAs the walker does not renumber, so a shift would
break them; the option reports a skip reason instead.

### Directory options

| Flag | Effect |
|---|---|
| `modify_import_table` | copy descriptors into a new section and append a dummy descriptor |
| `remove_debug_data` | zero the debug directory and its records |
| `move_relocation_table` | copy the relocation block into a new section and repoint the directory |
| `create_fake_debug_directory` | synthesise an `IMAGE_DEBUG_DIRECTORY` in a new section |

## Advanced

Available through the Advanced dialog behind the injection method.

| Control | Field |
|---|---|
| Hide threads from debugger | `hide_threads_from_debugger` |
| Manually map imports | `manually_map_imports` |
| Disable exception support | `disable_exception_support` |
| Disable SEH handler validation | `disable_seh_handler_validation` |

## Theme options

| Control | Field |
|---|---|
| Text colour | `text_color` |
| Background 1 | `background1` |
| Background 2 | `background2` |

Values are .NET named colours: `White`, `Black`, `DodgerBlue`, `DeepSkyBlue`,
`RoyalBlue`, `SteelBlue`, `MidnightBlue`, `DarkSlateGray`, `DimGray`, `Gray`,
`LightGray`, `Gold`, `Orange`, `Red`, `Crimson`, `Lime`, `Green`, `Teal`, `Cyan`,
`Magenta`, `Purple`, `Navy`, `Maroon`, `Olive`.

## settings.xml

```
<root>
  <LastUpdateCheck />
  <Modules>
    <Module>
      <Enable>bool</Enable>
      <Export i:nil="true" />
      <Parameters i:nil="true" />
      <Path>string</Path>
    </Module>
  </Modules>
  <Options>
    <Advanced>...</Advanced>
    <AutoInject /> <Background1 /> <Background2 /> <CloseOnInject />
    <Delay /> <DelayBetween /> <ErasePE /> <HideModule /> <Method />
    <Scramble>...</Scramble>
    <StealthInject /> <TextColor />
  </Options>
  <ProcessName />
  <Warnings> <LdrpLoadDll /> <ManualMap /> <Scramble /> </Warnings>
</root>
```

The root tag is randomised on every save, so it is discovered from the document
rather than assumed.
