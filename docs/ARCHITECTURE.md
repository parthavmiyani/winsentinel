# Architecture

How WinSentinel is built, and where to find what. For the reasons behind some choices, see
[DECISIONS.md](DECISIONS.md).

## Crates

| Crate | Role | `unsafe` |
|---|---|---|
| `core` | Data model, removal of secrets, rules, scoring, Markdown. Pure logic, no calls to Windows | forbidden |
| `collectors` | Reads Windows (Win32, NT, COM, WMI, event tracing). Produces *raw* facts only | allowed, each block explained |
| `storage` | The history: SQLite, hourly log files with a hash chain, deletion after 30 days | forbidden |
| `service` | Runs as a Windows service; installs and removes it. The only crate that changes the PC | allowed, each block explained |
| `cli` | `winsentinel.exe`: `scan`, `watch`, `report`, `diff`, `export`, `service` and `selftest` | forbidden |
| `ui` | `winsentinel-ui.exe`: the window. Shows history and reports, and starts the command line for the rest | forbidden |

The service is the same program as the command line. The sampler and the event sessions live in `collectors`, and
the loop that uses them in `cli`, so `watch` and the service can't drift apart.

## How data flows

    collectors -> raw facts (memory only) -> rules -> signals -> score -> findings
                        \-> UntrustedText (secrets out, escaped, cut) -> report -> JSON / Markdown
                                                                     \-> storage -> SQLite + log files -> report, window

**The most important rule.** Raw facts (`RawProcess`, `RawStartup` and so on) can't be written to a file, because they
don't implement `Serialize`. The only way for text collected from the PC to reach the disk is the type `UntrustedText`.
Creating one removes secrets, escapes odd characters and cuts long text. Forgetting to clean something is
therefore a compile error, not a leak.

Collected text is also never trusted when it is *read*. Names and command lines can be chosen by an attacker, so they are
shown only as data, and text from the database is cleaned a second time.

## Where to look

| You want to | Look at |
|---|---|
| Add or change a rule | `core/src/rules/`, and [DETECTIONS.md](DETECTIONS.md) for how it could be evaded |
| Read something new from Windows | `collectors/src/`; the raw type goes into `core/src/raw.rs` |
| Change what is removed as a secret | `core/src/redact.rs` |
| Change how signals become a finding | `core/src/score.rs` |
| Change the reports | `core/src/render*.rs` |
| Change the database | `storage/src/lib.rs`: raise `SCHEMA` and add an upgrade step |
| Change a page of the window | `ui/src/pages/` |

## `watch`

Every 30 seconds, `watch` measures the PC and its processes. As administrator it also receives an event from
Windows for every process start, connection and DNS answer; otherwise it reads the list of connections every 5 seconds.
Once an hour it checks startup items, settings and programs, compares them with the last check, runs all rules on the
averages of the hour, and writes the log entry and the summary.

Limits: under 1% of the CPU and under 100 MB of memory on average, and 30 days of history.

## The window

The window never runs as administrator. It reads the history and the state of the service, and starts
`winsentinel.exe` for every look at the PC. When something needs more rights, Windows asks you first.

It draws itself with OpenGL (`eframe`/`egui`), so there is no browser engine, no web server and no open port.

## Dependencies

| Crate | For |
|---|---|
| `windows`, `wmi` | Calls to Windows; disk health and a few other things that only WMI knows |
| `rusqlite` | The history. SQLite is compiled in, so no DLL has to be found at run time |
| `serde`, `serde_json`, `clap`, `regex`, `base64`, `sha2`, `thiserror`, `anyhow` | The usual basics |
| `eframe`, `arboard`, `rfd` | The window, the clipboard, and the file dialogs of Windows |

Left out on purpose:

- `sysinfo` opens every process. One call of `NtQuerySystemInformation` lists all of them, also protected ones, and
  needs no administrator rights.
- `ferrisetw` would bring a second copy of the Windows bindings. Only a few kinds of events are needed, and
  `core/src/etw.rs` decodes them in plain code with tests.
- Everything that can reach the network. `cargo deny` fails if such a crate comes in.

`cargo audit` also lists crates that only Linux builds use. They are not part of the Windows programs.
