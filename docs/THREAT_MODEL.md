# Threat model

What could go wrong with a tool like this, what WinSentinel does about it, and what it can't do. "You" is the
person who runs WinSentinel, and "open" marks a risk that remains.

## Assets
1. The scan results: they map the PC and may contain secrets in command lines.
2. The reader's trust, whether human or LLM.
3. The tool's binary, config and its service, which runs as LocalSystem.

## Attackers

| Attacker | Can do | What WinSentinel can do about it |
|---|---|---|
| Commodity malware as the user | Drop files in the profile, add Run keys, spawn LOLBins | Main target. Good coverage |
| Malware that knows this tool | Rename, sign, spoof its parent, sleep during scans, edit reports | Partial. See DETECTIONS.md |
| Local admin or SYSTEM malware | Patch the tool, clear logs, install a root CA | Weak. The hash chain makes edits visible, not impossible |
| Kernel rootkit | Lie to every user-mode API | **None.** Use Defender Offline or boot media |

## Threats to the tool

| # | Threat | Answer |
|---|---|---|
| T1 | Prompt injection via process names, command lines, paths | Every such string is escaped, capped and marked `untrusted`; code spans in Markdown can't be closed from inside |
| T2 | Hidden text: right-to-left override, zero-width, Unicode tag characters | Escaped as `\u{...}` |
| T3 | Secrets written to disk | Redaction is inside the type's constructor. Base64 blobs are dropped; the decoded text is redacted too |
| T4 | DLL planting next to the exe | The installed program is in a folder that only administrators can write, and later DLLs load from System32 only. DLLs from network folders and old ways of loading a DLL into every program are blocked. **Open for a copy that you run from your own folder** |
| T5 | Spoofed environment (`SystemRoot`, `ProgramFiles`) | System folders come from Windows APIs, not environment variables |
| T6 | Fake "Microsoft" certificate from a planted root CA | "Microsoft" requires a chain to a Microsoft root key, not just the name |
| T7 | Poisoned allowlist | Path plus signer/hash required; behaviour is never silenced; entry count is shown in every report |
| T8 | Resource exhaustion through huge files or command lines | Hash size cap, string caps, decode depth and size limits |
| T9 | Overwriting a file through a planted link | Reports are created with "must not exist" |
| T10 | Log edits or collection gaps | Hash chain, gap records, and a second copy of the last hash in the database. You can read the history of the service, but only administrators can change it. **The history of a `watch` that you start yourself belongs to you, so any program running as you can rewrite it.** Only a hash kept on another device shows that, and what an administrator changed |
| T11 | Service abuse for privilege escalation | Quoted path; program and history in folders whose real rights are checked at install and at every start; all privileges but two given up; no way to send it commands; it can't start programs. **It is still LocalSystem:** whoever finds a hole in the parsers could write files that belong to Windows. Bounds checks, Rust and few `unsafe` blocks keep that unlikely |
| T12 | Other accounts read the history | The data folder is created for you, Administrators and SYSTEM only. A folder that already exists keeps its rights, and `watch` says so |
| T13 | Flooding the log with random names | Caps on programs, processes and files per hour; the rest is summed up as one entry |
| T14 | Edited database injects text into a report | Text read back is cleaned again and shown only in code spans |
| T15 | Clock moved forward so that history expires | Recorded as a gap. Changing the clock needs admin rights, which would also allow deleting the files |
| T16 | Events are switched off or the session is closed by an attacker with admin rights | Closing is reported as LOG-EVENTS. So are 5 new processes in a row that never appeared in the events. A kernel driver can still hide chosen events |
| T17 | A program running as you sends forged DNS events, to give an address a harmless name | **Open risk.** A name never makes a program trusted; only its signature does. The address and port come from the kernel |
| T18 | The history shows which sites you visit | Browser destinations are not kept, verified programs only by main domain, unless you use `--full-domains` |
| T19 | You start `watch` as administrator from a folder that other programs can write to. They could replace the exe and gain admin rights at the next start | Use the installed copy as administrator. **Open for the first installation itself:** a program running as you could swap the exe before it starts. The plan shows the SHA-256 of exactly the bytes that will be installed, so compare it first |
| T20 | Another program uses up the event sessions, or an own one stays open after a kill | `watch` goes on without events and says why. Its own old sessions are closed at the next start |
| T21 | An attacker adds something during the first 7 days, so that it counts as normal | Rules that judge an item by itself run from the first check. Being old never lowers a score |
| T22 | An attacker blocks reading a file or a list for a while, then changes it | The last known hash is kept, and lists that can't be read are named in the report. The change shows when it can be read again |
| T23 | A flood of changes hides one | Replaced files and unsigned items come first; 500 changes per check are kept and the rest counted |
| T24 | A user creates `C:\ProgramData\WinSentinel` before the installation, or puts a link there, to own the history | Links and folders that others own or can change are refused, by the installer, the service and `report` |
| T25 | A user points the service to other files through their own settings | Variables and folders of the user only decide which files are *read* and judged. They can't redefine names of the system such as `%SystemRoot%` |
| T26 | The export carries hostile text into an AI assistant, or your name out of the PC | Collected text stays in code spans, is cut to 300 characters and marked as data. Names are masked by pattern, which can miss unusual spellings |
| T27 | A program running as you replaces `winsentinel-ui.exe` or the `winsentinel.exe` next to it, and waits until you press a button with a shield | The window starts the installed copy instead if only administrators can change it and it is the same file. The Windows question names the program that asks. **Open while the two files differ, and for installing or updating:** then the copy next to the window is started. The plan shows its SHA-256 |
| T28 | An edited report or history attacks the window | Reports are parsed as plain data with size limits, and all text is cleaned again and only drawn. Nothing in it can be clicked or run |

## Network
None, and the window opens no port. Connections are read from Windows, not from the wire. Signature checks use only the local cache, so certificate **revocation is not checked** and a
stolen, since-revoked certificate still shows as valid.

## Limits
- User-mode view. A kernel rootkit, or a hook inside this process, can hide things.
- `scan` is a snapshot and `watch` looks every 30 seconds. A process that starts and exits in between is only
  seen when `watch` runs as administrator, or if it had a connection that lasted 5 seconds.
- DNS answers come from the Windows DNS client. Programs with their own, such as browsers with DNS over HTTPS,
  show only addresses.
- Sent amounts and contacts include only what Windows reports per process. Traffic from WSL and virtual machines
  appears under the Windows program that carries it, or not at all.
- `watch` checks a file again when its size or time changes, and all files once a day. A file replaced with
  both faked is noticed up to a day late.
- No memory scan: injected code or a hollowed process looks like its legitimate image.
- Loaded DLLs are not checked, so DLL side-loading into a signed program is missed.
- Settings, startup items and programs are compared once an hour. What is added and removed in between is only
  seen if Windows logged it.
- Looking for missing updates may start the Windows Update service for a moment. It does not go online.
- The service reads per-user settings only for the user who installed it, and only while that user is signed in.
- "Could a normal program replace this file?" is answered with the rights of a running program of that user.
- As a standard user, Defender's exclusions come from its log, so old ones are unknown. Failed logons are not visible.
- It supplements Defender and does not replace it.
