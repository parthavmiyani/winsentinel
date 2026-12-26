# WinSentinel

A read-only check-up for a Windows PC. It explains in plain English:

1. Why is my PC slow?
2. Is something suspicious running, and why?
3. What starts by itself, and what changed since last time?
4. Which programs talk to the network?
5. Which programs or weak settings could I do without?

![The start page of the window, with the answers to the five questions](docs/images/overview.png)

*The pictures show made-up data.*

- **It only looks.** It never stops, deletes or changes anything on your PC. The one exception is its own Windows service,
  which it installs or removes after you have confirmed the plan.
- **Nothing leaves your PC.** It has no network access: no telemetry, no updates, no online lookups.
- **Every finding is explained:** why it was reported, when it is harmless, and what to do next.
- **It is honest about gaps.** Every report lists what could not be read.

> **WinSentinel supplements Microsoft Defender and does not replace it.** It works like a normal program, so malware that hides
> in the Windows kernel can hide from it. See [the limits](docs/THREAT_MODEL.md#limits).

![A finding, with the reason, a harmless explanation and the next step](docs/images/finding.png)

## Status

This is a young project (version 0.1). It was built and tried on one Windows 11 PC, so expect false alarms on others, and please
[report them](CONTRIBUTING.md). Not tested yet: Windows 10, removing the service, sleep and shutdown while the service
runs, and its cost over a whole day. The service can't read whether drives are encrypted; a normal scan can.

There are no ready-made downloads. You build it yourself, which takes five to ten minutes.

## Build

You need Windows 10 or 11 (x64) and

- [Rust](https://rustup.rs) with the GNU toolchain, which the first command below installs. Visual Studio is not needed.
- `gcc` on the PATH, to compile SQLite. [WinLibs](https://winlibs.com) and [TDM-GCC](https://jmeubank.github.io/tdm-gcc/)
  both have one.

Use a short folder such as `C:\dev\winsentinel`, because the linker fails on paths over 260 characters.

    rustup toolchain install stable-x86_64-pc-windows-gnu
    git clone https://github.com/parthavmiyani/winsentinel
    cd winsentinel
    cargo build --release

If you see `target tuple in channel name`, the first command is missing. The two programs are then in `target\release`:

| Program | What it is |
|---|---|
| `winsentinel-ui.exe` | The window. Start here |
| `winsentinel.exe` | The command line. Keep both in the same folder: the window uses it for every look at the PC |

They are not signed, so Windows may warn you before it runs them.

## First steps

1. Start `winsentinel-ui.exe` and open **Scan** for a first look. As administrator it sees more.
2. Open **Recording** to install the service. It keeps watching, also when the window is closed.
3. Come back after a day. **Overview** answers the five questions from what was recorded.

The first check is not proof that the PC was clean. In the first 7 days WinSentinel learns what is normal, but reports
serious findings from the start.

## The window

| Page | What you can do |
|---|---|
| Overview | See the answers to the five questions, when the PC was watched, and when something was found |
| Findings | Search and filter, and read why, when it is harmless, what to do next, and the evidence |
| Performance | Charts and a table for 1 hour to 30 days, and the programs that used the most |
| Network | Who talked to whom, how much was sent, and who accepts connections |
| Changes | What was recorded, a comparison with the PC as it is now, and new unsigned programs |
| Scan | Scan once, and look through processes, startup, settings, programs, connections and ports |
| Reports | Copy or save the summary for Claude and the full report |
| Recording | Install, update or remove the service, or record while the window is open |
| Trusted programs | Add, change and remove entries of your allowlist |
| Self-test | Check that recording works on this PC |

- The window runs with your normal rights. Buttons with a shield start `winsentinel.exe` as administrator in a window of
  its own, and Windows asks you first. For the service, the window shows the plan before that.
- It opens no port, has no network access, and doesn't start by itself. **Copy** buttons write to the clipboard; it reads
  the clipboard only when you paste.
- "Trusted programs" is your own list, in `%LOCALAPPDATA%\WinSentinel\allowlist.json`. The service doesn't use it.
- A recording from the window ends when the window closes. The service doesn't need the window.

## The command line

Run these in the folder with `winsentinel.exe`. `winsentinel --help` lists all options.

    winsentinel scan
    winsentinel scan --seconds 20 --out C:\reports --allowlist allow.json

    winsentinel watch                 # runs until Ctrl+C
    winsentinel report --last 24h     # also 90m, 7d, up to 30d
    winsentinel diff --last 7d        # what changed on this PC
    winsentinel export --for-claude   # short summary for an AI assistant
    winsentinel selftest              # 7 minutes, ends by itself

    winsentinel service install       # as administrator: shows the plan, then asks
    winsentinel service status
    winsentinel service uninstall

Reports go to `%LOCALAPPDATA%\WinSentinel\reports` as JSON (everything) and Markdown (short). Run it
from an administrator terminal to see more; the report always lists what it could not read.

`watch` takes a sample every 30 seconds (`--interval 10..300`), writes a log entry and a summary every hour,
and reports new findings as they appear. It doesn't start by itself; the service does. The history
is in `%LOCALAPPDATA%\WinSentinel\data`. To check later that nobody rewrote it, keep the hash that `report`
prints on another device.

### Service

`service install` needs an administrator terminal. It first lists every step, then waits for `yes`. Without
administrator rights it only shows the list. `--yes` skips the question.

| What | Where |
|---|---|
| Program | `C:\Program Files\WinSentinel\winsentinel.exe`. Only administrators can change it |
| History | `C:\ProgramData\WinSentinel`. Windows and administrators can change it, you can read it, others can't |
| Service | `WinSentinel`. Starts with Windows as LocalSystem, but gives up every right except two: walking through folders and reading system events. It takes no commands, and it can't start other programs |

- `report`, `diff` and `export` read the history of the service if it is installed. `--data` names another folder.
- Run keys, browser extensions, COM classes, your programs, proxy and certificates belong to a user. The service reads
  those of the user who installed it, while that user is signed in. Other users are not covered. If nobody was signed
  in at an hourly check, the report says so, and the check is repeated 5 minutes after you sign in.
- To update, run `service install` with the new version. If a step fails, the old state is put back.
- Before you type `yes`, compare the SHA-256 in the plan with the one of the build that you trust.
- An allowlist goes into `C:\ProgramData\WinSentinel\allowlist.json`, which only administrators can write.
- Problems of the service itself are in the Application log of Windows, under the source `WinSentinel`.
- `service uninstall` removes the service and its program. It keeps the history unless you add `--delete-history`,
  and it never deletes files that WinSentinel didn't create, such as a file you put there yourself.

### Export for Claude

`export --for-claude` prints top findings, trends, changes and then evidence, usually 10 to 20 KB. `--last 7d` looks
further back, and `--out file.md` writes a file. Nothing is sent; you decide what to do with the text.

Your account name, other names below `C:\Users`, the name of the PC, account IDs and email addresses are replaced.
Names of programs, folders, certificates and network destinations stay, so read it before you share it.

### What changed

`watch` compares startup items, security settings and installed programs every hour and keeps the changes.
`diff` shows them, and also looks at the PC as it is now. It needs at least one saved check from `watch`,
because it can't know what was there before. Run both with the same rights: an administrator sees more, so
the two are compared separately. The service counts as administrator. In a normal terminal, `diff` shows every
change that the service recorded, but leaves some kinds out when it compares with the PC as it is now.

For the first 7 days, new things are listed in `diff`, but only serious ones become findings. **The first
check is not proof that the PC was clean**; every item is also judged by itself, old or new.

### Self-test

`selftest` runs `watch` in a new folder for 7 minutes, checks what it promises, prints a table and ends. Start
it from an administrator terminal to check everything. It starts `cmd.exe` with a harmless comment every 2 seconds,
to prove that even programs that live for a few milliseconds are seen with their full command line.

### Extra auditing

WinSentinel never switches these on. Each makes Windows record more, and what it records can contain secrets.

| Setting | What it adds | Where |
|---|---|---|
| PowerShell script block logging | Event 4104 for all PowerShell code, not only what Windows finds suspicious | Group Policy: Administrative Templates, Windows Components, Windows PowerShell |
| Process creation, with command line | Event 4688. `watch` as administrator already records this itself | Group Policy: Advanced Audit Policy, Detailed Tracking; and Administrative Templates, System, Audit Process Creation |
| Logon failures | Event 4625. Usually on already | Group Policy: Advanced Audit Policy, Logon/Logoff |

### Network and events

`watch` works in two ways, and says at the start which one is active:

| | Normal terminal | Administrator terminal |
|---|---|---|
| Connections and open ports | Read every 5 seconds; shorter ones can be missed | Every one, from Windows events |
| Names behind addresses, amounts sent | No | Yes |
| Processes that end between two samples | Only if they had a connection | Every one, with the original command line |

It records who talked to whom and how much, never the content. What is kept depends on the program:

- Browsers: only the number of contacts, not the sites.
- Programs with a valid signature: only the main domain, such as `example.com`.
- Unverified programs, Windows tools that attackers use, and programs with a network finding: the full name.

`--full-domains` keeps every full name, browsers included. Then the history shows which sites you visit.

The first sample comes after 30 seconds. Ctrl+C takes one last sample before it stops. Closing the window or
shutting down saves what is already there, so up to 30 seconds can be missing.

As administrator, `watch` opens two event sessions in Windows, called `WinSentinel events ...` and
`WinSentinel processes ...`. They exist only in memory and are closed when `watch` ends. If it was killed, the
next start as administrator with the same data folder closes them, and so does a restart of the PC. To do it
by hand, use an administrator terminal with `logman query -ets` and `logman stop "<name>" -ets`.

Reports describe your PC in detail. Secrets are removed by pattern, which can miss some, so read a
report before you share it.

## Programs you trust

An allowlist is a JSON file for `--allowlist`. The page **Trusted programs** writes one for you.

Each entry needs a path **and** a signer or SHA-256. It hides "unsigned" and "odd folder" signals
only, never suspicious behaviour.

    [
      { "path": "C:\\Users\\me\\dev\\tool\\", "signer": "Example Ltd" },
      { "path": "C:\\Users\\me\\dev\\app\\app.exe", "sha256": "<64 hex characters>", "note": "my build" }
    ]

## More to read

| Document | For |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | How it is built, and where to find what in the code |
| [Detections](docs/DETECTIONS.md) | Every rule, and how an attacker could get around it |
| [Threat model](docs/THREAT_MODEL.md) | What could go wrong with WinSentinel itself, and its limits |
| [Data formats](docs/SCHEMA.md) | The JSON report, the log and the database |
| [Design decisions](docs/DECISIONS.md) | Why some things are the way they are |
| [Contributing](CONTRIBUTING.md) | How to report a false alarm, build, test and add a rule |
| [Security](SECURITY.md) | How to report a security hole |

## License

[MIT](LICENSE)
