# Detections, and how an attacker would evade them

For each rule, this file asks: how would an attacker get around it? "Gap" marks what stays possible. Rule names
are the first part of a finding's ID, such as `PROC-MASQ-PATH-1a2b3c4d`. A unit test fails if a rule is missing here.

## Processes

| Rule | What it sees | How to evade it | Our answer, or the remaining gap |
|---|---|---|---|
| PROC-MASQ-PATH | `svchost.exe` and 24 other system names outside their home folder | Use a name that isn't on the list, or inject into the real process | Other rules still score the file. **Gap:** injection needs a memory scan, which is out of scope |
| PROC-MASQ-NAME | Look-alike letters (`dlIhost` with a capital I, `svch0st`, Cyrillic letters) and names one edit away | Two edits, or a letter missing from our look-alike table | PROC-FAKE-SYS if the version data is copied too. **Gap:** rare look-alike letters |
| PROC-FAKE-SYS | Version data of a Windows system program without Microsoft's signature | Leave the version data blank or invent a company | Name, location and signature rules still count |
| PROC-MINER-KIT | The WinRing0 driver next to an unsigned program | Rename the driver, embed it, or mine without it | CPU use and pool traffic (NET-MINER) |
| PROC-MASQ-TEXT | Right-to-left override, double extension, `C:\Windows \` | Use a plain, boring name | Location and signature still count |
| MULTI-AREA | A program without a valid signature that two or more areas (processes, startup, network) have weak doubts about, if they are more serious together | Split the work over several programs, use a signed program or a script host, or do without automatic start | Each area still judges its part. **Gap:** signed programs and tools of Windows are left out here, because they do many unrelated things |
| PROC-RENAMED | A copied `certutil` or `powershell` under another name, through its version data | Edit the version data | That breaks the signature, so SIG-MISMATCH or SIG-UNSIGNED fires |
| PROC-PARENT-SYS | `svchost` not started by `services.exe` | Spoof the parent process ID | PROC-PARENT-FAKE sees the real creator when `watch` runs as administrator. **Gap** otherwise |
| PROC-PARENT-FAKE | The kernel's record of who started a process differs from the parent it claims (`watch` as administrator) | Let a Windows service do the starting, through a task, WMI or COM | Those routes leave their own traces: tasks, WMI subscriptions and per-user COM classes are compared every hour. Service hosts are skipped, because Windows does this for every admin prompt. Skipped too: a program that hands over to another copy of itself, as Git's shell does. To use that, malware must already run inside the program it names as parent |
| PROC-PARENT-DOC | Office, PDF reader, browser or WMI starting a shell | Go through a scheduled task, COM or Explorer; spoof the parent | The WMI route is covered, and a new task shows up in `diff`. **Gap:** COM |
| PROC-PRIV-PATH | A process with admin rights, or one that refuses inspection, in a folder you can write to | Use a folder with weak permissions elsewhere | Windows is asked for the real permissions of the file and its folder. The path is only a guess if they can't be read |
| PROC-NOIMAGE | The program file was deleted while running | Leave the file, or put a harmless file in its place | Hash and signature are of the file on disk now, not of the code in memory. **Gap** |
| PROC-CPU | An unsigned program using 25% of the CPU or more | Mine slowly, pause when Task Manager opens, use a signed host | `watch` judges the average of each hour, so pausing now and then doesn't help much. Slower mining: NET-MINER |

## Files

| Rule | What it sees | How to evade it | Our answer, or the remaining gap |
|---|---|---|---|
| SIG-UNSIGNED | No embedded or catalog signature | Buy or steal a certificate | Weight 12 only. The signer is shown and never treated as proof |
| SIG-MISMATCH | File changed after signing | Remove the signature | It becomes SIG-UNSIGNED. **Gap:** data can be hidden in parts the signature doesn't cover |
| SIG-UNTRUSTED | Untrusted or expired chain | Install a root certificate (needs admin) | "Microsoft" needs a real Microsoft root key. SEC-ROOT and SEC-CHANGED show new root certificates. **Gap:** revocation needs the network and isn't checked |
| LOC-WRITABLE | Temp, Downloads, Public, AppData, ProgramData, and writable folders inside `C:\Windows` | Use an ordinary folder such as `C:\Tools` | Folders elsewhere count too if normal programs can really replace the file, with a low weight |

## Command lines

| Rule | What it sees | How to evade it | Our answer, or the remaining gap |
|---|---|---|---|
| CMD-PS-ENC | `-e`, `-enc`, `/ec`, Unicode dashes; the text is decoded and checked | Pipe the script through standard input, or use a file or a profile | EVT-SCRIPT reads what PowerShell ran, if Windows recorded it. **Gap:** by default Windows only records code that it finds suspicious |
| CMD-PS-HIDDEN | Hidden window, policy bypass | Hide the window from code | Low weight; it only supports other signals |
| CMD-PS-CRADLE | Download plus run in one command | Split it into two commands, use .NET sockets, build strings at run time | Simple string joins are undone. **Gap:** real obfuscation |
| CMD-PS-UNPACK | base64 or gzip unpacked and run | Use another encoding | EVT-SCRIPT, with the same limit |
| CMD-TAMPER | AMSI internals, Defender exclusions | Change the registry or WMI directly | SEC-EXCLUSION, SEC-DEFENDER and EVT-OFF read the actual state, whichever way it was changed |
| CMD-LOLBIN | mshta, rundll32, regsvr32, certutil, bitsadmin, wmic, cmstp, script hosts, .NET tools | Use a tool that isn't listed; copy the DLL to an ordinary folder first | Renamed copies are recognised. The list must grow over time |
| CMD-MINER | Stratum addresses and miner switches | Use a config file or rename the switches | CPU use and pool traffic (NET-MINER) |

A process can also **rewrite its own command line in memory** after it starts. The snapshot then shows
the fake one. `watch` as administrator also records the original from the kernel's events, but only for
programs that end before the next sample. For others the snapshot is used. **Gap.**

## Startup items

| Rule | What it sees | How to evade it | Our answer, or the remaining gap |
|---|---|---|---|
| START-SCRIPT | A script host in a Run key or the Startup folder | Compile the script into an exe | File rules apply |
| START-MISSING | A missing file in a folder you can write to | Not an attack in itself, but an opening for one | - |
| START-UNQUOTED | Service path with spaces and no quotes | Not an attack in itself | - |
| START-PRIV-PATH | A SYSTEM service or elevated task in your profile | Use a ServiceDll inside `svchost` | Service DLLs are read too, with their real permissions |
| START-DRIVER-STORE | Drivers and services in the Windows driver folder that normal programs can replace | Not an attack in itself, but an easy way from a normal program to system rights | Drivers still need a valid signature to load; services don't |
| START-WMI | A WMI subscription that runs a command or script | Subscribe from a running program instead, which leaves nothing on disk | **Gap:** temporary subscriptions |
| START-HIJACK | A debugger, exit monitor or accessibility tool entry that starts another program | Replace the accessibility tool's file itself | SIG-MISMATCH and START-REPLACED, if it is registered as a startup item. **Gap:** otherwise |
| START-WINLOGON | Shell, Userinit and other logon values that differ from Windows' own | Use the same values, but replace the file | Signature and START-REPLACED |
| START-INJECT | AppInit and AppCert DLLs | Inject at run time | **Gap:** needs a memory scan |
| START-LSA | Logon, password-filter and authentication packages that Windows doesn't bring | Name the package like a known one | The name must match and the file must be signed by Windows |
| START-BOOT | Commands before Windows starts, other than the disk check | Load a driver instead | Drivers are listed and checked |
| START-HIDDEN | A task in the registry that the Task Scheduler doesn't show. High if its permissions (`SD`) or its `Index` were removed. Medium if it still has a command. What it starts can be a program, or a COM class run by a DLL, a program or a service. Entries with nothing to start are leftovers of Windows upgrades, and classes that are not installed can't start: both are counted and kept in `diff`, not reported | Hide the registry key too, with a driver; delete the key under `Tree` but keep the one under `Tasks`; let the hidden task start a signed Windows program that isn't on the list of often abused ones | **Gap:** kernel, and tasks without a `Tree` key. A changed command shows in `diff`. If the command can't be read, the task is reported, not skipped. Without administrator rights, tasks that you may not see are not called hidden |
| START-COM | A class for your account that replaces one of the PC, or runs a script | Use a class that no program of the PC registers | Then no program loads it by itself. New classes show up in `diff` |
| START-BITS | A background download that starts a program when it ends | Delete the job after it ran | **Gap:** a job that lives for less than an hour |
| START-EXTENSION | A browser extension from outside the store that may read all websites | Buy or take over an extension that is in the store | **Gap.** The permissions are listed. Browsers other than Chromium-based ones and Firefox are not read |
| START-DRIVER | A driver with a known hole, or without a valid signature | Rename it and strip the version data; use a hole that isn't known | Stripping breaks the signature. The list is short and must grow |
| START-NEW | An item that wasn't there at the last check, or is different; after 7 days of learning | Add it in the first 7 days, or remove it again between two hourly checks | Every change is in `diff`, also while learning. **Gap:** items that live for less than an hour |
| START-REPLACED | A startup file that lost its signature or has another signer now | Sign with the same stolen certificate | Hash changes are kept as "updated" |

**What is there at the first check is not proof that it was clean.** The rules above judge every item each
hour, old or new. The 7 days only decide whether being *new* counts by itself.

## Security settings

These describe weak spots. An attacker who already has administrator rights can change most of them and
change them back; an hourly check misses what happens in between, unless Windows logs it.

| Rule | What it sees | How to evade it | Our answer, or the remaining gap |
|---|---|---|---|
| SEC-DEFENDER | Real-time protection is off and no other antivirus is on | Leave it on and add exclusions; register a fake antivirus | SEC-EXCLUSION; the other antivirus is listed by name |
| SEC-TAMPER | Tamper protection is off | - | - |
| SEC-SIGNATURES | Virus definitions 7 days old or more | Block only some updates | SEC-HOSTS for the update servers |
| SEC-EXCLUSION | Files, folders, types and programs that Defender skips | Use an exclusion that already exists | Existing ones are reported too. **Gap:** without administrator rights only those in Defender's log are known, and the finding says so |
| SEC-FIREWALL | The firewall is off for a type of network | Add a rule that lets one program through | NET-LISTEN shows the open port. **Gap:** single rules are not read |
| SEC-UAC | Administrator rights without a prompt | Use one of many known ways around the prompt | **Gap** |
| SEC-BOOT | Secure Boot is off | Use a signed but broken boot loader | **Gap** |
| SEC-MEMORY | Memory integrity is off | Use a signed driver with a hole | START-DRIVER |
| SEC-LSA | Logon data is not protected | Load a driver | START-DRIVER, EVT-SERVICE |
| SEC-PASSWORDS | Windows keeps passwords readable (WDigest) | Read other logon data | SEC-LSA |
| SEC-ENCRYPTION | The Windows drive is not encrypted | - | - |
| SEC-RDP | Remote Desktop is on, or asks no password first | Use another remote control program | It shows up as a program, startup item and connection |
| SEC-SMB1 | SMB version 1 is on | - | - |
| SEC-SHARE | Folders open to the network | Use the built-in `C$` with a stolen password | EVT-LOGON for guessed passwords. **Gap** otherwise |
| SEC-UPDATES | Missing updates, or no search for 21 days | Hide single updates | **Gap:** hidden updates are not listed. The search uses what Windows already knows and stays offline |
| SEC-ROOT | Root certificates that didn't come with Windows; worse if the private key is on this PC | Use the name of a real authority | The hash decides, not the name. **Gap:** in the list of authorities that Windows downloads, only private keys are checked |
| SEC-HOSTS | Names of Microsoft or antivirus makers redirected; names sent to fixed internet addresses | Change the DNS server instead | SEC-DNS |
| SEC-PROXY | A proxy or proxy script, for you or for Windows | Use a root certificate and a driver | SEC-ROOT, START-DRIVER |
| SEC-DNS | A DNS server on the internet that was set by hand and isn't a well-known one | Change the router; run a DNS server on this PC | A local one shows up as a program with port 53. **Gap:** the router |
| SEC-CHANGED | A setting, exclusion, administrator, certificate, proxy, share, DNS server or hosts entry changed since the last check | Change it back within the hour | Defender's own log is read for exclusions and protection |

## Security events

| Rule | What it sees | How to evade it | Our answer, or the remaining gap |
|---|---|---|---|
| EVT-DEFENDER | Defender found something (1116), and whether it was dealt with (1117) | Not being found | The other rules |
| EVT-OFF | Real-time protection was switched off (5001) | Clear the log | EVT-CLEARED |
| EVT-CLEARED | An event log was cleared (1102 and 104) | Stop the event log service, or remove single entries | **Gap** |
| EVT-SERVICE | A service or driver was installed (7045) from an unusual place or with an unusual command | Write the service to the registry, which logs nothing | The hourly comparison of services finds it |
| EVT-LOGON | 20 or more failed logons in 7 days (4625, as administrator) | Guess slowly, or use a stolen password | **Gap** |
| EVT-SCRIPT | PowerShell code that downloads and runs, unpacks or switches off protection (4104) | Use PowerShell 2, another language, or code that Windows doesn't find suspicious; imitate the text of Windows' generated Defender commands | That imitation only hides Defender changes, which SEC-EXCLUSION and EVT-OFF see. **Gap** otherwise; see "Extra auditing" in the README |

## Programs you may not need

These are about speed and tidiness, not attacks. The advice goes by name, so a program can call itself
anything; it is never treated as proof that a program is safe.

| Rule | Reports |
|---|---|
| BLOAT-APPS | Programs marked "safe to remove" that are running, with their memory |
| BLOAT-STARTUP | Programs that start with Windows, but weren't opened for 60 days |
| BLOAT-UPDATERS | Many separate updaters, by maker |
| APP-CRACK | Programs that call themselves cracked or repacked |

## Network

Metadata only: who, where, when, how much. A valid signature lowers the weight of common behaviour,
except for Windows' own command tools. Browsers are not judged, apart from mining pools.

| Rule | What it sees | How to evade it | Our answer, or the remaining gap |
|---|---|---|---|
| NET-MINER | About 40 known pool domains; or steady CPU use from 8% plus a port that pools use | Use a private proxy with a harmless name on port 443 | NET-BEACON and PROC-CPU may still fire. **Gap:** an unknown proxy together with slow mining |
| NET-BEACON | 10 or more contacts to one address in a steady rhythm, 10 s to 6 h apart. From 30 contacts on, pauses may vary by up to half | Vary the pause more, rotate domains, keep one connection open, use a well-known cloud service, or inject into a browser | Rotating addresses behind one name are joined, if DNS is visible. **Gap:** the others. Rhythms are forgotten when `watch` restarts |
| NET-TOOL | mshta, rundll32, regsvr32, certutil and similar tools reaching the internet | Download with PowerShell or .NET instead | PowerShell counts too, with a low weight because developers use it daily |
| NET-DIRECT-IP | An internet address that no DNS answer explains (`watch` as administrator) | Look up a name first, or use DNS over HTTPS and accept the flag | Low weight. Not claimed for programs that started before `watch` |
| NET-LISTEN | An unverified program or a Windows tool that accepts connections from other devices | Connect outwards instead; use a port through `http.sys`, which belongs to the System process | NET-BEACON. **Gap:** `http.sys` |
| NET-UPLOAD | 50 MB an hour from an unverified program, 10 MB from a Windows tool, or five times the usual (`watch` as administrator) | Send slowly, or through a browser or sync tool | **Gap** |
| NET-RARE | A destination that the program never used before, after 7 days of history | Act in the first 7 days, or use a known destination | Only adds weight to other signals |
| NET-DNS-TUNNEL | 100 or more long, unique names below one domain in an hour (`watch` as administrator) | Go slowly, use short names, or talk to a DNS server directly | A direct connection to port 53 is listed. **Gap:** slow tunnels |

**DNS answers come from inside each program.** A program can switch off its own events, or use its own DNS
code, as browsers do. It then shows up by address instead of by name. It can't forge events for another
program. Without administrator rights, connections are read every 5 seconds, so shorter ones can be missed.

## Performance

These explain slowness and are not attack detections. To evade them, malware stays slow and light.

| Rule | Reports |
|---|---|
| PERF-CPU | CPU at 60% or more |
| PERF-CPU-APP | One program at 20% of the CPU or more |
| PERF-RAM | Memory at 80% or more |
| PERF-RAM-APP | One program holding 20% of memory or more |
| PERF-COMMIT | Commit charge at 80% of the limit or more |
| PERF-PAGING | Heavy page reads while memory is over 70% full |
| PERF-DISK | Disk busy 70% or more, or slow while in use |
| PERF-DISK-HEALTH | Windows reports a failing disk |
| PERF-DISK-ERRORS | Disk or file system errors in the event log |
| PERF-SPACE | System drive under 15% free, other drives under 5% |
| PERF-HDD-SYSTEM | Windows runs from a hard disk instead of an SSD |
| PERF-DPC | Driver time at 5% or more |
| PERF-THERMAL | CPU speed capped (medium or high), or only a sensor flag (low) |
| PERF-POWER | Power saver plan on mains power |
| PERF-GPU | GPU engine at 70% or more |
| PERF-UPTIME | 14 days without a restart |
| PERF-CRASHES | 5 or more crashes in 7 days |
| PERF-HANGS | 3 or more hangs in 7 days |
| PERF-STABILITY | Blue screens, hardware errors, unexpected shutdowns |
| PERF-BOOT | Boot slower than 60 s (needs admin) |
| PERF-LEAK | One process growing steadily for 6 hours or more, by 200 MB or more (`watch` only) |

## Monitoring

| Rule | What it sees | How to evade it | Our answer, or the remaining gap |
|---|---|---|---|
| LOG-GAP | Monitoring ended without a proper stop while the PC was on, the clock jumped, or the log could not be written | Close the window like a user would, which counts as a normal stop; suspend the process for a short time | Every gap is listed with its length and reason, also normal ones. **Gap:** a stop that looks normal is not flagged |
| LOG-EVENTS | The event session was closed, or new processes no longer show up in it | Let events through and remove only one's own, from the kernel | **Gap:** kernel-level tampering. Without administrator rights there is no event session to watch |
| LOG-CHAIN | A changed, removed or missing entry in the log files | Rewrite the whole chain and the database, which any program running as you can do with the history of your own `watch`, and an administrator with that of the service | Keep the hash from a report on another device |
