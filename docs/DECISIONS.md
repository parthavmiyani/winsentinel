# Design decisions

Questions with more than one good answer, and what WinSentinel does. If you think that one of them should be
different, open an issue.

| # | Question | Decision |
|---|---|---|
| 1 | Which account does the service use? LocalSystem sees everything, but is a bigger target | LocalSystem, with all privileges but two given up, and no way to send it commands |
| 2 | Where is the history? | Service: `%ProgramData%\WinSentinel`, which you can only read. Your own `watch`: `%LOCALAPPDATA%\WinSentinel\data`, for you, administrators and Windows |
| 3 | Is your name removed from paths? It matters if you paste a report into an online AI assistant | Kept in reports on the PC, replaced in `export --for-claude` |
| 4 | Malware with administrator rights could rewrite the whole history. How would you notice? | Every report prints the latest hash of the log. Keep one on another device |
| 5 | May WinSentinel switch on extra auditing in Windows? | No, that would change the system. The report says what is off, and the README shows how to switch it on |
| 6 | Does it look up file hashes online? | No. It has no network access at all |
| 7 | Are the programs signed? | No. WinSentinel reports itself as unsigned, and Smart App Control may block it |
| 8 | Are any programs trusted from the start? | None. A signature only makes "unsigned" and "odd folder" go away. You can write your own allowlist |
| 9 | How much of your network use is kept? | Only counts for browsers, main domains for verified programs, full names for the rest. `--full-domains` keeps everything |
| 10 | Does the service read the settings of other people on the PC? | No, only those of the user who installed it |
| 11 | Does it fix what it finds? | No. It says what to do next. A wrong automatic fix can do more harm than the finding |
