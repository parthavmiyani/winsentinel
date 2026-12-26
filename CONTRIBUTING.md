# Contributing

Bug reports, false alarms, ideas and code are welcome.

## Reporting a bug or a false alarm

Open an issue with the ID of the finding (such as `PROC-MASQ-PATH-1a2b3c4d`), what the program really is, and your version
of Windows. **Read a report before you share any of it.** Reports describe your PC in detail, and secrets are only
removed by pattern. A security hole goes to [SECURITY.md](SECURITY.md) instead.

## Building and checking

See [Build](README.md#build) in the README. Before you open a pull request, these must pass:

    cargo fmt --check
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    cargo test --workspace
    cargo deny check

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) shows where to find what.

### Trying the window with made-up data

    cargo run -p winsentinel-storage --example demo_history -- C:\temp\demo

This writes two days of invented history into a new folder. In the window, choose **Another folder…** at the top. To
draw every page into a picture (the ones in the README are made this way):

    cargo run --release -p winsentinel-ui --features shots -- --shots <folder> light --data C:\temp\demo

Without `--data`, the pictures show your own PC. Don't publish those.

## Ground rules

1. **Read only.** WinSentinel never changes, stops or deletes anything on the PC. The only exception is its own service,
   after the user has confirmed the plan.
2. **No network.** Nothing is looked up or sent.
3. **Nothing is skipped silently.** What could not be read goes into the coverage list. "Not measured" is never zero.
4. **Collected text is hostile.** It reaches files and the screen only as `UntrustedText`.
5. **No `unwrap`, `expect` or `panic`** outside tests. Every `unsafe` block has a `SAFETY` comment that says why it is right.
6. **No offensive features,** no access to passwords, no hiding from security software. Tests use harmless simulations.

## Adding a rule

1. Add its text to `RULES` in `crates/core/src/rules/mod.rs`: title, harmless explanation and next step, in plain English.
2. Write the logic in the module of its area, as a signal with a weight. A weight of 25 or more makes a finding by itself, so ask
   how often a normal PC shows this sign.
3. Add tests with a harmless and a suspicious example.
4. Add it to [docs/DETECTIONS.md](docs/DETECTIONS.md), with an honest answer to "how would an attacker get around this?" A test
   fails if it is missing there.

## Style

Write comments and messages for someone who sees the code for the first time: short sentences, simple words, and the
reason rather than what the next line does anyway.

By contributing, you agree that your work is published under the [MIT license](LICENSE).
