// SPDX-License-Identifier: Apache-2.0

//! What `atomos-keyring early <way>` does with a way it does not know: the
//! early unit (Q-399) takes the way alone -- no file of the early key's
//! since the early key is derived and kept nowhere (decision 0258, as
//! amended 2026-12-23) -- and its command line's tree refuses any but the
//! three it knows before it reads anything, in GNU's words, as the
//! journal's `command-line-refused` at the level a vault that does not open
//! is said at (D-20261223-0659-4). And how its stop ends it: by `SIGTERM`'s
//! default, the program catching, blocking or waiting for no signal by any
//! of this workspace's ways or libc's, so that the early unit stopped with
//! the keyring ends clean (decision 0152 §7 as amended 2026-12-29).

use atomos_testkit::run::Run;

#[test]
fn the_early_unit_refuses_a_way_it_does_not_know_before_it_reads_anything() {
    // Partition of the ways: `tpm`, `hypervisor` and `passphrase` are the
    // unit tests' (main.rs, command_line.rs); any other word is refused by
    // the tree, its refusal's words the oracle. No vault is on the machine
    // that runs the test, and none is asked for.
    assert!(
        !std::path::Path::new(atomos_keyring::VAULT).exists(),
        "a vault at {} on the machine that runs the test",
        atomos_keyring::VAULT
    );
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-keyring"))
        .args(["early", "sideways"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr);
    // The tree's usage status, and every line of its refusal the journal's
    // message, critical.
    assert_eq!(out.status.code(), Some(2), "{said}");
    let entry = format!(
        "<2>[{}] ",
        atomos_journal::message::journal::COMMAND_LINE_REFUSED.name
    );
    assert!(said.lines().all(|line| line.starts_with(&entry)), "{said}");
    assert!(
        said.contains("invalid argument 'sideways' for 'WAY'"),
        "{said}"
    );
    for way in ["tpm", "passphrase", "hypervisor"] {
        assert!(said.contains(&format!("  - '{way}'")), "{said}");
    }
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    // A way it knows with a word after it that is not `without-early-key`:
    // refused the same, by the tree, the one word it takes there said.
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-keyring"))
        .args(["early", "tpm", "with-it"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(said.lines().all(|line| line.starts_with(&entry)), "{said}");
    assert!(
        said.contains("invalid argument 'with-it' for 'EARLY-KEY'"),
        "{said}"
    );
    assert!(said.contains("  - 'without-early-key'"), "{said}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
}

/// The keyring's own sources, where its handling of signals would be.
const SOURCES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

/// The words by which a program of this workspace catches, blocks or waits
/// for a signal itself, each a way for `SIGTERM` to end it otherwise than
/// the kernel's default does: the workspace's own first -- a signal named
/// at all (`Signal::TERM`, the one type a signal is named by here,
/// `atomos_syscall_process::process::Signal`), the event loop's signal
/// source (`atomos_event_loop::Signals`, a blocked mask and a signalfd),
/// the serving loop's stop (`atomos_serving` service's `new(stop_on)`), the
/// noted signals (`note_signals`, a `sigaction` handler), and the
/// system calls' own (`SignalSet`, `block_signals`, `sigwait`) -- then
/// libc's (`sigaction`, `signalfd`, `sigprocmask`, `pthread_sigmask`,
/// `signal`) and those of the crates.io crates named here: `signal-hook`,
/// `ctrlc`, nix's `SigHandler` and tokio's `signal` (`SignalKind`). A crate
/// not named here is not seen by its own words; the keyring links none that
/// handles a signal. A D-Bus signal (`Kind::Signal`) is none of them.
const CATCHING: [&str; 17] = [
    "Signal::",
    "process::Signal",
    "Signals",
    "SignalSet",
    "stop_on",
    "note_signals",
    "block_signals",
    "sigwait",
    "sigaction",
    "signalfd",
    "sigmask",
    "signal_hook",
    "SigHandler",
    "ctrlc",
    "libc::signal",
    "SignalKind",
    "tokio::signal",
];

/// The first of [`CATCHING`]'s words `text` holds, if any.
fn catching(text: &str) -> Option<&'static str> {
    CATCHING.into_iter().find(|word| text.contains(word))
}

/// Requirement: the scan below finds each way this workspace handles a
/// signal, and no D-Bus signal. Technique: equivalence partitioning over
/// the ways -- the event loop's source, the serving loop's stop, the noted
/// signals, a blocked mask, libc's handler, tokio's signal -- and the
/// keyring's own words that name a signal but handle none. Oracle: the
/// words the workspace's signal APIs are called by (atomos-event-loop
/// signals.rs, atomos-serving service.rs, atomos-syscall-process
/// process.rs, atomos-syscall signal.rs) and tokio's (`tokio::signal`).
#[test]
fn the_scan_finds_each_way_a_program_here_handles_a_signal() {
    for (text, word) in [
        ("let signals = Signals::new(&[Signal::TERM])?;", "Signal::"),
        ("use atomos_event_loop::Signals;", "Signals"),
        (
            "use atomos_syscall_process::process::Signal;",
            "process::Signal",
        ),
        ("let service = Service::new(stop_on)?;", "stop_on"),
        ("note_signals(&signals)?;", "note_signals"),
        ("block_signals(&set)?;", "block_signals"),
        ("let set = SignalSet::empty();", "SignalSet"),
        ("pthread_sigmask(Masking::Block, set)?;", "sigmask"),
        (
            "libc::sigaction(15, &action, ptr::null_mut());",
            "sigaction",
        ),
        (
            "let mut term = signal(SignalKind::terminate())?;",
            "SignalKind",
        ),
        ("tokio::signal::ctrl_c().await?;", "tokio::signal"),
    ] {
        assert_eq!(catching(text), Some(word), "{text}");
    }
    for text in [
        ".kind(Kind::Signal)",
        "(Heard::FromOwner, Kind::Signal) if states.matches_from(message, |_| true) => {",
        "keyring handles no signal of its own: systemd's `SIGTERM` ends it",
    ] {
        assert_eq!(catching(text), None, "{text}");
    }
}

/// The `.rs` files under `directory`, each with its text.
fn sources(directory: &std::path::Path, found: &mut Vec<(std::path::PathBuf, String)>) {
    let entries = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}: {}", directory.display(), atomos_error::said(&error)));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| {
                panic!("{}: {}", directory.display(), atomos_error::said(&error))
            })
            .path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = std::fs::read_to_string(&path).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
            found.push((path, text));
        }
    }
}

/// Verifies: REQ-VAULT-367. Requirement: decision 0152 §7 as amended
/// 2026-12-29 -- the keyring's failure starts the fallback rather than
/// stopping the machine, as the early unit that holds the unlock key for
/// it, stopped with it (`BindsTo=`), ends inactive, never failed, so that
/// its `FailureAction=halt` does not fire: which holds while `SIGTERM`, the
/// stop's signal, ends the program by the kernel's default, a clean exit
/// (systemd.service(5)). Technique: inspection of the program's sources,
/// every file, for each way a program of this workspace catches, blocks or
/// waits for a signal itself ([`CATCHING`]). Oracle: signal(7),
/// sigaction(2), signalfd(2), sigprocmask(2) and the workspace's signal
/// APIs built on them -- a program that uses none of them keeps every
/// signal's default.
#[test]
fn the_keyring_handles_no_signal_so_a_stop_ends_it_clean() {
    let mut found = Vec::new();
    sources(std::path::Path::new(SOURCES), &mut found);
    assert!(
        found.iter().any(|(path, _)| path.ends_with("main.rs")),
        "the program's sources are read at {SOURCES}"
    );
    for (path, text) in &found {
        if let Some(word) = catching(text) {
            panic!(
                "{} handles a signal by {word}: the early unit stopped with the keyring would \
                 end failed, and halt the machine",
                path.display()
            );
        }
    }
}
