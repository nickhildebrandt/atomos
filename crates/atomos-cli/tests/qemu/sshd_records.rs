// SPDX-License-Identifier: Apache-2.0

//! sshd's record of the logins it refused and admitted, as an
//! administrator reads it back from the journal: TR-03148-P's procedure
//! TP.D.28.1, run on a machine whose SSH is the router's -- one policy,
//! the ssh module's, for every machine ([`super`]).

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_config::expectations::{Breaker, sshd_told_first};
use atomos_testkit::timeout::Timeout;

use super::{Machine, logged_in_as, plain, tail};
use crate::acceptance::pooled::as_root;
use crate::acceptance::rights::offered_through_a_relay;

/// The address every connection of QEMU's user network comes from, as
/// the guest sees it.
const HOST: &str = "10.0.2.2";

/// One login as `sshd` is to have recorded it: whether it admitted it, the
/// connection's source port, by which `sshd` names it, and the
/// fingerprint of the key offered.
#[derive(Debug)]
struct Attempt {
    admitted: bool,
    source: u16,
    fingerprint: String,
}

/// The fingerprint of the key `key`, as `sshd` writes a key's: `SHA256:`
/// and its digest, by the host's `ssh-keygen`, which reads it from the
/// private key's file.
fn sha256_fingerprint_of(key: &Path) -> String {
    let listed = atomos_testkit::run::command("ssh-keygen")
        .args(["-l", "-E", "sha256", "-f"])
        .arg(key)
        .output()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    let said = String::from_utf8_lossy(&listed.stdout);
    said.split_whitespace()
        .nth(1)
        .filter(|fingerprint| fingerprint.starts_with("SHA256:"))
        .unwrap_or_else(|| panic!("no fingerprint of {}: {said}", key.display()))
        .to_owned()
}

/// The machine's clock, in seconds since 1970, by `date` in a login of
/// root's.
fn the_machine_s_clock(port: u16, root: &Path) -> f64 {
    let said = as_root(port, root, "date +%s.%N");
    said.trim()
        .parse()
        .unwrap_or_else(|_| panic!("no time: {said:?}"))
}

/// `script`, a breaker's half that tells the running sshd, run as root
/// through `port` by `root`'s key, and then sshd's own line that it listens
/// again awaited on `machine`'s console: its reload starts it anew, its
/// sockets closed in between, and a connection asked before it listens
/// again would be refused by none of its settings.
pub(super) fn told_and_restarted(machine: &Machine, port: u16, root: &Path, script: &str) {
    const LISTENING: &str = "Server listening on ";
    let before = plain(&machine.said()).matches(LISTENING).count();
    as_root(port, root, script);
    let restarted = machine.try_waiting_for(Timeout::Start.duration(), |said| {
        plain(said).matches(LISTENING).count() > before
    });
    assert!(
        restarted.is_ok(),
        "sshd did not say it listens again after {script:?}:\n{}",
        tail(&plain(&machine.said()))
    );
}

/// Of sshd's journal `journal`, in journalctl's `short-unix` form, the
/// line that records `attempt` -- from the host's address and the
/// attempt's port, its verdict and the key's fingerprint -- stamped within
/// `within` by the machine's clock, and its time: or what is missing. A
/// line of an earlier connection that had the same port is stamped before
/// the window, and passed over.
fn on_record(
    journal: &str,
    attempt: &Attempt,
    within: (f64, f64),
) -> Result<(f64, String), String> {
    let connection = format!("from {HOST} port {} ", attempt.source);
    let verdict = if attempt.admitted {
        "Accepted publickey for "
    } else {
        "Failed publickey for "
    };
    let stamped = |line: &str| -> Option<f64> { line.split_whitespace().next()?.parse().ok() };
    let lines: Vec<(f64, &str)> = journal
        .lines()
        .filter(|line| line.contains(&connection))
        .filter_map(|line| Some((stamped(line)?, line)))
        .filter(|(at, _)| within.0 <= *at && *at <= within.1)
        .collect();
    lines
        .iter()
        .find(|(_, line)| line.contains(verdict) && line.contains(&attempt.fingerprint))
        .map(|(at, line)| (*at, (*line).to_owned()))
        .ok_or_else(|| {
            format!(
                "no line of the connection {connection:?} within {within:?} says {verdict:?} \
                 with the key's fingerprint {}; its lines:\n{}",
                attempt.fingerprint,
                lines
                    .iter()
                    .map(|(_, line)| *line)
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        })
}

/// What sshd's journal held of a refused and an admitted login: each
/// one's line and time, or what is missing.
#[derive(Debug)]
struct OnRecord {
    refused: Result<(f64, String), String>,
    admitted: Result<(f64, String), String>,
}

/// A key the machine does not hold, `refused`, offered as ada through a
/// connection whose source port is known, and then ada's own, `admitted`,
/// the same way -- each held to the verdict it is to get -- and sshd's
/// journal read back by root: what it holds of each, stamped within the
/// machine's clock before the first and after the second.
fn refused_and_admitted(port: u16, root: &Path, refused: &Path, admitted: &Path) -> OnRecord {
    let before = the_machine_s_clock(port, root);
    let mut attempts = Vec::new();
    for (key, admits) in [(refused, false), (admitted, true)] {
        let (out, source) = offered_through_a_relay("ada", port, key);
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.success(),
            admits,
            "ada's login by {} ended {}: {said}",
            key.display(),
            out.status
        );
        attempts.push(Attempt {
            admitted: admits,
            source,
            fingerprint: sha256_fingerprint_of(key),
        });
    }
    // Read once journald has written what it was sent (journalctl(1),
    // `--sync`), and the clock after it.
    let (read, journal) = logged_in_as(
        "root",
        port,
        root,
        "journalctl --sync && date +%s.%N && journalctl -b -q --no-pager -o short-unix \
         SYSLOG_IDENTIFIER=sshd-session",
    );
    assert!(read, "root could not read sshd's journal: {journal}");
    let (after, journal) = journal
        .split_once('\n')
        .and_then(|(clock, rest)| Some((clock.trim().parse::<f64>().ok()?, rest)))
        .unwrap_or_else(|| panic!("no time before the journal: {}", tail(&journal)));
    let [refused, admitted] = attempts.as_slice() else {
        panic!("two attempts");
    };
    OnRecord {
        refused: on_record(journal, refused, (before, after)),
        admitted: on_record(journal, admitted, (before, after)),
    }
}

/// Requirement: REQ-LOGIN-179 (TR-03148-P's procedure TP.D.28.1: the last
/// login attempts retrievable, each with its time and the client's
/// address). Technique: scenario with a breaker. Oracle: OpenSSH's own
/// lines, read back by journalctl, against the machine's clock and the
/// fingerprints the host's `ssh-keygen` gives.
///
/// One login refused -- `refused`, a key the machine does not hold, as
/// ada -- and one admitted -- ada's own key, `admitted` -- from the host,
/// each through a connection whose source port is known: sshd's journal,
/// as root reads it back, holds each, in order, from 10.0.2.2 and its
/// port, said refused (`Failed publickey`) or admitted (`Accepted
/// publickey`) with the fingerprint of the key offered, and stamped
/// between the machine's clock before the first and after the second.
/// The record is the journal, as an administrator reads it back -- the
/// serial console, to which journald forwards it, is the test image's
/// alone. The client's hardware address is not recorded, which the
/// procedure asks where the client is on the same link: the coordinator's
/// question D2 of norms-r3.
///
/// Its breakers, each read first and the running sshd told
/// (`sshd_told_first`, the claims' own):
///
/// - `LogLevel INFO`: OpenSSH writes an admitted key's line at `INFO` and a
///   refused one's at `VERBOSE` (auth.c's `auth_log`, which raises a
///   failure to `INFO` only from half of `MaxAuthTries` on), so the
///   refusal's line is gone and the admission's stays: the module's
///   `LogLevel VERBOSE` is what keeps the refusal on record;
/// - `LogLevel ERROR` for the host's connections (`Match Address
///   10.0.2.2`, which the session applies as it looks the account up,
///   before either line, and which sshd's own reading at its start, with
///   no connection, passes over -- so that it still says it listens, which
///   [`told_and_restarted`] waits for): both lines are gone, and the
///   admission's half -- its verdict, address, port, fingerprint and time
///   -- is held to a line that is there only by the setting, as the
///   refusal's is by the first.
///
/// The receiver of pushed versions keeps its half, a refused client with
/// its peer, in its own test (`pushed`'s
/// `a_client_without_an_administrator_s_certificate_is_refused_before_any_byte_is_read`).
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
pub(super) fn a_refused_and_an_admitted_login_are_on_record(
    machine: &Machine,
    port: u16,
    root: &Path,
    refused: &Path,
    admitted: &Path,
) {
    // Each breaker, and whether the admission stays on record under it.
    let breakers = [
        ("LogLevel INFO\n", true),
        ("Match Address 10.0.2.2\n    LogLevel ERROR\n", false),
    ];
    for (lines, admission_kept) in breakers {
        let Breaker::Commands { breaks, mends, .. } = sshd_told_first(lines) else {
            panic!("sshd's breaker is a breaker of commands");
        };
        told_and_restarted(machine, port, root, &breaks);
        let broken = refused_and_admitted(port, root, refused, admitted);
        eprintln!("with {lines:?}: {broken:?}");
        assert!(
            broken.refused.is_err() && broken.admitted.is_ok() == admission_kept,
            "with {lines:?}, the refusal is to be gone and the admission {}: {broken:?}",
            if admission_kept { "kept" } else { "gone too" }
        );
        told_and_restarted(machine, port, root, &mends);
    }
    let held = refused_and_admitted(port, root, refused, admitted);
    let (Ok((refused_at, refused)), Ok((admitted_at, admitted))) = (&held.refused, &held.admitted)
    else {
        panic!("the attempts are not on record: {held:?}");
    };
    assert!(
        refused_at <= admitted_at,
        "the refusal is stamped after the admission: {held:?}"
    );
    eprintln!("sshd's record of a refused and an admitted login:\n{refused}\n{admitted}");
}
