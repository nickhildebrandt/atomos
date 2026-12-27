// SPDX-License-Identifier: Apache-2.0

//! What the keyring's own process says at its start: the periods it keeps,
//! as the catalogue's `keyring-periods` (Q-266, decision 0256), then why it
//! stops -- each on its stream, as text that names its message at its
//! head, and nothing by journald's socket. Its units hand what it says to
//! the console as well, which only the stream reaches, so they withhold
//! `JOURNAL_STREAM` (decision 0256 as amended 2026-12-26; the kept stream
//! carries text alone, as amended 2026-12-27), and a reader finds each
//! entry by its text through the journal's one judge of an entry's
//! identity (`atomos_journal::identity`).
//!
//! The program is run as a machine runs it: no `JOURNAL_STREAM`, and
//! journald's socket at its place, `/run/systemd/journal/socket`, to show
//! that nothing goes there. That place is the test's own: in a user and
//! mount namespace of the test's (`unshare`), `/run` is a file system of
//! its own, where the test binds the socket and reads what arrives.

use std::os::unix::net::UnixDatagram;
use std::path::Path;

use atomos_journal::identity;
use atomos_journal::message::keyring::{
    KEYRING_PERIODS, KEYRING_STOPPED, KEYRING_VAULT_NOT_OPENED,
};
use atomos_testkit::timeout::Timeout;

/// Set where the test runs inside its namespace.
const INSIDE: &str = "ATOMOS_KEYRING_STARTED_INSIDE";

/// The test's name, which it runs itself by inside the namespace.
const NAME: &str = "the_start_says_its_periods_on_its_stream_by_their_identity";

/// Verifies: REQ-VAULT-147. Technique: scenario. Oracle: what the
/// keyring's own process writes on its stream, judged by the journal's one
/// judge of an entry's identity, and journald's socket, which takes
/// nothing.
#[test]
fn the_start_says_its_periods_on_its_stream_by_their_identity() {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    // Bounded twice the keyring's own bound inside: the start, and what the
    // test does around it.
    let out = atomos_testkit::run::command("timeout")
        .arg((2 * Timeout::Start.duration().as_secs()).to_string())
        .args(["unshare", "--map-root-user", "--mount"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
        .env(INSIDE, "1")
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// What runs as root of the namespace: `/run` a file system of its own,
/// journald's socket bound at its place, and the keyring started with no
/// vault and no configuration of its own -- it says its periods, then why
/// the vault did not open, then why it stops.
fn inside() {
    for place in [atomos_keyring::VAULT, atomos_keyring::configuration::FILE] {
        assert!(
            !Path::new(place).exists(),
            "{place} on the machine that runs the test"
        );
    }
    let mounted = atomos_testkit::run::command("mount")
        .args(["-t", "tmpfs", "atomos", "/run"])
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .expect("mount is installed");
    assert!(
        mounted.status.success(),
        "{}",
        String::from_utf8_lossy(&mounted.stderr)
    );
    let journal = Path::new(atomos_journal::SOCKET);
    std::fs::create_dir_all(journal.parent().expect("a directory")).expect("made");
    let socket = UnixDatagram::bind(journal).expect("journald's socket");
    socket.set_nonblocking(true).expect("non-blocking");
    // The keyring as its units run it: JOURNAL_STREAM withheld, its
    // standard error the stream; bounded by `timeout`.
    let ran = atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .arg(env!("CARGO_BIN_EXE_atomos-keyring"))
        .arg("passphrase")
        .env_remove(atomos_journal::STREAM)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The keyring's own failure, not the bound's (124).
    assert_eq!(ran.status.code(), Some(1), "{ran:?}");
    // Nothing by journald's socket.
    let mut buffer = vec![0; 1 << 16];
    let datagram = socket.recv(&mut buffer).ok();
    assert_eq!(datagram, None, "a datagram on journald's socket");
    // On the stream, each line its priority and its text, which names its
    // message: the periods first, then the alarm of a vault that does not
    // open, with its cause (Q-499) -- the machine runs on without its
    // secrets -- then why it stops: the socket it refuses hand-overs on,
    // whose runtime directory the test's own `/run` does not hold.
    let said = String::from_utf8_lossy(&ran.stderr);
    let lines: Vec<(&str, &str)> = said
        .lines()
        .map(|line| {
            let (level, text) = line
                .strip_prefix('<')
                .and_then(|rest| rest.split_once('>'))
                .unwrap_or_else(|| panic!("a line with no priority: {said}"));
            (level, text)
        })
        .collect();
    assert_eq!(lines.len(), 3, "{said}");
    let (level, text) = lines[0];
    assert!(
        level == "6" && identity::is(&read(text), &KEYRING_PERIODS),
        "{said}"
    );
    let (level, text) = lines[1];
    assert!(
        level == "2"
            && identity::is(&read(text), &KEYRING_VAULT_NOT_OPENED)
            && text.contains(&format!(
                "the vault did not open at this start: what it is kept as cannot be read, or is \
                 damaged: the vault at {} cannot be read",
                atomos_keyring::VAULT
            )),
        "{said}"
    );
    let (level, text) = lines[2];
    assert!(
        level == "2"
            && identity::is(&read(text), &KEYRING_STOPPED)
            && text.contains("the socket at /run/atomos-keyring/keep cannot be made"),
        "{said}"
    );
}

/// A line of the keyring's stream as journald keeps it.
fn read(text: &str) -> identity::Read<'_> {
    identity::Read {
        id: None,
        identifier: Some("atomos-keyring"),
        text,
    }
}
