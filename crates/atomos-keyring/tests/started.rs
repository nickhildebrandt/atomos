// SPDX-License-Identifier: Apache-2.0

//! What the keyring's own process says to journald at its start: the
//! periods it keeps, as the catalogue's `keyring-periods` with its field
//! (Q-266, decision 0256) -- by journald's socket, though the keyring keeps
//! the stream, since text keeps neither the identity nor the field.
//!
//! The program is run as a machine runs it: its standard error the stream
//! `JOURNAL_STREAM` names, and journald's socket at its place,
//! `/run/systemd/journal/socket`. That place is the test's own: in a user
//! and mount namespace of the test's (`unshare`), `/run` is a file system of
//! its own, where the test binds the socket and reads what arrives.

use std::os::linux::fs::MetadataExt as _;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

use atomos_journal::message::KEYRING_PERIODS;
use atomos_keyring::periods::{FIELD, Periods};
use atomos_testkit::timeout::Timeout;

/// Set where the test runs inside its namespace.
const INSIDE: &str = "ATOMOS_KEYRING_STARTED_INSIDE";

/// The test's name, which it runs itself by inside the namespace.
const NAME: &str = "the_start_says_its_periods_to_journald_by_their_identity_and_field";

/// Verifies: REQ-VAULT-147. Technique: scenario. Oracle: the datagrams
/// journald's socket takes from the keyring's own process.
#[test]
fn the_start_says_its_periods_to_journald_by_their_identity_and_field() {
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
        // The bound `timeout` is handed, past the testkit's strictest.
        .timeout(Timeout::Start)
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
    // The keyring's standard error, the stream JOURNAL_STREAM names.
    let stream = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a file");
    let metadata = stream.as_file().metadata().expect("its metadata");
    // Bounded by `timeout`, which hands the keyring its standard error as
    // it is: the file, by its device and inode.
    let ran = atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .arg(env!("CARGO_BIN_EXE_atomos-keyring"))
        .arg("passphrase")
        .env(
            "JOURNAL_STREAM",
            format!("{}:{}", metadata.st_dev(), metadata.st_ino()),
        )
        .stdout(std::process::Stdio::null())
        .stderr(stream.reopen().expect("the stream"))
        // The bound `timeout` is handed, past the testkit's strictest.
        .timeout(Timeout::Start)
        .status()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The keyring's own failure, not the bound's (124).
    assert_eq!(ran.code(), Some(1), "{ran:?}");
    let mut datagrams = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    while let Ok(length) = socket.recv(&mut buffer) {
        datagrams.push(String::from_utf8_lossy(&buffer[..length]).into_owned());
    }
    // The one entry with an identity: on the socket, with both fields.
    assert_eq!(datagrams.len(), 1, "{datagrams:?}");
    // Each field a line of its own, wherever the native protocol puts it.
    let fields: Vec<&str> = datagrams[0].lines().collect();
    assert!(
        fields.contains(&format!("MESSAGE_ID={}", KEYRING_PERIODS.id()).as_str())
            && fields.contains(&format!("{}={}", FIELD.word(), Periods::Shipped.word()).as_str())
            && fields.contains(&"SYSLOG_IDENTIFIER=atomos-keyring"),
        "{datagrams:?}"
    );
    // The plain lines on the stream as text: the alarm of a vault that does
    // not open, with its cause (Q-499) -- the machine runs on without its
    // secrets -- then why it stops: the socket it refuses hand-overs on,
    // whose runtime directory the test's own `/run` does not hold.
    let text = std::fs::read_to_string(stream.path()).expect("the stream");
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines.len() == 2
            && lines[0].starts_with(&format!(
                "<2>atomos-keyring: warning[vault-not-opened]: the vault did not open at this \
                 start: what it is kept as cannot be read, or is damaged: the vault at {} \
                 cannot be read",
                atomos_keyring::VAULT
            ))
            && lines[1].starts_with(
                "<2>atomos-keyring: the socket at /run/atomos-keyring/keep cannot be made"
            ),
        "{text}"
    );
}
