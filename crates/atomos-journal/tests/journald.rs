// SPDX-License-Identifier: Apache-2.0

//! What journald makes of an entry atomos says, and what `journalctl -x`
//! explains it with: journald of Debian's systemd, in namespaces of the
//! test's own, takes entries through its socket, which the test reaches in
//! a directory of its own; `journalctl` reads them back and explains them
//! from the catalogue the image carries (decision 0256).

use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::{Child, Stdio};

use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::catalogue;
use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
use atomos_journal::{Journal as _, Priority, System};
use atomos_testkit::timeout::Timeout;

/// A field of the entry's own.
const UNIT: FieldName = FieldName::new("ATOMOS_UNIT");

/// Runs journald with its socket in `socket`, telling `notify` once it
/// takes entries, waits for `sent` in `out`, and leaves there what
/// journalctl exported and explained -- each a name in the working
/// directory. journald's own `/proc` names no process of the test's, so
/// the notification socket is bound over a file of its own `/run`: an
/// absolute path, as `sd_notify(3)` takes, as short wherever the test's
/// directory lies.
const SCRIPT: &str = "set -e; socket=\"$1\"; out=\"$2\"; notify=\"$3\"; \
    mount -t tmpfs atomos /run; mount -t tmpfs atomos /etc/systemd; \
    : > /run/notify; mount --bind \"$notify\" /run/notify; \
    mount -t tmpfs atomos /var/log; mount -t tmpfs atomos /var/lib/systemd; \
    mount -t tmpfs atomos /usr/lib/systemd/catalog; \
    cp \"$out/atomos.catalog\" /usr/lib/systemd/catalog/; journalctl --update-catalog; \
    mkdir -p /var/log/journal/$(cat /etc/machine-id) /etc/systemd/journald.conf.d; \
    printf '[Journal]\\nStorage=persistent\\nSeal=no\\n' > /etc/systemd/journald.conf.d/atomos.conf; \
    mkdir -p /run/systemd/journal; mount --bind \"$socket\" /run/systemd/journal; \
    : > /run/systemd/journal/flushed; \
    NOTIFY_SOCKET=/run/notify /usr/lib/systemd/systemd-journald & journald=$!; \
    while [ ! -e \"$out/sent\" ]; do sleep 0.1; done; \
    journalctl --sync; \
    journalctl -o export SYSLOG_IDENTIFIER=atomos-oracle > \"$out/export\"; \
    journalctl -x -o short SYSLOG_IDENTIFIER=atomos-oracle > \"$out/explained\"; \
    kill $journald; wait $journald || true";

/// journald, started in namespaces of its own in `directory`, its socket
/// in `socket` there, its files in `out`, telling `notify` once it takes
/// entries (`sd_notify(3)`: `READY=1`). In a process namespace of its
/// own, it sees no `/proc` of the test's, so that it is started in the
/// directory and told each place by its name there (§5d rule 40).
fn journald(directory: &Path) -> Child {
    atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .args([
            "unshare",
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
            SCRIPT,
            "sh",
        ])
        .args(["socket", "out", "notify"])
        .current_dir(directory)
        .env("LANG", "C")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("unshare runs; the mechanism stage checks that it is installed")
}

#[test]
#[ignore = "an oracle: needs journalctl, systemd-journald, unshare and timeout, and the mechanism stage runs it"]
fn journald_takes_an_entry_s_fields_and_journalctl_explains_it_from_the_catalogue() {
    // The kit's, whose path is short wherever it lies: the test reaches
    // journald's socket below it (§5d rule 31).
    let scratch =
        atomos_testkit::shallow::directory("journald").expect("a directory of the test's own");
    let (socket, out) = (scratch.path().join("socket"), scratch.path().join("out"));
    for directory in [&socket, &out] {
        std::fs::create_dir(directory).expect("a directory");
    }
    std::fs::write(
        out.join("atomos.catalog"),
        catalogue().expect("every message is one the catalogue can say"),
    )
    .expect("the catalogue written");
    // journald's word that its sockets are open is the event waited for.
    let notified = scratch.path().join("notify");
    let notify = UnixDatagram::bind(&notified).expect("a socket for journald's word");
    let child = journald(scratch.path());
    let mut said = [0_u8; 4096];
    loop {
        assert!(
            atomos_testkit::peers::readable(&notify, Timeout::Start),
            "journald did not say it was ready within {:?}",
            Timeout::Start.duration()
        );
        let length = notify.recv(&mut said).expect("journald's word");
        if said[..length]
            .split(|byte| *byte == b'\n')
            .any(|line| line == b"READY=1")
        {
            break;
        }
    }
    let mut journal =
        System::to(&socket.join("socket"), "atomos-oracle").expect("journald takes entries");
    let own = [Field::new(UNIT, &Technical("a.service"))];
    let entry = Entry::new(
        Priority::Warning,
        &ENTRIES_LEFT_OUT,
        "two lines\nof one entry",
    )
    .with(&own);
    journal.record(&entry);
    std::fs::write(out.join("sent"), "").expect("the mark written");
    let ended = child.wait_with_output().expect("journald ended");
    assert!(
        ended.status.success(),
        "journald did not run:\n{}",
        String::from_utf8_lossy(&ended.stderr)
    );
    let export = std::fs::read(out.join("export")).expect("the export");
    let entries = atomos_journal_export::entries(&export);
    let shown = String::from_utf8_lossy(&export);
    let first = entries
        .first()
        .unwrap_or_else(|| panic!("an entry exported: {shown}"));
    let field = |name: &str| first.text(name);
    assert_eq!(field("PRIORITY"), Some("4"), "{shown}");
    assert_eq!(
        field("MESSAGE_ID"),
        Some(atomos_journal::message::id(&ENTRIES_LEFT_OUT).as_str())
    );
    // As every reader finds it: by the one judge of an entry's identity.
    assert!(atomos_journal::identity::is(
        &atomos_journal::identity::Read {
            id: field("MESSAGE_ID"),
            identifier: field("SYSLOG_IDENTIFIER"),
            text: field("MESSAGE").unwrap_or_default(),
        },
        &ENTRIES_LEFT_OUT
    ));
    assert_eq!(field("CODE_FILE"), entry.place.file());
    assert_eq!(
        field("CODE_LINE"),
        entry.place.line().map(|line| line.to_string()).as_deref()
    );
    assert_eq!(field("ATOMOS_UNIT"), Some("a.service"));
    assert_eq!(field("_TRANSPORT"), Some("journal"));
    // A message with a newline is exported in its binary form: its name
    // alone on the line, the length and the bytes after it.
    assert!(
        first
            .fields
            .iter()
            .any(|field| field.name == b"MESSAGE" && field.binary),
        "{shown}"
    );
    assert_eq!(field("MESSAGE"), Some("two lines\nof one entry"));
    let explained = std::fs::read_to_string(out.join("explained")).expect("the explanation");
    assert!(
        explained.contains("Subject: Entries left out for their number"),
        "{explained}"
    );
    assert!(
        explained.contains("What to do: Read the entries"),
        "{explained}"
    );
}
