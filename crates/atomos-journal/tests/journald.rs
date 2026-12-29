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
use atomos_journal::message::catalogue;
use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
use atomos_journal::{Journal as _, Priority, System};
use atomos_testkit::timeout::Timeout;

/// A field of the entry's own.
const UNIT: FieldName = FieldName::new("ATOMOS_UNIT");

/// Runs journald with its socket in `socket`, waits for `sent` in `out`,
/// and leaves there what journalctl exported and explained.
const SCRIPT: &str = "set -e; socket=\"$1\"; out=\"$2\"; \
    mount -t tmpfs atomos /run; mount -t tmpfs atomos /etc/systemd; \
    mount -t tmpfs atomos /var/log; mount -t tmpfs atomos /var/lib/systemd; \
    mount -t tmpfs atomos /usr/lib/systemd/catalog; \
    cp \"$out/atomos.catalog\" /usr/lib/systemd/catalog/; journalctl --update-catalog; \
    mkdir -p /var/log/journal/$(cat /etc/machine-id) /etc/systemd/journald.conf.d; \
    printf '[Journal]\\nStorage=persistent\\nSeal=no\\n' > /etc/systemd/journald.conf.d/atomos.conf; \
    mkdir -p /run/systemd/journal; mount --bind \"$socket\" /run/systemd/journal; \
    : > /run/systemd/journal/flushed; \
    /usr/lib/systemd/systemd-journald & journald=$!; \
    while [ ! -e \"$out/sent\" ]; do sleep 0.1; done; \
    journalctl --sync; \
    journalctl -o export SYSLOG_IDENTIFIER=atomos-oracle > \"$out/export\"; \
    journalctl -x -o short SYSLOG_IDENTIFIER=atomos-oracle > \"$out/explained\"; \
    kill $journald; wait $journald || true";

/// journald, started in namespaces of its own, telling `notify` once it
/// takes entries (`sd_notify(3)`: `READY=1`).
fn journald(socket: &Path, out: &Path, notify: &Path) -> Child {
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
        .args([socket, out])
        .env("LANG", "C")
        .env("NOTIFY_SOCKET", notify)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("unshare runs; the mechanism stage checks that it is installed")
}

/// The fields of the first entry of journalctl's export.
fn exported(export: &str) -> Vec<(String, String)> {
    export
        .split("\n\n")
        .next()
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

#[test]
#[ignore = "an oracle: needs journalctl, systemd-journald, unshare and timeout, and the mechanism stage runs it"]
fn journald_takes_an_entry_s_fields_and_journalctl_explains_it_from_the_catalogue() {
    // Shallow, as the socket journald binds in it has a path of at most
    // 107 bytes (§5d rule 31).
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
    let child = journald(&socket, &out, &notified);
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
    let own = [(UNIT, "a.service")];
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
    let export = std::fs::read_to_string(out.join("export")).expect("the export");
    let fields = exported(&export);
    let field = |name: &str| {
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    };
    assert_eq!(field("PRIORITY"), Some("4"), "{export}");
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
        export.contains("\nMESSAGE\n") && export.contains("two lines\nof one entry"),
        "{export}"
    );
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
