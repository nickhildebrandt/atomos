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
use atomos_journal::message::{ENTRIES_LEFT_OUT, catalogue};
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
    std::fs::write(out.join("atomos.catalog"), catalogue()).expect("the catalogue written");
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
    let entry = Entry::new(Priority::Warning, "two lines\nof one entry")
        .of(&ENTRIES_LEFT_OUT)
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
    assert_eq!(field("MESSAGE_ID"), Some(ENTRIES_LEFT_OUT.id().as_str()));
    assert_eq!(field("CODE_FILE"), Some(entry.location.file()));
    assert_eq!(
        field("CODE_LINE"),
        Some(entry.location.line().to_string().as_str())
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

/// `journalctl` of the machine run on a root of the test's own, `root`,
/// with `arguments` after `--root`, in the C locale: its output.
fn journalctl(root: &Path, arguments: &[&str]) -> std::process::Output {
    atomos_testkit::run::Run::new("journalctl")
        .args(["--root"])
        .args([root])
        .args(arguments)
        .env("LANG", "C")
        .output()
        .expect("journalctl runs; the mechanism stage checks that it is installed")
}

/// Verifies: REQ-BUILD-712. Technique: scenario. Oracle: reference
/// (systemd's `journalctl`).
#[test]
#[ignore = "an oracle: needs journalctl, and the mechanism stage runs it"]
fn journalctl_makes_the_catalogue_every_message_of_atomos_is_found_in() {
    // The catalogue as every image carries it, made into the journal's
    // database by journalctl, as the build's end makes it (decision
    // 0256, D-20261227-1526-2).
    let root = tempfile::tempdir().expect("a root of the test's own");
    let catalogues = root.path().join("usr/lib/systemd/catalog");
    std::fs::create_dir_all(&catalogues).expect("made");
    std::fs::write(catalogues.join("atomos.catalog"), catalogue()).expect("written");
    let made = journalctl(root.path(), &["--update-catalog"]);
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let database = root.path().join("var/lib/systemd/catalog/database");
    let first = std::fs::read(&database).expect("the database");
    // Every entry of the catalogue, one for each message, explained by the
    // database in the catalogue's own words: each as the catalogue writes
    // it, from its `-- ` and identifier on.
    let written = catalogue();
    let entries: Vec<&str> = written.split("\n-- ").skip(1).collect();
    assert_eq!(entries.len(), atomos_journal::message::MESSAGES.len());
    for entry in entries {
        let id = entry.lines().next().unwrap_or_default();
        let dumped = journalctl(root.path(), &["--dump-catalog", id]);
        let dumped = String::from_utf8_lossy(&dumped.stdout).into_owned();
        assert!(dumped.contains(&format!("-- {entry}")), "{id}: {dumped}");
    }
    // Made again from the same file, the same bytes.
    let again = journalctl(root.path(), &["--update-catalog"]);
    assert!(again.status.success());
    assert_eq!(std::fs::read(&database).expect("the database"), first);
}

/// Verifies: REQ-BUILD-712. Technique: fault-injection. Oracle: reference
/// (systemd's `journalctl`).
#[test]
#[ignore = "an oracle: needs journalctl, and the mechanism stage runs it"]
fn journalctl_refuses_a_malformed_catalogue_naming_its_file_and_line() {
    // Text before the first entry's identifier, on the third line: the
    // build's end stops on journalctl's failure, and its log holds what
    // journalctl said.
    let root = tempfile::tempdir().expect("a root of the test's own");
    let catalogues = root.path().join("usr/lib/systemd/catalog");
    std::fs::create_dir_all(&catalogues).expect("made");
    std::fs::write(
        catalogues.join("malformed.catalog"),
        format!("# A comment.\n\nSubject: no entry\n{}", catalogue()),
    )
    .expect("written");
    let refused = journalctl(root.path(), &["--update-catalog"]);
    let said = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(!refused.status.success(), "{said}");
    assert!(said.contains("malformed.catalog:3"), "{said}");
    assert!(
        !root
            .path()
            .join("var/lib/systemd/catalog/database")
            .exists(),
        "a database written from a file it refused"
    );
}
