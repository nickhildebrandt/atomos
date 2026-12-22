// SPDX-License-Identifier: Apache-2.0

//! `atomos-keyring escrow`, as the journal's sealing unit runs it (Q-439):
//! the program over a pipe, and -- the oracle -- journald's own sealing,
//! verified by `journalctl` with the key the escrow gives back to an
//! administrator, and refused once a sealed file is changed.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use atomos_testkit::run::Run;
use atomos_testkit::sealed::{self, Said};
use atomos_testkit::timeout::Timeout;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::sealing::{self, ESCROW, SEALING_KEY, Unverified, Verdict};

/// A key as Debian 13's journalctl prints it.
const PRINTED: &str = "3c5e16-32ffb1-c4e329-a4c354/1e78e5-35a4e900\n";

/// A directory of the test's own: the journal's, with what is put in it.
fn escrow_directory() -> Scratch {
    Scratch(
        tempfile::Builder::new()
            .prefix("atomos-escrow-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own"),
    )
}

/// A test's directory, taken away whole as the test ends -- whatever mode a
/// directory in it was left at: what the escrow makes root's alone, and a
/// directory a test puts where the sealing key goes, once left at `0600`,
/// stopped the removal at the first, and the directory stayed under
/// `target/tmp`.
struct Scratch(tempfile::TempDir);

impl Scratch {
    fn path(&self) -> &Path {
        self.0.path()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        enterable(self.0.path());
    }
}

/// Every directory from `directory` down made its owner's to enter, read
/// and write, so that it can be taken away.
fn enterable(directory: &Path) {
    let _ = std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700));
    for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            enterable(&entry.path());
        }
    }
}

/// The keys `holders` make, listed as the build lists them, in `at`.
fn listed(at: &Path, holders: &[&PrivateKey]) -> PathBuf {
    let keys: Vec<_> = holders
        .iter()
        .map(|holder| holder.public().expect("public"))
        .collect();
    let path = at.join("recipients");
    std::fs::write(&path, sealing::recipients_written(&keys)).expect("the recipients");
    path
}

/// The SHA-256 of the escrow the program said it wrote, as the machine's
/// console shows it: what is recorded off the machine.
fn recorded(said: &str) -> String {
    said.split_once("SHA-256 ")
        .and_then(|(_, rest)| rest.split_once(','))
        .map_or_else(
            || panic!("no SHA-256 said: {said}"),
            |(digest, _)| digest.to_owned(),
        )
}

/// Where the tests' journald finds the sealing key while the journal is
/// sealed, as the machine's does at `/run/atomos-journal-sealing`.
const PRESENTED: &str = "/run/atomos-journal-sealing";

/// What the program says and does, `input` on its standard input.
fn escrowed(recipients: &Path, journal: &Path, sealing: &Path, input: &str) -> Output {
    Run::new(env!("CARGO_BIN_EXE_atomos-keyring"))
        .args([
            "escrow".as_ref(),
            recipients.as_os_str(),
            journal.as_os_str(),
            sealing.as_os_str(),
            PRESENTED.as_ref(),
        ])
        .stdin(input)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A journal's directory with a sealing key in it, as `journalctl` left
/// it, and the sealing key's own, empty, in `at`.
fn machine(at: &Path) -> (PathBuf, PathBuf) {
    let (journal, sealing) = (at.join("journal"), at.join("sealing"));
    std::fs::create_dir(&journal).expect("the journal's directory");
    std::fs::create_dir(&sealing).expect("the sealing key's");
    std::fs::write(journal.join(SEALING_KEY), b"KSHHRHLP").expect("a sealing key");
    (journal, sealing)
}

#[test]
fn the_program_escrows_what_it_reads_and_says_so_at_the_journal_s_notice_level() {
    let temporary = escrow_directory();
    let administrator = PrivateKey::generate().expect("a key");
    let recipients = listed(temporary.path(), &[&administrator]);
    let (journal, sealing) = machine(temporary.path());

    let out = escrowed(&recipients, &journal, &sealing, PRINTED);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    assert!(
        said.starts_with("<5>atomos-keyring: the journal is sealed, an epoch every 900 s")
            && said.contains("to 1 of the project's keys")
            && said.contains(&format!("kept at {}", sealing.join(SEALING_KEY).display()))
            && said.contains(&format!(
                "journald finds it at {PRESENTED}/fss once the clock"
            ))
            && said.contains("Record the SHA-256"),
        "{said}"
    );
    assert!(!said.contains("3c5e16"), "the key was said: {said}");
    assert!(out.stdout.is_empty(), "nothing on standard output");
    let escrow = std::fs::read_to_string(journal.join(ESCROW)).expect("the escrow");
    assert_eq!(recorded(&said), sealing::digest(&escrow));
    assert_eq!(
        sealing::opened(&escrow, &recorded(&said), &administrator)
            .expect("opened")
            .written()
            .expose_secret(),
        PRINTED.trim_end()
    );
    assert!(sealing.join(SEALING_KEY).is_file());
    assert_eq!(
        std::fs::read_link(journal.join(SEALING_KEY)).expect("a link"),
        Path::new(PRESENTED).join(SEALING_KEY)
    );
}

#[test]
fn whatever_fails_all_that_was_made_is_taken_away() {
    let temporary = escrow_directory();
    // Nobody to escrow to: the sealing key goes again, at the critical
    // level, from where it was moved to and from where it was linked.
    let nobody = listed(temporary.path(), &[]);
    let (journal, sealing) = machine(temporary.path());
    let out = escrowed(&nobody, &journal, &sealing, PRINTED);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(
        said.starts_with(
            "<2>atomos-keyring: the journal is not sealed: the escrow could not be made"
        ) && said.contains("what was made is taken away again"),
        "{said}"
    );
    for path in [journal.join(SEALING_KEY), sealing.join(SEALING_KEY)] {
        assert!(
            path.symlink_metadata().is_err(),
            "{} stayed",
            path.display()
        );
    }

    // What journalctl printed that is no key -- cut short, or in another
    // form -- takes away the sealing key it wrote all the same.
    for printed in ["", "3c5e16-32ffb1"] {
        std::fs::write(journal.join(SEALING_KEY), b"KSHHRHLP").expect("a sealing key");
        let out = escrowed(&nobody, &journal, &sealing, printed);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{said}");
        assert!(said.contains("not a verification key"), "{said}");
        assert!(
            !journal.join(SEALING_KEY).exists(),
            "{printed:?}: the key stayed"
        );
    }

    // And what cannot be taken away is said to stay.
    std::fs::create_dir(journal.join(SEALING_KEY)).expect("in the way");
    std::fs::write(journal.join(SEALING_KEY).join("x"), b"x").expect("full");
    let out = escrowed(&nobody, &journal, &sealing, PRINTED);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains("could not all be taken away, so journald may seal with a key"),
        "{said}"
    );

    // And the test's directory goes whole, even with what stood in the way
    // left unenterable, as a run of this test once left it.
    std::fs::set_permissions(
        journal.join(SEALING_KEY),
        std::fs::Permissions::from_mode(0o600),
    )
    .expect("its mode");
    let path = temporary.path().to_owned();
    drop(temporary);
    assert!(!path.exists(), "{} stayed", path.display());
}

#[test]
fn an_escrow_short_of_its_directories_is_no_escrow_and_opens_no_vault() {
    // `escrow` with its recipients and the journal's directory alone -- no
    // directory for the sealing key, and none it is presented through -- is
    // no escrow: nothing is read, made
    // or taken away, and the program is the keyring it otherwise is, which
    // with no vault stops at once, saying why.
    assert!(
        !Path::new(atomos_keyring::VAULT).exists(),
        "a vault at {} on the machine that runs the test",
        atomos_keyring::VAULT
    );
    let temporary = escrow_directory();
    let recipients = listed(temporary.path(), &[]);
    let (journal, _) = machine(temporary.path());
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-keyring"))
        .args([
            "escrow".as_ref(),
            recipients.as_os_str(),
            journal.as_os_str(),
        ])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(
        said.starts_with(&format!(
            "<2>atomos-keyring: the vault at {} cannot be read",
            atomos_keyring::VAULT
        )),
        "{said}"
    );
    assert!(journal.join(SEALING_KEY).is_file(), "the sealing key went");
    assert!(!journal.join(ESCROW).exists(), "an escrow was made");
}

/// What `script` does, run as root of a user namespace with a mount and a
/// PID namespace of its own, `/run`, `/etc/systemd` and `/var/log` its own
/// -- `/var/log/journal` the test's `journal` -- and `program`,
/// `recipients` and the sealing key's directory `sealing` named to it as
/// `$1`, `$2` and `$4`; [`PRESENTED`] is in its `/run`.
fn in_a_namespace(
    journal: &Path,
    sealing: &Path,
    program: &Path,
    recipients: &Path,
    script: &str,
) -> Output {
    // The keyring the script starts is the workspace's: run to its end
    // within a bound of its own time (§5d rule 35) -- the boots of
    // [`three_boots`], a second an epoch, take some forty seconds.
    Run::new("unshare")
        .timeout(Timeout::Start)
        .args([
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
        ])
        .args([format!(
            "set -e; journal=\"$3\"; mount -t tmpfs atomos /run; mount -t tmpfs atomos \
             /etc/systemd; mount -t tmpfs atomos /var/log; mkdir /var/log/journal; \
             mount --bind \"$journal\" /var/log/journal; {script}"
        )])
        .args([Path::new("sh"), program, recipients, journal, sealing])
        .env("LANG", "C")
        .output()
        .expect("unshare runs; the mechanism stage checks that it is installed")
}

/// What a command said, standard output and error together, and whether it
/// succeeded.
fn ran(command: &[String]) -> (bool, String) {
    let out = Command::new(&command[0])
        .args(&command[1..])
        .env("LANG", "C")
        .output()
        .expect("journalctl runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
#[ignore = "an oracle: needs journalctl, systemd-journald and unshare, and the mechanism stage runs it"]
fn journalctl_and_atomos_verify_a_journal_sealed_with_the_escrowed_key_and_fail_a_changed_one() {
    let temporary = escrow_directory();
    let administrator = PrivateKey::generate().expect("a key");
    let recipients = listed(temporary.path(), &[&administrator]);
    let (journal, sealing) = (
        temporary.path().join("journal"),
        temporary.path().join("sealing"),
    );
    std::fs::create_dir(&journal).expect("the journal's directory");
    std::fs::create_dir(&sealing).expect("the sealing key's");

    // The unit's own pipe, at a second an epoch, then journald sealing what
    // it is told on the pool -- reading the sealing key through its link: a
    // line in each of several epochs, the file rotated, sealed as it is put
    // away, and more after it. journald writes to the pool from its start,
    // as after a machine's flush (the flag that says it was): a flush that
    // copied the journal in memory across an epoch's end, on a loaded
    // machine, once left an entry of the next epoch before the last tag of
    // the one before -- "tag/entry realtime timestamp out of
    // synchronization" in a file nobody changed (stage 2, 2026-12-15).
    let out = in_a_namespace(
        &journal,
        &sealing,
        Path::new(env!("CARGO_BIN_EXE_atomos-keyring")),
        &recipients,
        "set -o pipefail; directory=/var/log/journal/$(cat /etc/machine-id); \
         mkdir -p \"$directory\"; \
         journalctl --setup-keys --force --interval=1s | \"$1\" escrow \"$2\" \"$directory\" \"$4\" \
           /run/atomos-journal-sealing; \
         mkdir /run/atomos-journal-sealing; ln -s \"$4/fss\" /run/atomos-journal-sealing/fss; \
         mkdir /etc/systemd/journald.conf.d; \
         printf '[Journal]\\nStorage=persistent\\nSeal=yes\\n' \
           > /etc/systemd/journald.conf.d/atomos.conf; \
         mkdir -p /run/systemd/journal; : > /run/systemd/journal/flushed; \
         /usr/lib/systemd/systemd-journald & journald=$!; sleep 1; \
         for line in 1 2 3 4 5; do echo \"atomos-sealed-line $line\" | systemd-cat -t atomos; \
           sleep 1; done; \
         journalctl --sync; journalctl --rotate; echo after | systemd-cat -t atomos; \
         journalctl --sync; kill $journald; wait $journald || true; \
         stat -c '%a %U' \"$4/fss\"; readlink \"$directory/fss\"; \
         readlink /run/atomos-journal-sealing/fss",
    );
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(
        said.contains("<5>atomos-keyring: the journal is sealed, an epoch every 1 s"),
        "{said}"
    );
    assert!(
        said.lines().any(|line| line == "600 root"),
        "the sealing key is not root's alone:\n{said}"
    );
    assert!(
        said.lines()
            .any(|line| Path::new(line) == Path::new(PRESENTED).join(SEALING_KEY))
            && said
                .lines()
                .any(|line| Path::new(line) == sealing.join(SEALING_KEY)),
        "journald did not read the sealing key through its links:\n{said}"
    );

    // Off the machine: the escrow held to the SHA-256 the console showed,
    // opened with the administrator's key, and every file verified with it
    // -- by atomos, and by journalctl as the oracle: each put away sealed
    // to its last entry, continuously, and the active one still written.
    let machine = std::fs::read_dir(&journal)
        .expect("the journal")
        .map(|entry| entry.expect("an entry").path())
        .find(|path| path.is_dir())
        .expect("the machine's directory");
    let escrow = std::fs::read_to_string(machine.join(ESCROW)).expect("the escrow");
    let key = sealing::opened(&escrow, &recorded(&said), &administrator)
        .expect("opened by the administrator");
    let files = journal_files(&machine);
    assert!(files.len() >= 2, "no file was put away: {files:?}");
    let every: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
    for (file, (verdict, said)) in every.iter().zip(judged(&key, &every)) {
        if put_away(file) {
            assert!(matches!(verdict, Verdict::Sealed(_)), "{}", file.display());
            assert_eq!(
                said,
                Said::Sealed { continuous: true },
                "{}",
                file.display()
            );
        } else {
            assert!(matches!(verdict, Verdict::Active(_)), "{verdict:?}");
            assert!(matches!(said, Said::NotArchived(_)), "{said:?}");
        }
    }

    only_the_seal_fails(&key, &every, temporary.path());
}

/// What atomos says of each of `every`, verified with `key`, beside what
/// journalctl says of it: the oracle, which the product never runs.
fn judged(key: &sealing::VerificationKey, every: &[&Path]) -> Vec<(Verdict, Said)> {
    let verifier = key.verifier().expect("a key derives its epochs");
    every
        .iter()
        .map(|file| {
            let verdict = verifier.judged(file, &std::fs::read(file).expect("the file"));
            let named = file.to_string_lossy();
            let header = ran(&sealed::header(&named));
            let verification = ran(&sealed::verification(
                key.written().expose_secret(),
                &[&named],
            ));
            let said = sealed::said(
                &named,
                (&header.1, header.0),
                (&verification.1, verification.0),
            );
            (verdict, said)
        })
        .collect()
}

/// Whether `file` was put away: an archived file's name holds an `@`.
fn put_away(file: &Path) -> bool {
    file.to_string_lossy().contains('@')
}

/// The breakers, where the seal alone notices: an entry's time a
/// microsecond off in a copy, in `scratch`, of a file of `every` put away --
/// journalctl reads it so, and fails the file at its tag -- and a key of
/// another pair, which verifies none of `every`: each failed by atomos and
/// by journalctl alike.
fn only_the_seal_fails(key: &sealing::VerificationKey, every: &[&Path], scratch: &Path) {
    let archived = every
        .iter()
        .copied()
        .find(|path| put_away(path))
        .expect("a file put away");
    let changed = scratch.join("changed.journal");
    std::fs::copy(archived, &changed).expect("a copy");
    std::fs::set_permissions(&changed, std::fs::Permissions::from_mode(0o600)).expect("writable");
    let flipped = Command::new("sh")
        .arg("-c")
        .arg(sealed::realtime_flipped(&changed.to_string_lossy()))
        .output()
        .expect("sh runs");
    let now = String::from_utf8_lossy(&flipped.stdout).trim().to_owned();
    assert!(flipped.status.success() && !now.is_empty(), "{flipped:?}");
    let (_, exported) = ran(&[
        "journalctl".to_owned(),
        format!("--file={}", changed.display()),
        "--output=export".to_owned(),
    ]);
    assert!(
        exported
            .lines()
            .any(|line| line == format!("__REALTIME_TIMESTAMP={now}")),
        "journalctl does not read the changed time {now}:\n{exported}"
    );
    let [(verdict, said)] =
        <[_; 1]>::try_from(judged(key, &[changed.as_path()])).expect("one file judged");
    assert!(
        matches!(&verdict, Verdict::Unverified(Unverified::Failed { said, .. })
            if said.contains(sealed::TAG_FAILED)),
        "not the seal that failed it: {verdict:?}"
    );
    assert!(
        matches!(&said, Said::Failed(why) if why.contains(sealed::TAG_FAILED)),
        "{said:?}"
    );

    // And another key -- of a pair made anew -- verifies nothing.
    let other = sealing::VerificationKey::read(&sealed::another_key(key.written().expose_secret()))
        .expect("a key");
    for (file, (verdict, said)) in every.iter().zip(judged(&other, every)) {
        if put_away(file) {
            assert!(
                matches!(&verdict, Verdict::Unverified(Unverified::Failed { said, .. })
                    if said.contains(sealed::TAG_FAILED)),
                "{verdict:?}"
            );
            assert!(
                matches!(&said, Said::Failed(why) if why.contains(sealed::TAG_FAILED)),
                "{said:?}"
            );
        }
    }
}

/// The journal files in a machine's directory, in order.
fn journal_files(machine: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(machine)
        .expect("the files")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "journal")
        })
        .collect();
    files.sort();
    files
}

/// The machine's journal across boots, as the journal module's units lay it
/// out, in a namespace of the test's own at a second an epoch -- and, with
/// `presented_from_the_start`, as it was before them: the key presented to
/// journald all along. What `script`-level commands the units run, in the
/// order a machine runs them: journald holding the boot in memory, the
/// flush to the pool, then once the clock is trusted the key presented, a
/// flush and a rotation; before the machine stops the key withdrawn, a
/// rotation and a sync, then journald relinquishing the pool. A second boot's journald
/// is restarted while it seals, as `PartOf=` restarts the presentation with
/// it. Each boot's memory is a `/run` emptied. The sealing key's directory
/// is named once, as `sealing`: inside a function of the script `$4` is the
/// function's own argument. What it said, and the machine's directory.
fn three_boots(
    temporary: &Path,
    recipients: &Path,
    presented_from_the_start: bool,
) -> (String, PathBuf) {
    let (journal, sealing) = (temporary.join("journal"), temporary.join("sealing"));
    std::fs::create_dir(&journal).expect("the journal's directory");
    std::fs::create_dir(&sealing).expect("the sealing key's");
    let (present, withdraw) = if presented_from_the_start {
        (":", "journalctl --rotate")
    } else {
        (
            "mkdir -p /run/atomos-journal-sealing && ln -s \"$sealing/fss\" /run/atomos-journal-sealing/fss",
            "rm /run/atomos-journal-sealing/fss && journalctl --rotate && journalctl --sync",
        )
    };
    let always = if presented_from_the_start {
        "mkdir -p /run/atomos-journal-sealing && ln -s \"$sealing/fss\" /run/atomos-journal-sealing/fss"
    } else {
        ":"
    };
    let out = in_a_namespace(
        &journal,
        &sealing,
        Path::new(env!("CARGO_BIN_EXE_atomos-keyring")),
        recipients,
        &format!(
            "set -o pipefail; directory=/var/log/journal/$(cat /etc/machine-id); sealing=\"$4\"; \
             mkdir -p \"$directory\"; \
             journalctl --setup-keys --force --interval=1s | \"$1\" escrow \"$2\" \"$directory\" \
               \"$4\" /run/atomos-journal-sealing; \
             mkdir /etc/systemd/journald.conf.d; \
             printf '[Journal]\\nStorage=persistent\\nSeal=yes\\n' \
               > /etc/systemd/journald.conf.d/atomos.conf; \
             say() {{ echo \"atomos-$1\" | systemd-cat -t atomos; }}; \
             present() {{ {present}; }}; withdraw() {{ {withdraw}; }}; \
             started() {{ SYSTEMD_LOG_LEVEL=debug SYSTEMD_LOG_TARGET=console \
               /usr/lib/systemd/systemd-journald 2>> /var/log/journald.said & journald=$!; \
               sleep 1; }}; \
             stopped() {{ kill $journald; wait $journald || true; }}; \
             boot() {{ rm -rf /run/log/journal /run/systemd/journal /run/atomos-journal-sealing; \
               {always}; started; \
               say $1-held-1; sleep 1.5; say $1-held-2; sleep 1.5; journalctl --flush; \
               say $1-flushed; sleep 1.2; present; journalctl --flush; journalctl --rotate; \
               for n in 1 2 3; do say $1-sealed-$n; sleep 1.2; done; }}; \
             halt() {{ withdraw; say $1-stopping; journalctl --sync; journalctl --relinquish-var; \
               stopped; }}; \
             boot first; halt first; \
             boot second; withdraw; stopped; started; say second-restarted; present; \
               journalctl --flush; journalctl --rotate; say second-resealed; sleep 1.2; \
               say second-resealed-again; sleep 1.2; halt second; \
             boot third; halt third; \
             for file in \"$directory\"/*.journal; do echo \"file $file\"; \
               journalctl --header --file=\"$file\" | grep -E '^(State|Compatible flags|Tag objects):'; \
             done; ls -l \"$directory\" \"$sealing\"; \
             grep -E 'tag|FSPRG|otat|lush|fss|Journal file|offline|eferred' /var/log/journald.said \
               | cut -c1-200 || true"
        ),
    );
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    let machine = std::fs::read_dir(&journal)
        .expect("the journal")
        .map(|entry| entry.expect("an entry").path())
        .find(|path| path.is_dir())
        .expect("the machine's directory");
    (said, machine)
}

/// The lines `atomos` said into `file`, as journalctl reads them.
fn lines_in(file: &Path) -> Vec<String> {
    let (read, said) = ran(&[
        "journalctl".to_owned(),
        format!("--file={}", file.display()),
        "--identifier=atomos".to_owned(),
        "--output=cat".to_owned(),
    ]);
    assert!(read, "{}: {said}", file.display());
    said.lines()
        .filter(|line| line.starts_with("atomos-"))
        .map(str::to_owned)
        .collect()
}

#[test]
#[ignore = "an oracle: needs journalctl, systemd-journald and unshare, and the mechanism stage runs it"]
fn a_journal_sealed_only_while_its_key_is_presented_verifies_across_flushes_restarts_and_boots() {
    let temporary = escrow_directory();
    let administrator = PrivateKey::generate().expect("a key");
    let recipients = listed(temporary.path(), &[&administrator]);
    let (said, machine) = three_boots(temporary.path(), &recipients, false);
    let escrow = std::fs::read_to_string(machine.join(ESCROW)).expect("the escrow");
    let key = sealing::opened(&escrow, &recorded(&said), &administrator)
        .expect("opened by the administrator");
    let files = journal_files(&machine);
    let every: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
    let mut sealed_lines = Vec::new();
    let mut plain_lines = Vec::new();
    for (file, (verdict, oracle)) in every.iter().zip(judged(&key, &every)) {
        let header = ran(&sealed::header(&file.to_string_lossy())).1;
        let lines = lines_in(file);
        if sealed::sealed_continuously(&header) {
            // Every file journald sealed holds: put away to its last entry,
            // the one it writes still proved to its last seal.
            assert!(
                matches!(
                    verdict,
                    Verdict::Sealed(_) | Verdict::Active(_) | Verdict::Empty
                ),
                "{}: {verdict:?}\n{lines:?}\n{said}",
                file.display()
            );
            assert!(
                matches!(
                    oracle,
                    Said::Sealed { continuous: true } | Said::NotArchived(_)
                ),
                "{}: {oracle:?}\n{lines:?}",
                file.display()
            );
            sealed_lines.extend(lines);
        } else {
            // A file begun while the key was withdrawn carries no seal at
            // all, and journalctl passes it as one that never had any.
            assert!(
                matches!(verdict, Verdict::Plain(_)),
                "{}: {verdict:?}",
                file.display()
            );
            assert!(
                matches!(oracle, Said::NotSealed | Said::NotArchived(_)),
                "{}: {oracle:?}",
                file.display()
            );
            plain_lines.extend(lines);
        }
    }
    // What was said while the key was presented is sealed, and only that:
    // the boot held in memory and flushed, and what was said after the key
    // was withdrawn -- at a stop, or for a restart of journald -- is not.
    for boot in ["first", "second", "third"] {
        for n in 1..=3 {
            let line = format!("atomos-{boot}-sealed-{n}");
            assert!(
                sealed_lines.contains(&line),
                "{line} not sealed:\n{sealed_lines:?}\n{plain_lines:?}\n{said}"
            );
        }
        for kind in ["held-1", "held-2", "flushed", "stopping"] {
            let line = format!("atomos-{boot}-{kind}");
            assert!(
                plain_lines.contains(&line),
                "{line} not kept unsealed:\n{sealed_lines:?}\n{plain_lines:?}"
            );
        }
    }
    for line in ["atomos-second-resealed", "atomos-second-resealed-again"] {
        assert!(
            sealed_lines.contains(&line.to_owned()),
            "{line}:\n{sealed_lines:?}"
        );
    }
    assert!(
        plain_lines.contains(&"atomos-second-restarted".to_owned()),
        "{plain_lines:?}"
    );
}

#[test]
#[ignore = "an oracle: needs journalctl, systemd-journald and unshare, and the mechanism stage runs it"]
fn a_journal_sealed_from_before_its_flush_fails_where_systemd_copies_and_reopens() {
    // The control: the same boots with the key presented all along, as
    // atomos sealed before decision NNNN -- journald copies the boot it held
    // in memory into a sealed file without a seal of its own, and reopens a
    // sealed file at the next boot and after a restart, each of which fails
    // its verification (systemd 257).
    let temporary = escrow_directory();
    let administrator = PrivateKey::generate().expect("a key");
    let recipients = listed(temporary.path(), &[&administrator]);
    let (said, machine) = three_boots(temporary.path(), &recipients, true);
    let escrow = std::fs::read_to_string(machine.join(ESCROW)).expect("the escrow");
    let key = sealing::opened(&escrow, &recorded(&said), &administrator)
        .expect("opened by the administrator");
    let files = journal_files(&machine);
    let every: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
    let failed: Vec<String> = every
        .iter()
        .zip(judged(&key, &every))
        .filter_map(|(file, (verdict, oracle))| match (verdict, oracle) {
            (Verdict::Unverified(Unverified::Failed { said, .. }), Said::Failed(why)) => {
                Some(format!("{}: {said} / {why}", file.display()))
            }
            _ => None,
        })
        .collect();
    let all = failed.join("\n");
    assert!(
        failed
            .iter()
            .any(|line| line.contains("too late") || line.contains("out of synchroni")),
        "no file failed where the flush copied the boot held in memory:\n{all}\n{said}"
    );
    assert!(
        failed.iter().any(|line| line.contains("not continuous")),
        "no file failed where journald reopened a sealed file:\n{all}"
    );
}
