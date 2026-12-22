// SPDX-License-Identifier: Apache-2.0

//! `atomos journal verify` through the binary (decision 0095): a copy of a
//! machine's journal -- files journald sealed for the tests, and their key
//! escrowed to the administrator -- verified by atomos itself, each file's
//! verdict said as a person reads it, the summary counting them, and the
//! code the worst verdict exits with: 0 proved, 3 incomplete, 4 failed. No
//! journalctl runs.

#[expect(
    dead_code,
    reason = "a run with an administrator key and what it said: nothing else of the shared helpers"
)]
mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_cryptography::secret::SecretBox;
use atomos_testkit::sealed::{
    ACTIVE, ARCHIVED, RESTARTED, TAG_FAILED, UNSEALED, VERIFICATION_KEY, WIDE, final_seal_cut,
    put_away_empty,
};
use atomos_vault::administrator::PrivateKey;
use atomos_vault::sealing::{self, VerificationKey};

use common::{Workspace, administrator_key, exited_as, says_whole};

/// The administrator's passphrase.
const PHRASE: &str = "a passphrase for a journal's test";

/// A project of one machine, `gw`, in a directory of the test's own, an
/// administrator's key in it, and a copy of `gw`'s journal at `copy`: the
/// escrow of the sealed journals' key to that administrator, and `files`.
/// The escrow's SHA-256.
fn journal_copied(at: &Path, files: &[(&str, &[u8])]) -> String {
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  \
         - name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: lab\n    address: 10.9.0.2\n",
    )
    .expect("a machine");
    let holder = PrivateKey::generate().expect("a key");
    let key_file = administrator_key(at);
    std::fs::create_dir_all(key_file.parent().expect("a directory")).expect("a directory");
    let written = holder
        .written(&SecretBox::from(Box::<str>::from(PHRASE)))
        .expect("written");
    std::fs::write(&key_file, written.expose_secret()).expect("the key");
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).expect("its own");
    let copy = at.join("copy");
    std::fs::create_dir_all(&copy).expect("a copy");
    let key = VerificationKey::read(VERIFICATION_KEY).expect("the key");
    let escrow = sealing::escrowed(&[holder.public().expect("public")], &key).expect("escrowed");
    std::fs::write(copy.join(sealing::ESCROW), &escrow).expect("the escrow");
    for (name, bytes) in files {
        std::fs::write(copy.join(name), bytes).expect("a file");
    }
    sealing::digest(&escrow)
}

/// What `atomos journal verify` said of the copy in `at`, its escrow held
/// to `recorded`: the code it exited with, and what it said.
fn verified(at: &Path, recorded: &str) -> (Option<i32>, String) {
    let (code, said) = exited_as(
        at,
        &administrator_key(at),
        &[
            "journal",
            "verify",
            "gw.atomos.yaml",
            "--from",
            "copy",
            "--escrow-sha256",
            recorded,
        ],
        &[PHRASE],
    );
    // The transcript the documentation shows (docs/cli.md).
    eprintln!("atomos journal verify, exited with {code:?}:\n{said}");
    (code, said)
}

#[test]
fn a_copy_of_sealed_files_passes_and_the_file_still_written_is_proved_to_its_last_seal() {
    let at = Workspace::new("journal-sealed");
    // And one put away before its first entry: sealed, nothing in it; and
    // the file journald writes, between two epochs.
    let empty = put_away_empty(ARCHIVED);
    let still = final_seal_cut(ACTIVE);
    let recorded = journal_copied(
        &at,
        &[
            ("system@0001-0001-0001.journal", ARCHIVED),
            ("system@0002-0002-0002.journal", &empty),
            ("system.journal", &still),
        ],
    );
    let (code, said) = verified(&at, &recorded);
    assert_eq!(code, Some(0), "{said}");
    for shown in [
        "Verify the journal of gw",
        "system@0001-0001-0001.journal: sealed without a gap from its first entry to its last: 8 \
         entries, numbers 1 to 8, from 20",
        "system.journal: still being written; sealed: 2 entries, numbers 9 to 10, from 20",
        "; after its last seal: 1 entry, numbers 11 to 11, from 20",
        "journalctl --rotate` on the machine puts the file away",
        "system@0002-0002-0002.journal: put away holding no entry: sealed, with nothing in it to \
         prove",
        "note: every sealed file is proved, to its end or, still written, to its last seal",
    ] {
        assert!(said.contains(shown), "{shown} is not said:\n{said}");
    }
    for row in [
        "Journal of gw",
        "Verifier",
        "no journalctl run",
        "Sealed 1",
        "Empty 1",
        "Still written system.journal, sealed: 2 entries, numbers 9 to 10, from",
        "Not proved to its end 0",
        "Failed its verification 0",
        "Could not be read 0",
        "Gaps none",
    ] {
        assert!(says_whole(&said, row), "{row} is not said:\n{said}");
    }
}

#[test]
fn a_file_that_fails_is_said_as_why_and_fails_the_command_above_all_else() {
    let at = Workspace::new("journal-failed");
    // An entry sealed in the file journald writes, changed.
    let mut changed = ACTIVE.to_vec();
    let array = usize::try_from(u64::from_le_bytes(
        ACTIVE[176..184].try_into().expect("eight bytes"),
    ))
    .expect("an offset");
    let second = u32::from_le_bytes(ACTIVE[array + 28..array + 32].try_into().expect("four"));
    changed[usize::try_from(second).expect("an offset") + 24] ^= 1;
    let recorded = journal_copied(
        &at,
        &[
            ("system@0001-0001-0001.journal", ARCHIVED),
            ("system@0002-0002-0002.journal", RESTARTED),
            ("system@0003-0003-0003.journal", UNSEALED),
            ("system@0004-0004-0004.journal", &final_seal_cut(ARCHIVED)),
            ("system@0005-0005-0005.journal~", b"no journal at all"),
            ("system.journal", &changed),
        ],
    );
    let (code, said) = verified(&at, &recorded);
    // A file not proved to its end is said so, and the failures decide. The
    // file with no seal is said with what it holds, and as a pause: no sealed
    // file of its sequence is in the copy, so nothing proves its boot.
    assert_eq!(code, Some(4), "{said}");
    for shown in [
        TAG_FAILED,
        "? system@0003-0003-0003.journal: written with no seal: 3 entries, numbers 8 to 10, from \
         20",
        "system@0004-0004-0004.journal: not proved to its end; every seal holds, sealed: 7 \
         entries",
        "after its last seal: 1 entry, numbers 8 to 8",
        "is no journal file systemd 257 reads: shorter than a header",
        "note: 3 files failed: changed, not sealed as journald seals a file, or no journal file \
         at all. Treat each as changed until something outside the copy says otherwise; the \
         command exits with 4",
    ] {
        assert!(said.contains(shown), "{shown} is not said:\n{said}");
    }
    for row in [
        "Not proved to its end 1",
        "No seal, at a boot's edge none",
        "No seal, sealing paused system@0003-0003-0003.journal: 3 entries, numbers 8 to 10",
        "which no sealed file of the copy holds",
        "Not sealed continuously 0",
        "Failed its verification 2",
        "No journal file 1",
    ] {
        assert!(says_whole(&said, row), "{row} is not said:\n{said}");
    }
}

#[test]
fn a_file_with_no_seal_after_a_span_that_holds_no_end_of_sealing_fails_the_command() {
    // Decision 0255: the sealed file of a boot, and after its span a file
    // with no seal of the same boot -- but the sealed file holds no line of
    // the unit that presents the key, so nothing says the boot's sealing
    // ended there: the sealed files that held the end are missing, and the
    // file with no seal stands in their place.
    let at = Workspace::new("journal-unmarked");
    let recorded = journal_copied(
        &at,
        &[
            ("system@0001-0001-0001.journal", WIDE),
            ("system@0002-0002-0002.journal", UNSEALED),
        ],
    );
    let (code, said) = verified(&at, &recorded);
    assert_eq!(code, Some(4), "{said}");
    assert!(
        said.contains(
            "note: 1 file with no seal beside a boot's sealed span that holds no start, or no \
             end, of the boot's sealing on its side, each named under \"No seal, unmarked \
             edge\": the sealed files that held it are missing -- taken away and written again \
             with no seal, or left out of the copy. Treat each as changed until something \
             outside the copy says otherwise; the command exits with 4"
        ),
        "{said}"
    );
    for row in [
        "Sealed 1",
        "No seal, at a boot's edge none",
        "No seal, sealing paused none",
        "No seal, unmarked edge system@0002-0002-0002.journal: 3 entries, numbers 8 to 10",
        "after the span its sealed files cover, numbers 1 to 5, which holds no end of the \
         boot's sealing",
        "Failed its verification 0",
    ] {
        assert!(says_whole(&said, row), "{row} is not said:\n{said}");
    }
}

#[test]
fn a_file_whose_last_entries_no_seal_covers_leaves_the_verification_incomplete() {
    let at = Workspace::new("journal-incomplete");
    // One put away without its final seal, and one journald set aside
    // after the machine stopped: each holds an entry after its last seal,
    // which nothing proves either way.
    let recorded = journal_copied(
        &at,
        &[
            ("system@0001-0001-0001.journal", ARCHIVED),
            ("system@0002-0002-0002.journal", &final_seal_cut(ARCHIVED)),
            ("system@0003-0003-0003.journal~", &final_seal_cut(ACTIVE)),
            ("system.journal", ACTIVE),
        ],
    );
    let (code, said) = verified(&at, &recorded);
    // Never a pass, never a failure: incomplete.
    assert_eq!(code, Some(3), "{said}");
    for shown in [
        "? system@0002-0002-0002.journal: not proved to its end; every seal holds, sealed: 7 \
         entries, numbers 1 to 7",
        "? system@0003-0003-0003.journal~: not proved to its end; every seal holds, sealed: 2 \
         entries, numbers 9 to 10",
        "note: every seal holds, and 2 files are not proved to the end: what their seals cover is \
         proved, the entries after the last seal neither way. The command exits with 3",
    ] {
        assert!(said.contains(shown), "{shown} is not said:\n{said}");
    }
    assert!(!said.contains("failed after"), "{said}");
    for row in [
        "Sealed 1",
        "Not proved to its end 2",
        "Failed its verification 0",
        "Gaps none",
    ] {
        assert!(says_whole(&said, row), "{row} is not said:\n{said}");
    }
}

#[test]
fn an_escrow_other_than_the_one_the_console_said_is_refused() {
    let at = Workspace::new("journal-replaced");
    journal_copied(&at, &[("system@0001-0001-0001.journal", ARCHIVED)]);
    let (code, said) = verified(&at, "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU");
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("not the escrow the machine wrote"), "{said}");
}
