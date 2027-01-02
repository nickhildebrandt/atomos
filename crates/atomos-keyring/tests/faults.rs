// SPDX-License-Identifier: Apache-2.0

//! The device vault where the world fails it (Q-315, roadmap M0.23): each
//! fault given from outside the keyring's code -- a directory it cannot
//! write in, something other than a file in its file's place, a file in
//! its directory's, a byte of it changed -- and a crash before each step of
//! its one writer (`replacement::injected`, the writer's own seam, which no
//! program's build has). A full pool is `tests/full.rs`'s.
//!
//! For each, the test holds what Q-315 asks of an error branch: the error
//! said whole, naming the file and what the system answered; the tree
//! beside the file the one before the failure or the one after it, never
//! one between; the secret the device vault keeps in no file there and in
//! nothing the keyring said; and this process unable to dump a core
//! (`atomos_testkit::faults`).

mod holding;
mod made;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use atomos_cryptography::password::Cost;
use atomos_journal::Said;
use atomos_journal::message::keyring::{KEYRING_DEVICE_VAULT_MADE, KEYRING_DEVICE_VAULT_NOT_MADE};
use atomos_keyring::device_vault::{self, Failure, Kept, Place, Refusal};
use atomos_secret::{Buffer, SecretBox};
use atomos_syscall_process::replacement::{STAGING_PREFIX, Step, injected};
use atomos_testkit::faults::{Node, Placed, Tree, changed, cores_refused, holding, placed};
use atomos_testkit::read_only::ReadOnly;
use atomos_testkit::timeout::Timeout;
use atomos_vault::Vault;

use crate::holding::holds_exactly;
use crate::made::{anchor_at, kept_apart, kept_open, opened_or_made};

/// The entry these tests keep.
const ENTRY: &str = "ssh_host_ed25519_key";

/// Its secret: looked for, after each fault, in every file beside the
/// device vault and in everything the keyring said.
const SECRET: &[u8] = b"the machine's SSH host key, never written in the clear";

/// The image's vault, holding nothing, at the floor's cost.
fn image_vault() -> Vault {
    let passphrase = SecretBox::new("a long passphrase".to_owned().into_boxed_str());
    Vault::create(&passphrase, Cost::FLOOR).expect("a vault")
}

/// A directory of the test's own, named for `topic`, its process made
/// unable to dump a core first.
fn pool(topic: &str) -> tempfile::TempDir {
    let limit = cores_refused();
    assert_eq!(limit.current, Some(0), "no core holds a secret of the test");
    tempfile::Builder::new()
        .prefix(&format!("atomos-keyring-faults-{topic}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// The device vault at `file` opened as a start opens it, `marks` its
/// marks' directory.
fn opened(file: &Path, vault: &Vault, marks: Option<PathBuf>) -> Result<Kept, Failure> {
    kept_open(
        Place::File(file.to_owned()),
        vault.device_vault_key().expect("a key"),
        vault,
        marks,
    )
}

/// The device vault at `file`, opened or made as the start whose pool's
/// record holds it planned does, holding [`ENTRY`] as [`SECRET`].
fn kept_with_its_entry(file: &Path, vault: &Vault) -> Kept {
    let (mut kept, _) = opened_or_made(
        Place::File(file.to_owned()),
        vault.device_vault_key().expect("a key"),
        vault,
        None,
    )
    .expect("made");
    kept.keep(&[(ENTRY, &Buffer::from(SECRET))]).expect("kept");
    kept
}

/// What `failure` says, whole, held to name `file` and `cause`.
#[track_caller]
fn said_with(failure: &Failure, file: &Path, cause: &str) -> String {
    let said = atomos_error::said(failure);
    assert!(
        said.starts_with(&format!("the device vault at {}", file.display())),
        "{said}"
    );
    assert!(said.contains(cause), "{cause}: {said}");
    assert!(
        !said
            .as_bytes()
            .windows(SECRET.len())
            .any(|seen| seen == SECRET),
        "{said}"
    );
    said
}

/// What the world puts in the device vault's file's place that the
/// keyring cannot read as one.
#[derive(Debug, Clone, Copy)]
enum Unreadable {
    /// Something else than a file: a directory, a named pipe nobody
    /// writes, a symbolic link.
    Placed(Placed),
    /// Its file, which its owner may not read.
    Unpermitted,
    /// A file where its directory belongs.
    BelowAFile,
}

/// Verifies: REQ-VAULT-249, REQ-VAULT-343. Technique: fault-injection --
/// in the device vault's file's place, each thing the world can put there
/// that is no file: a directory, a named pipe nobody writes, a symbolic
/// link; a file that cannot be read; and a file where its directory
/// belongs. Oracle: specification (decision 0033 as amended 2026-12-27: a
/// file there, readable or not, is never made over; Q-315): each is refused
/// at once -- the pipe without waiting for a writer -- as the file that
/// cannot be read, naming the file and the kind or the system's word; no
/// device vault opens, its marks' directory is not made, and the tree is
/// as it was.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_device_vault_whose_file_is_no_file_it_can_read_opens_nothing_and_says_so() {
    use std::os::unix::fs::PermissionsExt as _;

    for (fault, cause) in [
        (
            Unreadable::Placed(Placed::Directory),
            "it is a directory, not a regular file",
        ),
        (
            Unreadable::Placed(Placed::NamedPipe),
            "it is a named pipe, not a regular file",
        ),
        (
            Unreadable::Placed(Placed::Link),
            "it is a symbolic link, not a regular file",
        ),
        (Unreadable::Unpermitted, "Permission denied (os error 13)"),
        (Unreadable::BelowAFile, "Not a directory (os error 20)"),
    ] {
        let temporary = pool("unreadable");
        let at = temporary.path();
        let file = match fault {
            Unreadable::Placed(kind) => {
                placed(kind, &at.join(device_vault::FILE));
                at.join(device_vault::FILE)
            }
            Unreadable::Unpermitted => {
                drop(kept_with_its_entry(
                    &at.join(device_vault::FILE),
                    &image_vault(),
                ));
                at.join(device_vault::FILE)
            }
            Unreadable::BelowAFile => {
                placed(Placed::File, &at.join("pool"));
                at.join("pool").join(device_vault::FILE)
            }
        };
        let marks = at.join("marks");
        let before = Tree::of(at);
        let unpermitted = matches!(fault, Unreadable::Unpermitted);
        if unpermitted {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000))
                .expect("its file unreadable");
        }
        // On a thread of its own, waited for within the bound: an open that
        // waited for a writer of the pipe would never answer.
        let (told, heard) = std::sync::mpsc::channel();
        let (asked, marks_asked) = (file.clone(), marks.clone());
        std::thread::spawn(move || {
            let refused = opened(&asked, &image_vault(), Some(marks_asked)).err();
            let _ = told.send(refused.map(|failure| {
                (
                    matches!(&failure, Failure::File { path, .. } if *path == asked),
                    failure.is_kept(),
                    atomos_error::said(&failure),
                )
            }));
        });
        let refused = heard
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|_| panic!("{fault:?}: the open did not answer"));
        if unpermitted {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
                .expect("its file readable again");
        }
        let Some((its_file, kept, said)) = refused else {
            panic!("{fault:?}: opened")
        };
        assert!(its_file, "{fault:?}: {said}");
        assert!(!kept, "{fault:?}");
        assert!(
            said.starts_with(&format!("the device vault at {}", file.display()))
                && said.contains(cause),
            "{fault:?}: {said}"
        );
        assert_eq!(Tree::of(at), before, "{fault:?}: the tree as it was");
        assert!(!marks.exists(), "{fault:?}: no marks where none is open");
        assert_eq!(
            holding(at, SECRET),
            Vec::<std::path::PathBuf>::new(),
            "{fault:?}"
        );
    }
}

/// Verifies: REQ-VAULT-249, REQ-VAULT-53. Technique: fault-injection -- one
/// byte of the device vault's file changed, in each line of it. Oracle:
/// specification (decision 0012: every line sealed and bound; Q-315): no
/// device vault opens, the change is said naming the file, nothing is
/// written or marked, and the file back as it was opens holding what it
/// held.
#[test]
fn a_device_vault_with_a_byte_changed_opens_nothing_and_is_left_as_it_is() {
    let vault = image_vault();
    let temporary = pool("changed");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    drop(kept_with_its_entry(&file, &vault));
    let whole = std::fs::read(&file).expect("its file");
    assert_eq!(
        holding(at, SECRET),
        Vec::<std::path::PathBuf>::new(),
        "no secret in the clear"
    );
    let mut start = 0;
    let mut middles = Vec::new();
    for line in whole.split_inclusive(|byte| *byte == b'\n') {
        middles.push(start + line.len() / 2);
        start += line.len();
    }
    assert!(middles.len() >= 3, "a header, the master key and an entry");
    for at_byte in middles {
        std::fs::write(&file, &whole).expect("whole again");
        changed(&file, at_byte);
        let before = Tree::of(at);
        let marks = at.join("marks");
        let failure = opened(&file, &vault, Some(marks.clone())).expect_err("changed");
        assert!(
            matches!(&failure, Failure::Vault { path, .. } if *path == file),
            "byte {at_byte}: {failure:?}"
        );
        said_with(&failure, &file, "");
        assert_eq!(Tree::of(at), before, "byte {at_byte}");
        assert!(!marks.exists(), "byte {at_byte}");
    }
    std::fs::write(&file, &whole).expect("whole again");
    let model = BTreeMap::from([(ENTRY, SECRET)]);
    assert!(holds_exactly(
        &opened(&file, &vault, None).expect("opens"),
        &model
    ));
}

/// A field of a vault's line -- base64 without its padding, as a vault
/// writes it -- with one bit of its decoded byte `at` changed, `at` told the
/// field's length in bytes: of the length it was and still base64, so that
/// what reads it reaches what it was sealed with.
fn flipped(field: &str, at: impl FnOnce(usize) -> usize) -> String {
    let padded = format!("{field}{}", "=".repeat((4 - field.len() % 4) % 4));
    let mut bytes = atomos_cryptography::base64::decode(&padded).expect("base64");
    let byte = at(bytes.len());
    bytes[byte] ^= 1;
    let text = atomos_cryptography::base64::encode(&bytes);
    text.trim_end_matches('=').to_owned()
}

/// Verifies: REQ-VAULT-18, REQ-VAULT-19, REQ-VAULT-249. Technique:
/// fault-injection -- a bit of the device vault's file changed in each part
/// of what is sealed in it: the wrapped master key's nonce, key and tag, the
/// entry's nonce and tag, the seal's tag; and the file opened with another
/// image's key, which opens nothing. Oracle: specification (decision 0012:
/// the master key wrapped and every entry sealed with AES-256-GCM-SIV, a
/// fresh nonce before, the tag after; Q-315): each is refused before
/// anything is opened, said naming the file, no secret in what is said,
/// nothing written or marked; the file back as it was opens holding what it
/// held. The random source failing as a nonce is drawn is not given here:
/// the world cannot fail `getrandom(2)` for one process.
#[test]
fn a_device_vault_with_its_sealed_parts_changed_or_another_key_opens_nothing() {
    use atomos_cryptography::seal::NONCE;

    let vault = image_vault();
    let temporary = pool("sealed-parts");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    drop(kept_with_its_entry(&file, &vault));
    let whole = std::fs::read_to_string(&file).expect("its file");
    let lines: Vec<&str> = whole.lines().collect();
    let entry = lines
        .iter()
        .position(|line| line.starts_with(&format!("{ENTRY}\t")))
        .expect("the entry's line");
    let last_line = lines.len() - 1;
    let (name, sealed) = lines[entry].split_once('\t').expect("an entry");
    let seal = lines[last_line].strip_prefix("sealed ").expect("the seal");
    // The file with its line `at_line` written as `text`.
    let with = |at_line: usize, text: String| {
        lines
            .iter()
            .enumerate()
            .map(|(index, line)| {
                if index == at_line {
                    text.as_str()
                } else {
                    *line
                }
            })
            .fold(String::new(), |mut written, line| {
                written.push_str(line);
                written.push('\n');
                written
            })
    };
    let last = |length: usize| length - 1;
    let changes = [
        ("the master key's nonce", with(1, flipped(lines[1], |_| 0))),
        ("the master key", with(1, flipped(lines[1], |_| NONCE))),
        ("the master key's tag", with(1, flipped(lines[1], last))),
        (
            "the entry's nonce",
            with(entry, format!("{name}\t{}", flipped(sealed, |_| 0))),
        ),
        (
            "the entry's tag",
            with(entry, format!("{name}\t{}", flipped(sealed, last))),
        ),
        (
            "the seal's tag",
            with(last_line, format!("sealed {}", flipped(seal, last))),
        ),
    ];
    let marks = at.join("marks");
    for (part, text) in changes {
        assert_ne!(text, whole, "{part}");
        std::fs::write(&file, &text).expect("changed");
        let before = Tree::of(at);
        let failure = opened(&file, &vault, Some(marks.clone())).expect_err(part);
        assert!(
            matches!(&failure, Failure::Vault { path, .. } if *path == file),
            "{part}: {failure:?}"
        );
        said_with(&failure, &file, "");
        assert_eq!(Tree::of(at), before, "{part}");
        assert!(!marks.exists(), "{part}");
    }
    std::fs::write(&file, &whole).expect("whole again");
    let before = Tree::of(at);
    let another = opened(&file, &image_vault(), Some(marks.clone())).expect_err("another key");
    assert!(
        matches!(&another, Failure::Vault { path, .. } if *path == file),
        "{another:?}"
    );
    said_with(&another, &file, "");
    assert_eq!(Tree::of(at), before, "another key");
    assert!(!marks.exists(), "another key");
    let model = BTreeMap::from([(ENTRY, SECRET)]);
    assert!(holds_exactly(
        &opened(&file, &vault, None).expect("opens"),
        &model
    ));
}

/// Verifies: REQ-VAULT-249, REQ-VAULT-343, REQ-VAULT-56. Technique:
/// fault-injection -- the device vault's directory one the keyring cannot
/// write in as it makes it. Oracle: specification (decision 0033 as amended
/// 2026-12-27; Q-315): refused for this start as not made, the system's
/// word said with the file, nothing left in the directory; the next start,
/// the fault gone, makes it.
#[test]
fn a_making_the_directory_refuses_leaves_nothing_and_the_next_start_makes_it() {
    let vault = image_vault();
    let temporary = pool("unmade");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let before = Tree::of(at);
    // Its anchor apart from the directory, as a TPM's counter is: begun,
    // the directory refusing leaves it, and the copy it would anchor is
    // not written.
    let chip = atomos_testkit::shallow::directory("keyring-unmade-anchor").expect("a directory");
    let anchor = chip.path().join("anchor");
    let open = || {
        kept_apart(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            &vault,
            &anchor,
        )
    };
    let mut kept = open().expect("not there yet");
    assert!(kept.is_undecided());
    let unwritable = ReadOnly::of([at.to_owned()]).expect("its directory unwritable");
    let failure = kept.make().expect_err("not made");
    drop(unwritable);
    said_with(&failure, &file, "Permission denied (os error 13)");
    assert!(!failure.is_kept());
    match kept.refusal() {
        Some(refusal @ Refusal::NotMade { path, why }) => {
            assert_eq!(*path, file);
            assert!(why.contains("Permission denied (os error 13)"), "{why}");
            assert_eq!(refusal.message(), &KEYRING_DEVICE_VAULT_NOT_MADE);
            assert!(refusal.to_string().contains("the next start makes it"));
        }
        other => panic!("refused as not made: {other:?}"),
    }
    assert_eq!(Tree::of(at), before, "nothing left");

    let mut next = open().expect("not there yet");
    let said = next.make().expect("made at the next start");
    assert_eq!(said_names(&said), [KEYRING_DEVICE_VAULT_MADE.id]);
    next.keep(&[(ENTRY, &Buffer::from(SECRET))]).expect("kept");
    assert_eq!(
        Tree::of(at).names().collect::<Vec<_>>(),
        [Path::new(device_vault::FILE)]
    );
    assert_eq!(holding(at, SECRET), Vec::<std::path::PathBuf>::new());
}

/// Whether `name`, below a pool's directory, is the file the test's own TPM
/// keeps the device vault's anchor in ([`anchor_at`]): the TPM's, which
/// outlives what the pool holds, and never the pool's.
fn the_tpm_s(name: &Path) -> bool {
    name == anchor_at(Path::new(device_vault::FILE))
}

/// The catalogue's names of what was said, in order.
fn said_names(said: &[Said]) -> Vec<&'static str> {
    said.iter().map(|(_, message, _)| message.id).collect()
}

/// Verifies: REQ-VAULT-249, REQ-VAULT-62. Technique: fault-injection -- the
/// marks' directory one the keyring cannot write in, and a file in its
/// place, as a keep is written. Oracle: specification (decision 0033: the
/// marks follow what is written, never lead it): the entry is kept, held
/// and on the pool, and the keep answered kept with the mark left undone,
/// naming the mark; the next start marks it.
#[test]
fn a_mark_the_world_refuses_leaves_the_entry_kept_and_says_the_mark() {
    let vault = image_vault();
    for fault in ["unwritable", "a-file"] {
        let temporary = pool(fault);
        let at = temporary.path();
        let file = at.join(device_vault::FILE);
        let marks = at.join("marks");
        let (mut kept, _) = opened_or_made(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            &vault,
            Some(marks.clone()),
        )
        .expect("made");
        let unwritable = if fault == "unwritable" {
            Some(ReadOnly::of([marks.clone()]).expect("its marks unwritable"))
        } else {
            std::fs::remove_dir(&marks).expect("its marks' directory, empty");
            placed(Placed::File, &marks);
            None
        };
        let failure = kept
            .keep(&[(ENTRY, &Buffer::from(SECRET))])
            .expect_err("unmarked");
        drop(unwritable);
        assert!(failure.is_kept(), "{fault}: {failure:?}");
        let said = atomos_error::said(&failure);
        assert!(
            said.starts_with(&format!(
                "{ENTRY} is kept, and its mark at {} could not be made",
                marks.join(ENTRY).display()
            )),
            "{fault}: {said}"
        );
        let model = BTreeMap::from([(ENTRY, SECRET)]);
        assert!(holds_exactly(&kept, &model), "{fault}");
        assert!(
            holds_exactly(&opened(&file, &vault, None).expect("opens"), &model),
            "{fault}"
        );
        assert_eq!(
            holding(at, SECRET),
            Vec::<std::path::PathBuf>::new(),
            "{fault}"
        );
        if fault == "a-file" {
            std::fs::remove_file(&marks).expect("the file in its place gone");
        }
        drop(opened(&file, &vault, Some(marks.clone())).expect("opened again"));
        assert!(
            marks.join(ENTRY).exists(),
            "{fault}: marked at the next start"
        );
    }
}

/// Verifies: REQ-VAULT-249, REQ-VAULT-56. Technique: fault-injection -- a
/// directory in the device vault's file's place while it is open, as a
/// keep is written. Oracle: specification (decision 0033: a write that
/// fails leaves the held state and the file as they were): refused naming
/// the file, nothing held that was not, nothing in the tree changed.
#[test]
fn a_keep_over_a_directory_in_its_file_s_place_keeps_nothing() {
    let vault = image_vault();
    let temporary = pool("over-a-directory");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let mut kept = kept_with_its_entry(&file, &vault);
    std::fs::remove_file(&file).expect("its file gone");
    placed(Placed::Directory, &file);
    let before = Tree::of(at);
    let failure = kept
        .keep(&[("peer_key", &Buffer::from(&b"another secret"[..]))])
        .expect_err("not kept");
    assert!(
        matches!(&failure, Failure::File { path, .. } if *path == file),
        "{failure:?}"
    );
    said_with(&failure, &file, "os error 21");
    assert!(holds_exactly(&kept, &BTreeMap::from([(ENTRY, SECRET)])));
    assert_eq!(Tree::of(at), before);
    assert_eq!(
        holding(at, b"another secret"),
        Vec::<std::path::PathBuf>::new()
    );
}

/// Whether the tree under `at` holds the device vault's file whole -- one
/// that opens, holding exactly `old` or exactly `new` -- or none where it
/// held none before, and beside it nothing but its marks and a name of the
/// one writer's own, with no secret in the clear in any of them.
fn old_or_new(
    at: &Path,
    vault: &Vault,
    old: &BTreeMap<&str, &[u8]>,
    new: &BTreeMap<&str, &[u8]>,
) -> Result<(), String> {
    let file = at.join(device_vault::FILE);
    for name in Tree::of(at).names() {
        let own = name
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.starts_with(STAGING_PREFIX));
        if name != Path::new(device_vault::FILE)
            && !name.starts_with("marks")
            && !own
            && !the_tpm_s(name)
        {
            return Err(format!("{} beside the device vault", name.display()));
        }
    }
    if !holding(at, SECRET).is_empty() {
        return Err("a secret in the clear".to_owned());
    }
    if !file.exists() {
        return if old.is_empty() {
            Ok(())
        } else {
            Err("its file gone".to_owned())
        };
    }
    let reopened = opened(&file, vault, None).map_err(|failure| atomos_error::said(&failure))?;
    if holds_exactly(&reopened, old) || holds_exactly(&reopened, new) {
        Ok(())
    } else {
        Err(format!("{reopened:?} is neither"))
    }
}

/// Verifies: REQ-VAULT-56, REQ-VAULT-57, REQ-VAULT-249. Technique:
/// fault-injection -- a crash before each step of the keep's one writer,
/// as a cut power stops it. Oracle: invariant (REQ-FILE-1: old or new,
/// never neither): the next start finds the device vault whole, holding
/// what it held or what the keep was given, and no secret in the clear
/// beside it.
#[test]
fn a_keep_cut_at_any_step_leaves_the_old_device_vault_or_the_new() {
    let vault = image_vault();
    let old = BTreeMap::from([(ENTRY, &b"the first key"[..])]);
    let new = BTreeMap::from([(ENTRY, SECRET)]);
    for step in Step::ALL {
        let temporary = pool("cut-keep");
        let at = temporary.path();
        let file = at.join(device_vault::FILE);
        let (mut kept, _) = opened_or_made(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            &vault,
            None,
        )
        .expect("made");
        kept.keep(&[(ENTRY, &Buffer::from(&b"the first key"[..]))])
            .expect("kept");
        let crash = injected::crash_before(step);
        let failure = kept
            .keep(&[(ENTRY, &Buffer::from(SECRET))])
            .expect_err("cut");
        drop(crash);
        said_with(
            &failure,
            &file,
            &format!("a crash injected before the step {step:?}"),
        );
        old_or_new(at, &vault, &old, &new).unwrap_or_else(|why| panic!("{step:?}: {why}"));
    }
}

/// A fault a start of the device vault's making is given.
#[derive(Debug, Clone, Copy)]
enum MakingFault {
    /// Its directory one the keyring cannot write in.
    Unwritable,
    /// A file in its marks' directory's place.
    MarksAFile,
    /// A crash before a step of its one writer.
    Crash(Step),
}

/// One start of the device vault's making at `file`, under `fault`, the
/// fault taken away after: the device vault where it opened, or what the
/// start said where it did not.
fn started_under(
    fault: MakingFault,
    file: &Path,
    marks: &Path,
    vault: &Vault,
) -> Result<Kept, String> {
    let at = file.parent().expect("its directory");
    let unwritable = matches!(fault, MakingFault::Unwritable)
        .then(|| ReadOnly::of([at.to_owned()]).expect("its directory unwritable"));
    if matches!(fault, MakingFault::MarksAFile) && !marks.exists() {
        placed(Placed::File, marks);
    }
    let crash = match fault {
        MakingFault::Crash(step) => Some(injected::crash_before(step)),
        MakingFault::Unwritable | MakingFault::MarksAFile => None,
    };
    let kept = opened_or_made(
        Place::File(file.to_owned()),
        vault.device_vault_key().expect("a key"),
        vault,
        Some(marks.to_owned()),
    );
    drop(crash);
    drop(unwritable);
    if matches!(Tree::of(at).at(Path::new("marks")), Some(Node::File(..))) {
        std::fs::remove_file(marks).expect("the file in the marks' place gone");
    }
    kept.map(|(kept, _)| kept)
        .map_err(|failure| atomos_error::said(&failure))
}

/// Verifies: REQ-VAULT-343, REQ-VAULT-56, REQ-VAULT-57, REQ-VAULT-249.
/// Technique: fault-injection, property -- generated orders of failing
/// starts of the device vault's making, each failing by one fault -- its
/// directory unwritable, its marks' place a file, a crash before any step of
/// its writer --, then one start without a fault. Oracle: invariant
/// (decision 0033 as amended 2026-12-27: made once, never made over;
/// REQ-FILE-1): after every start the directory holds no device vault or a
/// whole one that opens empty, and nothing else but a name of the writer's
/// own; the start without a fault ends with the device vault open, and it
/// keeps what it is given.
#[test]
fn any_order_of_failing_makings_leaves_a_state_the_next_start_completes() {
    use proptest::prelude::{Just, ProptestConfig, Strategy as _, prop_oneof};
    use proptest::test_runner::{TestCaseError, TestRunner};

    let vault = image_vault();
    let none: BTreeMap<&str, &[u8]> = BTreeMap::new();
    let fault = prop_oneof![
        Just(MakingFault::Unwritable),
        Just(MakingFault::MarksAFile),
        (0..Step::ALL.len()).prop_map(|at| MakingFault::Crash(Step::ALL[at])),
    ];
    // Each start makes or opens a device vault; 48 runs of up to 6 starts
    // hold the property within the bound.
    let mut runner = TestRunner::new(ProptestConfig::with_cases(48));
    runner
        .run(&proptest::collection::vec(fault, 1..7), |faults| {
            let temporary = pool("orders");
            let at = temporary.path();
            let file = at.join(device_vault::FILE);
            let marks = at.join("marks");
            for fault in faults {
                // Where nothing is made yet, every fault fails the start
                // but a crash before a step its making never takes.
                let unmade = !file.exists();
                let started = started_under(fault, &file, &marks, &vault);
                if unmade && !matches!(fault, MakingFault::Crash(Step::Link)) {
                    proptest::prop_assert!(started.is_err(), "{fault:?} failed no start");
                }
                if let Err(said) = &started {
                    proptest::prop_assert!(
                        !said
                            .as_bytes()
                            .windows(SECRET.len())
                            .any(|seen| seen == SECRET)
                    );
                }
                drop(started);
                old_or_new(at, &vault, &none, &none)
                    .map_err(|why| TestCaseError::fail(format!("{fault:?}: {why}")))?;
            }
            let (mut kept, _) = opened_or_made(
                Place::File(file.clone()),
                vault.device_vault_key().expect("a key"),
                &vault,
                Some(marks.clone()),
            )
            .map_err(|failure| TestCaseError::fail(atomos_error::said(&failure)))?;
            kept.keep(&[(ENTRY, &Buffer::from(SECRET))])
                .map_err(|failure| TestCaseError::fail(atomos_error::said(&failure)))?;
            proptest::prop_assert!(marks.join(ENTRY).exists());
            proptest::prop_assert!(holds_exactly(
                &opened(&file, &vault, None)
                    .map_err(|failure| TestCaseError::fail(atomos_error::said(&failure)))?,
                &BTreeMap::from([(ENTRY, SECRET)])
            ));
            Ok(())
        })
        .expect("every order of failures leaves a state the next start completes");
}
