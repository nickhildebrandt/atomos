// SPDX-License-Identifier: Apache-2.0

//! The vault's seal on an ESP where the world fails it (Q-315, roadmap
//! M0.23): its one writer ([`vault::put`]) refused by a directory it cannot
//! write in, by a file where a directory belongs and by a directory in the
//! seal's place, and cut before each of its steps by a crash, on a file
//! system with unnamed files and on one like the ESP's FAT without them
//! (`replacement::injected`, the writer's own seam, which no program's
//! build has); and its reader ([`vault::found`]) given what is no seal's
//! file in a seal's place. No TPM is asked: what the seal keeps is
//! opaque to all of it.
//!
//! For each, the test holds what Q-315 asks of an error branch: the error
//! said with the system's word; the ESP's tree the one before the failure
//! or the one after it, never one between; nothing in a seal's place a
//! start would read as a seal but the old one or the new one, whole.

use std::path::{Path, PathBuf};

use atomos_syscall_process::kept::ESP_STAGING;
use atomos_syscall_process::replacement::{Step, injected};
use atomos_testkit::faults::{Placed, Tree, cores_refused, placed};
use atomos_testkit::read_only::ReadOnly;
use atomos_testkit::timeout::Timeout;
use atomos_tpm::vault::{self, Lack};

/// A seal's bytes as an ESP keeps them: two marshalled halves, their
/// lengths before each, and the 32 bytes of PCR 7 it was sealed for.
fn seal_of(byte: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    for half in [[byte; 3].as_slice(), &[byte; 5]] {
        bytes.extend_from_slice(&u16::try_from(half.len()).expect("short").to_be_bytes());
        bytes.extend_from_slice(half);
    }
    bytes.extend_from_slice(&[byte; 32]);
    bytes
}

/// A boot set's ESP of the test's own, its process made unable to dump a
/// core first.
fn esp(topic: &str) -> atomos_testkit::shallow::Directory {
    assert_eq!(cores_refused().current, Some(0));
    atomos_testkit::shallow::directory(&format!("tpm-faults-{topic}")).expect("a directory")
}

/// What is in the seal's place `place` as a start reads it: the seal's
/// bytes, or why there is none.
fn read_back(place: &Path) -> Result<Vec<u8>, Lack> {
    let mut found = vault::found(&[place.to_owned()]);
    match found.sealed.pop() {
        Some((_, sealed)) => Ok(sealed.to_bytes()),
        None => Err(found.lacking.remove(0).1),
    }
}

/// Verifies: REQ-TPM-17, REQ-VAULT-249. Technique: fault-injection -- the
/// seal's directory on the ESP one its writer cannot write in, a file where
/// that directory belongs, a directory in the seal's place. Oracle:
/// specification (decision 0258 as amended 2026-12-23: written under a
/// name of its own, synced, renamed, its directory synced): the writer
/// answers the system's word and kind, naming the seal's file, and the ESP
/// is as it was -- the seal before
/// read whole where there was one.
#[test]
fn a_seal_the_esp_refuses_leaves_the_esp_as_it_was() {
    use std::io::ErrorKind::{IsADirectory, NotADirectory, PermissionDenied};

    let old = seal_of(1);
    for (fault, said, kind) in [
        (
            "unwritable",
            "Permission denied (os error 13)",
            PermissionDenied,
        ),
        (
            "below-a-file",
            "Not a directory (os error 20)",
            NotADirectory,
        ),
        (
            "over-a-directory",
            "Is a directory (os error 21)",
            IsADirectory,
        ),
    ] {
        let directory = esp(fault);
        let at = directory.path();
        let place = at.join("EFI/ATOMOS/vault/vault.tpm");
        match fault {
            "unwritable" => vault::put(&place, &old).expect("the seal before"),
            "below-a-file" => {
                std::fs::create_dir_all(at.join("EFI")).expect("made");
                placed(Placed::File, &at.join("EFI/ATOMOS"));
            }
            _ => std::fs::create_dir_all(&place).expect("a directory in the seal's place"),
        }
        let before = Tree::of(at);
        let unwritable = (fault == "unwritable").then(|| {
            ReadOnly::of([place.parent().expect("its directory").to_owned()]).expect("unwritable")
        });
        let refused = vault::put(&place, &seal_of(2)).expect_err("refused");
        drop(unwritable);
        assert_eq!(
            atomos_error::said(&refused),
            format!("{} was not put whole on its ESP: {said}", place.display()),
            "{fault}"
        );
        assert_eq!(refused.kind(), kind, "{fault}: the file system's kind");
        assert_eq!(Tree::of(at), before, "{fault}: the ESP as it was");
        match fault {
            "unwritable" => assert_eq!(read_back(&place), Ok(old.clone())),
            _ => assert!(matches!(read_back(&place), Err(Lack::Unread(_))), "{fault}"),
        }
    }
}

/// The names under `at` but its directories and the seal's place: nothing
/// but a file under the ESP's one staging prefix, which PID 1 forgets,
/// holding the new seal whole.
fn beside_the_seal(at: &Path, place: &Path, new: &[u8]) -> Vec<PathBuf> {
    Tree::of(at)
        .names()
        .map(|name| at.join(name))
        .filter(|path| path.is_file() && path != place)
        .inspect(|path| {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            assert!(
                name.starts_with(ESP_STAGING),
                "{} beside the seal",
                path.display()
            );
            assert_eq!(
                std::fs::read(path).expect("read"),
                new,
                "{}",
                path.display()
            );
        })
        .collect()
}

/// Verifies: REQ-TPM-17, REQ-VAULT-57, REQ-VAULT-249. Technique:
/// fault-injection -- a crash before each step of the seal's writer, as a
/// cut power stops it, on a file system with unnamed files and on one like
/// the ESP's FAT without them. Oracle: invariant (REQ-FILE-1: old or new,
/// never neither): a start reads the seal before or the new one, whole --
/// none where there was none before and the name was not given --, and
/// beside it at most the new one under a name of the writer's own, which
/// a start never reads as a seal.
#[test]
fn a_seal_cut_at_any_step_is_read_as_the_old_or_the_new_whole() {
    let (old, new) = (seal_of(1), seal_of(2));
    for unnamed in [false, true] {
        for step in Step::ALL {
            for before in [None, Some(&old)] {
                let directory = esp("cut");
                let at = directory.path();
                let place = at.join("EFI/ATOMOS/vault/vault.tpm");
                if let Some(before) = before {
                    vault::put(&place, before).expect("the seal before");
                }
                let staged = unnamed.then(injected::unnamed_files_refused);
                let crash = injected::crash_before(step);
                let cut = vault::put(&place, &new);
                drop((crash, staged));
                let case = format!("{step:?}, unnamed files refused: {unnamed}, {before:?}");
                // Staged under a name of its own from the start, no unnamed
                // file is linked to one.
                if unnamed && step == Step::Link {
                    cut.expect(&case);
                } else {
                    assert_eq!(
                        atomos_error::said(&cut.expect_err(&case)),
                        format!(
                            "{} was not put whole on its ESP: a crash injected before the step \
                             {step:?}",
                            place.display()
                        ),
                        "{case}"
                    );
                }
                match read_back(&place) {
                    Ok(read) => assert!(Some(&read) == before || read == new, "{case}"),
                    Err(Lack::Absent) => assert_eq!(before, None, "{case}"),
                    Err(lack) => panic!("{case}: {}", atomos_error::said(&lack)),
                }
                let beside = beside_the_seal(at, &place, &new);
                assert!(beside.len() <= 1, "{case}: {beside:?}");
                // The next put, the fault gone, is whole.
                vault::put(&place, &new).expect("put again");
                assert_eq!(read_back(&place), Ok(new.clone()), "{case}");
            }
        }
    }
}

/// Verifies: REQ-TPM-18, REQ-VAULT-249. Technique: fault-injection -- in a
/// seal's place, each thing the world can put there that is no file it can
/// read: a named pipe nobody writes, a symbolic link, a file its reader may
/// not read. Oracle: specification (decision 0258 as amended 2026-12-23:
/// each place that keeps no seal that reads is named with why): each is
/// unread, said by its kind or the system's word, at once -- the pipe
/// without waiting for a writer -- and the places after it are read.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_place_that_keeps_no_seal_it_can_read_is_named_at_once_with_why() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = esp("unread");
    let at = directory.path();
    let place = |name: &str| at.join(name).join("vault.tpm");
    for name in ["pipe", "link", "unpermitted", "whole"] {
        std::fs::create_dir(at.join(name)).expect("made");
    }
    placed(Placed::NamedPipe, &place("pipe"));
    placed(Placed::Link, &place("link"));
    vault::put(&place("unpermitted"), &seal_of(3)).expect("put");
    std::fs::set_permissions(place("unpermitted"), std::fs::Permissions::from_mode(0o000))
        .expect("unreadable");
    vault::put(&place("whole"), &seal_of(4)).expect("put");
    let places = ["pipe", "link", "unpermitted", "whole"].map(place);
    let (told, heard) = std::sync::mpsc::channel();
    let asked = places.to_vec();
    std::thread::spawn(move || {
        let found = vault::found(&asked);
        let _ = told.send((
            found.lacking,
            found
                .sealed
                .into_iter()
                .map(|(place, sealed)| (place, sealed.to_bytes()))
                .collect::<Vec<_>>(),
        ));
    });
    let (lacking, sealed) = heard
        .recv_timeout(Timeout::Answer.duration())
        .expect("the places read at once");
    std::fs::set_permissions(place("unpermitted"), std::fs::Permissions::from_mode(0o600))
        .expect("readable again");
    assert_eq!(
        lacking,
        [
            (
                places[0].clone(),
                Lack::Unread("it is a named pipe, not a regular file".to_owned())
            ),
            (
                places[1].clone(),
                Lack::Unread("it is a symbolic link, not a regular file".to_owned())
            ),
            (
                places[2].clone(),
                Lack::Unread("Permission denied (os error 13)".to_owned())
            ),
        ]
    );
    assert_eq!(sealed, [(places[3].clone(), seal_of(4))]);
    assert_eq!(
        Lack::Unread("it is a named pipe, not a regular file".to_owned()).to_string(),
        "its seal could not be read (it is a named pipe, not a regular file)"
    );
}
