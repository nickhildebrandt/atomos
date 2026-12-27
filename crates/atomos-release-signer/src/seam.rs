// SPDX-License-Identifier: Apache-2.0

//! The signer's half of the exchange ([`atomos_release_record::exchange`]):
//! the request in the exchange directory taken, its build checked against
//! its commit ([`exchange::requested`]), `CHECKS.txt` written from them
//! ([`checks::published`]), and the list and `CHECKS.txt` signed with the
//! release key -- or the refusal written, saying why. It asks no program,
//! reaches no network and reads no repository: what it signs is what it
//! checked and what it wrote of it, and nothing it was told.
//!
//! The answer is made in a directory of the signer's alone, every file
//! new, and opened to the exchange's group only as it is moved into place:
//! nothing of the group's is in it while the signer writes.
//!
//! A signer stopped between any two of its steps -- killed, its host gone
//! down -- leaves the request it took as [`SIGNING`], and its unit's path
//! starts it again for that alone. At its start it takes that up again
//! itself, never a person ([`resumed`]): where its answer was moved into
//! place, only the request's removal was left, and it is removed; where
//! not, the request is put back and signed as if it had just come, the
//! answer begun before removed with it.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_cryptography::signature::{SigningKey, Unsigned};
use atomos_release_record::checks;
use atomos_release_record::exchange::{
    self, ANSWER, COMMIT, REFUSED, REQUEST, Request, SIGNING, SignRelease, Unreleased,
};
use atomos_release_record::sums::Digest;
use atomos_syscall_process::replacement::{self, Existing, Name};

use crate::namespace;

/// What the signer found to do.
#[derive(Debug)]
pub enum Answer {
    /// No request was there.
    Nothing,
    /// Signed, the commit.
    Signed(String),
    /// Refused, and why.
    Refused(Refused),
}

/// The mode an answer is moved into place with: the signer's and its
/// group's, and no set-user-ID or set-group-ID bit, which the signer's unit
/// refuses to set.
pub const ANSWERED: u32 = 0o770;

/// Why a request was not signed.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// Its build is no release of its commit.
    #[error(transparent)]
    Unreleased(#[from] Unreleased),
    /// The key did not sign.
    #[error(transparent)]
    Unsigned(#[from] Unsigned),
}

/// What the signer could not do itself: no answer then.
#[derive(Debug, thiserror::Error)]
#[error("{} could not be written", path.display())]
pub struct Unwritten {
    /// The file or directory.
    pub path: PathBuf,
    /// Why.
    #[source]
    pub source: std::io::Error,
}

/// The request in `exchange`, if there is one, signed with `key` where its
/// build attests its commit -- or refused, saying why in the answer.
///
/// # Errors
///
/// Where the exchange directory cannot be written: no answer then.
pub fn sign(exchange: &Path, key: &SigningKey) -> Result<Answer, Unwritten> {
    let request = exchange.join(REQUEST);
    let signing = exchange.join(SIGNING);
    resumed(exchange)?;
    if !request.is_dir() {
        return Ok(Answer::Nothing);
    }
    moved(&request, &signing)?;
    let answer = exchange.join(exchange::part(ANSWER));
    removed(&answer)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&answer)
        .map_err(unwritten(&answer))?;
    // The commit as the request names it, where it names one: the answer
    // says what it answers, a refusal too.
    let named = exchange::commit(&signing.join(COMMIT)).ok();
    let outcome = exchange::requested(&signing)
        .map_err(Refused::from)
        .and_then(|request| match request {
            Request::SignRelease(SignRelease { commit, release }) => {
                let published =
                    checks::published(&release, |bytes| Ok::<_, Refused>(sha256(bytes)))?;
                let signatures = signed(&published, key)?;
                let files = exchange::answered(&commit, &published, &signatures);
                Ok((commit, files))
            }
        });
    match &outcome {
        Ok((_, files)) => {
            for (name, bytes) in files {
                write(&answer.join(name), bytes)?;
            }
        }
        Err(refused) => {
            let why = atomos_error::said(refused);
            write(&answer.join(REFUSED), format!("{why}\n").as_bytes())?;
            if let Some(commit) = &named {
                write(&answer.join(COMMIT), format!("{commit}\n").as_bytes())?;
            }
        }
    }
    // Opened to the exchange's group, which every file in it already has:
    // made in the exchange, whose set-group-ID bit gives what is made in it
    // its group. The bit itself is never set here -- `0770`, not `2770` --
    // as the signer's unit refuses it (`DynamicUser=` implies
    // `RestrictSUIDSGID=`, systemd.exec(5)): a mode with it was refused
    // there, and no answer was ever made (the deployed pair, 2026-12-27).
    fs::set_permissions(&answer, fs::Permissions::from_mode(ANSWERED))
        .map_err(unwritten(&answer))?;
    let done = exchange.join(ANSWER);
    removed(&done)?;
    moved(&answer, &done)?;
    removed(&signing)?;
    Ok(match outcome {
        Ok((commit, _)) => Answer::Signed(commit),
        Err(refused) => Answer::Refused(refused),
    })
}

/// What a signer stopped between two steps left in `exchange`, taken up
/// again: a request it had taken ([`SIGNING`]) removed where its answer
/// is in place or a newer request has come, and else put back as the
/// request, to be signed again from its start.
///
/// # Errors
///
/// Where the exchange directory cannot be written.
pub fn resumed(exchange: &Path) -> Result<(), Unwritten> {
    let signing = exchange.join(SIGNING);
    if fs::symlink_metadata(&signing).is_err() {
        return Ok(());
    }
    let answered = fs::symlink_metadata(exchange.join(ANSWER)).is_ok();
    let newer = fs::symlink_metadata(exchange.join(REQUEST)).is_ok();
    if answered || newer {
        removed(&signing)
    } else {
        moved(&signing, &exchange.join(REQUEST))
    }
}

/// The SHA-256 of `bytes`, as a list writes one.
#[must_use]
pub fn sha256(bytes: &[u8]) -> Digest {
    Digest::of_bytes(&atomos_cryptography::digest::sha256(bytes))
}

/// The first two of `published` -- the list and `CHECKS.txt` -- each
/// signed with `key` under its own namespace ([`namespace`]): the
/// signatures, in that order, none written before all are made.
fn signed(published: &[(String, Vec<u8>)], key: &SigningKey) -> Result<Vec<Vec<u8>>, Unsigned> {
    published
        .iter()
        .take(exchange::SIGNED.len())
        .map(|(name, bytes)| {
            key.sign(namespace(name), bytes)
                .map(atomos_cryptography::signature::Signature::into_bytes)
        })
        .collect()
}

/// `bytes` written to `path`, a file made new: never one found there, nor
/// a link (`O_EXCL` refuses both). Readable by the exchange's group once
/// its directory is moved into place.
fn write(path: &Path, bytes: &[u8]) -> Result<(), Unwritten> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.set_permissions(fs::Permissions::from_mode(0o640))
        })
        .map_err(unwritten(path))
}

/// `from` moved to `to`, over an empty directory there, as `rename(2)`
/// moves (§5d rule 52).
fn moved(from: &Path, to: &Path) -> Result<(), Unwritten> {
    replacement::moved(Name::path(from), Name::path(to), Existing::Replaced).map_err(unwritten(to))
}

/// `path` removed, a directory with all it holds, where it is there.
fn removed(path: &Path) -> Result<(), Unwritten> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
    .map_err(unwritten(path))
}

/// The error of `path`, which could not be written.
fn unwritten(path: &Path) -> impl FnOnce(std::io::Error) -> Unwritten + '_ {
    move |source| Unwritten {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use atomos_cryptography::signature::SigningKey;
    use atomos_release_record::exchange::{ANSWER, REFUSED, REQUEST};
    use atomos_secret::Key;

    use super::{ANSWERED, Answer, removed, sign};

    /// Verifies: REQ-SIGN-204. Technique: state transition. Oracle:
    /// systemd.exec(5), `RestrictSUIDSGID=`, which `DynamicUser=` implies:
    /// no mode the signer sets holds a set-user-ID or set-group-ID bit.
    #[test]
    fn an_answer_is_opened_to_the_exchange_s_group_without_a_set_group_id_bit_of_the_signer_s() {
        // State transition: a request in an exchange whose set-group-ID bit
        // gives what is made in it its group, as tmpfiles makes it (2770)
        // -> an answer, here a refusal, moved into place 0770: the group's
        // to read and remove, every file of it the exchange's group's, and
        // no bit set that the signer's unit refuses. Until 2026-12-27 the
        // signer set 2770, refused there with EPERM, and answered nothing.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let exchange = directory.path().join("exchange");
        fs::create_dir(&exchange).expect("made");
        fs::set_permissions(&exchange, fs::Permissions::from_mode(0o2770)).expect("its mode");
        fs::create_dir(exchange.join(REQUEST)).expect("a request that names no commit");
        let key = SigningKey::from_seed(&Key::new(Box::new([7; 32]))).expect("a key");
        assert!(matches!(sign(&exchange, &key), Ok(Answer::Refused(_))));
        let answer = fs::metadata(exchange.join(ANSWER)).expect("answered");
        assert_eq!(answer.permissions().mode() & 0o7777, ANSWERED);
        let group = fs::metadata(&exchange).expect("there").gid();
        assert_eq!(answer.gid(), group);
        assert_eq!(
            fs::metadata(exchange.join(ANSWER).join(REFUSED))
                .expect("the refusal")
                .gid(),
            group
        );
    }

    /// Verifies: REQ-SIGN-204. Technique: partition. Oracle: the seam's
    /// protocol -- what stands where a part or an answer is made gives way.
    #[test]
    fn what_stands_where_a_part_is_made_is_removed_whatever_it_is() {
        // Partition of what stands at the name: a file, a directory with a
        // file in it, nothing.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("answer.part");
        fs::write(&file, "left\n").expect("written");
        removed(&file).expect("removed");
        assert!(fs::symlink_metadata(&file).is_err());
        fs::create_dir(&file).expect("made");
        fs::write(file.join("SHA256SUMS"), "left\n").expect("written");
        removed(&file).expect("removed");
        assert!(fs::symlink_metadata(&file).is_err());
        removed(&file).expect("nothing to remove");
    }
}
