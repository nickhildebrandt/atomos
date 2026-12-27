// SPDX-License-Identifier: Apache-2.0

//! An answer checked as the lane checks it before anything is published
//! (`cargo xtask release request` on the publishing builder): no refusal,
//! the commit asked for, every file the one the lane writes itself from
//! the same build ([`checks::published`]), and the signature of the list
//! and of `CHECKS.txt` each verified by the release key's public half
//! under its own namespace ([`crate::namespace`]).
//!
//! The last two are the one check of a release's signature ([`signed`]):
//! the lane's of an answer, and a person's of a published release, which
//! `cargo xtask release verify` makes in a checkout of its commit with the
//! public half the checkout holds.

use std::fs;
use std::path::Path;

use atomos_cryptography::signature::PublicKey;
use atomos_release_record::checks;
use atomos_release_record::exchange::{self, COMMIT, REFUSED, Unreleased};
use atomos_release_record::provenance::Release;

use crate::namespace;
use crate::seam::sha256;

/// Why an answer is no signature of the release.
#[derive(Debug, thiserror::Error)]
pub enum Rejected {
    /// A file of the build or the answer could not be read, or the build
    /// is no release of the commit.
    #[error(transparent)]
    Unreleased(#[from] Unreleased),
    /// The signer refused, and why.
    #[error("the signer refused: {0}")]
    Refused(String),
    /// The answer is of another commit.
    #[error("the answer is of {answered}, not of {asked}")]
    Commit {
        /// The commit it answers.
        answered: String,
        /// The commit asked for.
        asked: String,
    },
    /// A file differs from the one written from the same inputs.
    #[error("the answer holds another {0} than the one written from the same inputs")]
    Another(String),
    /// A signature does not verify.
    #[error("the signature of {0} does not verify with the release key's public half")]
    Unverified(String),
}

/// The answer in `answer` to the request of `commit` and its build in
/// `build`, checked against the release key's public half `key`.
///
/// # Errors
///
/// [`Rejected`]: the first thing that does not hold.
pub fn checked(answer: &Path, build: &Path, commit: &str, key: &PublicKey) -> Result<(), Rejected> {
    exchange::directory(answer)?;
    let refused = answer.join(REFUSED);
    // Its name alone, never what a link there names: a link is refused
    // unread (`exchange::read`).
    if fs::symlink_metadata(&refused).is_ok() {
        let why = exchange::read(&refused)?;
        return Err(Rejected::Refused(
            String::from_utf8_lossy(&why).trim_end().to_owned(),
        ));
    }
    let answered = exchange::commit(&answer.join(COMMIT))?;
    if answered != commit {
        return Err(Rejected::Commit {
            answered,
            asked: commit.to_owned(),
        });
    }
    let release = exchange::released(build, commit)?;
    signed(answer, &release, key)
}

/// The files of `release` in `directory` -- each the one written from it
/// ([`checks::published`]): the list, `CHECKS.txt` and the statement --
/// and the signature of the list and of `CHECKS.txt` beside them, each
/// verified by `key` under its own namespace ([`crate::namespace`]).
///
/// # Errors
///
/// [`Rejected`]: a file not read, a file other than the one written, or a
/// signature that does not verify.
pub fn signed(directory: &Path, release: &Release, key: &PublicKey) -> Result<(), Rejected> {
    let published = checks::published(release, |bytes| Ok::<_, Unreleased>(sha256(bytes)))?;
    for (name, bytes) in &published {
        if exchange::read(&directory.join(name))? != *bytes {
            return Err(Rejected::Another(name.clone()));
        }
    }
    for (name, bytes) in published.iter().take(exchange::SIGNED.len()) {
        let signature = exchange::read(&directory.join(exchange::signature(name)))?;
        if !key.verify(namespace(name), bytes, &signature) {
            return Err(Rejected::Unverified(name.clone()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use atomos_cryptography::signature::SigningKey;
    use atomos_release_record::exchange::{COMMIT, REFUSED, Unreleased};
    use atomos_secret::Key;

    use super::{Rejected, checked};

    /// A commit, as Git names one.
    const NAMED: &str = "0123456789abcdef0123456789abcdef01234567";

    /// Verifies: REQ-SIGN-205. Technique: partition. Oracle: the exchange
    /// module's rule -- a link in a request or an answer is refused
    /// unread, never followed.
    #[test]
    fn an_answer_that_is_a_link_or_holds_one_is_refused_unread() {
        // Partition of where a link stands: the answer itself; its refusal,
        // pointing at a file the reader may read and the writer may not;
        // its commit. Each refused as no file of its own, nothing of what
        // it points at said.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let key = SigningKey::from_seed(&Key::new(Box::new([7; 32])))
            .expect("a key")
            .public();
        let secret = directory.path().join("secret");
        fs::write(&secret, "a line only the reader may read\n").expect("written");
        let build = directory.path().join("build");
        fs::create_dir(&build).expect("made");

        let real = directory.path().join("real");
        fs::create_dir(&real).expect("made");
        let linked = directory.path().join("linked");
        symlink(&real, &linked).expect("linked");
        let refused = |answer: &std::path::Path| {
            let rejected = checked(answer, &build, NAMED, &key).expect_err("refused");
            let said = atomos_error::said(&rejected);
            assert!(!said.contains("only the reader"), "{said}");
            rejected
        };
        assert!(matches!(
            refused(&linked),
            Rejected::Unreleased(Unreleased::Irregular { path }) if path == linked
        ));

        let answer = directory.path().join("answer");
        fs::create_dir(&answer).expect("made");
        symlink(&secret, answer.join(REFUSED)).expect("linked");
        assert!(matches!(
            refused(&answer),
            Rejected::Unreleased(Unreleased::Irregular { path }) if path == answer.join(REFUSED)
        ));
        fs::remove_file(answer.join(REFUSED)).expect("removed");
        let commit = directory.path().join("commit");
        fs::write(&commit, format!("{NAMED}\n")).expect("written");
        symlink(&commit, answer.join(COMMIT)).expect("linked");
        assert!(matches!(
            refused(&answer),
            Rejected::Unreleased(Unreleased::Irregular { path }) if path == answer.join(COMMIT)
        ));
    }
}
