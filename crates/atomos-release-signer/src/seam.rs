// SPDX-License-Identifier: Apache-2.0

//! The owner's signing of one request ([`atomos_release_record::exchange`]),
//! in three steps, so that the key is opened only for a request that may be
//! signed: the request he names read and checked ([`checked`]) -- every
//! directory and file of it his own account's, which no other account may
//! write ([`Refused::Others`], [`Refused::Shared`]), its build against its
//! commit, its claims the ones its statement records
//! ([`exchange::requested`]) and holding the ones a release needs
//! ([`LOCKED`]), and the place its answer is written free -- or refused,
//! saying why, with nothing written; then `CHECKS.txt` written ([`checks::published`]), the list and
//! `CHECKS.txt` signed with the release key and the answer made whole as
//! its part ([`Checked::drafted`]); then moved to its name
//! ([`Drafted::handed`]). It asks no program, reaches no network and reads
//! no repository: what it signs is what it checked and what it wrote of it,
//! and nothing it was told.
//!
//! The answer is written beside the request, as [`ANSWER`] in the
//! directory that holds it: made whole under its part's name
//! ([`exchange::part`]) -- every file new, written through to the disk --
//! and then moved to its name, so that the owner, who copies it back, never
//! takes half of one. A run that stops before the move leaves no answer:
//! he runs the command again, which removes the part it finds as it makes
//! its own and answers once. An answer already there is never replaced: it
//! may be a signature he has not carried back yet, so the command refuses
//! and says so, and he carries it back or removes it.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_cryptography::signature::{SigningKey, Unsigned};
use atomos_release_record::checks;
use atomos_release_record::claims::Claims;
use atomos_release_record::exchange::{self, ANSWER, Request, SignRelease, Unreleased};
use atomos_release_record::sums::Digest;
use atomos_syscall_process::replacement::{self, Attributes, Existing, Name};

use crate::namespace;

/// The claims a release's tested run must have held before the owner's key
/// signs it: that a desktop session locks when it is left idle, when its
/// lid is closed and on Super+L, and stays locked until the protected
/// dialog's unlock (the owner, 2026-12-29 13:36-13:45, D-20261229-1348-3:
/// the screen lock is built before a release; decisions-r16 R16-1; roadmap
/// M22.11). The claims are the lock's own blocks' to write under these ids.
pub const LOCKED: [&str; 4] = [
    "desktop:lock/idle",
    "desktop:lock/lid",
    "desktop:lock/super-l",
    "desktop:lock/held-until-unlock",
];

/// The mode the answer's directory is moved into place with: the owner's
/// to write, everyone's to read -- it holds nothing secret, and the owner
/// copies it as it is.
pub const ANSWERED: u32 = 0o755;

/// The mode of each file of the answer.
pub const ANSWERED_FILE: u32 = 0o644;

/// What came of a request.
#[derive(Debug)]
pub enum Answer {
    /// Signed: the commit, and the answer's directory.
    Signed(Signed),
    /// Refused, and why: nothing written.
    Refused(Refused),
}

/// A request signed: its answer in place.
#[derive(Debug)]
pub struct Signed {
    /// The commit signed.
    pub commit: String,
    /// The answer, beside the request.
    pub answer: PathBuf,
}

atomos_error::error! {
    /// Why a request was not signed.
    #[derive(Debug)]
    pub enum Refused {
        /// The path names no directory of a request beside which an answer can
        /// be written: no name of its own (`.`, `..`, `/`), or the name of the
        /// answer or of its part.
        #[error(
            "{} names no request by a name of its own, beside which its answer is written: name the request's directory as it lies in the directory that holds it",
            path.display()
        )]
        Unnamed {
            /// The path as given.
            path: PathBuf,
        },
        /// An answer is already beside the request.
        #[error(
            "{} is there already: an answer is never written over, as it may be a signature not carried back yet; carry it back, or remove it to sign again",
            path.display()
        )]
        Answered {
            /// The answer there.
            path: PathBuf,
        },
        /// A directory or file of the request, or the directory that holds
        /// it, is another account's.
        #[error(
            "{} is the account {owner}'s: the command reads only what the account that runs it holds, which no other may write; copy the request into a directory of your own",
            path.display()
        )]
        Others {
            /// It.
            path: PathBuf,
            /// Its owner.
            owner: u32,
        },
        /// A directory or file of the request, or the directory that holds
        /// it, may be written by another account.
        #[error(
            "{} may be written by accounts other than its owner (its mode is {mode:04o}): the command reads nothing another account may have written; copy the request into a directory of your own",
            path.display()
        )]
        Shared {
            /// It.
            path: PathBuf,
            /// Its permission bits.
            mode: u32,
        },
        /// Its build is no release of its commit, its claims not the ones its
        /// statement records, or a file of it is out of its form.
        #[error(transparent)]
        Unreleased(#[from] Unreleased),
        /// The run that tested it did not hold every claim [`LOCKED`] names.
        #[error(
            "the run that tested it held no passing claim {}: no version is signed whose desktop does not lock (the owner, D-20261229-1348-3)",
            unheld.iter().map(|(id, verdict)| match verdict {
                Some(verdict) => format!("{id} (answered {verdict})"),
                None => format!("{id} (not answered)"),
            }).collect::<Vec<_>>().join(", ")
        )]
        Unlocked {
            /// Each claim it lacks, and the verdict it was given where it was
            /// answered.
            unheld: Vec<(String, Option<String>)>,
        },
    }
}

atomos_error::error! {
    /// Why a request that may be signed was not answered: nothing handed over.
    #[derive(Debug)]
    pub enum Unanswered {
        /// The key did not sign.
        #[error(transparent)]
        Unsigned(#[from] Unsigned),
        /// The answer could not be written whole or moved into place.
        #[error(transparent)]
        Unwritten(#[from] Unwritten),
    }
}

atomos_error::error! {
    /// What could not be written: no answer then.
    #[error("{} could not be written", path.display())]
    #[derive(Debug)]
    pub struct Unwritten {
        /// The file or directory.
        pub path: PathBuf,
        /// Why.
        #[source]
        pub source: std::io::Error,
    }
}

/// A request read and checked, which may be signed: the files the key
/// signs, and where its answer goes.
#[derive(Debug)]
pub struct Checked {
    /// The commit it asks to sign.
    commit: String,
    /// What the owner is shown he signs, a line each ([`Checked::shown`]).
    shown: Vec<String>,
    /// The files of the release beside its signatures
    /// ([`checks::published`]).
    published: Vec<(String, Vec<u8>)>,
    /// The directory that holds the request.
    place: PathBuf,
}

/// An answer made whole as its part, not yet moved to its name.
#[derive(Debug)]
pub struct Drafted {
    /// The commit it signs.
    commit: String,
    /// Its part, made whole.
    part: PathBuf,
    /// Its name.
    answer: PathBuf,
}

/// The request in the directory `request` signed with `key` by the account
/// `owner`, its answer written beside it ([`ANSWER`]) -- or refused, saying
/// why, nothing written: [`checked`], [`Checked::drafted`] and
/// [`Drafted::handed`] in turn.
///
/// # Errors
///
/// [`Unanswered`]: the key did not sign, or the answer could not be written
/// whole or moved into place; nothing is handed over then.
pub fn sign(request: &Path, key: &SigningKey, owner: u32) -> Result<Answer, Unanswered> {
    match checked(request, owner) {
        Ok(checked) => Ok(Answer::Signed(checked.drafted(key)?.handed()?)),
        Err(refused) => Ok(Answer::Refused(refused)),
    }
}

/// The directory a request named `request` lies in, where its answer is
/// written -- where it names a request by a name of its own.
fn beside(request: &Path) -> Option<PathBuf> {
    let name = request.file_name()?;
    if name == ANSWER || name.to_string_lossy() == exchange::part(ANSWER) {
        return None;
    }
    Some(match request.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_owned(),
        _ => PathBuf::from("."),
    })
}

/// The request in the directory `request` read and checked for the account
/// `owner`: a request of its own name, its directories and files the
/// owner's alone ([`Refused::Others`], [`Refused::Shared`]), no answer
/// beside it, its build a release of its commit, its claims the ones its
/// statement records and holding every claim [`LOCKED`] names.
///
/// # Errors
///
/// [`Refused`], the first that does not hold; nothing is written.
pub fn checked(request: &Path, owner: u32) -> Result<Checked, Refused> {
    let place = beside(request).ok_or_else(|| Refused::Unnamed {
        path: request.to_owned(),
    })?;
    owned(&place, request, owner)?;
    let answer = place.join(ANSWER);
    if fs::symlink_metadata(&answer).is_ok() {
        return Err(Refused::Answered { path: answer });
    }
    let Request::SignRelease(SignRelease {
        commit,
        release,
        claims,
    }) = exchange::requested(request, Digest::of_content)?;
    locked(&claims)?;
    let published = checks::published(&release);
    let statement = release.statement();
    let mut shown = vec![
        format!("the release of {commit}, version {}", statement.version()),
        format!(
            "built by {} as stage-3 run {} tested it, which held every claim of the screen lock",
            statement.host(),
            claims.run()
        ),
    ];
    shown.extend(
        release
            .entries()
            .iter()
            .map(|entry| format!("{}  {}", entry.digest.as_str(), entry.name)),
    );
    Ok(Checked {
        commit,
        shown,
        published,
        place,
    })
}

/// The directory `place` that holds the request, the request at `request`
/// and every directory and file of it [`exchange::REQUESTED`] names, held to
/// be the account `owner`'s and writable by no other: the command reads
/// nothing another account wrote or may write -- not a drop place another
/// account fills, nor a file put there while it reads. A file not there is
/// left to the request's reading to say.
///
/// # Errors
///
/// [`Refused::Others`] or [`Refused::Shared`], the first found.
fn owned(place: &Path, request: &Path, owner: u32) -> Result<(), Refused> {
    let mut paths = vec![
        place.to_owned(),
        request.to_owned(),
        request.join(exchange::BUILD),
    ];
    paths.extend(exchange::REQUESTED.iter().map(|name| request.join(name)));
    for path in paths {
        let Ok(found) = fs::symlink_metadata(&path) else {
            continue;
        };
        if found.uid() != owner {
            return Err(Refused::Others {
                path,
                owner: found.uid(),
            });
        }
        let mode = found.mode() & 0o7777;
        if mode & 0o022 != 0 {
            return Err(Refused::Shared { path, mode });
        }
    }
    Ok(())
}

impl Checked {
    /// What the owner is shown he signs, a line each: the commit and its
    /// version, the builder and the run that tested it, then each artefact
    /// of the list, its SHA-256 and its name, as `sha256sum` says them.
    #[must_use]
    pub fn shown(&self) -> &[String] {
        &self.shown
    }

    /// The second step of [`sign`]: the list and `CHECKS.txt` signed with
    /// `key`, and the answer made whole as its part beside the request, a
    /// part a stopped run left removed first.
    ///
    /// # Errors
    ///
    /// [`Unanswered`]: the key did not sign, or the part could not be
    /// removed or written.
    pub fn drafted(self, key: &SigningKey) -> Result<Drafted, Unanswered> {
        let signatures = signed(&self.published, key)?;
        let files = exchange::answered(&self.commit, &self.published, &signatures);
        let part = self.place.join(exchange::part(ANSWER));
        removed(&part)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&part)
            .map_err(unwritten(&part))?;
        for (name, bytes) in &files {
            write(&part.join(name), bytes)?;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the answer's directory, made above, opened to its readers before it is moved into place"
        )]
        fs::set_permissions(&part, fs::Permissions::from_mode(ANSWERED))
            .map_err(unwritten(&part))?;
        synced(&part)?;
        Ok(Drafted {
            commit: self.commit,
            part,
            answer: self.place.join(ANSWER),
        })
    }
}

impl Drafted {
    /// The third step of [`sign`]: the answer moved from its part to its
    /// name, never over one there, and the move written through -- or,
    /// where it cannot be written through, moved back to its part, so that
    /// no answer stands that a power loss could take back.
    ///
    /// # Errors
    ///
    /// [`Unwritten`]: it could not be moved, an answer came to its name
    /// meanwhile, or the move could not be written through.
    pub fn handed(self) -> Result<Signed, Unwritten> {
        self.handed_by(synced)
    }

    /// [`Drafted::handed`], the directory that holds the answer written
    /// through by `sync`.
    fn handed_by(
        self,
        sync: impl FnOnce(&Path) -> Result<(), Unwritten>,
    ) -> Result<Signed, Unwritten> {
        replacement::moved(
            Name::path(&self.part),
            Name::path(&self.answer),
            Existing::Refused,
        )
        .map_err(unwritten(&self.answer))?;
        let place = self
            .answer
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_owned);
        if let Err(unsynced) = sync(&place) {
            // Taken back to its part, which the next run removes; that it
            // could not be taken back is what the error says too.
            let _taken_back = replacement::moved(
                Name::path(&self.answer),
                Name::path(&self.part),
                Existing::Refused,
            );
            return Err(unsynced);
        }
        Ok(Signed {
            commit: self.commit,
            answer: self.answer,
        })
    }
}

/// `claims` held to [`LOCKED`]: every claim it names held.
///
/// # Errors
///
/// [`Refused::Unlocked`], naming each that did not.
pub fn locked(claims: &Claims) -> Result<(), Refused> {
    let unheld: Vec<(String, Option<String>)> = LOCKED
        .iter()
        .filter(|id| !claims.held(id))
        .map(|id| ((*id).to_owned(), claims.verdict(id).map(str::to_owned)))
        .collect();
    if unheld.is_empty() {
        Ok(())
    } else {
        Err(Refused::Unlocked { unheld })
    }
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

/// `bytes` written to `path`, a file made new -- never one found there,
/// nor a link ([`Existing::Refused`]) -- of [`ANSWERED_FILE`] whatever the
/// owner's mask, and written through to the disk with its name
/// ([`replacement::replace`]).
fn write(path: &Path, bytes: &[u8]) -> Result<(), Unwritten> {
    replacement::replace(
        path,
        Attributes::mode(ANSWERED_FILE),
        Existing::Refused,
        |mut file| file.write_all(bytes),
    )
    .map_err(unwritten(path))
}

/// The directory `directory`'s names written through to the disk: what was
/// made or moved in it stays there after a power loss.
fn synced(directory: &Path) -> Result<(), Unwritten> {
    fs::File::open(directory)
        .and_then(|opened| opened.sync_all())
        .map_err(unwritten(directory))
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
    use std::path::{Path, PathBuf};

    use atomos_release_record::claims::{Claims, HELD};

    use super::{
        Drafted, LOCKED, Refused, Unwritten, beside, checked, locked, owned, removed, synced,
    };

    /// The account the tests run as.
    fn me() -> u32 {
        atomos_syscall::process::geteuid().as_raw()
    }

    /// Verifies: REQ-SIGN-231. Technique: partition -- every lock claim
    /// held; one not answered; one answered otherwise; none. Oracle:
    /// D-20261229-1348-3, the refusal naming each claim by its id.
    #[test]
    fn a_release_is_signed_only_where_every_claim_of_the_lock_held() {
        let all = LOCKED
            .iter()
            .fold(Claims::of("r"), |claims, id| claims.with(id, HELD));
        assert!(locked(&all).is_ok());
        let without_lid = LOCKED
            .iter()
            .filter(|id| **id != "desktop:lock/lid")
            .fold(Claims::of("r"), |claims, id| claims.with(id, HELD));
        let refused = locked(&without_lid).expect_err("refused");
        assert!(
            matches!(&refused, Refused::Unlocked { unheld } if *unheld == [("desktop:lock/lid".to_owned(), None)]),
            "{refused:?}"
        );
        assert!(
            atomos_error::said(&refused).starts_with(
                "the run that tested it held no passing claim desktop:lock/lid (not answered): "
            ),
            "{refused:?}"
        );
        let red = all.with("desktop:lock/super-l", "failed");
        assert_eq!(
            atomos_error::said(&locked(&red).expect_err("refused")),
            "the run that tested it held no passing claim desktop:lock/super-l (answered failed): no version is signed whose desktop does not lock (the owner, D-20261229-1348-3)"
        );
        let Err(Refused::Unlocked { unheld }) = locked(&Claims::of("r")) else {
            panic!("an empty list refused");
        };
        assert_eq!(
            unheld.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            LOCKED
        );
    }

    /// Verifies: REQ-SIGN-229. Technique: partition -- a request named
    /// with a directory, with a slash after it, as a bare name; and paths
    /// that name no request of its own: `.`, `..`, `/`, the answer, its
    /// part. Oracle: `path_resolution(7)` -- a path's last component names
    /// the file, in the directory before it.
    #[test]
    fn an_answer_is_written_in_the_directory_that_holds_a_request_of_its_own_name() {
        assert_eq!(beside(Path::new("/m/request")), Some(PathBuf::from("/m")));
        assert_eq!(beside(Path::new("/m/request/")), Some(PathBuf::from("/m")));
        assert_eq!(beside(Path::new("request")), Some(PathBuf::from(".")));
        for unnamed in [".", "..", "/", "/m/answer", "/m/answer.part", "m/.."] {
            assert_eq!(beside(Path::new(unnamed)), None, "{unnamed}");
            assert!(
                matches!(checked(Path::new(unnamed), me()), Err(Refused::Unnamed { path }) if path == Path::new(unnamed)),
                "{unnamed}"
            );
        }
    }

    /// Verifies: REQ-SIGN-229. Technique: partition -- the request's place,
    /// its directories and its files: all the owner's alone; a file another
    /// account's group may write; a directory others may write; the place
    /// another account's; a file not there. Oracle: intakecare-12 (the
    /// owner's command reads nothing from a place another account writes),
    /// the permission bits of inode(7).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the request it just made the modes it tries"
    )]
    fn a_request_is_read_only_where_it_and_its_place_are_the_owner_s_alone() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path();
        let request = place.join("request");
        fs::create_dir_all(request.join("build")).expect("made");
        for name in [
            "kind",
            "commit",
            "build/SHA256SUMS",
            "build/provenance.json",
        ] {
            fs::write(request.join(name), "x\n").expect("written");
            fs::set_permissions(request.join(name), fs::Permissions::from_mode(0o644))
                .expect("set");
        }
        // Its directories the owner's alone to write, whatever mask the
        // test runs under (a mask of 002 leaves a group's bit).
        for made in [place, &request, &request.join("build")] {
            fs::set_permissions(made, fs::Permissions::from_mode(0o755)).expect("set");
        }
        // Its claims are not there: left to the reading to say.
        if let Err(refused) = owned(place, &request, me()) {
            panic!("the owner's own request refused: {refused:?}");
        }
        let list = request.join("build/SHA256SUMS");
        fs::set_permissions(&list, fs::Permissions::from_mode(0o664)).expect("set");
        assert!(matches!(
            owned(place, &request, me()),
            Err(Refused::Shared { path, mode: 0o664 }) if path == list
        ));
        fs::set_permissions(&list, fs::Permissions::from_mode(0o644)).expect("set");
        fs::set_permissions(&request, fs::Permissions::from_mode(0o757)).expect("set");
        let shared = owned(place, &request, me()).expect_err("refused");
        assert!(
            matches!(&shared, Refused::Shared { path, mode: 0o757 } if *path == request),
            "{shared:?}"
        );
        assert!(
            atomos_error::said(&shared).ends_with(
                "may be written by accounts other than its owner (its mode is 0757): the command reads nothing another account may have written; copy the request into a directory of your own"
            ),
            "{shared:?}"
        );
        fs::set_permissions(&request, fs::Permissions::from_mode(0o755)).expect("set");
        // A place of another account's: the system's own directory, which
        // the account the tests run as does not own.
        let etc = Path::new("/etc");
        let theirs = fs::metadata(etc).expect("there").uid();
        assert_ne!(theirs, me());
        assert!(matches!(
            owned(etc, &etc.join("request"), me()),
            Err(Refused::Others { path, owner }) if path == etc && owner == theirs
        ));
        // And `checked` asks it before anything of the request is read.
        assert!(matches!(
            checked(&etc.join("request"), me()),
            Err(Refused::Others { .. })
        ));
    }

    /// Verifies: REQ-SIGN-230. Technique: partition. Oracle: the seam's
    /// protocol -- what stands where a part is made gives way, and a
    /// directory that is not there is never taken for one written through.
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
        // And where the name cannot be looked at -- beneath a file, which
        // no directory is -- that is said, never taken for nothing there.
        fs::write(&file, "a file\n").expect("written");
        let beneath = file.join("answer");
        let unwritten = removed(&beneath).expect_err("not looked at");
        assert_eq!(unwritten.path, beneath);
        let unsynced = synced(&beneath).expect_err("not there");
        assert_eq!(unsynced.path, beneath);
    }

    /// Verifies: REQ-SIGN-230. Technique: fault injection -- the directory
    /// that holds the answer not written through after the move. Oracle:
    /// the seam's protocol: no answer stands that a power loss could take
    /// back; the part is where the next run removes it.
    #[test]
    fn an_answer_whose_move_is_not_written_through_is_taken_back_to_its_part() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let part = directory.path().join("answer.part");
        fs::create_dir(&part).expect("made");
        fs::write(part.join("commit"), "c\n").expect("written");
        let drafted = Drafted {
            commit: "c".to_owned(),
            part: part.clone(),
            answer: directory.path().join("answer"),
        };
        let unsynced = drafted
            .handed_by(|place| {
                Err(Unwritten {
                    path: place.to_owned(),
                    source: std::io::Error::other("an input/output error"),
                })
            })
            .expect_err("not written through");
        assert_eq!(unsynced.path, directory.path());
        assert!(!directory.path().join("answer").exists());
        assert_eq!(
            fs::read(part.join("commit")).expect("back in its part"),
            b"c\n"
        );
    }
}
