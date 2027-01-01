// SPDX-License-Identifier: Apache-2.0

//! The store's objects (research `project-store.md` §6.2, decision 0375):
//! a **blob**, a file's bytes or a link's target, and a **tree**, a
//! directory's entries in their one encoding ([`crate::tree`]).
//!
//! An object is named by a [`Digest`]: `sha512:` and the SHA-512 of its
//! bytes framed under its kind's domain, `atomos-store blob` or
//! `atomos-store tree` (`atomos_cryptography::digest::framed_sha512`, the
//! standard's digest for the names of what atomos signs). So one object has
//! one name, and a blob whose bytes are a tree's encoding is another object
//! than that tree.
//!
//! An object is kept as its bytes and nothing else: the kind it is read as
//! is the kind its name is checked under, and the name of one kind never
//! matches the bytes of the other, so an envelope would say nothing its name
//! does not prove. Its key is its name's algorithm, the first two of its
//! digits and the rest -- `sha512/ab/cdef...` -- so that no directory holds
//! more than a 256th of the objects.
//!
//! **Objects are written once.** The store is the one log engine's
//! directory of write-once keys (`atomos_ledger::store::Directory`): each
//! object written whole to a staging file, synced and linked into place, so
//! that a write cut short leaves nothing under the object's name, and an
//! object already there is never written over. Read, an object is checked
//! against its name before a byte of it is handed on: a damaged object is
//! refused, never taken for what it was.

use std::io;
use std::path::Path;

use atomos_ledger::store::{Created, Directory, Store};
use atomos_statement::Digest;

/// The directory of the replica (`atomos.project.store`, decision 0349) its
/// objects are kept in.
pub const DIRECTORY: &str = "objects";

/// What an object is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A file's bytes, or the target of a link.
    Blob,
    /// A directory's entries, in their one encoding.
    Tree,
}

impl Kind {
    /// The domain an object of the kind is named under.
    #[must_use]
    pub const fn domain(self) -> &'static str {
        match self {
            Self::Blob => "atomos-store blob",
            Self::Tree => "atomos-store tree",
        }
    }

    /// The word the kind is written with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
        }
    }

    /// The name `bytes` have as an object of the kind.
    #[must_use]
    pub fn name(self, bytes: &[u8]) -> Digest {
        Digest::of(self.domain(), bytes)
    }
}

atomos_error::error! {
    /// Why an object could not be written or read.
    #[derive(Debug)]
    pub enum Error {
        /// The store could not read or write the object.
        #[error("the object {name} could not be read or written")]
        Store {
            /// The object's name.
            name: Digest,
            /// What the store said.
            #[source]
            why: io::Error,
        },
        /// No object of the name is in the store.
        #[error("the store holds no {} {name}", kind.word())]
        Missing {
            /// The kind it was asked for as.
            kind: Kind,
            /// Its name.
            name: Digest,
        },
        /// The store holds bytes under the name that are not of it.
        #[error(
            "the store holds bytes under the {} {name} that are not of that name: the object is \
             damaged",
            kind.word()
        )]
        Damaged {
            /// The kind it was asked for or written as.
            kind: Kind,
            /// Its name.
            name: Digest,
        },
    }
}

/// The objects of a replica, kept in a store of write-once keys.
#[derive(Debug)]
pub struct Objects<S = Directory> {
    store: S,
}

impl Objects<Directory> {
    /// The objects of the replica `replica` -- the directory
    /// `atomos.project.store` -- opened to write: its directory made where it
    /// is not there, its writer's lock taken, and whatever a writer cut off
    /// left staged taken away.
    ///
    /// # Errors
    ///
    /// Where the directory or its lock cannot be made or taken.
    pub fn open(replica: &Path) -> Result<Self, io::Error> {
        Directory::open(&replica.join(DIRECTORY)).map(Self::over)
    }

    /// The objects of the replica `replica` opened to read, beside a
    /// writer: no lock taken, nothing made, every write refused.
    ///
    /// # Errors
    ///
    /// Where the replica holds no directory of objects that can be read.
    pub fn read_only(replica: &Path) -> Result<Self, io::Error> {
        Directory::read_only(&replica.join(DIRECTORY)).map(Self::over)
    }
}

impl<S: Store> Objects<S> {
    /// The objects kept in `store`.
    pub const fn over(store: S) -> Self {
        Self { store }
    }

    /// `bytes` kept as an object of `kind`, durably before this returns:
    /// written where the store does not hold it, left as it is where it
    /// does. Its name.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] where the store cannot write, and
    /// [`Error::Damaged`] where it holds other bytes under the name.
    pub fn write(&self, kind: Kind, bytes: &[u8]) -> Result<Digest, Error> {
        let name = kind.name(bytes);
        match self.store.create(&key(&name), bytes) {
            Ok(Created::Written | Created::Present) => Ok(name),
            Ok(Created::Collided(_)) => Err(Error::Damaged { kind, name }),
            Err(why) => Err(Error::Store { name, why }),
        }
    }

    /// The bytes of the object of `kind` named `name`, checked against the
    /// name.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] where the store holds none, [`Error::Damaged`]
    /// where it holds bytes not of the name -- or of the name as another
    /// kind -- and [`Error::Store`] where it cannot read.
    pub fn read(&self, kind: Kind, name: &Digest) -> Result<Vec<u8>, Error> {
        match self.store.read(&key(name)) {
            Ok(Some(bytes)) if kind.name(&bytes) == *name => Ok(bytes),
            Ok(Some(_)) => Err(Error::Damaged { kind, name: *name }),
            Ok(None) => Err(Error::Missing { kind, name: *name }),
            Err(why) => Err(Error::Store { name: *name, why }),
        }
    }
}

/// The key the object `name` is kept at: its algorithm, its first two
/// digits, and the rest of them.
fn key(name: &Digest) -> String {
    let written = name.to_string();
    let (algorithm, digits) = written.split_once(':').unwrap_or(("", &written));
    let (first, rest) = digits.split_at(2.min(digits.len()));
    format!("{algorithm}/{first}/{rest}")
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use atomos_statement::Digest;

    use super::{DIRECTORY, Error, Kind, Objects, key};

    #[test]
    fn an_object_s_name_is_the_framed_sha512_of_its_kind_s_domain_and_bytes() {
        // Technique: known answer; oracle: research project-store.md §6.2
        // -- the domains `atomos-store blob` and `atomos-store tree`,
        // framed as `framed_sha512` frames them.
        for (kind, domain) in [
            (Kind::Blob, "atomos-store blob"),
            (Kind::Tree, "atomos-store tree"),
        ] {
            assert_eq!(kind.domain(), domain);
            assert_eq!(
                kind.name(b"motd").bytes(),
                &atomos_cryptography::digest::framed_sha512(domain, &[b"motd"])
            );
        }
        assert_eq!(Kind::Blob.word(), "blob");
        assert_eq!(Kind::Tree.word(), "tree");
    }

    #[test]
    fn an_object_is_kept_under_its_algorithm_and_its_first_two_digits() {
        // Technique: known answer; oracle: the layout the module states.
        let name = Kind::Blob.name(b"");
        let written = name.to_string();
        assert_eq!(
            key(&name),
            format!("sha512/{}/{}", &written[7..9], &written[9..])
        );
    }

    #[test]
    fn an_object_written_reads_back_as_its_kind_and_as_no_other() {
        // Technique: state transition -- absent, written, written again;
        // oracle: write-once and the name checked on every read.
        let directory = tempfile::tempdir().expect("a directory");
        let objects = Objects::open(directory.path()).expect("opened");
        let missing = Kind::Blob.name(b"motd");
        assert!(matches!(
            objects.read(Kind::Blob, &missing),
            Err(Error::Missing { kind: Kind::Blob, name }) if name == missing
        ));
        let name = objects.write(Kind::Blob, b"motd").expect("written");
        assert_eq!(name, missing);
        assert_eq!(objects.write(Kind::Blob, b"motd").expect("again"), name);
        assert_eq!(objects.read(Kind::Blob, &name).expect("read"), b"motd");
        let error = objects
            .read(Kind::Tree, &name)
            .expect_err("a blob is no tree");
        assert!(
            atomos_error::said(&error).contains("is damaged"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(directory.path().join(DIRECTORY).is_dir());
        drop(objects);
        let reading = Objects::read_only(directory.path()).expect("read only");
        assert_eq!(reading.read(Kind::Blob, &name).expect("read"), b"motd");
        assert!(matches!(
            reading.write(Kind::Blob, b"more"),
            Err(Error::Store { .. })
        ));
    }

    #[test]
    fn bytes_changed_under_an_object_s_name_are_refused_when_read_and_when_written() {
        // Technique: fault injection -- the file under a name overwritten
        // behind the store; oracle: a read checks the name (P1), and a
        // write never takes other bytes for the object.
        let directory = tempfile::tempdir().expect("a directory");
        let objects = Objects::open(directory.path()).expect("opened");
        let name = objects.write(Kind::Blob, b"motd").expect("written");
        let file = directory.path().join(DIRECTORY).join(key(&name));
        std::fs::write(&file, b"tampered").expect("overwritten");
        for error in [
            objects.read(Kind::Blob, &name).expect_err("damaged"),
            objects.write(Kind::Blob, b"motd").expect_err("damaged"),
        ] {
            assert!(
                matches!(&error, Error::Damaged { kind: Kind::Blob, name: damaged } if *damaged == name),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn a_store_that_cannot_read_is_said_with_the_object_it_was_asked_for() {
        // Technique: fault injection -- a directory where the object's file
        // would be, which the disk refuses to read as one; oracle: §6, an
        // error says its cause once, the store's own.
        let directory = tempfile::tempdir().expect("a directory");
        let objects = Objects::open(directory.path()).expect("opened");
        let name = Kind::Tree.name(b"");
        std::fs::create_dir_all(directory.path().join(DIRECTORY).join(key(&name)))
            .expect("a directory in the object's place");
        let error = objects
            .read(Kind::Tree, &name)
            .expect_err("a directory is no object");
        assert!(matches!(&error, Error::Store { name: asked, .. } if *asked == name));
        let said = atomos_error::said(&error);
        assert!(
            said.contains(&name.to_string()) && said.contains("directory"),
            "{said}"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_write_cut_short_leaves_no_object_under_its_name() {
        // Technique: fault injection -- the write staged whole and refused
        // its link into place (the object's directory may not be written),
        // and a writer's staging file left as a power cut leaves it; oracle:
        // write-once (P1) -- under the name there is the whole object or
        // nothing.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join(DIRECTORY);
        let name = Kind::Blob.name(b"motd");
        let place = root.join(key(&name));
        let holding = place.parent().expect("the object's directory");
        let cut = Objects::open(directory.path()).expect("opened");
        std::fs::create_dir_all(holding).expect("the object's directory");
        let mode = |mode| {
            std::fs::set_permissions(holding, std::fs::Permissions::from_mode(mode))
                .expect("its mode");
        };
        mode(0o555);
        let error = cut.write(Kind::Blob, b"motd").expect_err("cut off");
        mode(0o755);
        assert!(matches!(&error, Error::Store { name: failed, .. } if *failed == name));
        assert!(matches!(
            cut.read(Kind::Blob, &name),
            Err(Error::Missing { .. })
        ));
        assert!(!place.exists(), "nothing under the name");
        drop(cut);
        // The store stages beside the key, under the prefix of staged names
        // of atomos-syscall-process's kept places.
        let staged = holding.join(format!("{}0", atomos_syscall_process::kept::ESP_STAGING));
        std::fs::write(&staged, b"mo").expect("a half-written staging file");
        let objects = Objects::open(directory.path()).expect("opened again");
        assert!(matches!(
            objects.read(Kind::Blob, &name),
            Err(Error::Missing { .. })
        ));
        assert!(
            !staged.exists(),
            "what a writer cut off left staged is taken away"
        );
        assert_eq!(objects.write(Kind::Blob, b"motd").expect("written"), name);
    }

    #[test]
    fn the_lowest_digest_is_kept_under_its_algorithm_and_its_two_parts() {
        // Technique: boundary -- the all-zero digest, the lowest name;
        // oracle: the layout the module states.
        let zero = Digest::from_bytes([0; 64]);
        assert_eq!(key(&zero), format!("sha512/00/{}", "0".repeat(126)));
    }
}
