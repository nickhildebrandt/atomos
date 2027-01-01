// SPDX-License-Identifier: Apache-2.0

//! What an app proves of the folders it hands over, and what the service
//! reads from that (decision 0335 §3, amended 2026-12-24): the service and
//! its helpers do beneath a folder no more than the app itself proved it
//! may there, one right at a time.
//!
//! **What a descriptor proves.** The kernel judges an app's access as the
//! app acts, by the person's permissions and by the app's own confinement
//! (Landlock), which no other process can ask. So the service reads the
//! app's rights from what the app has done:
//!
//! - a folder opened for reading (`O_RDONLY`, not `O_PATH`): the app may
//!   list it ([`readable`]);
//! - a file the app made in the destination, opened for reading and
//!   writing, renamed there to a name that holds its own inode number
//!   (`.atomos-proof-<inode>`) and removed: the app may read, write, make
//!   and remove files there; and cut them, which the kernel keeps with the
//!   file the app opened (Landlock's `TRUNCATE`, held at the open), so that
//!   the service, cutting it to the length it has, is judged as the app;
//! - a folder made, renamed and removed so: the app may make and remove
//!   folders there;
//! - a link made, renamed and removed so: the app may make links there.
//!
//! The kernel names a removed item by the name it last had, with
//! ` (deleted)` after it, in the folder it was in; the service reads that
//! name from its own `/proc/self/fd` and holds it to the destination's and
//! to the item's inode, so that an item another program removed, or one
//! removed anywhere else, proves nothing. A right Landlock grants beneath a
//! folder holds beneath every folder inside it, so a right shown in the
//! destination holds wherever the work goes beneath it.
//!
//! The file proof's reading and writing are read from its access mode
//! whole (`atomos_syscall::io::Access::of`): one opened in the mode `3`,
//! which Landlock judges as asking neither, proves neither (decision 0335
//! §3, amended 2026-12-29).
//!
//! **What the proofs leave** holds by the one rule an app's confinement
//! grants a folder by -- for reading whole or for writing whole, never a
//! part (`atomos_confinement::layers::FolderGrant`, REQ-PERM-288; decision
//! 0335 §3, roadmap M22.3): reading the files beneath a source folder,
//! which a folder opened for reading does not show; a file proof opened in
//! another folder and moved in (`REFER`), whose reading, writing and
//! cutting were fixed where it was opened; and a folder renamed between
//! the reads of the names, which are read one after another. The names
//! compare as paths while the app cannot mount, which Landlock refuses
//! every confined process. Until roadmap M22.3, its part 3, lays an app's
//! view of the files on the work's helper, so that the kernel judges each
//! of the helper's opens as the app's, the service serves no app such a
//! view confines (the coordinator's ruling of 2026-12-30; `service`'s
//! `asks_the_service`). The proofs are the destination's form until that
//! part alone: part 3 removes this module and its callers -- the proofs
//! the calls carry, the service keeps and judges again, and the helper's
//! grant of what they proved -- in the change that lays the view, so that
//! the two forms never live side by side (decision 0335 §3; the
//! coordinator's word of 2027-01-01).
//!
//! The app makes its proofs by [`made`]; the service reads them by
//! [`proven`].

use std::ffi::OsString;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;

use atomos_syscall::fs::{AtFlags, CWD, FileType, Mode, OFlags};
use atomos_syscall::io::Access;
use atomos_syscall::landlock::AccessFs;
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{self, Existing, Name};

/// How many proofs an app hands at the most: one of each kind.
pub const PROOFS: usize = 3;

/// The beginning of a proof's name in the destination; its inode number
/// follows.
pub const NAME: &str = ".atomos-proof-";

/// What a folder opened for reading proves beneath it.
pub const LISTING: AccessFs = AccessFs::READ_DIR;

/// What a file proof proves beneath the destination.
pub const FILE: AccessFs = AccessFs::READ_FILE
    .union(AccessFs::WRITE_FILE)
    .union(AccessFs::TRUNCATE)
    .union(AccessFs::MAKE_REG)
    .union(AccessFs::REMOVE_FILE);

/// What a folder proof proves beneath the destination.
pub const FOLDER: AccessFs = AccessFs::MAKE_DIR.union(AccessFs::REMOVE_DIR);

/// What a link proof proves beneath the destination.
pub const LINK: AccessFs = AccessFs::MAKE_SYM.union(AccessFs::REMOVE_FILE);

atomos_error::error! {
    /// Why a descriptor a call hands is not taken: it does not show that the
    /// app itself may do there what the work does.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Unproven {
        /// A descriptor's flags could not be read.
        #[error("a handed descriptor's flags could not be read")]
        Flags(#[source] Errno),
        /// A descriptor could not be looked at.
        #[error("a handed descriptor could not be looked at")]
        Looked(#[source] Errno),
        /// A descriptor's name could not be read.
        #[error("a handed descriptor's name could not be read")]
        Unnamed(#[source] Errno),
        /// A folder opened as a path alone.
        #[error(
            "a folder handed as a path alone (O_PATH), which says nothing of what the app may read there"
        )]
        PathAlone,
        /// A file handed as a folder.
        #[error("a file handed as a folder")]
        NoFolder,
        /// No file proof: the app has shown nothing it may write.
        #[error("the destination is not proven writable: no file was made and removed there")]
        NoFile,
        /// A proof that is neither a file, a folder nor a link.
        #[error("a proof is neither a file, a folder nor a link")]
        NoProof,
        /// Two proofs of one kind.
        #[error("two proofs of a {0} are handed")]
        Twice(&'static str),
        /// A proof still named, or on another file system than the
        /// destination.
        #[error("a proof of a {0} is still named, or is on another file system")]
        Kept(&'static str),
        /// A proof removed under another name or in another folder.
        #[error(
            "a proof of a {0} was not removed as {NAME}<its inode> in the destination, and proves nothing there"
        )]
        Elsewhere(&'static str),
        /// The file proof is not open for reading and writing.
        #[error("the file proof is not open for reading and writing")]
        NotReadWrite,
        /// The file proof may not be cut.
        #[error(
            "the file proof may not be cut: the app may write files in the destination and not cut them, as a copy that goes on cuts one"
        )]
        Uncut(#[source] Errno),
    }
}

/// The kinds of proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Folder,
    Link,
}

impl Kind {
    /// The kind of an item of `mode`: none for anything else.
    fn of(mode: u32) -> Option<Self> {
        match FileType::from_raw_mode(mode) {
            FileType::RegularFile => Some(Self::File),
            FileType::Directory => Some(Self::Folder),
            FileType::Symlink => Some(Self::Link),
            _ => None,
        }
    }

    /// Its word.
    const fn word(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Folder => "folder",
            Self::Link => "link",
        }
    }

    /// What a proof of it proves.
    const fn proves(self) -> AccessFs {
        match self {
            Self::File => FILE,
            Self::Folder => FOLDER,
            Self::Link => LINK,
        }
    }
}

/// Whether `folder` is a folder the app opened to read -- which its own
/// confinement let it --: why not, where it was opened as a path alone
/// (`O_PATH`), which no confinement refuses, or is no folder.
///
/// # Errors
///
/// [`Unproven`], as said.
pub fn readable(folder: &OwnedFd) -> Result<(), Unproven> {
    let flags = atomos_syscall::fs::fcntl_getfl(folder).map_err(Unproven::Flags)?;
    if flags.contains(OFlags::PATH) {
        return Err(Unproven::PathAlone);
    }
    let status = atomos_syscall::fs::fstat(folder).map_err(Unproven::Looked)?;
    if FileType::from_raw_mode(status.st_mode) == FileType::Directory {
        Ok(())
    } else {
        Err(Unproven::NoFolder)
    }
}

/// What `proofs` prove the app may do beneath `destination`, a folder it
/// opened for reading: listing it, and what each proof proves (the
/// module's list). A file proof is needed: without it the app has shown
/// nothing it may write there. Cutting the file proof to the length it
/// has changes none of its data.
///
/// # Errors
///
/// [`Unproven`] for a destination or a proof that proves nothing, two
/// proofs of one kind, or no file proof.
pub fn proven(destination: &OwnedFd, proofs: &[OwnedFd]) -> Result<AccessFs, Unproven> {
    readable(destination)?;
    let folder = atomos_syscall::fs::fstat(destination).map_err(Unproven::Looked)?;
    // The root's name ends in its `/` already.
    let name = named(destination)?.into_vec();
    let base = name.strip_suffix(b"/").unwrap_or(&name);
    let mut proven = LISTING;
    let mut kinds = Vec::new();
    for proof in proofs {
        let status = atomos_syscall::fs::fstat(proof).map_err(Unproven::Looked)?;
        let kind = Kind::of(status.st_mode).ok_or(Unproven::NoProof)?;
        if kinds.contains(&kind) {
            return Err(Unproven::Twice(kind.word()));
        }
        kinds.push(kind);
        if status.st_nlink != 0 || status.st_dev != folder.st_dev {
            return Err(Unproven::Kept(kind.word()));
        }
        let mut expected = base.to_vec();
        expected.extend_from_slice(format!("/{NAME}{} (deleted)", status.st_ino).as_bytes());
        if named(proof)?.into_vec() != expected {
            return Err(Unproven::Elsewhere(kind.word()));
        }
        if kind == Kind::File {
            cut(proof, status.st_size.cast_unsigned())?;
        }
        proven |= kind.proves();
    }
    if kinds.contains(&Kind::File) {
        Ok(proven)
    } else {
        Err(Unproven::NoFile)
    }
}

/// The file proof `proof`, `length` bytes long, held to be open for
/// reading and writing -- its access mode read whole, so that the mode
/// `3` is neither -- and cut to its length: judged by the confinement of
/// the app that opened it.
fn cut(proof: &OwnedFd, length: u64) -> Result<(), Unproven> {
    let flags = atomos_syscall::fs::fcntl_getfl(proof).map_err(Unproven::Flags)?;
    if Access::of(flags) != Some(Access::ReadWrite) {
        return Err(Unproven::NotReadWrite);
    }
    proof
        .try_clone()
        .map(std::fs::File::from)
        .and_then(|file| file.set_len(length))
        .map_err(|error| Unproven::Uncut(Errno::from_io_error(&error).unwrap_or(Errno::IO)))
}

/// The name the kernel gives the item `file` is, as the process's own
/// `/proc/self/fd` reads it.
fn named(file: &OwnedFd) -> Result<OsString, Unproven> {
    let link = format!("/proc/self/fd/{}", file.as_raw_fd());
    let path = atomos_syscall::fs::readlinkat(CWD, link.as_str()).map_err(Unproven::Unnamed)?;
    Ok(path.into_os_string())
}

/// The proofs an app makes beneath `destination`, a folder it opened for
/// reading, as the app's own process does before it hands them with a
/// call: the file proof, then each of the folder's and the link's that its
/// rights let it make. An item made on the way whose rename or removal
/// fails is removed under its interim name, where it still has that name
/// and the app may remove it. What the app may make and not remove stays
/// in the destination: `.atomos-proof-new-<hex>` where its rename was
/// refused, `.atomos-proof-<inode>` where only its removal was -- left by
/// the app's own confinement, which the rule that a folder is granted for
/// writing whole (decision 0335 §3) never shapes so.
///
/// # Errors
///
/// What the kernel answered where the file proof could not be made: the
/// app may not write files there.
pub fn made(destination: BorrowedFd<'_>) -> Result<Vec<OwnedFd>, Errno> {
    let mut proofs = vec![one(destination, Kind::File)?];
    proofs.extend(
        [Kind::Folder, Kind::Link]
            .into_iter()
            .filter_map(|kind| one(destination, kind).ok()),
    );
    Ok(proofs)
}

/// One proof of `kind` made beneath `destination`.
fn one(destination: BorrowedFd<'_>, kind: Kind) -> Result<OwnedFd, Errno> {
    let mut bytes = [0; 8];
    atomos_syscall_process::random::fill(&mut bytes)?;
    let interim = format!("{NAME}new-{:016x}", u64::from_le_bytes(bytes));
    let found = OFlags::PATH | OFlags::NOFOLLOW;
    let opened = match kind {
        Kind::File => atomos_syscall::fs::openat(
            destination,
            interim.as_str(),
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
            Mode::from_bits_truncate(0o600),
        ),
        Kind::Folder => atomos_syscall::fs::mkdirat(
            destination,
            interim.as_str(),
            Mode::from_bits_truncate(0o700),
        )
        .and_then(|()| {
            atomos_syscall::fs::openat(
                destination,
                interim.as_str(),
                found | OFlags::DIRECTORY,
                Mode::empty(),
            )
        }),
        Kind::Link => {
            atomos_syscall::fs::symlinkat(".", destination, interim.as_str()).and_then(|()| {
                atomos_syscall::fs::openat(destination, interim.as_str(), found, Mode::empty())
            })
        }
    };
    let removal = if kind == Kind::Folder {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    };
    let proof = opened.and_then(|proof| {
        let name = format!("{NAME}{}", atomos_syscall::fs::fstat(&proof)?.st_ino);
        // Onto a free name alone, by the one mover of a name (§5d rule 52).
        replacement::moved(
            Name::in_directory(destination, interim.as_str()),
            Name::in_directory(destination, name.as_str()),
            Existing::Refused,
        )
        .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO))?;
        atomos_syscall::fs::unlinkat(destination, name.as_str(), removal)?;
        Ok(proof)
    });
    if proof.is_err() {
        // Nothing, or the item made, under its interim name.
        let _ = atomos_syscall::fs::unlinkat(destination, interim.as_str(), removal);
    }
    proof
}

#[cfg(test)]
mod tests {
    //! Technique: partition of what is handed as a proof -- each kind made
    //! as an app makes it, and each way one proves nothing. Oracle: the
    //! kernel's own names and the specification (decision 0335 §3).

    use std::fs::{self, File};
    use std::os::fd::{AsFd as _, OwnedFd};

    use atomos_syscall::fs::{AtFlags, Mode, OFlags};
    use atomos_syscall_process::replacement::{self, Existing, Name};

    use super::{FILE, FOLDER, LINK, LISTING, NAME, Unproven, made, proven, readable};

    /// A folder of the test's own, and it opened for reading.
    fn folder() -> (tempfile::TempDir, OwnedFd) {
        let folder = tempfile::tempdir().expect("a folder");
        let opened = File::open(folder.path()).expect("opened").into();
        (folder, opened)
    }

    /// The file `name` in `folder`, `opened`, renamed to its proof's name
    /// and removed there, as an app makes a proof.
    fn removed_as_proof(folder: &OwnedFd, name: &str, opened: &OwnedFd) {
        let inode = atomos_syscall::fs::fstat(opened)
            .expect("its status")
            .st_ino;
        let proof_name = format!("{NAME}{inode}");
        replacement::moved(
            Name::in_directory(folder.as_fd(), name),
            Name::in_directory(folder.as_fd(), proof_name.as_str()),
            Existing::Refused,
        )
        .expect("renamed");
        atomos_syscall::fs::unlinkat(folder, proof_name.as_str(), AtFlags::empty())
            .expect("removed");
    }

    /// Verifies: REQ-OPS-13. Technique: partition (each proof an app
    /// makes). Oracle: specification -- each proves its rights, nothing
    /// is left in the folder, and all together prove what a copy does.
    #[test]
    fn each_proof_made_as_an_app_makes_it_proves_its_rights_and_leaves_nothing() {
        let (place, destination) = folder();
        let proofs = made(destination.as_fd()).expect("made");
        assert_eq!(proofs.len(), super::PROOFS);
        assert_eq!(
            fs::read_dir(place.path()).expect("listed").count(),
            0,
            "nothing left"
        );
        assert_eq!(
            proven(&destination, &proofs),
            Ok(LISTING | FILE | FOLDER | LINK)
        );
        // The file proof alone proves its own rights and listing.
        assert_eq!(proven(&destination, &proofs[..1]), Ok(LISTING | FILE));
        assert_eq!(
            proven(&destination, &proofs[1..]),
            Err(Unproven::NoFile),
            "no file proof"
        );
    }

    /// Verifies: REQ-OPS-13. Technique: error guessing (a proof that is
    /// none: named still, removed elsewhere or by another name, of two of
    /// a kind, not open to read and write -- for writing alone, or in the
    /// access mode `3` --, of no kind; a destination as a path alone, or no
    /// folder). Oracle: specification (decision 0335 §3, amended
    /// 2026-12-24 and 2026-12-29).
    #[test]
    fn what_proves_nothing_is_refused_saying_why() {
        let (place, destination) = folder();
        let (other, elsewhere) = folder();
        let [file, folder_proof, _] =
            <[OwnedFd; 3]>::try_from(made(destination.as_fd()).expect("made")).expect("three");
        // Two of a kind.
        let again = made(destination.as_fd()).expect("made").remove(0);
        assert_eq!(
            proven(&destination, &[file, again]),
            Err(Unproven::Twice("file"))
        );
        // Two of each other kind.
        let [_, folder_proof_again, link] =
            <[OwnedFd; 3]>::try_from(made(destination.as_fd()).expect("made")).expect("three");
        let [_, other_folder_proof, link_again] =
            <[OwnedFd; 3]>::try_from(made(destination.as_fd()).expect("made")).expect("three");
        assert_eq!(
            proven(&destination, &[folder_proof_again, other_folder_proof]),
            Err(Unproven::Twice("folder"))
        );
        assert_eq!(
            proven(&destination, &[link, link_again]),
            Err(Unproven::Twice("link"))
        );
        // Made in another folder.
        let foreign = made(elsewhere.as_fd()).expect("made").remove(0);
        assert_eq!(
            proven(&destination, &[foreign]),
            Err(Unproven::Elsewhere("file"))
        );
        // Still named, removed under another name, and of no kind.
        fs::write(place.path().join("named"), b"").expect("written");
        let named: OwnedFd = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(place.path().join("named"))
            .expect("opened")
            .into();
        assert_eq!(proven(&destination, &[named]), Err(Unproven::Kept("file")));
        let removed: OwnedFd = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(place.path().join("named"))
            .expect("opened")
            .into();
        fs::remove_file(place.path().join("named")).expect("removed");
        assert_eq!(
            proven(&destination, &[removed]),
            Err(Unproven::Elsewhere("file"))
        );
        let (read, write) = std::io::pipe().expect("a pipe");
        drop(write);
        assert_eq!(
            proven(&destination, &[OwnedFd::from(read)]),
            Err(Unproven::NoProof)
        );
        // A file proof open for writing alone, and one in the access mode
        // `3`, which reads and writes nothing.
        for (name, flags) in [
            ("write-only", OFlags::WRONLY),
            ("neither", OFlags::WRONLY | OFlags::RDWR),
        ] {
            let opened = atomos_syscall::fs::openat(
                &destination,
                name,
                flags | OFlags::CREATE | OFlags::EXCL,
                Mode::from_bits_truncate(0o600),
            )
            .expect("made");
            removed_as_proof(&destination, name, &opened);
            assert_eq!(
                proven(&destination, &[opened]),
                Err(Unproven::NotReadWrite),
                "{name}"
            );
        }
        // The destination itself, as a path alone and as no folder.
        let path = atomos_syscall::fs::open(
            place.path(),
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("opened");
        assert_eq!(readable(&path), Err(Unproven::PathAlone));
        assert_eq!(proven(&path, &[folder_proof]), Err(Unproven::PathAlone));
        fs::write(other.path().join("file"), b"").expect("written");
        let file: OwnedFd = File::open(other.path().join("file"))
            .expect("opened")
            .into();
        assert_eq!(readable(&file), Err(Unproven::NoFolder));
    }
}
