// SPDX-License-Identifier: Apache-2.0

//! A caller's descriptors inspected off the store's thread (decision
//! 0334): what each is -- a file of one of the store's own views, or a
//! name in a directory held open -- asked of the kernel by a worker of its
//! own, which the store waits for no longer than [`DEADLINE`].
//!
//! **Why a worker.** What a descriptor is, the kernel answers by asking the
//! descriptor's file system: `fstat`, the path its link names, the
//! directory opened again. A file system that never answers -- a dead NFS
//! mount, a FUSE server that stopped, a file system stacked over one of
//! the store's own views whose attributes have expired, which an app with
//! user namespaces of its own may mount (Chromium's, Q-579) -- would stop
//! the one thread that answers every view and the bus, and a stacked view
//! would wait on that very thread for ever. A worker asks instead; the
//! store goes on answering, the view the worker may wait on among what it
//! answers, and answers the call once the worker has.
//!
//! **A confined app's name is looked up beneath its directory.** A name
//! an app gives in a directory (`AddNamed`) is told by the directory's own
//! descriptor and must not be there yet ([`Target::beneath`]); the host's
//! as it always was ([`Target::of_directory`]).
//!
//! **Bounded.** A call whose worker has not answered at [`DEADLINE`] is
//! refused, saying so; the worker, which the kernel holds in its wait and
//! nothing can end, is left to end when the file system answers, and the
//! store says when it does. At most [`INSPECTIONS`] workers wait at once,
//! left ones among them, and [`INSPECTIONS_PER_CALLER`] of one caller's:
//! a caller whose files never answer stops only its own further calls.

use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_peer::unit::Principal;
use atomos_syscall::fs::{AtFlags, OFlags, StatxFlags, fcntl_getfl, statx};

use crate::documents::{self, Permissions, Target};

/// How long a call waits for its descriptors to be told: far less than a
/// caller waits for its answer (`PATIENCE`), far more than any file system
/// that answers at all takes.
pub const DEADLINE: Duration = Duration::from_secs(5);

/// The most workers that wait at once, left ones among them.
pub const INSPECTIONS: usize = 64;

/// The most workers one caller's calls hold at once, left ones among them.
pub const INSPECTIONS_PER_CALLER: usize = 4;

/// What one descriptor is.
#[derive(Debug)]
pub enum Seen {
    /// A file of one of the store's views: its node's number.
    Viewed(u64),
    /// A name in a directory held open, and what the descriptor proves.
    Named(Target, Permissions),
}

/// What the descriptors `indices` of `fds` are, in that order, each told
/// as a file of its own -- or, where `name` is given, as the directory
/// `name` is made in, for `caller` -- and a file of a view where its file
/// system's device is one of `views`. Every index is one of `fds`': a body
/// read names no descriptor past those its header declares, and a message
/// carries exactly those (`atomos-dbus`).
#[must_use]
pub fn inspected(
    fds: &[OwnedFd],
    indices: &[u32],
    name: Option<&OsStr>,
    views: &[u64],
    caller: &Principal,
) -> Vec<Result<Seen, documents::Error>> {
    indices
        .iter()
        .filter_map(|index| {
            usize::try_from(*index)
                .ok()
                .and_then(|index| fds.get(index))
        })
        .map(|file| seen(file, name, views, caller))
        .collect()
}

/// What `file` is. Its file system's device is read without asking the
/// file system anything (`AT_STATX_DONT_SYNC`): a file of a view is told
/// by that alone. A confined `caller`'s descriptor opened as a path alone
/// is refused ([`documents::Error::PathAlone`]), and a name it gives is
/// looked up beneath the directory's descriptor and must be new; the
/// host's are as they were.
fn seen(
    file: &OwnedFd,
    name: Option<&OsStr>,
    views: &[u64],
    caller: &Principal,
) -> Result<Seen, documents::Error> {
    if let Ok(unsynced) = statx(
        file,
        "",
        AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
        StatxFlags::TYPE | StatxFlags::INO,
    ) && views.contains(&unsynced.device())
    {
        return Ok(Seen::Viewed(unsynced.stx_ino));
    }
    // An app's path descriptor proves nothing the app may do: the kernel
    // would answer what the store may, never what the app's confinement
    // lets it -- Landlock does not restrict opening as a path.
    if let Principal::App(_) = caller
        && fcntl_getfl(file).is_ok_and(|flags| flags.contains(OFlags::PATH))
    {
        return Err(documents::Error::PathAlone);
    }
    let target = match (name, caller) {
        (None, _) => Target::of_file(file),
        (Some(name), Principal::Host) => Target::of_directory(file, name),
        (Some(name), Principal::App(_)) => Target::beneath(file, name),
    }?;
    Ok(Seen::Named(target, documents::proven(file, caller)))
}

#[cfg(test)]
mod tests {
    //! Technique: partition of descriptors -- a file, a directory and a
    //! name, a pipe, a file of a "view". Oracle: the table's own refusal,
    //! the device and inode `fstat` gives.

    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::fd::OwnedFd;

    use atomos_peer::unit::Principal;
    use atomos_syscall::fs::{Mode, OFlags, fstat};

    use super::{Seen, inspected};
    use crate::documents::{Error, Permissions};

    /// Verifies: REQ-DOC-4. Technique: partition. Oracle: specification.
    #[test]
    fn each_descriptor_is_told_in_the_order_the_call_names_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("a.txt");
        std::fs::write(&path, b"a").expect("written");
        let (read, write) = std::io::pipe().expect("a pipe");
        let fds: Vec<OwnedFd> = vec![
            File::open(&path).expect("opened").into(),
            read.into(),
            File::open(directory.path()).expect("opened").into(),
        ];
        drop(write);
        let seen = inspected(&fds, &[0, 1, 9], None, &[], &Principal::Host);
        assert_eq!(seen.len(), 2, "an index the call does not carry is none");
        assert!(
            matches!(&seen[0], Ok(Seen::Named(target, proven)) if target.path() == path && *proven == Permissions::READ)
        );
        assert!(matches!(&seen[1], Err(Error::NoFile(_))), "{:?}", seen[1]);
        let named = inspected(
            &fds,
            &[2],
            Some(OsStr::new("new.txt")),
            &[],
            &Principal::Host,
        );
        assert!(
            matches!(&named[0], Ok(Seen::Named(target, _)) if target.path() == directory.path().join("new.txt"))
        );
    }

    /// Verifies: REQ-DOC-11. Technique: partition. Oracle: observation.
    #[test]
    fn a_file_on_a_view_s_device_is_told_by_its_node_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("a.txt");
        std::fs::write(&path, b"a").expect("written");
        let file: OwnedFd = File::open(&path).expect("opened").into();
        let status = fstat(&file).expect("its status");
        // An app's file of a view is told as one, as the host's is.
        let editor = Principal::App("org.example.Editor".to_owned());
        let seen = inspected(&[file], &[0], None, &[1, status.st_dev], &editor);
        assert!(
            matches!(seen.as_slice(), [Ok(Seen::Viewed(node))] if *node == status.st_ino),
            "{seen:?}"
        );
    }

    /// Verifies: REQ-DOC-14. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_name_there_already_is_refused_to_an_app_and_given_to_the_host() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("there.txt");
        std::fs::write(&path, b"the person's").expect("written");
        let folder = || -> OwnedFd { File::open(directory.path()).expect("opened").into() };
        let editor = Principal::App("org.example.Editor".to_owned());
        let there = Some(OsStr::new("there.txt"));
        let refused = inspected(&[folder()], &[0], there, &[], &editor);
        assert!(
            matches!(refused.as_slice(), [Err(Error::Exists(at))] if *at == path),
            "{refused:?}"
        );
        let hosts = inspected(&[folder()], &[0], there, &[], &Principal::Host);
        assert!(
            matches!(hosts.as_slice(), [Ok(Seen::Named(target, _))] if target.path() == path && !target.fresh()),
            "{hosts:?}"
        );
        let new = inspected(&[folder()], &[0], Some(OsStr::new("new.txt")), &[], &editor);
        assert!(
            matches!(new.as_slice(), [Ok(Seen::Named(target, _))] if target.path() == directory.path().join("new.txt") && target.fresh()),
            "{new:?}"
        );
    }

    /// Verifies: REQ-DOC-14. Technique: partition. Oracle: specification.
    #[test]
    fn an_app_s_path_descriptor_is_refused_saying_what_proves_and_the_host_s_is_not() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("a.txt");
        std::fs::write(&path, b"a").expect("written");
        let held = || atomos_syscall::fs::open(&path, OFlags::PATH, Mode::empty()).expect("opened");
        let editor = Principal::App("org.example.Editor".to_owned());
        let refused = inspected(&[held()], &[0], None, &[], &editor);
        assert!(
            matches!(refused.as_slice(), [Err(Error::PathAlone)]),
            "{refused:?}"
        );
        let said = Error::PathAlone.to_string();
        assert!(
            said.contains("opened for reading, or for reading and writing")
                && said.contains(
                    "makes it itself and hands over that file's own descriptor, opened for \
                     reading and writing, with Add"
                ),
            "{said}"
        );
        let folder = atomos_syscall::fs::open(
            directory.path(),
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("opened");
        let named = inspected(&[folder], &[0], Some(OsStr::new("new.txt")), &[], &editor);
        assert!(
            matches!(named.as_slice(), [Err(Error::PathAlone)]),
            "{named:?}"
        );
        let hosts = inspected(&[held()], &[0], None, &[], &Principal::Host);
        assert!(
            matches!(hosts.as_slice(), [Ok(Seen::Named(_, proven))] if *proven == Permissions::READ | Permissions::WRITE),
            "{hosts:?}"
        );
    }
}
