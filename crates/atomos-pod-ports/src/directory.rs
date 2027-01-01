// SPDX-License-Identifier: Apache-2.0

//! The file side of the plugin: the attachments' files in the directory
//! the firewall's ruleset includes ([`atomos_pod_ports_definition::DIRECTORY`]), each a line of
//! nft that puts a port's element back at every load of the ruleset.
//! [`Files`] is what the commands ask of it, so that their tests hand them
//! one of their own; [`Directory`] is the directory itself.
//!
//! **A file is replaced whole** by the workspace's one replacement
//! (`atomos_syscall_process::replacement`): written beside its name,
//! synced, then given the name, so that a load of the ruleset meanwhile
//! includes the old file or the new one whole, never a part. A file or a
//! directory that is not there is no error where nothing is to be taken
//! away or read: `DEL` and `GC` stay idempotent.
//!
//! **One change at a time, and none while the ruleset loads.** `ADD`, `DEL`
//! and `GC` each hold the directory itself locked for themselves alone
//! ([`Files::lock`]: `flock(2)` on its own descriptor), the lock
//! `nftables.service` takes for the whole of its `nft -f` (the firewall
//! module's drop-in): so a `GC` never lists a file an `ADD` beside it has
//! written and its runtime does not name yet, and no load reads the
//! directory before a command writes its file and commits after it adds the
//! element -- which would leave the element in the old table alone, and the
//! pod's every frame dropped. The directory is `nftables.service`'s runtime
//! directory, made by systemd before the ruleset's first load, root's alone
//! (0700): no other user opens it to hold it, and the plugin makes none --
//! where it is not there, the ruleset never loaded, and a command fails. A
//! lock another holds is waited for until [`WAIT`] has passed, then refused
//! as busy ([`std::io::ErrorKind::WouldBlock`]), which CNI answers by
//! trying again later.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_syscall_process::locked::{Locked, Unwaited};
use atomos_syscall_process::replacement;

/// How long a command waits for the directory another command or a load
/// of the ruleset holds: a command's whole work is a few files and one
/// transaction of the kernel's, a load's one `nft -f`.
pub const WAIT: Duration = Duration::from_secs(10);

/// The directory held for one command alone, let go when it is dropped.
#[derive(Debug)]
pub struct Hold {
    _locked: Option<Locked>,
}

impl Hold {
    /// A hold of nothing: what a [`Files`] that no other command shares
    /// gives.
    #[must_use]
    pub fn alone() -> Self {
        Self { _locked: None }
    }
}

/// What the plugin asks of its directory. Every name is a file's name in
/// it, an attachment's checked one ([`crate::attachment`]).
pub trait Files {
    /// The file `name` holding `contents`, replaced whole, in the directory
    /// systemd made.
    ///
    /// # Errors
    ///
    /// The kernel's refusal to make the file -- among them the directory
    /// not there.
    fn write(&self, name: &str, contents: &str) -> Result<(), std::io::Error>;

    /// The file `name` taken away; none there is no error.
    ///
    /// # Errors
    ///
    /// The kernel's refusal to take it away.
    fn remove(&self, name: &str) -> Result<(), std::io::Error>;

    /// What the file `name` holds; none where it is not there.
    ///
    /// # Errors
    ///
    /// The kernel's refusal to read it, or contents that are not UTF-8.
    fn contents(&self, name: &str) -> Result<Option<String>, std::io::Error>;

    /// The names of the files the directory holds that are UTF-8; none
    /// where it is not there.
    ///
    /// # Errors
    ///
    /// The kernel's refusal to list it.
    fn names(&self) -> Result<Vec<String>, std::io::Error>;

    /// The directory held for this command alone until the hold is
    /// dropped: no other command and no load of the ruleset meanwhile.
    ///
    /// # Errors
    ///
    /// [`std::io::ErrorKind::WouldBlock`] where another held it for
    /// [`WAIT`]; the kernel's refusal to open or lock it.
    fn lock(&self) -> Result<Hold, std::io::Error>;
}

/// The directory of the attachments' files, which its commands hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    path: PathBuf,
}

impl Directory {
    /// The directory at `path`.
    #[must_use]
    pub fn at(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
        }
    }

    /// The directory held alone, waited for until `deadline`.
    fn locked_by(&self, deadline: Instant) -> Result<Hold, std::io::Error> {
        let directory = File::open(&self.path)?;
        let locked = Locked::exclusive_by(directory, deadline).map_err(unlocked)?;
        Ok(Hold {
            _locked: Some(locked),
        })
    }
}

/// What a lock not taken is said as: busy where another held it.
fn unlocked(unwaited: Unwaited) -> std::io::Error {
    match unwaited {
        Unwaited::Held(_) => std::io::Error::from(std::io::ErrorKind::WouldBlock),
        Unwaited::Unthreaded(error) | Unwaited::Failed(error) => error,
    }
}

impl Files for Directory {
    fn write(&self, name: &str, contents: &str) -> Result<(), std::io::Error> {
        // Root's alone, as the ruleset it feeds is: its files 0600, in the
        // directory systemd made 0700.
        replacement::replace(
            &self.path.join(name),
            replacement::Attributes::mode(0o600),
            replacement::Existing::Replaced,
            |mut file| file.write_all(contents.as_bytes()),
        )
    }

    fn remove(&self, name: &str) -> Result<(), std::io::Error> {
        match std::fs::remove_file(self.path.join(name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            removed => removed,
        }
    }

    fn contents(&self, name: &str) -> Result<Option<String>, std::io::Error> {
        match std::fs::read_to_string(self.path.join(name)) {
            Ok(contents) => Ok(Some(contents)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn names(&self) -> Result<Vec<String>, std::io::Error> {
        let entries = match std::fs::read_dir(&self.path) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut names = Vec::new();
        for entry in entries {
            if let Ok(name) = entry?.file_name().into_string() {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    fn lock(&self) -> Result<Hold, std::io::Error> {
        self.locked_by(Instant::now() + WAIT)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    use std::time::Instant;

    use atomos_syscall_process::locked::Unwaited;
    use atomos_testkit::timeout::Timeout;

    use super::{Directory, Files, Hold, unlocked};

    /// The directory `pods` in `temporary`, made as systemd makes
    /// `nftables.service`'s runtime directory: 0700.
    fn directory_in(temporary: &tempfile::TempDir) -> Directory {
        let place = temporary.path().join("pods");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&place)
            .expect("a directory");
        Directory::at(&place)
    }

    /// Verifies: REQ-FIREWALL-234. Technique: state-transition. Oracle: specification.
    /// Decided by: the directory's files. A file is written whole into the
    /// directory, root's alone, read back, listed and replaced whole; taken
    /// away, and taken away again with nothing there; a name not UTF-8 is not
    /// listed; a directory not there lists and reads nothing, and no file is
    /// written into it -- the plugin makes no directory.
    #[test]
    fn a_file_is_written_whole_read_listed_and_taken_away_idempotently() {
        let temporary = tempfile::TempDir::new().expect("a directory");
        let missing = Directory::at(&temporary.path().join("pods"));
        assert_eq!(missing.names().expect("listed"), Vec::<String>::new());
        assert_eq!(missing.contents("pod.eth0.nft").expect("read"), None);
        let unwritten = missing
            .write("pod.eth0.nft", "first\n")
            .expect_err("no directory");
        assert_eq!(unwritten.kind(), std::io::ErrorKind::NotFound);
        assert!(!temporary.path().join("pods").exists());
        let directory = directory_in(&temporary);
        directory
            .remove("pod.eth0.nft")
            .expect("nothing to take away");
        directory.write("pod.eth0.nft", "first\n").expect("written");
        directory
            .write("pod.eth0.nft", "second\n")
            .expect("replaced");
        directory.write("a.eth0.nft", "other\n").expect("written");
        assert_eq!(
            directory.contents("pod.eth0.nft").expect("read"),
            Some("second\n".to_owned())
        );
        let place = temporary.path().join("pods");
        let mode = |path: &std::path::Path| {
            std::fs::metadata(path).expect("there").permissions().mode() & 0o777
        };
        assert_eq!(mode(&place.join("pod.eth0.nft")), 0o600);
        std::fs::write(
            place.join(std::ffi::OsStr::from_bytes(b"\xffpod.eth0.nft")),
            "",
        )
        .expect("a name not UTF-8");
        assert_eq!(
            directory.names().expect("listed"),
            ["a.eth0.nft", "pod.eth0.nft"]
        );
        directory.remove("pod.eth0.nft").expect("taken away");
        directory.remove("pod.eth0.nft").expect("taken away again");
        assert_eq!(directory.names().expect("listed"), ["a.eth0.nft"]);
    }

    /// Verifies: REQ-FIREWALL-234. Technique: fault-injection. Oracle: specification.
    /// Decided by: the directory's files. What cannot be read is said, never
    /// read as nothing there: a pod's file that is a directory, a directory
    /// that is a file, and a directory that is not there to be held.
    #[test]
    fn a_file_or_directory_that_cannot_be_read_fails() {
        let temporary = tempfile::TempDir::new().expect("a directory");
        let directory = Directory::at(temporary.path());
        std::fs::create_dir(temporary.path().join("pod.eth0.nft")).expect("a directory");
        assert!(directory.contents("pod.eth0.nft").is_err());
        let file = temporary.path().join("pods");
        std::fs::write(&file, "").expect("a file");
        assert!(Directory::at(&file).names().is_err());
        let unheld = Directory::at(&temporary.path().join("none"))
            .lock()
            .expect_err("nothing to hold");
        assert_eq!(unheld.kind(), std::io::ErrorKind::NotFound);
    }

    /// Verifies: REQ-FIREWALL-234. Technique: fault-injection. Oracle: observation.
    /// Decided by: open(2), a directory's mode: without its owner's right to
    /// read it, a process cannot open it (`EACCES`). A process that may not
    /// open the directory -- on a machine every user but root, as systemd makes
    /// it root's alone, 0700 -- cannot hold it: neither the plugin's lock nor
    /// util-linux's flock, as a user would run it to stop every pod's start and
    /// every load of the ruleset, takes it, each refused at its open as the
    /// kernel refused it.
    #[test]
    fn a_process_that_may_not_open_the_directory_cannot_hold_it() {
        let temporary = tempfile::TempDir::new().expect("a directory");
        let directory = directory_in(&temporary);
        let place = temporary.path().join("pods");
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o000)).expect("closed");
        let refused = directory.lock().expect_err("not to be opened");
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        let flock = atomos_testkit::run::command("/usr/bin/flock")
            .arg("--nonblock")
            .arg(&place)
            .arg("/usr/bin/true")
            .output()
            .expect("flock runs");
        assert!(!flock.status.success(), "{:?}", flock.status);
        assert!(
            String::from_utf8_lossy(&flock.stderr).contains("Permission denied"),
            "{}",
            String::from_utf8_lossy(&flock.stderr)
        );
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700))
            .expect("opened again");
        drop(directory.lock().expect("held once it may be opened"));
    }

    /// Verifies: REQ-FIREWALL-234. Technique: state-transition. Oracle: observation.
    /// Decided by: `flock(2)`, one holder of an exclusive lock at a time. The
    /// directory is held by one command alone: another asking meanwhile is
    /// refused as busy once its deadline has passed, and holds it once the
    /// first lets go; a lock refused otherwise is said as the kernel said it.
    #[test]
    fn the_directory_is_held_by_one_command_at_a_time() {
        let temporary = tempfile::TempDir::new().expect("a directory");
        let directory = directory_in(&temporary);
        let first = directory.lock().expect("held");
        let busy = directory
            .locked_by(Instant::now())
            .expect_err("held by the first");
        assert_eq!(busy.kind(), std::io::ErrorKind::WouldBlock);
        drop(first);
        let second = directory.locked_by(Instant::now()).expect("let go");
        drop(second);
        drop(Hold::alone());
        let refused = unlocked(Unwaited::Failed(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        )));
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    }

    /// Verifies: REQ-FIREWALL-234. Technique: state-transition. Oracle: observation.
    /// Inputs: across processes. Decided by: `flock(2)`, and
    /// `nftables.service`'s start and reload as the firewall module's drop-in
    /// runs them. A load of the ruleset under way holds the directory as the
    /// drop-in has util-linux's flock hold it -- the lock taken, then the
    /// command started with the lock's descriptor closed in it (`--close`),
    /// here tee making its mark and waiting on its input in place of nft --,
    /// and a command asking meanwhile is refused as busy: it writes no file and
    /// adds no element between the load's reading of the directory and its
    /// commit. Once the load has ended, the command holds the directory.
    #[test]
    fn a_command_waits_for_a_load_of_the_ruleset_under_way() {
        let temporary = tempfile::TempDir::new().expect("a directory");
        let directory = directory_in(&temporary);
        let mark = temporary.path().join("loading");
        let mut load = atomos_testkit::run::command("/usr/bin/flock")
            .arg("--close")
            .arg(temporary.path().join("pods"))
            .arg("/usr/bin/tee")
            .arg(&mark)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("flock starts");
        assert!(
            atomos_testkit::watched::made(&mark, Timeout::Start.duration()),
            "flock took no lock within {:?}",
            Timeout::Start.duration()
        );
        let busy = directory
            .locked_by(Instant::now())
            .expect_err("held by the load");
        assert_eq!(busy.kind(), std::io::ErrorKind::WouldBlock);
        // The load ends as nft does, its input read to its end.
        drop(load.stdin.take());
        let ended = load.wait().expect("flock reaped");
        assert!(ended.success(), "{ended}");
        let held = directory
            .locked_by(Instant::now() + Timeout::Answer.duration())
            .expect("the load let it go");
        drop(held);
    }
}
