// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A Unix socket waited for until it listens, for a program that may start
//! before the program that listens there: sd-bus's "watch bind"
//! (`sd_bus_set_watch_bind(3)`), which systemd-networkd and
//! systemd-resolved open the system bus with for the same reason
//! (`bus_open_system_watch_bind_with_description`,
//! src/shared/bus-util.c:722-758 of systemd v257.13, the version the images
//! run) -- for atomos-dbus's `Connection::open_when_listening` alone, the
//! synchronous client with no loop to take a `FileWatch`: [`watched`] makes
//! an inotify instance of its own, past the one watch of the file system
//! (decision 0149), so ci/owners.tsv grants it to that file and no other.
//! A program with a loop waits for a socket by the loop's `FileWatch` of
//! its file, as the atomos Network Manager waits for the keyring's
//! (roadmap M21.25; the coordinator's ruling of 2026-12-31 on
//! netaround2-review2).
//!
//! **What is waited on.** A connection to a socket at a path fails with
//! `ENOENT` while the socket's file or a directory above it is not there,
//! and with `ECONNREFUSED` while the file is there and nothing listens on
//! it -- between bind(2) and listen(2), or a socket whose listener went
//! (`bus_socket_connect`, src/libsystemd/sd-bus/bus-socket.c:1118). Either is
//! waited for by an inotify(7) event on the path, never by a clock: each
//! component of the path that is there is watched for its own removal or
//! move, the innermost directory that is there for a name made or moved
//! in, and the socket's file, once it is there, for its metadata changed --
//! what systemd does to the file right after listen(2), "so that anyone
//! waiting for this socket to be connectable gets notified"
//! (`socket_address_listen`, src/shared/socket-label.c:122-129 of v257.13).
//! A symbolic link on the way is watched itself and followed, as sd-bus
//! follows it (`bus_socket_inotify_setup`, bus-socket.c:791-966), at most
//! [`LINKS_FOLLOWED`] of them.
//!
//! **Watched before it is looked for.** sd-bus tries, sets its watches,
//! and tries once more, since the socket may come between the first try
//! and the watches (bus-socket.c:1139-1143); here the watches are made
//! anew before every try, so that an event after the try's answer is
//! always told and no try is made twice for nothing. Within them, each
//! directory is watched for a name made in it before its next name is
//! looked for, and that name for its going before it is read, so that
//! whatever comes between two looks is told; a directory whose next name
//! is there is watched for its going alone from then on. Each round has a
//! descriptor of its own, and the last round's is let go with its
//! watches, as sd-bus removes those no longer on the path
//! (bus-socket.c:941-959).
//!
//! **Where sd-bus watches more.** sd-bus asks every component for all of
//! these events alike, though its own words say what each is for ("For
//! the innermost directory that exists we want to know when files are
//! created or moved into it. For all parents of it we just care if they
//! are removed or renamed", bus-socket.c:827-829). Here each is asked for
//! what it is for alone: at a boot, `/run` is made names in many times
//! before the bus's directory, and none of them is a reason to try again.

#![expect(
    clippy::disallowed_types,
    reason = "the synchronous client's wait of its own for its bus's socket, which has no loop to take a FileWatch (decision 0150, ci/owners.tsv)"
)]

use std::collections::VecDeque;
use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

use atomos_syscall_process::Errno;

use crate::event::{PollFd, PollFlags};
use crate::fs::inotify::{self, CreateFlags, WatchFlags};

/// The most symbolic links followed on the way to a socket: sd-bus's
/// (`max_follow`, bus-socket.c:795) and the kernel's own bound on a path's
/// links (`MAXSYMLINKS`, 40) alike leave a cycle refused.
pub const LINKS_FOLLOWED: usize = 32;

/// What a component that is there is watched for: its own removal or move
/// -- the path then leads elsewhere --, a symbolic link watched as itself.
const GONE: WatchFlags = WatchFlags::DELETE_SELF
    .union(WatchFlags::MOVE_SELF)
    .union(WatchFlags::DONT_FOLLOW);

/// What the innermost directory that is there is watched for besides: a
/// name made or moved in, the next component or the socket itself.
const MADE: WatchFlags = WatchFlags::CREATE.union(WatchFlags::MOVED_TO);

/// What the socket's file is watched for besides: systemd's touch of it
/// after listen(2), its metadata changed.
const TOUCHED: WatchFlags = WatchFlags::ATTRIB;

/// Whether a connection that failed with `errno` failed only because the
/// socket does not listen yet: its file or a directory above it not there
/// (`ENOENT`), or nothing listening on it (`ECONNREFUSED`) -- the two
/// sd-bus waits on (bus-socket.c:1118).
#[must_use]
pub fn not_listening(errno: Errno) -> bool {
    errno == Errno::NOENT || errno == Errno::CONNREFUSED
}

/// A descriptor that is told when anything on the way to the socket at
/// `path` changes as a socket that comes to listen there changes it.
///
/// # Errors
///
/// What the kernel answered where a descriptor could not be made or a
/// component that is there could not be watched -- [`Errno::ACCESS`] where
/// it may not be read, [`Errno::NOTDIR`] where a component above the socket
/// is no directory -- and [`Errno::LOOP`] past [`LINKS_FOLLOWED`] links.
pub fn watched(path: &Path) -> Result<OwnedFd, Errno> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the synchronous client's wait for its bus's socket, which has no loop to take a FileWatch (atomos-dbus's, moved here with its grant): one of the three places that keep an inotify instance of their own (decision 0150, ci/owners.tsv)"
    )]
    let watch = inotify::init(CreateFlags::empty())?;
    let mut at = PathBuf::from(if path.is_absolute() { "/" } else { "." });
    let mut ahead = names(path);
    let mut followed = 0;
    while let Some(name) = ahead.pop_front() {
        let next = at.join(&name);
        // The directory, for the name made in it, before the name is looked
        // for; the name for its going -- the socket's file, the last, for
        // its touch too --; the name read as a link; and the directory, its
        // name there, for its going alone. What is not there -- not yet,
        // which the directory's watch tells, or gone since its own watch,
        // which that tells -- ends the watches, the directory the innermost
        // that is.
        let own = if ahead.is_empty() {
            GONE | TOUCHED
        } else {
            GONE
        };
        let there = inotify::add_watch(&watch, &at, GONE | MADE)
            .and_then(|_| inotify::add_watch(&watch, &next, own))
            .and_then(|_| match crate::fs::readlinkat(crate::fs::CWD, &next) {
                Err(Errno::INVAL) => Ok(None),
                read => read.map(Some),
            })
            .and_then(|link| inotify::add_watch(&watch, &at, GONE).map(|_| link));
        match there {
            Ok(Some(target)) => {
                followed += 1;
                if followed > LINKS_FOLLOWED {
                    return Err(Errno::LOOP);
                }
                if target.is_absolute() {
                    at = PathBuf::from("/");
                }
                for name in names(&target).into_iter().rev() {
                    ahead.push_front(name);
                }
            }
            // No link: the next directory, or the socket's file.
            Ok(None) => at = next,
            Err(Errno::NOENT) => return Ok(watch),
            Err(errno) => return Err(errno),
        }
    }
    Ok(watch)
}

/// The names of `path`'s components, in order, a `.` passed over: what is
/// looked up one after the other from `/`, or from the working directory.
fn names(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some(OsString::from("..")),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
        })
        .collect()
}

/// Waits until `watch` ([`watched`]) is told something, for as long as
/// that takes: no clock, as the event alone ends the wait.
///
/// # Errors
///
/// What the kernel answered: poll(2) fails for its memory alone here.
pub fn told(watch: &OwnedFd) -> Result<(), Errno> {
    crate::event::poll(&mut [PollFd::new(watch, PollFlags::IN)], None).map(drop)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the wait's own tests, of the function granted to atomos-dbus's synchronous client alone (ci/owners.tsv)"
)]
mod tests {
    //! Requirement: the bus's socket waited for by its event (decision 0032
    //! as amended 2026-12-28). Technique: partition over the path's states
    //! -- every component there, a directory missing, a link on the way, a
    //! cycle of links, a component that is no directory -- and
    //! fault-injection of a component that may not be read. Oracle:
    //! inotify(7), the event each state is told by.

    use std::ffi::OsString;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use atomos_syscall_process::Errno;

    use super::{LINKS_FOLLOWED, names, not_listening, watched};
    use crate::fs::inotify::{self, WatchFlags};
    use crate::fs::{AtFlags, CWD, Timestamps};
    use crate::time::Timespec;

    /// A directory of the test's own, shallow (§5d rule 31): the code
    /// under test watches the way to a socket by the socket's path, which
    /// it is given, and the test binds the socket by that path.
    fn directory() -> tempfile::TempDir {
        atomos_testkit::shallow::directory("listening").expect("a directory of the test's own")
    }

    /// Whether `watch` was told something: it does not wait.
    fn was_told(watch: &OwnedFd) -> bool {
        let mut polled = [crate::event::PollFd::new(
            watch,
            crate::event::PollFlags::IN,
        )];
        crate::event::poll(
            &mut polled,
            Some(&Timespec::from(std::time::Duration::ZERO)),
        )
        .expect("polled")
            > 0
    }

    /// What `watch` was told so far, read without waiting: each event's
    /// mask and name, the name empty for an event of a watched file or
    /// directory itself.
    ///
    /// A test judges the events of the names it makes, never that nothing
    /// at all was told: while the watches are laid, each directory on the
    /// way is watched for a name made in it before its next name is looked
    /// for, so a name another process makes there meanwhile -- the
    /// parallel tests theirs in the temporary directory -- is told too.
    fn told(watch: &OwnedFd) -> Vec<(WatchFlags, OsString)> {
        let mut told = Vec::new();
        let mut buffer = [0_u8; 4096];
        while was_told(watch) {
            let events = inotify::read_events(watch, &mut buffer).expect("read");
            told.extend(events.into_iter().map(|event| {
                (
                    WatchFlags::from_bits_retain(event.mask.bits()),
                    event.name.unwrap_or_default(),
                )
            }));
        }
        told
    }

    /// Whether `watch` was told of a name `name` made or moved in.
    fn told_of(watch: &OwnedFd, name: &str) -> bool {
        told(watch)
            .iter()
            .any(|(mask, told)| mask.intersects(super::MADE) && told == name)
    }

    /// Whether `watch` was told `what` of a watched file or directory itself.
    fn told_itself(watch: &OwnedFd, what: WatchFlags) -> bool {
        told(watch)
            .iter()
            .any(|(mask, told)| mask.intersects(what) && told.is_empty())
    }

    /// `path`'s metadata changed, as systemd's touch(3) of a socket does.
    fn touched(path: &Path) {
        let now = Timespec {
            tv_sec: 1_700_000_000,
            tv_nsec: 0,
        };
        crate::fs::utimensat(
            CWD,
            path,
            &Timestamps {
                last_access: now,
                last_modification: now,
            },
            AtFlags::empty(),
        )
        .expect("touched");
    }

    #[test]
    fn a_connection_waits_for_a_missing_socket_and_one_nobody_listens_on_alone() {
        assert!(not_listening(Errno::NOENT));
        assert!(not_listening(Errno::CONNREFUSED));
        for other in [Errno::ACCESS, Errno::NOTDIR, Errno::AGAIN, Errno::LOOP] {
            assert!(!not_listening(other), "{other:?}");
        }
    }

    #[test]
    fn a_missing_directory_is_told_when_it_is_made_and_a_name_made_above_it_is_not() {
        let at = directory();
        std::fs::create_dir(at.path().join("run")).expect("made");
        let watch = watched(&at.path().join("run/dbus/bus")).expect("watched");
        // A name made above the innermost directory that is there: no
        // reason to try again.
        std::fs::write(at.path().join("other"), b"").expect("made");
        assert!(!told_of(&watch, "other"));
        std::fs::create_dir(at.path().join("run/dbus")).expect("made");
        assert!(told_of(&watch, "dbus"));
    }

    #[test]
    fn a_missing_socket_is_told_when_it_is_made() {
        let at = directory();
        let socket = at.path().join("bus");
        let watch = watched(&socket).expect("watched");
        assert!(!told_of(&watch, "bus"));
        let _bound = std::os::unix::net::UnixListener::bind(&socket).expect("bound");
        assert!(told_of(&watch, "bus"));
    }

    #[test]
    fn a_socket_that_is_there_is_told_when_it_is_touched_or_goes() {
        let at = directory();
        let socket = at.path().join("bus");
        let _bound = std::os::unix::net::UnixListener::bind(&socket).expect("bound");
        let watch = watched(&socket).expect("watched");
        assert!(!told_itself(&watch, super::TOUCHED));
        touched(&socket);
        assert!(told_itself(&watch, super::TOUCHED));
        let again = watched(&socket).expect("watched");
        // Its going, told by its own watch: its links counted down
        // (`IN_ATTRIB`) while the listener holds the file, and its removal
        // (`IN_DELETE_SELF`) once nothing does.
        std::fs::remove_file(&socket).expect("removed");
        assert!(told_itself(&again, super::GONE | super::TOUCHED));
    }

    #[test]
    fn a_directory_above_that_goes_is_told() {
        let at = directory();
        std::fs::create_dir(at.path().join("run")).expect("made");
        let watch = watched(&at.path().join("run/dbus/bus")).expect("watched");
        let (run, away) = (at.path().join("run"), at.path().join("away"));
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&run),
            atomos_syscall_process::replacement::Name::path(&away),
            atomos_syscall_process::replacement::Existing::Refused,
        )
        .expect("moved");
        assert!(was_told(&watch));
    }

    #[test]
    fn a_link_on_the_way_is_followed_to_a_directory_not_made_yet() {
        let at = directory();
        // Relative and absolute alike: the link's own directory, or `/`.
        std::os::unix::fs::symlink("real", at.path().join("relative")).expect("linked");
        std::os::unix::fs::symlink(at.path().join("real"), at.path().join("absolute"))
            .expect("linked");
        let relative = watched(&at.path().join("relative/bus")).expect("watched");
        let absolute = watched(&at.path().join("absolute/bus")).expect("watched");
        assert!(!told_of(&relative, "real") && !told_of(&absolute, "real"));
        std::fs::create_dir(at.path().join("real")).expect("made");
        assert!(told_of(&relative, "real") && told_of(&absolute, "real"));
        // Once it is there, the socket made in it is told through the link.
        let through = watched(&at.path().join("relative/bus")).expect("watched");
        let _bound =
            std::os::unix::net::UnixListener::bind(at.path().join("real/bus")).expect("bound");
        assert!(told_of(&through, "bus"));
    }

    #[test]
    fn a_relative_path_is_watched_from_the_working_directory_and_a_dot_passed_over() {
        assert_eq!(
            names(Path::new("./run/../run/./bus")),
            ["run", "..", "run", "bus"].map(std::ffi::OsString::from)
        );
        // The test's working directory is the crate's, which is there: a
        // name in it not made yet is watched for in it.
        assert!(watched(Path::new("./no-bus-is-ever-made-here/bus")).is_ok());
    }

    #[test]
    fn a_cycle_of_links_is_refused_past_the_links_followed() {
        let at = directory();
        std::os::unix::fs::symlink("b", at.path().join("a")).expect("linked");
        std::os::unix::fs::symlink("a", at.path().join("b")).expect("linked");
        assert_eq!(watched(&at.path().join("a/bus")).err(), Some(Errno::LOOP));
        // A chain of exactly as many links as are followed is followed.
        for link in 0..LINKS_FOLLOWED {
            let (link, target) = (format!("chain{link}"), format!("chain{}", link + 1));
            std::os::unix::fs::symlink(target, at.path().join(link)).expect("linked");
        }
        assert!(watched(&at.path().join("chain0/bus")).is_ok());
    }

    #[test]
    fn a_component_that_is_no_directory_or_may_not_be_read_is_refused() {
        let at = directory();
        std::fs::write(at.path().join("file"), b"").expect("made");
        assert_eq!(
            watched(&at.path().join("file/bus")).err(),
            Some(Errno::NOTDIR)
        );
        let shut = at.path().join("shut");
        std::fs::create_dir(&shut).expect("made");
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).expect("shut");
        let refused = watched(&shut.join("dbus/bus")).err();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700))
            .expect("its own again, to be removed");
        // Root reads whatever the mode says.
        let root = crate::process::geteuid().is_root();
        assert_eq!(refused, (!root).then_some(Errno::ACCESS));
    }

    /// The wait for a watch returns once the watch is told: here, the
    /// socket made where nothing was.
    #[test]
    fn the_wait_ends_once_the_watch_is_told() {
        let at = directory();
        let socket = at.path().join("bus");
        let watch = watched(&socket).expect("watched");
        let _bound = std::os::unix::net::UnixListener::bind(&socket).expect("bound");
        assert_eq!(super::told(&watch), Ok(()));
    }
}
