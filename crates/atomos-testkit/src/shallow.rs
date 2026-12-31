// SPDX-License-Identifier: Apache-2.0

//! A directory of a test's own whose path does not depend on where the
//! checkout lies (CONTRIBUTING.md §5d rule 31), for what a long path breaks:
//!
//! - **A socket reached by its path** -- bound by a program the test starts
//!   (`dbus-daemon`, Weston, `ssh-agent`, `swtpm`) or by the code under test
//!   at a path it is given, and connected to and sent to by either side at
//!   that path.
//! - **A path a test reads back whole** where it is shown in a frame cut at
//!   its width: a transcript's, a summary's.
//!
//! ## Why not under `CARGO_TARGET_TMPDIR`
//!
//! A socket's address holds 107 bytes
//! ([`SocketAddrUnix::ADDRESS_LENGTH`]). An integration
//! test's directory lies under `CARGO_TARGET_TMPDIR`, in the checkout's
//! build directory, whose path is as long as the checkout's: four of
//! `atomos-update`'s tests could not bind their sockets in the coverage
//! stage's build directory of a worktree whose name was 17 characters long,
//! and seven in a checkout 86 bytes deep (2026-12-21). The coverage stage
//! builds deeper than an address holds since, so that such a test fails in
//! every checkout (`ci/run-all.sh`, `coverage_build_directory`).
//!
//! So [`directory`] lies in the system's temporary directory -- `TMPDIR`,
//! or `/tmp` -- which is the machine's and not the checkout's. The mutation
//! stage, whose copies of the workspace are in it, makes it a short one of
//! its own under `/var/tmp` (`atomos_ci::mutation`, its `Work`).
//! The directory is `atomos-<topic>-XXXXXX`, its last six characters random,
//! made exclusively and of mode 0700 -- its owner's alone, as the XDG Base
//! Directory Specification asks of a directory for sockets -- and removed
//! with its [`tempfile::TempDir`] (decision 0052). [`ROOM`] bytes are left
//! below it for a socket's name, and a temporary directory too deep for
//! them is refused, saying so, rather than met as a socket that cannot be
//! bound.
//!
//! A test that proves code reaching a socket in a directory deeper than an
//! address holds -- rule 40's way, through the directory's descriptor --
//! makes that directory deep on purpose instead ([`deeper_than_an_address`]).

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall::net::SocketAddrUnix;

/// The bytes a socket's name below a [`directory`] may take, its separator
/// from the directory not counted. The longest a test gives a socket today
/// is `run/atomos-update/report`, 24.
pub const ROOM: usize = 32;

/// A new directory of the test's own in the system's temporary directory,
/// `atomos-<topic>-XXXXXX`, mode 0700, removed when the returned directory
/// is dropped; [`ROOM`] bytes are left below it for a socket's name.
///
/// # Errors
///
/// Where the system cannot make it, or the temporary directory lies so deep
/// that a socket's name of [`ROOM`] bytes below it would be longer than an
/// address holds: [`std::io::ErrorKind::InvalidInput`], saying how long.
///
/// # Panics
///
/// Where `topic` is empty or names more than a file -- a `/` in it: a
/// test's own word.
#[expect(
    clippy::disallowed_methods,
    reason = "the shallow directory is the system's temporary directory's, by the rule that \
              names it (§5d rule 31)"
)]
pub fn directory(topic: &str) -> Result<tempfile::TempDir, std::io::Error> {
    directory_in(&tempfile::env::temp_dir(), topic)
}

/// The system's temporary directory itself, which every test of the
/// person's on the machine shares: for what they share, as the lock the
/// tests run as a kernel user of their own take one at a time
/// (`atomos_testkit_programs::kernel_user`).
#[expect(
    clippy::disallowed_methods,
    reason = "the system's temporary directory, by the rule that names it (§5d rule 31)"
)]
#[must_use]
pub fn temporary() -> std::path::PathBuf {
    tempfile::env::temp_dir()
}

/// [`directory`], in `base`.
fn directory_in(base: &Path, topic: &str) -> Result<tempfile::TempDir, std::io::Error> {
    assert!(
        !topic.is_empty() && !topic.contains('/'),
        "a shallow directory's topic is a word of a file's name, and {topic:?} is not"
    );
    let made = tempfile::Builder::new()
        .prefix(&format!("atomos-{topic}-"))
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(base)?;
    let length = made.path().as_os_str().len();
    if length + "/".len() + ROOM > SocketAddrUnix::ADDRESS_LENGTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "the test's directory {} is {length} bytes long, and a socket's name of {ROOM} \
                 bytes below it would be longer than the {} bytes an address holds: the temporary \
                 directory, {}, lies too deep (TMPDIR)",
                made.path().display(),
                SocketAddrUnix::ADDRESS_LENGTH,
                base.display()
            ),
        ));
    }
    Ok(made)
}

/// A directory below `under`, made, whose path alone is longer than a
/// socket's address holds wherever `under` lies: where a test proves a
/// socket is reached by its name in its directory however deep that lies,
/// as a run's directory under a deep cache (CONTRIBUTING §5d rule 40).
///
/// # Panics
///
/// Where it cannot be made.
#[must_use]
pub fn deeper_than_an_address(under: &Path) -> PathBuf {
    let deep = under.join("a-directory-that-lies-deeper-than-a-socket-s-address-holds".repeat(2));
    std::fs::create_dir_all(&deep).expect("a directory deeper than an address");
    deep
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    use atomos_syscall::net::SocketAddrUnix;

    use super::{ROOM, deeper_than_an_address, directory, directory_in};

    /// A base of the test's own whose path is `length` bytes long, under
    /// `/tmp` so that it can be as short as the test needs whatever
    /// `TMPDIR` says.
    fn base_of(length: usize) -> (tempfile::TempDir, PathBuf) {
        let temporary = tempfile::tempdir_in("/tmp").expect("a directory of the test's own");
        let short = temporary.path().as_os_str().len();
        assert!(short + 2 <= length, "{}", temporary.path().display());
        let base = temporary.path().join("b".repeat(length - short - 1));
        std::fs::create_dir(&base).expect("made");
        assert_eq!(base.as_os_str().len(), length);
        (temporary, base)
    }

    /// The deepest base a directory of `topic` leaves [`ROOM`] bytes below:
    /// `<base>/atomos-<topic>-XXXXXX/<name>`.
    fn deepest(topic: &str) -> usize {
        SocketAddrUnix::ADDRESS_LENGTH
            - ROOM
            - "/".len()
            - "/atomos-".len()
            - topic.len()
            - "-XXXXXX".len()
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_socket_with_the_longest_name_in_the_deepest_base_is_bound_and_reached_by_path() {
        let (_temporary, base) = base_of(deepest("t"));
        let made = directory_in(&base, "t").expect("made");
        let path = made.path();
        assert_eq!(path.parent(), Some(base.as_path()));
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a name of text");
        let random = name.strip_prefix("atomos-t-").expect("the topic's name");
        assert_eq!(random.len(), 6, "{name}");
        // The longest name, in a subdirectory, as a program makes one.
        let nested = path.join("n".repeat(ROOM / 2));
        std::fs::create_dir(&nested).expect("a subdirectory");
        let socket = nested.join("s".repeat(ROOM - ROOM / 2 - 1));
        assert_eq!(
            socket.strip_prefix(path).expect("below").as_os_str().len(),
            ROOM
        );
        assert_eq!(socket.as_os_str().len(), SocketAddrUnix::ADDRESS_LENGTH);
        // Bound and reached by its path, as another program would: the
        // longest address there is.
        let listening = UnixListener::bind(&socket).expect("bound by its path");
        let mut connected = UnixStream::connect(&socket).expect("connected by its path");
        connected.write_all(b"heard").expect("written");
        let (mut accepted, _) = listening.accept().expect("accepted");
        let mut heard = [0_u8; 5];
        accepted.read_exact(&mut heard).expect("read");
        assert_eq!(&heard, b"heard");
        // A byte more is beyond an address: the room is all there is.
        let beyond = socket.with_file_name("s".repeat(ROOM - ROOM / 2));
        assert_eq!(
            UnixListener::bind(&beyond)
                .expect_err("longer than an address")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_base_too_deep_for_the_room_is_refused_saying_how_long_and_leaves_nothing() {
        let (_temporary, base) = base_of(deepest("t") + 1);
        let refused = directory_in(&base, "t").expect_err("too deep");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        let said = refused.to_string();
        let length = deepest("t") + 1 + "/atomos-t-XXXXXX".len();
        assert!(
            said.starts_with(&format!(
                "the test's directory {}/atomos-t-",
                base.display()
            )),
            "{said}"
        );
        assert!(
            said.ends_with(&format!(
                " is {length} bytes long, and a socket's name of 32 bytes below it would be \
                 longer than the 107 bytes an address holds: the temporary directory, {}, lies \
                 too deep (TMPDIR)",
                base.display()
            )),
            "{said}"
        );
        assert_eq!(
            std::fs::read_dir(&base).expect("listed").count(),
            0,
            "the directory made is taken away again"
        );
    }

    #[test]
    fn a_directory_is_its_owner_s_alone_in_the_temporary_directory_and_goes_with_its_handle() {
        let made = directory("owned").expect("made");
        let path = made.path().to_owned();
        #[expect(
            clippy::disallowed_methods,
            reason = "the system's temporary directory the shallow one is to be in"
        )]
        let temporary = tempfile::env::temp_dir();
        assert_eq!(
            path.parent(),
            Some(temporary.as_path()),
            "in the system's temporary directory"
        );
        let metadata = std::fs::metadata(&path).expect("there");
        assert!(metadata.is_dir());
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o700);
        assert_eq!(
            metadata.uid(),
            std::fs::metadata("/proc/self").expect("this process").uid()
        );
        let other = directory("owned").expect("made");
        assert_ne!(other.path(), path, "each made anew");
        drop(made);
        assert!(!path.exists(), "removed with its handle");
    }

    #[test]
    fn where_the_system_cannot_make_it_it_says_so() {
        let refused =
            directory_in(Path::new("/proc/self/nothing-here"), "t").expect_err("no such directory");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::NotFound,
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    #[should_panic(
        expected = "a shallow directory's topic is a word of a file's name, and \
                               \"a/b\" is not"
    )]
    fn a_topic_that_names_more_than_a_file_is_refused() {
        let _made = directory("a/b");
    }

    #[test]
    #[should_panic(
        expected = "a shallow directory's topic is a word of a file's name, and \"\" \
                               is not"
    )]
    fn an_empty_topic_is_refused() {
        let _made = directory("");
    }

    #[test]
    fn a_directory_deeper_than_an_address_is_made_below_wherever_it_is_asked_for() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let deep = deeper_than_an_address(temporary.path());
        assert!(deep.is_dir());
        assert!(deep.starts_with(temporary.path()));
        // Longer than an address holds even below the root.
        assert!(
            deeper_than_an_address(temporary.path())
                .strip_prefix(temporary.path())
                .expect("below it")
                .as_os_str()
                .len()
                > SocketAddrUnix::ADDRESS_LENGTH
        );
    }
}
