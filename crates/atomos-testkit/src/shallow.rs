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
//! So [`directory`] lies in `/dev/shm`, the machine's file system in
//! memory -- rule 31's own place for a directory no checkout's path
//! decides -- never in the temporary directory, which a run of the driver
//! makes a directory of each test job's own in the run's, as deep as the
//! host lays it (archreview-r104 R104-4). A run of the driver hands each
//! test job a directory of its own under `/dev/shm` in [`VARIABLE`],
//! and the test's directory is made in it: the driver removes it at the
//! job's end, however the job ended -- a test killed at its deadline drops
//! no [`tempfile::TempDir`], and leaves nothing behind in the machine's
//! memory all the same. A person's run, which names none, makes it in
//! `/dev/shm` itself ([`SHARED_MEMORY`]).
//! The directory is `atomos-<topic>-XXXXXX`, its last six characters random,
//! made exclusively and of mode 0700 -- its owner's alone, as the XDG Base
//! Directory Specification asks of a directory for sockets -- and removed
//! with its [`tempfile::TempDir`] (decision 0052). [`ROOM`] bytes are left
//! below it for a socket's name, and a directory named too deep for them is
//! refused, saying so, rather than met as a socket that cannot be bound.
//!
//! A test that proves code reaching a socket in a directory deeper than an
//! address holds -- rule 40's way, through the directory's descriptor --
//! makes that directory deep on purpose instead ([`deeper_than_an_address`]).

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall::net::SocketAddrUnix;

/// The bytes a socket's name below a [`directory`] may take, its separator
/// from the directory not counted. The longest a test gives a socket today
/// is `run/atomos-update/report`, 24.
pub const ROOM: usize = 32;

/// The variable that names the directory a [`directory`] is made in: a
/// run of the driver hands each job one of its own under `/dev/shm`,
/// removed at the job's end however the job ends
/// (`atomos_ci::inputs::SHALLOW`).
pub const VARIABLE: &str = "ATOMOS_TEST_SHALLOW";

/// Where a [`directory`] is made where no run names one in [`VARIABLE`]:
/// the machine's file system in memory (CONTRIBUTING.md §5d rule 31).
pub const SHARED_MEMORY: &str = "/dev/shm";

/// A new directory of the test's own in the directory the run names in
/// [`VARIABLE`], or in `/dev/shm` ([`SHARED_MEMORY`]) where it names none:
/// `atomos-<topic>-XXXXXX`, mode 0700, removed when the returned directory
/// is dropped; [`ROOM`] bytes are left below it for a socket's name.
///
/// # Errors
///
/// Where the system cannot make it, or the directory it is made in lies so
/// deep that a socket's name of [`ROOM`] bytes below it would be longer
/// than an address holds: [`std::io::ErrorKind::InvalidInput`], saying how
/// long.
///
/// # Panics
///
/// Where `topic` is empty or names more than a file -- a `/` in it: a
/// test's own word.
pub fn directory(topic: &str) -> Result<tempfile::TempDir, std::io::Error> {
    directory_in(&base(std::env::var_os(VARIABLE)), topic)
}

/// The directory a [`directory`] is made in, where the run `named` one --
/// an empty name is none -- or [`SHARED_MEMORY`].
fn base(named: Option<OsString>) -> PathBuf {
    named
        .filter(|named| !named.is_empty())
        .map_or_else(|| PathBuf::from(SHARED_MEMORY), PathBuf::from)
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
                 bytes below it would be longer than the {} bytes an address holds: the \
                 directory it is made in, {}, lies too deep ({VARIABLE})",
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
    use std::ffi::OsString;
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    use atomos_syscall::net::SocketAddrUnix;

    use super::{
        ROOM, SHARED_MEMORY, VARIABLE, base, deeper_than_an_address, directory, directory_in,
    };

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
                 longer than the 107 bytes an address holds: the directory it is made in, {}, \
                 lies too deep (ATOMOS_TEST_SHALLOW)",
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

    /// Verifies: CONTRIBUTING.md §5d rule 31, archreview-r104 R104-4 (i).
    /// Technique: partition of the run's naming -- a directory named, an
    /// empty name, none. Oracle: rule 31's place, `/dev/shm`, never the
    /// temporary directory a run makes deep on the work disk.
    #[test]
    fn a_directory_is_made_where_the_run_names_and_in_shared_memory_where_it_names_none() {
        let named = tempfile::tempdir_in(SHARED_MEMORY).expect("a directory of the test's own");
        assert_eq!(
            base(Some(named.path().as_os_str().to_owned())),
            named.path()
        );
        assert_eq!(base(Some(OsString::new())), Path::new(SHARED_MEMORY));
        assert_eq!(base(None), Path::new(SHARED_MEMORY));
        let made = directory_in(&base(None), "placed").expect("made");
        assert_eq!(made.path().parent(), Some(Path::new(SHARED_MEMORY)));
        // The test's own process: in the job's directory where the
        // driver named one, in shared memory where it ran by hand.
        let here = directory("placed").expect("made");
        assert_eq!(
            here.path().parent(),
            Some(base(std::env::var_os(VARIABLE)).as_path())
        );
    }

    #[test]
    fn a_directory_is_its_owner_s_alone_and_goes_with_its_handle() {
        let made = directory("owned").expect("made");
        let path = made.path().to_owned();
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
