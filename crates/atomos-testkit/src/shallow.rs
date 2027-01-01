// SPDX-License-Identifier: Apache-2.0

//! A directory of a test's own whose sockets every party reaches whatever
//! the depth of the temporary directory and of the checkout (CONTRIBUTING.md
//! §5d rules 31 and 40), for what a long path breaks:
//!
//! - **A socket reached by its path** -- bound by a program the test starts
//!   (`dbus-daemon`, Weston, `ssh-agent`, `swtpm`, PipeWire) or by the code
//!   under test at a path it is given, and connected to and sent to by
//!   either side at that path.
//! - **A path a test reads back whole** where it is shown in a frame cut at
//!   its width: a transcript's, a summary's -- in a directory [`read_back`]
//!   makes in `/tmp` itself where a program says where it lies, which no
//!   link shortens.
//!
//! ## Why a short place of the kit's own, and not where the directory lies
//!
//! A socket's address holds 107 bytes
//! ([`atomos_qemu::directory::ADDRESS_LENGTH`]). An integration test's
//! directory lies under `CARGO_TARGET_TMPDIR`, in the checkout's build
//! directory, whose path is as long as the checkout's: four of
//! `atomos-update`'s tests could not bind their sockets in the coverage
//! stage's build directory of a worktree whose name was 17 characters long,
//! and seven in a checkout 86 bytes deep (2026-12-21). The coverage stage
//! builds deeper than an address holds since, so that such a test fails in
//! every checkout (`ci/run-all.sh`, `coverage_build_directory`). The system's
//! temporary directory is no remedy either: a run of the driver makes a
//! directory of each test job's own in the run's, as deep as the host lays
//! it (archreview-r104 R104-4) -- the release host's lay 48 bytes deep, and
//! a test's directory nested in another's left no room for a socket's name
//! of 32 bytes (archreview-r128 R128-2, 2026-12-29) -- so a host's path
//! decided whether a test could bind its socket.
//!
//! So a [`Directory`] is made in `/dev/shm`, the machine's file system in
//! memory -- rule 31's own place for a directory no checkout's path
//! decides. A run of the driver hands each test job a directory of its own
//! under `/dev/shm` in [`VARIABLE`], and the test's directory is made in
//! it: the driver removes it at the job's end, however the job ended -- a
//! test killed at its deadline drops no [`tempfile::TempDir`], and leaves
//! nothing behind in the machine's memory all the same. A person's run,
//! which names none, makes it in `/dev/shm` itself ([`SHARED_MEMORY`]).
//! However deep the directory it is made in lies, every party reaches it
//! by a short place of the kit's own, [`Directory::path`]: a symbolic link
//! `/tmp/atomos-XXXXXX` to it, made with it and removed with it. That path
//! is [`LINK_LENGTH`] bytes wherever the directory lies, so [`ROOM`] bytes
//! are left below it for a socket's name, and a directory
//! made below another's path spends nothing more. The test itself, a
//! program of ours it starts and a foreign program are each handed that
//! path as they would be a directory's: the kernel follows a link of the
//! user's in `/tmp` for every process of that user, in a user namespace of
//! its own (`unshare --user`), without capabilities, under Valgrind -- where
//! a path through the test's descriptors, `/proc/<pid>/fd/N`, is refused to
//! any of them that may not trace the test (`ptrace(2)`'s access mode).
//! Where the link is gone or names something else -- a party that sees
//! another `/tmp` (a mount namespace of its own, `bwrap`, `PrivateTmp=`),
//! that runs as another user, root too, whom the kernel lets follow no
//! link of the test's user in `/tmp` (`protected_symlinks`), or that
//! turns the path into the one it stands for (`realpath(3)`) and says it
//! back --, it is told where the directory lies
//! ([`Directory::place`]) and reaches its sockets there by their names,
//! from a working directory in it or a mount of its own (§5d rule 40), as
//! journald's and PostgreSQL's oracles and the CUPS tools under `bwrap` do.
//! The test's own code may reach a socket below the directory by the
//! directory's descriptor instead ([`Directory::address`],
//! `/proc/self/fd/N/<name>`), which holds where the directory is renamed.
//!
//! The directory is `atomos-<topic>-XXXXXX`, its last six characters
//! random, made exclusively and of mode 0700 -- its owner's alone, as the
//! XDG Base Directory Specification asks of a directory for sockets -- and
//! removed with its [`tempfile::TempDir`] (decision 0052); its link is made
//! exclusively in `/tmp`, whose sticky bit keeps it from any other user, and
//! removed first. A test killed before its directory is dropped leaves its
//! link behind -- pointing nowhere once the job's directory in
//! [`VARIABLE`] is removed, and at the directory in `/dev/shm` where the
//! run names none.
//!
//! A test that proves code reaching a socket in a directory deeper than an
//! address holds -- rule 40's way, through the directory's descriptor --
//! makes that directory deep on purpose instead
//! ([`crate::qemu::deeper_than_an_address`]).

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_qemu::directory::{ADDRESS_LENGTH, Unaddressed};

/// The bytes a socket's name below a [`Directory`]'s path may take, its
/// separator from the directory not counted, wherever the directory lies:
/// what an address holds beyond the link, 88. The longest a test gives a
/// socket today is `runtime/atomos-settingsd/de.ts13.atomos.Bluetooth`,
/// 49.
pub const ROOM: usize = ADDRESS_LENGTH - LINK_LENGTH - "/".len();

/// The variable that names the directory a [`directory`] is made in: a
/// run of the driver hands each job one of its own under `/dev/shm`,
/// removed at the job's end however the job ends
/// (`atomos_ci::inputs::SHALLOW`).
pub const VARIABLE: &str = "ATOMOS_TEST_SHALLOW";

/// Where a [`directory`] is made where no run names one in [`VARIABLE`]:
/// the machine's file system in memory (CONTRIBUTING.md §5d rule 31).
pub const SHARED_MEMORY: &str = "/dev/shm";

/// Where a [`Directory`]'s link is made: the system's own temporary
/// directory, whatever `TMPDIR` says.
const LINKS: &str = "/tmp";

/// The start of a link's name; six random characters follow it.
const LINK_PREFIX: &str = "atomos-";

/// The random characters of a link's name: as many as `tempfile` draws
/// unless asked otherwise -- asked nothing, which the link's length, held
/// by the tests, proves.
const RANDOM: usize = 6;

/// The length of a [`Directory`]'s path: `/tmp/atomos-XXXXXX`.
pub const LINK_LENGTH: usize = LINKS.len() + "/".len() + LINK_PREFIX.len() + RANDOM;

/// A directory of the test's own, reached by a short link to it
/// ([`Directory::path`]); removed, link and all, when it is dropped.
#[derive(Debug)]
pub struct Directory {
    /// The link, `/tmp/atomos-XXXXXX`; removed before the directory.
    link: tempfile::TempPath,
    /// Held open for [`Directory::address`].
    open: atomos_qemu::directory::Directory,
    /// Where it lies, removed with it.
    made: tempfile::TempDir,
}

impl Directory {
    /// The path every party reaches the directory by while it is held: its
    /// link, [`LINK_LENGTH`] bytes, with [`ROOM`] bytes below it for
    /// a socket's name. A test binds, connects to and sends to a socket
    /// below it, hands it to the code under test and to the programs it
    /// starts, and makes and reads its files there.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.link
    }

    /// Where the directory lies, `<base>/atomos-<topic>-XXXXXX` -- the
    /// directory [`VARIABLE`] names, or `/dev/shm` --: for what
    /// is said to a person, and for a party that cannot follow the link --
    /// another `/tmp` than the test's --, which reaches a socket there by
    /// its name from a working directory in it, or a mount of its own.
    #[must_use]
    pub fn place(&self) -> &Path {
        self.made.path()
    }

    /// The address this process binds, connects to and sends to `name`
    /// below the directory at, through its descriptor:
    /// `/proc/self/fd/N/<name>`, which holds where the directory is
    /// renamed.
    ///
    /// # Errors
    ///
    /// Where `name` is no name below the directory, or its address is longer
    /// than a socket's holds.
    pub fn address(&self, name: impl AsRef<Path>) -> Result<PathBuf, Unaddressed> {
        self.open.address(&self.made.path().join(name))
    }

    /// Removes the link and the directory now, saying where that failed.
    ///
    /// # Errors
    ///
    /// What the file system answered where the link, the directory or
    /// something in it could not be removed.
    pub fn close(self) -> Result<(), std::io::Error> {
        self.link.close()?;
        self.made.close()
    }
}

impl AsRef<Path> for Directory {
    /// [`Directory::path`].
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

/// A new directory of the test's own in the directory the run names in
/// [`VARIABLE`], or in `/dev/shm` ([`SHARED_MEMORY`]) where it names none:
/// `atomos-<topic>-XXXXXX`, mode 0700, reached by its link
/// `/tmp/atomos-XXXXXX` and removed, link and all, when the returned
/// directory is dropped.
///
/// # Errors
///
/// Where the system cannot make the directory, open it or make its link.
///
/// # Panics
///
/// Where `topic` is empty or names more than a file -- a `/` in it: a
/// test's own word.
pub fn directory(topic: &str) -> Result<Directory, std::io::Error> {
    directory_in(&base(std::env::var_os(VARIABLE)), Path::new(LINKS), topic)
}

/// The directory a [`directory`] is made in, where the run `named` one --
/// an empty name is none -- or [`SHARED_MEMORY`].
fn base(named: Option<OsString>) -> PathBuf {
    named
        .filter(|named| !named.is_empty())
        .map_or_else(|| PathBuf::from(SHARED_MEMORY), PathBuf::from)
}

/// A new directory of the test's own for a path a program reads back whole
/// from where it lies -- its working directory, by `getcwd(3)` or `pwd`
/// -- into a frame cut at its width: [`directory`]'s, made in `/tmp`
/// itself rather than the run's directory, which a link does not shorten
/// for such a program. Its files lie on `/tmp`'s file system: a test that
/// judges the file system it writes to makes its directory by
/// [`directory`].
///
/// # Errors
///
/// As [`directory`].
///
/// # Panics
///
/// As [`directory`].
pub fn read_back(topic: &str) -> Result<Directory, std::io::Error> {
    directory_in(Path::new(LINKS), Path::new(LINKS), topic)
}

/// [`directory`], in `base`, its link in `links`.
fn directory_in(base: &Path, links: &Path, topic: &str) -> Result<Directory, std::io::Error> {
    assert!(
        !topic.is_empty() && !topic.contains('/'),
        "a test's directory's topic is a word of a file's name, and {topic:?} is not"
    );
    let made = tempfile::Builder::new()
        .prefix(&format!("atomos-{topic}-"))
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(base)?;
    let open = atomos_qemu::directory::Directory::open(made.path())?;
    let link = tempfile::Builder::new()
        .prefix(LINK_PREFIX)
        .make_in(links, |link| std::os::unix::fs::symlink(made.path(), link))?
        .into_temp_path();
    Ok(Directory { link, open, made })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    use atomos_qemu::directory::ADDRESS_LENGTH;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{
        Directory, LINK_LENGTH, LINKS, ROOM, SHARED_MEMORY, VARIABLE, base, directory, directory_in,
    };
    use crate::run::Run;
    use crate::timeout::Timeout;

    /// A base of the test's own whose path is `length` bytes long, under
    /// `/tmp` so that it is as long as the test needs whatever `TMPDIR`
    /// says.
    fn base_of(length: usize) -> (tempfile::TempDir, PathBuf) {
        let temporary = tempfile::tempdir_in("/tmp").expect("a directory of the test's own");
        let short = temporary.path().as_os_str().len();
        assert!(short + 2 <= length, "{}", temporary.path().display());
        let mut base = temporary.path().to_owned();
        // Names of at most 255 bytes, as a file system holds them.
        let mut left = length - short;
        while left > 0 {
            let name = (left - 1).min(200);
            let name = if left - 1 - name == 1 { name - 1 } else { name };
            base.push("b".repeat(name));
            left -= name + 1;
        }
        std::fs::create_dir_all(&base).expect("made");
        assert_eq!(base.as_os_str().len(), length);
        (temporary, base)
    }

    /// A directory of the test's own below a base `depth` bytes deep, its
    /// link in `/tmp`.
    fn deep(depth: usize, topic: &str) -> (tempfile::TempDir, PathBuf, Directory) {
        let (temporary, base) = base_of(depth);
        let made = directory_in(&base, Path::new(LINKS), topic).expect("made");
        (temporary, base, made)
    }

    /// The longest name of a socket below `directory`'s path: what an
    /// address holds beyond it and its separator.
    fn longest(directory: &Directory) -> usize {
        ADDRESS_LENGTH - directory.path().as_os_str().len() - "/".len()
    }

    /// `socket` heard to say `said` by what connected to it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn heard(listening: &UnixListener, said: &[u8]) {
        // Connected and written before the caller looks: waiting, not
        // waited for.
        listening.set_nonblocking(true).expect("not blocking");
        let (mut accepted, _) = listening.accept().expect("a connection");
        accepted.set_nonblocking(false).expect("blocking");
        let mut heard = vec![0_u8; said.len()];
        accepted.read_exact(&mut heard).expect("read");
        assert_eq!(heard, said);
    }

    #[test]
    fn a_socket_of_the_longest_name_is_bound_and_reached_below_a_temporary_directory_of_any_depth()
    {
        // Deeper than an address holds, twice, and nearly as deep as a
        // link's target may be.
        for depth in [150, 4000] {
            let (_temporary, base, made) = deep(depth, "t");
            assert_eq!(made.place().parent(), Some(base.as_path()));
            assert_eq!(made.path().parent(), Some(Path::new(LINKS)));
            assert_eq!(made.path().as_os_str().len(), LINK_LENGTH);
            let room = longest(&made);
            assert_eq!(room, ROOM);
            // The longest name, in a subdirectory, as a program makes one.
            std::fs::create_dir(made.path().join("n".repeat(ROOM / 2))).expect("a subdirectory");
            let name = PathBuf::from("n".repeat(ROOM / 2)).join("s".repeat(room - ROOM / 2 - 1));
            assert_eq!(name.as_os_str().len(), room);
            let socket = made.path().join(&name);
            assert_eq!(socket.as_os_str().len(), ADDRESS_LENGTH);
            let listening = UnixListener::bind(&socket).expect("bound by its path");
            // Where the directory lies -- read through the link, as a path
            // of 4000 bytes and more is longer than the kernel reads.
            assert_eq!(
                std::fs::read_link(made.path()).expect("a link"),
                made.place()
            );
            assert!(
                std::fs::symlink_metadata(&socket)
                    .expect("there")
                    .file_type()
                    .is_socket(),
                "bound where the directory lies"
            );
            let mut connected = UnixStream::connect(&socket).expect("connected by its path");
            connected.write_all(b"heard").expect("written");
            heard(&listening, b"heard");
            // A byte more is beyond an address: the room is all there is.
            let beyond = socket.with_file_name("s".repeat(room - ROOM / 2));
            assert_eq!(
                UnixListener::bind(&beyond)
                    .expect_err("longer than an address")
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
    }

    /// The test that runs in a child: it connects to the socket its parent
    /// names, as a program the test starts would, and says its name.
    const CHILD: &str = "ATOMOS_TESTKIT_SHALLOW_CHILD";

    /// The test's binary run again as `program` and its `arguments` run it,
    /// in `working`, told to connect to `socket` and say `said`; passing.
    fn child(program: &[&str], working: &Path, socket: &Path, said: &str) {
        let name = "shallow::tests::a_socket_is_reached_by_every_party_the_test_starts";
        let test = std::env::current_exe().expect("the test binary");
        let (program, arguments) = program.split_first().map_or_else(
            || (test.as_os_str(), Vec::new()),
            |(program, arguments)| {
                let mut all: Vec<&std::ffi::OsStr> =
                    arguments.iter().map(std::ffi::OsStr::new).collect();
                all.push(test.as_os_str());
                (std::ffi::OsStr::new(*program), all)
            },
        );
        let output = Run::new(program)
            .args(arguments)
            .args(["--exact", name, "--test-threads=1"])
            .current_dir(working)
            .env(CHILD, format!("{}\n{said}", socket.display()))
            .timeout(Timeout::Answer)
            .stderr_to_stdout()
            .output()
            .expect("the test again");
        assert!(
            output.status.success(),
            "{said}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[test]
    fn a_socket_is_reached_by_every_party_the_test_starts() {
        if let Some(asked) = std::env::var_os(CHILD) {
            let asked = asked.into_string().expect("text");
            let (socket, said) = asked.split_once('\n').expect("a socket and a word");
            let mut connected = UnixStream::connect(socket).expect("connected by the child");
            connected.write_all(said.as_bytes()).expect("written");
            return;
        }
        let (_temporary, _base, made) = deep(150, "t");
        // A program of ours, handed the path.
        let listening = UnixListener::bind(made.path().join("ours.sock")).expect("bound");
        child(&[], Path::new("/"), &made.path().join("ours.sock"), "ours");
        heard(&listening, b"ours");
        // A program in a user namespace of its own, which may not trace
        // the test, handed the path.
        let listening = UnixListener::bind(made.path().join("apart.sock")).expect("bound");
        child(
            &["unshare", "--map-current-user"],
            Path::new("/"),
            &made.path().join("apart.sock"),
            "apart",
        );
        heard(&listening, b"apart");
        // A foreign program that sees another /tmp, told a name in its
        // working directory, where the directory lies.
        let listening = UnixListener::bind(made.path().join("foreign.sock")).expect("bound");
        child(&[], made.place(), Path::new("foreign.sock"), "foreign");
        heard(&listening, b"foreign");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_directory_made_below_another_s_path_leaves_the_same_room() {
        let (_temporary, _base, outer) = deep(150, "outer");
        let inner = directory_in(outer.path(), Path::new(LINKS), "inner").expect("made below it");
        assert_eq!(inner.place().parent(), Some(outer.path()));
        assert!(
            outer
                .place()
                .join(inner.place().file_name().expect("a name"))
                .is_dir(),
            "inside the outer directory where it lies"
        );
        assert_eq!(longest(&inner), longest(&outer));
        let socket = inner.path().join("s".repeat(longest(&inner)));
        let listening = UnixListener::bind(&socket).expect("bound");
        let _connected = UnixStream::connect(&socket).expect("connected");
        listening.set_nonblocking(true).expect("not blocking");
        let _accepted = listening.accept().expect("accepted");
        drop(inner);
        assert_eq!(
            std::fs::read_dir(outer.place()).expect("listed").count(),
            0,
            "the inner directory goes with its handle"
        );
    }

    #[test]
    fn a_socket_is_reached_by_its_descriptor_after_a_rename_and_by_nothing_once_dropped() {
        let (_temporary, base, made) = deep(150, "t");
        let bound = made
            .address("s.sock")
            .expect("an address by the descriptor");
        assert!(bound.starts_with("/proc/self/fd/"), "{}", bound.display());
        let listening = UnixListener::bind(&bound).expect("bound by the descriptor");
        assert!(made.place().join("s.sock").exists(), "bound where it lies");
        let place = made.place().to_owned();
        let away = base.join("moved");
        moved(Name::path(&place), Name::path(&away), Existing::Refused).expect("renamed");
        assert!(away.join("s.sock").exists(), "the socket went with it");
        let mut connected = UnixStream::connect(&bound).expect("reached where it went");
        connected.write_all(b"moved").expect("written");
        heard(&listening, b"moved");
        assert_eq!(
            UnixStream::connect(made.path().join("s.sock"))
                .expect_err("the link names where it lay")
                .kind(),
            std::io::ErrorKind::NotFound
        );
        moved(Name::path(&away), Name::path(&place), Existing::Refused).expect("put back");
        assert!(
            made.address("../s.sock").is_err(),
            "a name above the directory has no address"
        );
        let link = made.path().to_owned();
        drop(made);
        assert!(!place.exists(), "removed with its handle");
        assert_eq!(
            std::fs::symlink_metadata(&link)
                .expect_err("the link removed with it")
                .kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            UnixStream::connect(link.join("s.sock"))
                .expect_err("nothing reached by the path of a directory let go")
                .kind(),
            std::io::ErrorKind::NotFound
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
        let made = directory_in(&base(None), Path::new(LINKS), "placed").expect("made");
        assert_eq!(made.place().parent(), Some(Path::new(SHARED_MEMORY)));
        assert_eq!(made.path().parent(), Some(Path::new(LINKS)));
        // The test's own process: in the job's directory where the
        // driver named one, in shared memory where it ran by hand.
        let here = directory("placed").expect("made");
        assert_eq!(
            here.place().parent(),
            Some(base(std::env::var_os(VARIABLE)).as_path())
        );
    }

    #[test]
    fn a_directory_is_its_owner_s_alone_and_goes_with_its_handle() {
        let made = directory("owned").expect("made");
        let place = made.place().to_owned();
        let name = place
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a name of text");
        let random = name
            .strip_prefix("atomos-owned-")
            .expect("the topic's name");
        assert_eq!(random.len(), 6, "{name}");
        assert_eq!(
            std::fs::read_link(made.path()).expect("a link"),
            place,
            "the link names where it lies"
        );
        for path in [made.path(), made.as_ref(), place.as_path()] {
            let metadata = std::fs::metadata(path).expect("there");
            assert!(metadata.is_dir());
            assert_eq!(metadata.permissions().mode() & 0o7777, 0o700);
            assert_eq!(
                metadata.uid(),
                std::fs::metadata("/proc/self").expect("this process").uid()
            );
        }
        let other = directory("owned").expect("made");
        assert_ne!(other.place(), place, "each made anew");
        assert_ne!(other.path(), made.path(), "each its own link");
        let link = made.path().to_owned();
        drop(made);
        assert!(!place.exists(), "removed with its handle");
        assert!(std::fs::symlink_metadata(&link).is_err(), "its link too");
        let (other_place, other_link) = (other.place().to_owned(), other.path().to_owned());
        other.close().expect("removed now");
        assert!(!other_place.exists(), "removed when closed");
        assert!(
            std::fs::symlink_metadata(&other_link).is_err(),
            "its link too"
        );
    }

    /// The test that runs in a child whose directory to make its own in is
    /// named relative to its working directory.
    const RELATIVE: &str = "ATOMOS_TESTKIT_SHALLOW_RELATIVE";

    #[test]
    fn a_directory_below_a_relative_base_is_reached_by_its_link() {
        let name = "shallow::tests::a_directory_below_a_relative_base_is_reached_by_its_link";
        if std::env::var_os(RELATIVE).is_some() {
            let made = directory("relative").expect("made");
            // Named whole, the working directory's before it: the link
            // names it so, read from `/tmp`.
            let working = std::env::current_dir().expect("a working directory");
            assert!(
                made.place().starts_with(working.join("relative")),
                "{}",
                made.place().display()
            );
            assert_eq!(
                std::fs::read_link(made.path()).expect("a link"),
                made.place(),
                "the link names where it lies, whole"
            );
            assert!(
                std::fs::metadata(made.path())
                    .expect("reached by the link")
                    .is_dir()
            );
            let _listening =
                UnixListener::bind(made.path().join("s.sock")).expect("bound by the link");
            assert!(made.place().join("s.sock").exists(), "bound where it lies");
            return;
        }
        let working = tempfile::tempdir_in("/tmp").expect("a directory of the test's own");
        std::fs::create_dir(working.path().join("relative")).expect("made");
        let output = Run::new(std::env::current_exe().expect("the test binary"))
            .args(["--exact", name, "--test-threads=1"])
            .current_dir(working.path())
            .env(RELATIVE, "1")
            .env(VARIABLE, "relative")
            .timeout(Timeout::Answer)
            .stderr_to_stdout()
            .output()
            .expect("the test again");
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
    }

    #[test]
    fn a_directory_for_a_path_read_back_lies_in_tmp_whatever_the_run_names() {
        let made = super::read_back("read").expect("made");
        assert_eq!(made.place().parent(), Some(Path::new(LINKS)));
        let shown = Run::new("/usr/bin/pwd")
            .args(["-P"])
            .current_dir(made.path())
            .timeout(Timeout::Answer)
            .output()
            .expect("pwd runs");
        assert!(shown.status.success());
        assert_eq!(
            String::from_utf8_lossy(&shown.stdout).trim_end(),
            made.place().display().to_string(),
            "where it lies, as short as the place"
        );
    }

    #[test]
    fn a_directory_that_cannot_be_removed_when_closed_says_so() {
        let made = directory("closed").expect("made");
        let place = made.place().to_owned();
        std::fs::remove_dir(&place).expect("taken away beneath it");
        assert_eq!(
            made.close().expect_err("nothing to remove").kind(),
            std::io::ErrorKind::NotFound
        );
        let made = directory("closed").expect("made");
        std::fs::remove_file(made.path()).expect("its link taken away");
        assert_eq!(
            made.close().expect_err("no link to remove").kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[test]
    fn where_the_system_cannot_make_it_it_says_so() {
        for (base, links) in [
            ("/proc/self/nothing-here", LINKS),
            ("/tmp", "/proc/self/nothing-here"),
        ] {
            let refused = directory_in(Path::new(base), Path::new(links), "t")
                .expect_err("no such directory");
            assert_eq!(
                refused.kind(),
                std::io::ErrorKind::NotFound,
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    #[test]
    #[should_panic(
        expected = "a test's directory's topic is a word of a file's name, and \"a/b\" is not"
    )]
    fn a_topic_that_names_more_than_a_file_is_refused() {
        let _made = directory("a/b");
    }

    #[test]
    #[should_panic(
        expected = "a test's directory's topic is a word of a file's name, and \"\" is not"
    )]
    fn an_empty_topic_is_refused() {
        let _made = directory("");
    }
}
