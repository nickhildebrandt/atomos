// SPDX-License-Identifier: Apache-2.0

//! A test run as a kernel user of its own: for a test of what the kernel
//! counts per user, which every other process of that user would meet.
//!
//! **Why.** The kernel counts some things for a user as a whole, over all
//! of the user's processes and every user namespace that maps them to the
//! same ID -- among them the descriptors in flight over Unix sockets, which
//! it holds to each sender's own soft limit of open files (`ETOOMANYREFS`,
//! unix(7); rulebook R22.64, measurement 0497). A test that fills such a
//! count as the person running the tests would stop every other test of
//! theirs that runs beside it, and a test that needs it empty would fail
//! by what they hold. So such a test runs as a user no other process is.
//!
//! **How [`entered`] makes one.** The test's binary runs the test again in
//! a user namespace that maps the person to root and the person's
//! subordinate IDs beside it (`unshare --map-root-user --map-auto`, through
//! the set-user-ID `newuidmap` and `newgidmap`), and there once more as the
//! last of those IDs (`setpriv --reuid --regid --clear-groups`): an ID no
//! account of an image has, and that the build sandbox, which maps one ID
//! fewer, never uses. It holds no capability there and no group, and its
//! process dies with the test that started it; and the tests entered run
//! one at a time, each holding its person's lock in the machine's shared
//! memory directory (`/dev/shm`) for its run, as they share that user. Nothing of the person's is
//! its to write: the namespace has a mount namespace too, and its `/tmp` a
//! file system of its own, every user's to write in as the machine's is,
//! which is its `TMPDIR`; and where the run is measured for coverage, its
//! record is written there and copied out, once it ended, to where the
//! run keeps its own, as the build sandbox's is. A test of such a target
//! needs the machine's subordinate IDs, which the gate's runner's
//! namespace, mapping the person alone, cannot map again: its target has
//! a row in `ci/machine-bound.tsv`. And the own user, no one's in
//! particular, may not reach the test's binary where it was built -- under
//! a home of mode 0710, as a gate's tree is --: the binary is copied into
//! the namespace's `/tmp` first, and run there, and what it starts of
//! itself is that copy.

use std::ffi::OsString;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use atomos_syscall::mount::MountFlags;
use atomos_syscall::net::{self, AddressFamily, MAX_DESCRIPTORS, SendFlags, SocketType, Waiting};
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_syscall_process::locked::{self, Locked};

use crate::run::{Run, SETPRIV};
use crate::timeout::Timeout;

/// Set, to [`ROOT`] or [`OWN`], where a test runs again.
const STAGE: &str = "ATOMOS_TESTKIT_KERNEL_USER";

/// The stage that maps the namespace: root there, the person outside.
const ROOT: &str = "root";

/// The stage that runs the test: the namespace's last ID.
const OWN: &str = "own";

atomos_error::error! {
    /// Why a test could not run as a kernel user of its own, or did not pass
    /// there; or why descriptors could not be put in flight.
    #[derive(Debug)]
    pub enum Error {
        /// The test's own binary could not be named, or copied where its own
        /// user reaches it.
        #[error("the test's own binary could not be named or copied")]
        Binary(#[source] std::io::Error),
        /// The lock the tests entered take one at a time could not be taken.
        #[error("the lock {} could not be taken", .0.display())]
        Locked(PathBuf, #[source] std::io::Error),
        /// A map of the namespace could not be read.
        #[error("{0} could not be read")]
        Unread(&'static str, #[source] std::io::Error),
        /// A map of the namespace maps no ID but root.
        #[error("{0} maps no ID but root")]
        Unmapped(&'static str),
        /// The namespace's `/tmp` of its own could not be mounted.
        #[error("a /tmp of its own could not be mounted")]
        Unmounted(#[source] Errno),
        /// A stage's program could not be run.
        #[error("{0} could not be run")]
        Unrun(&'static str, #[source] Box<crate::run::Error>),
        /// The test failed as its own user, or a stage refused: all it said.
        #[error("as a kernel user of its own ({runner}): {said}")]
        Failed {
            /// The stage's program.
            runner: &'static str,
            /// What the run said.
            said: String,
        },
        /// A coverage record could not be read or copied out.
        #[error("the coverage records of {} could not be copied out", .0.display())]
        Records(PathBuf, #[source] std::io::Error),
        /// The process's limit of open files could not be read or raised.
        #[error("the limit of open files could not be raised")]
        Limit(#[source] Errno),
        /// `/dev/null`, the descriptor sent, could not be opened.
        #[error("/dev/null could not be opened")]
        Null(#[source] std::io::Error),
        /// A pair of sockets to send into could not be made.
        #[error("a pair of sockets could not be made")]
        Pair(#[source] Errno),
        /// The kernel refused a send before the count was past what was asked.
        #[error("{held} descriptors in flight, then the kernel refused another")]
        Refused {
            /// How many were in flight.
            held: u64,
            /// The kernel's answer.
            #[source]
            errno: Errno,
        },
    }
}

/// Where the test `name` of this binary runs as a kernel user of its own:
/// `Ok(true)` in the process that is to run it, `Ok(false)` where it ran
/// there and passed -- the caller then has nothing left to do -- and the
/// failure, with all the test said, where it did not.
///
/// # Errors
///
/// Where the test failed in its own user's process, or that process could
/// not be made: the namespace refused, its maps unread, a program that
/// could not be started -- each said with what it said.
pub fn entered(name: &str) -> Result<bool, Error> {
    let program = std::env::current_exe().map_err(Error::Binary)?;
    let words = ["--exact", name, "--nocapture"].map(OsString::from);
    let stage = std::env::var(STAGE);
    // Held to the run's end, in the process that maps the namespace.
    let mut lock = None;
    let (runner, run) = match stage.as_deref() {
        Ok(OWN) => return Ok(true),
        Ok(ROOT) => {
            let own = Own::read()?;
            let flags = MountFlags::NOSUID | MountFlags::NODEV;
            atomos_syscall::mount::mount("tmpfs", TEMPORARY, "tmpfs", flags, "mode=1777")
                .map_err(Error::Unmounted)?;
            // A copy the own user reaches, written by a process of its own.
            let copy = kept_inside(&program);
            let bytes = std::fs::read(&program).map_err(Error::Binary)?;
            crate::executable::write(&copy, bytes, 0o755);
            let test = std::iter::once(copy.into_os_string()).chain(words);
            let run = Run::new(SETPRIV)
                .args(own.words().into_iter().chain(test))
                .env(STAGE, OWN)
                .env("TMPDIR", TEMPORARY);
            // Its coverage record, where the run is measured, inside.
            let record = std::env::var_os(RECORD).map(|record| kept_inside(Path::new(&record)));
            (
                SETPRIV,
                record
                    .into_iter()
                    .fold(run, |run, inside| run.env(RECORD, inside)),
            )
        }
        _ => {
            lock = Some(one_at_a_time()?);
            (
                "unshare",
                Run::new("unshare")
                    .args(
                        ["--map-root-user", "--map-auto", "--mount"]
                            .into_iter()
                            .map(OsString::from)
                            .chain(std::iter::once(program.into_os_string()))
                            .chain(words),
                    )
                    .env(STAGE, ROOT),
            )
        }
    };
    let ran = run.timeout(Timeout::Scenario).stderr_to_stdout().output();
    let out = ran.map_err(|error| Error::Unrun(runner, Box::new(error)))?;
    if runner == SETPRIV
        && let Some(record) = std::env::var_os(RECORD)
    {
        records_copied(Path::new(TEMPORARY), Path::new(&record))?;
    }
    drop(lock);
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() && passed(&said) {
        Ok(false)
    } else {
        Err(Error::Failed { runner, said })
    }
}

/// The lock every test entered holds while it runs, waited for where
/// another holds it: the tests of every target one person starts run as
/// the same kernel user, the last of that person's subordinate IDs, one at
/// a time, so that none meets what another holds in flight. Another
/// person's tests run as an ID of their own, and take a lock of their own:
/// one they could not open where the machine's shared memory directory
/// ([`crate::shallow::SHARED_MEMORY`]) is shared, as a file another user
/// made there is not to be opened for writing.
fn one_at_a_time() -> Result<Locked, Error> {
    let path = lock_of(
        Path::new(crate::shallow::SHARED_MEMORY),
        atomos_syscall::process::getuid().as_raw(),
    );
    let file = locked::opened(&path, true).map_err(|error| Error::Locked(path.clone(), error))?;
    Locked::exclusive(file).map_err(|error| Error::Locked(path, error))
}

/// The lock, in `shared`, of the person whose real ID is `uid`.
fn lock_of(shared: &Path, uid: u32) -> PathBuf {
    shared.join(format!("atomos-testkit-kernel-user-{uid}.lock"))
}

/// Descriptors in flight over Unix sockets, sent by this process and read
/// by nobody, while it is held: the kernel's count of its user's past what
/// it was by [`InFlight::held`].
#[derive(Debug)]
pub struct InFlight {
    /// The pairs they wait in, unread.
    pairs: Vec<(OwnedFd, OwnedFd)>,
    held: u64,
}

impl InFlight {
    /// How many descriptors are in flight.
    #[must_use]
    pub const fn held(&self) -> u64 {
        self.held
    }

    /// How many pairs of sockets they wait in.
    #[must_use]
    pub fn pairs(&self) -> usize {
        self.pairs.len()
    }
}

/// More than `past` descriptors in flight, sent by this process as many as
/// a message carries at a time (`SCM_MAX_FD`) into socket pairs nobody
/// reads, another pair where one is full: for a test, run as a kernel user
/// of its own ([`entered`]), of what a program of that user does where the
/// kernel's count has passed its soft limit of open files (`ETOOMANYREFS`,
/// unix(7)). The process's soft limit is raised to its hard one first, as
/// the kernel lets a sender through only while the count is within its
/// own, and stays so.
///
/// # Errors
///
/// Where the limit could not be raised, `/dev/null` opened, a pair made, or
/// the kernel refused before the count was past `past`: said, with how
/// many were in flight.
pub fn in_flight(past: u64) -> Result<InFlight, Error> {
    let now = getrlimit(Resource::Nofile).map_err(Error::Limit)?;
    let raised = Rlimit {
        current: now.maximum,
        maximum: now.maximum,
    };
    setrlimit(Resource::Nofile, raised).map_err(Error::Limit)?;
    let null = std::fs::File::open("/dev/null").map_err(Error::Null)?;
    let message = vec![null.as_fd(); MAX_DESCRIPTORS];
    let mut flight = InFlight {
        pairs: Vec::new(),
        held: 0,
    };
    while flight.held <= past {
        let pair = net::socketpair_waiting(
            AddressFamily::UNIX,
            SocketType::STREAM,
            None,
            Waiting::Returns,
        )
        .map_err(Error::Pair)?;
        while flight.held <= past {
            match net::sendmsg(&pair.0, b"x", &message, SendFlags::NOSIGNAL) {
                Ok(_) => flight.held += MAX_DESCRIPTORS as u64,
                // This pair is full: another.
                Err(Errno::AGAIN) => break,
                Err(errno) => {
                    let held = flight.held;
                    return Err(Error::Refused { held, errno });
                }
            }
        }
        flight.pairs.push(pair);
    }
    Ok(flight)
}

/// The own user's temporary directory: the namespace's `/tmp`, a file
/// system of its own.
const TEMPORARY: &str = "/tmp";

/// The variable a build measured for coverage names its record by
/// (`LLVM_PROFILE_FILE`).
const RECORD: &str = "LLVM_PROFILE_FILE";

/// Where the own user finds `file` -- the coverage record the run names,
/// `%p` and `%m` with it, or the test's binary --: its name in
/// [`TEMPORARY`].
fn kept_inside(file: &Path) -> PathBuf {
    Path::new(TEMPORARY).join(file.file_name().unwrap_or_default())
}

/// Each coverage record in `inside` copied to where the run keeps its own,
/// the directory of the record it names `record`.
fn records_copied(inside: &Path, record: &Path) -> Result<(), Error> {
    let directory = record.parent().unwrap_or(Path::new(""));
    let unread = |error| Error::Records(inside.to_owned(), error);
    for entry in std::fs::read_dir(inside).map_err(unread)?.flatten() {
        let name = entry.file_name();
        if Path::new(&name)
            .extension()
            .is_some_and(|extension| extension == "profraw")
        {
            std::fs::copy(entry.path(), directory.join(&name)).map_err(unread)?;
        }
    }
    Ok(())
}

/// Whether what a run of one test said is its passing: libtest's summary
/// of one test passed.
fn passed(said: &str) -> bool {
    said.lines()
        .any(|line| line.starts_with("test result: ok. 1 passed;"))
}

/// The last ID each map of this user namespace holds, the user's and the
/// group's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Own {
    user: u64,
    group: u64,
}

impl Own {
    /// Read from `/proc/self/uid_map` and `gid_map`.
    fn read() -> Result<Self, Error> {
        let read = |map: &'static str| {
            let text = std::fs::read_to_string(map).map_err(|error| Error::Unread(map, error))?;
            last(&text).ok_or(Error::Unmapped(map))
        };
        Ok(Self {
            user: read("/proc/self/uid_map")?,
            group: read("/proc/self/gid_map")?,
        })
    }

    /// `setpriv`'s words that make a program this user, alone in no
    /// group, dying with the test that started it.
    fn words(self) -> Vec<OsString> {
        [
            format!("--reuid={}", self.user),
            format!("--regid={}", self.group),
            "--clear-groups".to_owned(),
            // After the change of IDs, which clears a signal asked before.
            "--pdeathsig=KILL".to_owned(),
            "--".to_owned(),
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    }
}

/// The last ID a map of `/proc/<pid>/uid_map`'s form holds, where it holds
/// one but root: each line the first ID inside, the first outside and how
/// many (`user_namespaces(7)`).
fn last(map: &str) -> Option<u64> {
    map.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace().map(str::parse::<u64>);
            match (words.next(), words.next(), words.next()) {
                (Some(Ok(inside)), Some(Ok(_)), Some(Ok(count))) if count > 0 => {
                    inside.checked_add(count - 1)
                }
                _ => None,
            }
        })
        .max()
        .filter(|last| *last > 0)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Own, entered, in_flight, kept_inside, last, lock_of, passed, records_copied};

    /// Verifies: R22.64. Technique: scenario, fault-injection. Oracle:
    /// `user_namespaces(7)`, `/proc/self/status` and unix(7).
    ///
    /// A test entered runs as a kernel user of its own -- the last ID of a
    /// namespace that maps the person's subordinate IDs, with no group and
    /// no capability -- and passes outside where it passed there; one its
    /// binary does not have fails, saying what the run said. There, what it
    /// sends in flight is its own count's alone.
    #[test]
    fn a_test_entered_runs_as_the_last_id_of_its_namespace_and_passes_outside() {
        let name = "kernel_user::tests::a_test_entered_runs_as_the_last_id_of_its_namespace_and_passes_outside";
        if !entered(name).unwrap_or_else(|failed| panic!("{}", atomos_error::said(&failed))) {
            let refused = entered("kernel_user::tests::no_such_test").expect_err("no such test");
            let said = atomos_error::said(&refused);
            assert!(said.contains("0 passed"), "{said}");
            return;
        }
        let map = std::fs::read_to_string("/proc/self/uid_map").expect("the map");
        let status = std::fs::read_to_string("/proc/self/status").expect("the status");
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .map_or("", str::trim)
                .to_owned()
        };
        let own = last(&map).expect("a map past root").to_string();
        assert!(
            field("Uid:").split_whitespace().all(|id| id == own),
            "{status}"
        );
        assert_eq!(field("Groups:"), "", "{status}");
        assert_eq!(field("CapEff:"), "0000000000000000", "{status}");
        // Its own: nothing in flight but what it sends, over more pairs
        // than one holds -- some 277 messages, a socket's 208 KiB of
        // writes -- and nothing past its hard limit and a message.
        atomos_syscall_process::limit::setrlimit(
            atomos_syscall_process::limit::Resource::Nofile,
            atomos_syscall_process::limit::Rlimit {
                current: Some(1_024),
                maximum: Some(262_144),
            },
        )
        .expect("limited");
        let held = in_flight(131_072).expect("in flight");
        assert_eq!(held.held(), 519 * 253);
        assert!(held.pairs() >= 2, "{held:?}");
        let refused = in_flight(262_144 + 253).expect_err("past the hard limit");
        let said = atomos_error::said(&refused);
        assert!(said.contains("then the kernel refused another"), "{said}");
    }

    /// Verifies: R22.64. Technique: partition. Oracle: `user_namespaces(7)`,
    /// "User and group ID mappings".
    ///
    /// A map of the person as root and the subordinate IDs beside, root
    /// alone, a line no map has, none.
    #[test]
    fn the_last_id_of_a_map_is_its_own_user_and_a_map_of_root_alone_has_none() {
        assert_eq!(
            last("         0       1000          1\n         1     100000      65536\n"),
            Some(65_536)
        );
        assert_eq!(last("         0       1000          1\n"), None);
        assert_eq!(last("0 1000\nnot a map\n"), None);
        assert_eq!(last("0 1000 0\n"), None);
        assert_eq!(last(""), None);
        let own = Own {
            user: 65_536,
            group: 65_535,
        };
        let words: Vec<String> = own
            .words()
            .into_iter()
            .map(|word| word.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            words,
            [
                "--reuid=65536",
                "--regid=65535",
                "--clear-groups",
                "--pdeathsig=KILL",
                "--"
            ]
        );
    }

    /// Verifies: R22.64. Technique: partition. Oracle: `proc_sys_fs(5)`,
    /// `protected_regular`: a file another user made in a shared sticky
    /// directory is not opened for writing.
    ///
    /// Two persons sharing one temporary directory, one person twice.
    #[test]
    fn each_person_takes_a_lock_of_their_own() {
        let shared = Path::new("/tmp");
        assert_eq!(
            lock_of(shared, 1000),
            Path::new("/tmp/atomos-testkit-kernel-user-1000.lock")
        );
        assert_ne!(lock_of(shared, 1000), lock_of(shared, 1018));
        assert_eq!(lock_of(shared, 1018), lock_of(shared, 1018));
    }

    /// Verifies: R22.64. Technique: partition. Oracle: libtest's summary
    /// line.
    ///
    /// What a run said: one test passed, none run, one failed.
    #[test]
    fn a_run_passed_where_its_summary_says_its_one_test_passed() {
        assert!(passed(
            "running 1 test\ntest t ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
        ));
        assert!(!passed(
            "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored\n"
        ));
        assert!(!passed("test result: FAILED. 0 passed; 1 failed;\n"));
    }

    /// Verifies: R22.64. Technique: partition. Oracle: the build sandbox's
    /// copy (atomos-engine's `sandbox::coverage`), LLVM's `%p` and `%m`.
    ///
    /// A directory's files -- a coverage record, another file -- and a
    /// record's name, with a directory and without.
    #[test]
    fn a_coverage_record_is_written_inside_and_copied_out_and_nothing_else_is() {
        assert_eq!(
            kept_inside(Path::new("/target/profiles/atomos-%p-%m.profraw")),
            Path::new("/tmp/atomos-%p-%m.profraw")
        );
        assert_eq!(kept_inside(Path::new("")), Path::new("/tmp"));
        let inside = crate::shallow::directory("records-inside").expect("a directory");
        let outside = crate::shallow::directory("records-outside").expect("a directory");
        std::fs::write(inside.path().join("atomos-1-2.profraw"), "record").expect("a record");
        std::fs::write(inside.path().join("said.log"), "not one").expect("another file");
        records_copied(inside.path(), &outside.path().join("atomos-%p-%m.profraw"))
            .expect("copied");
        let copied: Vec<_> = std::fs::read_dir(outside.path())
            .expect("the directory")
            .flatten()
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(copied, ["atomos-1-2.profraw"]);
        let refused = records_copied(&inside.path().join("gone"), Path::new("record"))
            .expect_err("no directory");
        let said = atomos_error::said(&refused);
        assert!(said.contains("gone"), "{said}");
        let unwritten = records_copied(
            inside.path(),
            &inside.path().join("gone").join("record.profraw"),
        )
        .expect_err("no directory to copy to");
        let said = atomos_error::said(&unwritten);
        assert!(said.contains("could not be copied out"), "{said}");
    }
}
