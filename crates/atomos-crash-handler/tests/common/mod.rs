// SPDX-License-Identifier: Apache-2.0

//! What the handler's integration tests share, a topic a file of its own
//! (§5d rule 30): a process of the test's own (`sleep`) standing for the
//! crashed one, its pidfd handed over at a descriptor as the kernel hands
//! it, and what the kernel shows of a process that dumps its core laid in
//! a directory of the test's -- its thread's `stat`, its links, its
//! mappings, its group -- with the test's own program as the program's and
//! the crash site's file, whose build identifier is known; journald a
//! datagram socket of the test's, and the kernel's log a file of the
//! test's.

#![allow(
    dead_code,
    reason = "every test binary compiles all of this, and only some use all of it"
)]

use std::ffi::OsString;
use std::os::fd::{AsFd as _, IntoRawFd as _};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::process::Child;
use std::time::Duration;

use atomos_crash_handler::elf;
use atomos_crash_handler::process::Roots;
use atomos_crash_handler::program::{DEADLINE, NAME, Relinquish, started};
use atomos_crash_handler::reading::Reader;
use atomos_crash_handler::told::Told;
use atomos_syscall::io::{FdFlags, fcntl_setfd};
use atomos_syscall::process::{Gid, PidfdFlags, Uid, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

/// Where the test's program's text is mapped, in the process laid out.
pub(crate) const START: u64 = 0x5612_a000_0000;

/// A process of the test's own, its pidfd, and its /proc laid out -- and no
/// service besides journald's socket: the handler asks none.
pub(crate) struct Laid {
    pub(crate) child: Child,
    pub(crate) directory: tempfile::TempDir,
    pub(crate) journal: UnixDatagram,
}

impl Drop for Laid {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ =
            atomos_testkit::run::reaped(&mut self.child, atomos_testkit::timeout::Timeout::Answer);
    }
}

impl Laid {
    /// A sleeping child, and beside it a directory with `processes/<id>`
    /// empty and journald's socket.
    pub(crate) fn new() -> Self {
        let child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(
            directory
                .path()
                .join(format!("processes/{}/task", child.id())),
        )
        .expect("the process's directory");
        let journal =
            UnixDatagram::bind(directory.path().join("journal")).expect("journald's socket");
        Self {
            child,
            directory,
            journal,
        }
    }

    pub(crate) fn process(&self) -> PathBuf {
        self.directory
            .path()
            .join(format!("processes/{}", self.child.id()))
    }

    pub(crate) fn pid(&self) -> Pid {
        Pid::from_child(self.child.id()).expect("an ID")
    }

    /// Its thread's stat, dumping or not, at `instruction`.
    pub(crate) fn stat(&self, flags: u64, instruction: u64) {
        let thread = self.process().join(format!("task/{}", self.child.id()));
        std::fs::create_dir_all(&thread).expect("the thread's directory");
        std::fs::write(
            thread.join("stat"),
            format!(
                "{} (a (b)) S 1 2 3 0 -1 {flags} 0 0 0 0 1 0 0 0 20 0 1 0 5 6 7 8 9 10 11 12 \
                 {instruction} 0 0 0 0 0 0 0 17 1 0 0 0 0 0\n",
                self.child.id()
            ),
        )
        .expect("the stat");
    }

    /// The whole process as a crash leaves it: dumping at the test's
    /// program's offset 0x40 in its text's mapping, a library's, under an
    /// app's unit of user 1000's manager.
    pub(crate) fn crashed(&self) {
        self.stat(0x40_0240, START + 0x40);
        let program = std::env::current_exe().expect("the test's program");
        let process = self.process();
        std::os::unix::fs::symlink(&program, process.join("exe")).expect("exe");
        std::fs::write(
            process.join("maps"),
            format!(
                "{START:x}-{:x} r-xp 00000000 fd:01 7 /usr/lib/x86_64-linux-gnu/libz.so.1 \
                 (deleted)\n7f0000000000-7f0000001000 r--s 00000000 fd:02 9 /home/ada/a \
                 letter.txt\n",
                START + 0x1000
            ),
        )
        .expect("maps");
        std::fs::create_dir(process.join("map_files")).expect("map_files");
        std::os::unix::fs::symlink(
            &program,
            process.join(format!("map_files/{START:x}-{:x}", START + 0x1000)),
        )
        .expect("the mapped file");
        std::fs::write(
            process.join("cgroup"),
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.service\n",
        )
        .expect("cgroup");
    }

    /// journald's socket and the kernel's log beside it, which a test lays
    /// where it reads it.
    pub(crate) fn told(&self) -> Told {
        Told::to(
            &self.directory.path().join("journal"),
            &self.directory.path().join("kmsg"),
            NAME,
        )
    }

    pub(crate) fn roots(&self) -> Roots {
        Roots {
            processes: self.directory.path().join("processes"),
            descriptors: PathBuf::from("/proc/self/fdinfo"),
        }
    }

    /// The handler run with `words`, its status, and what journald was
    /// sent.
    pub(crate) fn run(&self, words: &[String], relinquish: Relinquish) -> (u8, String) {
        self.run_reading(words, relinquish, &helper(), DEADLINE)
    }

    /// The handler run with `words`, its reading helper `reader` and its
    /// `deadline`: its status, and what journald was sent.
    pub(crate) fn run_reading(
        &self,
        words: &[String],
        relinquish: Relinquish,
        reader: &Reader,
        deadline: Duration,
    ) -> (u8, String) {
        let status = started(
            words,
            &self.roots(),
            self.told(),
            relinquish,
            reader,
            deadline,
        );
        self.journal.set_nonblocking(true).expect("not blocking");
        let mut datagram = vec![0_u8; 64 * 1024];
        let said = self.journal.recv(&mut datagram).map_or_else(
            |_| String::new(),
            |length| String::from_utf8_lossy(&datagram[..length]).into_owned(),
        );
        (status, said)
    }

    /// The kernel's words for the child: `process`, its thread, `SIGSEGV`,
    /// user 1000, the pidfd at `descriptor`, and the handler's own account
    /// as the pattern names it ([`USER`], [`GROUP`]).
    pub(crate) fn words(&self, process: u32, descriptor: i32) -> Vec<String> {
        self.words_naming(process, descriptor, USER, GROUP)
    }

    /// The kernel's words, as [`Self::words`], with a pattern that names
    /// `user` and `group` the handler's own account's.
    pub(crate) fn words_naming(
        &self,
        process: u32,
        descriptor: i32,
        user: u32,
        group: u32,
    ) -> Vec<String> {
        [
            process.to_string(),
            self.child.id().to_string(),
            "11".to_owned(),
            "1000".to_owned(),
            descriptor.to_string(),
            user.to_string(),
            group.to_string(),
        ]
        .to_vec()
    }

    /// A pidfd of the child, handed over as the kernel hands it: not closed
    /// on exec, its number given away.
    pub(crate) fn handed(&self) -> i32 {
        let pidfd = pidfd_open(self.pid(), PidfdFlags::empty()).expect("a pidfd");
        fcntl_setfd(pidfd.as_fd(), FdFlags::empty()).expect("inheritable");
        pidfd.into_raw_fd()
    }
}

/// The handler's own account's user and group, as a test's pattern names
/// them: two numbers apart, so that one taken for the other shows.
pub(crate) const USER: u32 = 990;
pub(crate) const GROUP: u32 = 991;

/// The handler's giving up of its powers, stood in for: the test's process
/// keeps its own, which the other tests of this binary need, and the real
/// one is `tests/relinquished.rs`'s, in a process of its own. It refuses
/// any user and group but the handler's own account's.
pub(crate) fn relinquished(user: Uid, group: Gid) -> Result<(), Errno> {
    if (user.as_raw(), group.as_raw()) == (USER, GROUP) {
        Ok(())
    } else {
        Err(Errno::INVAL)
    }
}

/// The test's own program's build identifier, as the handler reads it.
pub(crate) fn own_build_id() -> String {
    let program = std::fs::File::open(std::env::current_exe().expect("the program"))
        .expect("the program's file");
    elf::read(&program)
        .expect("an ELF file")
        .build_id
        .expect("a build identifier")
}

pub(crate) fn holds(said: &str, lines: &[&str]) {
    for line in lines {
        assert!(said.contains(line), "{line:?} is not in\n{said}");
    }
}

/// The reading helper as the handler starts it on a machine, but from the
/// program this build made.
pub(crate) fn helper() -> Reader {
    Reader {
        path: PathBuf::from(env!("CARGO_BIN_EXE_atomos-crash-handler")),
        arguments: vec![OsString::from(atomos_crash_handler::reading::ARGUMENT)],
    }
}
