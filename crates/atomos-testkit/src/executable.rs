// SPDX-License-Identifier: Apache-2.0

//! An executable file a test puts in place -- a stand-in on a `PATH`, a
//! script a program is told to run -- written by a process of its own, so
//! that starting it never fails as busy (ETXTBSY).
//!
//! The hazard (rust-lang/rust#114554): a file written through a descriptor
//! of the test process is open for writing for as long as that descriptor
//! is. A test on another thread that starts a program in that time forks,
//! and its child carries a copy of every descriptor until it executes its
//! program -- `O_CLOEXEC`, which the standard library sets on every file it
//! opens, closes them only then. The kernel refuses to execute a file that
//! any process holds open for writing, so a program started from the file
//! in that window fails with "Text file busy". The failure is the harness's,
//! not the code's: a claim's script that could not start its stand-in reads
//! as a claim that does not hold.
//!
//! Of the ways out, one closes the window and the others narrow it or do
//! not reach it:
//!
//! - **Written by a child process** (this module). The test process never
//!   opens the file, so no fork of it can carry a descriptor of it; the
//!   writer is a process of its own that holds the file alone, and it has
//!   ended -- the file closed -- before this returns. Race-free by
//!   construction, whatever the other threads do: the guarantee is the
//!   argument, not a test. A test can show the hazard only where it
//!   happens, and a test that found the busy file, or failed to, by timing
//!   would be the very kind of verdict this module exists to remove -- so
//!   the hazard is shown held still, deterministically, and a run against
//!   live forks is a measurement, run by hand.
//! - `O_CLOEXEC` and a lock against concurrent forks: the descriptor is
//!   already `O_CLOEXEC`, and the window is the one between a fork and its
//!   exec, which that flag does not close. A lock helps only where every
//!   fork in the process takes it, and `std::process::Command`, which every
//!   test and every library under test forks through, takes none.
//! - Written under a temporary name, closed and renamed: a rename gives the
//!   file a new name, not a new inode, and the kernel's count of writers is
//!   the inode's. A child that inherited the descriptor before the rename
//!   still holds the same file open for writing after it -- the test of this
//!   module shows it busy under its new name.
//!
//! The writer is `install(1)` from GNU coreutils, at the path Debian
//! installs it, reading the contents from its standard input: one process,
//! no shell to quote for, any bytes -- a script or a program -- and the mode
//! given in the same step. It unlinks an existing file first, so a file
//! written over is a new inode, and a program still running from the old one
//! neither blocks the write nor sees it. It is given `-T`, so that the path
//! is the file itself: a directory there is refused, where `install` would
//! otherwise write into it under the name `stdin` and succeed.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

/// The writer: GNU coreutils' `install`, where Debian installs it, so that
/// no `PATH` decides which program writes.
const WRITER: &str = "/usr/bin/install";

/// Write `contents` to `path` as an executable file of mode `mode`, through
/// a process of its own, and return once that process has closed it.
///
/// A file already at `path` is replaced by a new one.
///
/// # Panics
///
/// If `mode` gives no one the right to execute the file, if the writer
/// cannot be started, or if it could not write the file -- its message
/// says why.
pub fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>, mode: u32) {
    let path = path.as_ref();
    assert!(
        mode & 0o111 != 0,
        "{} is to be executable, and mode {mode:o} lets no one execute it",
        path.display()
    );
    let mut writer = Command::new(WRITER)
        .arg("-T")
        .arg("-m")
        .arg(format!("{mode:o}"))
        .arg("/dev/stdin")
        .arg(path)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("/usr/bin/install starts");
    // Every byte handed over, and the pipe closed so that the writer reads
    // its end; a writer that ended early -- a directory not there -- closes
    // the pipe first, and what it said is the reason, not the pipe.
    let handed = writer
        .stdin
        .take()
        .expect("the writer's standard input, piped")
        .write_all(contents.as_ref());
    let ended = writer.wait_with_output().expect("the writer is waited for");
    assert!(
        ended.status.success() && handed.is_ok(),
        "{} was not written ({}, handed over: {handed:?}): {}",
        path.display(),
        ended.status,
        String::from_utf8_lossy(&ended.stderr).trim()
    );
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use super::write;
    use crate::timeout::Timeout;

    const SCRIPT: &[u8] = b"#!/bin/sh\nexit 0\n";

    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-executable-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// The pattern this module replaces: the file written and made
    /// executable through descriptors of the test process.
    fn written_in_process(path: &Path) {
        std::fs::write(path, SCRIPT).expect("written");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("executable");
    }

    /// Whether the program at `path` could be started: it ran and ended
    /// well, or the error it could not be started with.
    fn started(path: &Path) -> Result<(), std::io::Error> {
        let status = Command::new(path).status()?;
        assert!(
            status.success(),
            "{} ran and failed: {status}",
            path.display()
        );
        Ok(())
    }

    /// Raises its flag when dropped: when the test it guards returns, and
    /// when it panics.
    struct Raised<'flag>(&'flag AtomicBool);

    impl Drop for Raised<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    /// Threads that start programs while `test` runs, as the other tests of
    /// a test binary do, without pause. They stop however `test` ends: the
    /// scope waits for every thread before it passes a panic on, so a test
    /// that panicked and left them running would hang rather than fail.
    fn while_others_fork<T>(test: impl FnOnce() -> T) -> T {
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        Command::new("/bin/true").status().expect("true runs");
                    }
                });
            }
            let _stopped = Raised(&stop);
            test()
        })
    }

    #[test]
    #[should_panic(expected = "the guarded test failed")]
    fn a_test_that_panics_among_forks_fails_rather_than_hangs() {
        // Were the threads left running, this would never end: the test
        // binary's timeout, not this message, would be the verdict.
        while_others_fork(|| panic!("the guarded test failed"));
    }

    #[test]
    fn a_file_another_process_holds_open_for_writing_cannot_be_started_under_any_name() {
        // What a fork on another thread does, held still: a child with a
        // descriptor of the file open for writing. `cat` is given it as its
        // standard output and waits on its input, which this test closes.
        let temporary = directory();
        let path = temporary.path().join("program");
        written_in_process(&path);
        let mut holder = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .expect("opened"),
            )
            .spawn()
            .expect("cat runs");
        let refused = started(&path).expect_err("busy while another holds it");
        assert_eq!(
            refused.kind(),
            ErrorKind::ExecutableFileBusy,
            "{}",
            atomos_journal::said(&refused)
        );
        // A rename moves the name, not the file: still busy.
        let renamed = temporary.path().join("renamed");
        std::fs::rename(&path, &renamed).expect("renamed");
        let refused = started(&renamed).expect_err("busy under its new name");
        assert_eq!(
            refused.kind(),
            ErrorKind::ExecutableFileBusy,
            "{}",
            atomos_journal::said(&refused)
        );
        drop(holder.stdin.take());
        assert!(holder.wait().expect("cat ends").success());
        started(&renamed).expect("startable once nobody holds it");
    }

    #[test]
    #[ignore = "a measurement: run it with --ignored when whether the busy file still happens on a host is in question"]
    fn a_file_written_in_process_while_others_fork_is_found_busy() {
        // Each round writes the file afresh and starts it at once, as the
        // tests did. Whether one of them finds it busy within the strictest
        // timeout is a matter of timing -- the CPUs, the load, an
        // instrumented build -- so this measures the hazard on the host it
        // runs on; no stage asserts it.
        let temporary = directory();
        let busy = while_others_fork(|| {
            let deadline = Instant::now() + Timeout::Answer.duration();
            let mut round = 0_u32;
            while Instant::now() < deadline {
                let path = temporary.path().join(format!("program-{round}"));
                written_in_process(&path);
                match started(&path) {
                    Err(error) if error.kind() == ErrorKind::ExecutableFileBusy => {
                        return Some(round);
                    }
                    other => other.expect("started, or busy"),
                }
                round += 1;
            }
            None
        });
        assert!(
            busy.is_some(),
            "never busy within {:?}: the hazard is not reproduced on this host",
            Timeout::Answer.duration()
        );
    }

    #[test]
    fn a_file_written_by_the_helper_starts_while_others_fork() {
        // The helper at work beside forking threads, as the tests use it.
        // That it is never found busy is not shown by these rounds -- the
        // in-process pattern passes as many, as often -- but follows from
        // the construction: this process never holds the file open.
        let temporary = directory();
        while_others_fork(|| {
            for round in 0..200 {
                let path = temporary.path().join(format!("program-{round}"));
                write(&path, SCRIPT, 0o755);
                started(&path).unwrap_or_else(|error| {
                    panic!("round {round}: {}", atomos_journal::said(&error))
                });
            }
        });
    }

    #[test]
    fn the_file_has_the_contents_and_the_mode_and_replaces_what_was_there() {
        let temporary = directory();
        let path = temporary.path().join("program");
        std::fs::write(&path, b"what was there").expect("written");
        let before = std::fs::metadata(&path).expect("there");
        let program: Vec<u8> = (0..=255).collect();
        write(&path, &program, 0o4750);
        let after = std::fs::metadata(&path).expect("there");
        assert_eq!(std::fs::read(&path).expect("read"), program, "any bytes");
        assert_eq!(after.permissions().mode() & 0o7777, 0o4750);
        assert_ne!(
            std::os::unix::fs::MetadataExt::ino(&after),
            std::os::unix::fs::MetadataExt::ino(&before),
            "a new file, not the old one written over"
        );
    }

    #[test]
    #[should_panic(expected = "mode 644 lets no one execute it")]
    fn a_mode_without_an_execute_bit_is_refused() {
        let temporary = directory();
        write(temporary.path().join("data"), SCRIPT, 0o644);
    }

    #[test]
    #[should_panic(expected = "install: cannot overwrite directory")]
    fn a_directory_at_the_path_is_refused_not_written_into() {
        let temporary = directory();
        let path = temporary.path().join("program");
        std::fs::create_dir(&path).expect("a directory");
        write(&path, SCRIPT, 0o755);
    }

    #[test]
    #[should_panic(expected = "install: cannot create regular file")]
    fn a_file_that_cannot_be_written_says_what_the_writer_said() {
        let temporary = directory();
        write(temporary.path().join("absent/program"), SCRIPT, 0o755);
    }
}
