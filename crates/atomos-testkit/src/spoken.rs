// SPDX-License-Identifier: Apache-2.0

//! A program a test speaks to over descriptors of its own -- a browser over
//! its debugging protocol's pipe at 3 and 4, as the release document's
//! Chromium oracle speaks to it -- started by `pidfd_spawn(3)` with those
//! descriptors at the numbers the program reads them at and nothing else
//! of the test's, which std's `Command` cannot hand it, and killed and
//! reaped when it is dropped.

use std::ffi::CStr;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};

use atomos_syscall::process::ChildStatus;
use atomos_syscall::spawn::Descriptor;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Signal, WaitIdOptions};

use crate::run::watched;
use crate::timeout::Timeout;

/// A program a test speaks to over descriptors of the test's own at
/// numbers of the program's -- a browser over its debugging protocol's
/// pipe at 3 and 4 -- which std's `Command` cannot hand it: started by
/// `pidfd_spawn(3)` with those descriptors and nothing else of the
/// test's, and killed and reaped when dropped, if it has not
/// [ended](Spoken::ended) before.
#[derive(Debug)]
pub struct Spoken {
    /// Its pidfd.
    process: OwnedFd,
    /// Whether it was reaped.
    reaped: bool,
}

impl Spoken {
    /// The program at `arguments[0]` started with `arguments` -- the first
    /// its name -- `environment` and `descriptors` alone.
    ///
    /// # Errors
    ///
    /// What `pidfd_spawn(3)` answered: [`Errno::INVAL`] for no arguments or
    /// a number given twice, [`Errno::NOENT`] or [`Errno::ACCESS`] for a
    /// program that is not there or may not be executed.
    #[expect(
        clippy::disallowed_methods,
        reason = "pidfd_spawn, the one way a test's program is handed descriptors of the test's own at numbers of its own (ci/owners.tsv)"
    )]
    pub fn started(
        arguments: &[&CStr],
        environment: &[&CStr],
        descriptors: &[Descriptor<'_>],
    ) -> Result<Self, Errno> {
        let program = arguments.first().ok_or(Errno::INVAL)?;
        atomos_syscall::spawn::pidfd_spawn(
            program,
            arguments,
            environment,
            descriptors,
            atomos_syscall::spawn::ProcessGroup::Inherited,
            atomos_syscall::signal::SignalSet::empty(),
        )
        .map(|process| Self {
            process,
            reaped: false,
        })
    }

    /// Its pidfd, readable once it has ended (`pidfd_open(2)`).
    #[must_use]
    pub fn process(&self) -> BorrowedFd<'_> {
        self.process.as_fd()
    }

    /// Whether it ended by itself within `within`, waited for on its
    /// pidfd and killed where it did not; reaped either way.
    pub fn ended(&mut self, within: Timeout) -> bool {
        let process = &self.process;
        let waited = watched(process.as_fd(), within, || {
            atomos_syscall::process::waitid_pidfd(process, WaitIdOptions::EXITED)
        });
        self.reaped = matches!(waited, Ok(Ok(Some(_))));
        matches!(waited, Ok(Ok(Some(ChildStatus::Exited(_)))))
    }
}

impl Drop for Spoken {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = atomos_syscall::process::pidfd_send_signal(&self.process, Signal::KILL);
            let _ = atomos_syscall::process::waitid_pidfd(&self.process, WaitIdOptions::EXITED);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;

    use atomos_syscall::spawn::Descriptor;
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::WaitIdOptions;

    use super::Spoken;
    use crate::timeout::Timeout;

    /// A spoken program holds the descriptors it is handed at the numbers
    /// it is handed them at: `cat` reads its descriptor 3, the read end of
    /// a pipe the test wrote, and says it on its 1, the write end of
    /// another; it ends by itself, and is reaped.
    #[test]
    fn a_spoken_program_holds_its_descriptors_at_their_numbers() {
        use std::io::Read as _;

        let (given, mut giving) = std::io::pipe().expect("a pipe to give");
        let (mut said, saying) = std::io::pipe().expect("a pipe to hear");
        giving.write_all(b"said\n").expect("written");
        drop(giving);
        let mut program = Spoken::started(
            &[c"/bin/cat", c"/dev/fd/3"],
            &[],
            &[
                Descriptor {
                    source: given.as_fd(),
                    number: 3,
                },
                Descriptor {
                    source: saying.as_fd(),
                    number: 1,
                },
            ],
        )
        .expect("started");
        drop(saying);
        let mut heard = String::new();
        said.read_to_string(&mut heard).expect("heard");
        assert_eq!(heard, "said\n");
        assert!(program.ended(Timeout::Start));
    }

    /// A spoken program that has not ended is killed and reaped when it is
    /// dropped: its pidfd, kept beyond it, names no child to wait for.
    #[test]
    fn a_spoken_program_dropped_is_killed_and_reaped() {
        let program = Spoken::started(&[c"/bin/sleep", c"600"], &[], &[]).expect("started");
        let kept = program
            .process()
            .try_clone_to_owned()
            .expect("its pidfd kept");
        drop(program);
        assert_eq!(
            atomos_syscall::process::waitid_pidfd(
                &kept,
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG
            ),
            Err(Errno::CHILD)
        );
    }

    /// A spoken program without arguments has no program to start, and is
    /// refused before anything is.
    #[test]
    fn a_spoken_program_without_arguments_is_refused() {
        assert_eq!(Spoken::started(&[], &[], &[]).map(drop), Err(Errno::INVAL));
    }
}
