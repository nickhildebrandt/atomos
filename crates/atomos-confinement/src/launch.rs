// SPDX-License-Identifier: Apache-2.0

//! A helper started by its parent (decision 0139): the one place a program
//! of the atomos Desktop starts another, CONTRIBUTING §3's clause for this
//! mechanism.
//!
//! The helper is the file at an absolute path -- one of the image's own
//! programs, never found along a `PATH` -- started by `pidfd_spawn(3)`. Its
//! table of descriptors is the map it is given and nothing else; its
//! environment is the one its parent writes, whole, and nothing of the
//! parent's own; it starts with no signal blocked and every signal's
//! action the default. A confined helper is ended when the thread that
//! started it ends (`layers::limit_resources`), so that no orphan computes
//! on; so every helper is started from one thread of the launcher's own,
//! which lives as long as the process -- whichever thread asks, a pool's
//! that a moment later retires among them -- and the helper ends with its
//! parent process, never with the thread that asked. Its parent holds a pidfd of it, which
//! names it whatever reuses its ID, and by which it is waited for and
//! ended: a helper is ended by `SIGKILL` -- the way a parent cancels its
//! work -- and a [`Helper`] dropped ends its helper and waits for it, so
//! that none outlives the value that started it and none is left a zombie.
//! A wait a signal interrupts is made again. A helper the kernel cannot
//! end at once -- one in an uninterruptible wait on a device -- holds its
//! drop until it can.

use std::ffi::{CString, OsStr, OsString};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{ChildStatus, pidfd_send_signal, waitid_pidfd};
use atomos_syscall::spawn::{Descriptor, pidfd_spawn};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Signal, WaitIdOptions};

/// A helper that could not be started, waited for or ended.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The program's path is not absolute.
    #[error(
        "the helper {path:?} is no absolute path: a helper is a file of the image, never looked for"
    )]
    Relative {
        /// The path.
        path: String,
    },
    /// A path, an argument or a variable holds a NUL, which no C string
    /// can.
    #[error("an argument or a variable of the helper {path:?} holds a NUL")]
    Nul {
        /// The program's path.
        path: String,
    },
    /// The helper could not be started.
    #[error("the helper {path:?} could not be started")]
    Start {
        /// The program's path.
        path: String,
        /// Why.
        #[source]
        source: Errno,
    },
    /// The helper's descriptors could not be copied for the thread that
    /// starts it.
    #[error("the helper's descriptors could not be copied")]
    Copied(#[source] std::io::Error),
    /// The thread helpers are started from could not be made.
    #[error("the thread helpers are started from could not be made")]
    Thread(#[source] std::io::Error),
    /// The thread helpers are started from is gone.
    #[error("the thread helpers are started from is gone")]
    Gone,
    /// The helper could not be waited for.
    #[error("the helper could not be waited for")]
    Wait(#[source] Errno),
    /// The helper could not be ended.
    #[error("the helper could not be ended")]
    End(#[source] Errno),
}

/// A helper as its parent starts it.
#[derive(Debug, Clone, Copy)]
pub struct Program<'a> {
    /// Its file, by an absolute path.
    pub path: &'a Path,
    /// Its arguments after its name, which is its path.
    pub arguments: &'a [&'a OsStr],
    /// Its descriptors: the parent's, each at the number the helper holds
    /// it at, and no other.
    pub descriptors: &'a [(BorrowedFd<'a>, RawFd)],
    /// Its environment, whole: each `NAME=value`, and nothing of the
    /// parent's own.
    pub environment: &'a [&'a OsStr],
}

/// A helper as the thread that starts it holds it: its own copy of each
/// part, as that thread outlives the call that was handed them.
#[derive(Debug)]
pub(crate) struct Owned {
    path: PathBuf,
    arguments: Vec<OsString>,
    environment: Vec<OsString>,
    descriptors: Vec<(OwnedFd, RawFd)>,
}

impl Owned {
    /// `program`, its descriptors copied.
    pub(crate) fn of(program: &Program<'_>) -> Result<Self, std::io::Error> {
        let descriptors = program
            .descriptors
            .iter()
            .map(|&(source, number)| source.try_clone_to_owned().map(|copy| (copy, number)))
            .collect::<Result<_, _>>();
        descriptors.map(|descriptors| Self {
            path: program.path.to_path_buf(),
            arguments: program
                .arguments
                .iter()
                .map(|&argument| argument.to_owned())
                .collect(),
            environment: program
                .environment
                .iter()
                .map(|&variable| variable.to_owned())
                .collect(),
            descriptors,
        })
    }

    /// The helper started by the calling thread, and the copies of its
    /// descriptors closed at once: an end of a channel held here would keep
    /// the parent from ever reading its end.
    pub(crate) fn started(self) -> Result<Helper, Error> {
        let arguments: Vec<&OsStr> = self.arguments.iter().map(OsString::as_os_str).collect();
        let environment: Vec<&OsStr> = self.environment.iter().map(OsString::as_os_str).collect();
        let descriptors: Vec<(BorrowedFd<'_>, RawFd)> = self
            .descriptors
            .iter()
            .map(|(copy, number)| (copy.as_fd(), *number))
            .collect();
        started_here(&Program {
            path: &self.path,
            arguments: &arguments,
            descriptors: &descriptors,
            environment: &environment,
        })
    }
}

/// `program` started by the calling thread, its parent from now on.
fn started_here(program: &Program<'_>) -> Result<Helper, Error> {
    let path = program.path.to_string_lossy().into_owned();
    if !program.path.is_absolute() {
        return Err(Error::Relative { path });
    }
    let string = |text: &OsStr| CString::new(text.as_bytes());
    let mut strings = vec![string(program.path.as_os_str())];
    strings.extend(program.arguments.iter().map(|argument| string(argument)));
    let strings: Vec<CString> = strings
        .into_iter()
        .collect::<Result<_, _>>()
        .map_err(|_| Error::Nul { path: path.clone() })?;
    let environment: Vec<CString> = program
        .environment
        .iter()
        .map(|variable| string(variable))
        .collect::<Result<_, _>>()
        .map_err(|_| Error::Nul { path: path.clone() })?;
    let arguments: Vec<&std::ffi::CStr> = strings.iter().map(CString::as_c_str).collect();
    let environment: Vec<&std::ffi::CStr> = environment.iter().map(CString::as_c_str).collect();
    let descriptors: Vec<Descriptor<'_>> = program
        .descriptors
        .iter()
        .map(|&(source, number)| Descriptor { source, number })
        .collect();
    let process = pidfd_spawn(arguments[0], &arguments, &environment, &descriptors)
        .map_err(|source| Error::Start { path, source })?;
    Ok(Helper {
        process,
        ended: None,
    })
}

/// What the starting thread is asked: a helper, and where to answer.
type Request = (Owned, Sender<Result<Helper, Error>>);

/// The way to the thread every helper is started from, once it is made.
static STARTER: Mutex<Option<Sender<Request>>> = Mutex::new(None);

/// The way to the starting thread, made the first time it is asked for.
fn starter() -> Result<Sender<Request>, Error> {
    let mut held = STARTER.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(sender) = held.as_ref() {
        return Ok(sender.clone());
    }
    let (sender, requests) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("atomos-helpers".to_owned())
        .spawn(move || serve(&requests))
        .map_err(Error::Thread)?;
    Ok(held.insert(sender).clone())
}

/// The starting thread's work, for as long as the process lives: each
/// helper asked for started and handed back.
fn serve(requests: &Receiver<Request>) {
    for (owned, answer) in requests {
        let _ = answer.send(owned.started());
    }
}

/// What a starting thread that is gone, or its answer that never came, is
/// said as.
fn gone<T>(_: T) -> Error {
    Error::Gone
}

/// A started helper, ended and waited for when dropped.
#[derive(Debug)]
pub struct Helper {
    process: OwnedFd,
    ended: Option<ChildStatus>,
}

impl Helper {
    /// `program` started, by the thread every helper is started from.
    ///
    /// # Errors
    ///
    /// [`Error::Relative`] and [`Error::Nul`] before anything is started;
    /// [`Error::Start`] with what the C library answered -- a file that is
    /// not there or may not be executed, a number twice in the map;
    /// [`Error::Copied`], [`Error::Thread`] or [`Error::Gone`] where the
    /// starting thread could not be handed the program.
    pub fn start(program: &Program<'_>) -> Result<Self, Error> {
        let owned = Owned::of(program).map_err(Error::Copied)?;
        let (answer, answered) = std::sync::mpsc::channel();
        starter()?.send((owned, answer)).map_err(gone)?;
        answered.recv().map_err(gone)?
    }

    /// Its pidfd, which names it for as long as the helper value lives.
    #[must_use]
    pub fn pidfd(&self) -> BorrowedFd<'_> {
        self.process.as_fd()
    }

    /// How it ended, once it has, waiting `within` at most -- for as long as
    /// it takes where `within` reaches past the clock's end: `None` where it
    /// still runs then.
    ///
    /// # Errors
    ///
    /// [`Error::Wait`], with what the kernel answered.
    pub fn wait_within(&mut self, within: Duration) -> Result<Option<ChildStatus>, Error> {
        if let Some(ended) = self.ended {
            return Ok(Some(ended));
        }
        let deadline = Instant::now().checked_add(within);
        loop {
            let ended = again(|| {
                waitid_pidfd(&self.process, WaitIdOptions::EXITED | WaitIdOptions::NOHANG)
            })
            .map_err(Error::Wait)?;
            if ended.is_some() {
                self.ended = ended;
                return Ok(ended);
            }
            let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
            if left.is_some_and(|left| left.is_zero()) {
                return Ok(None);
            }
            let left = left.map(|left| Timespec {
                tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: i64::from(left.subsec_nanos()),
            });
            let mut ready = [PollFd::new(&self.process, PollFlags::IN)];
            again(|| poll(&mut ready, left.as_ref())).map_err(Error::Wait)?;
        }
    }

    /// The helper ended by `SIGKILL`, and waited for: how it ended, which
    /// is by the signal unless it had ended before.
    ///
    /// # Errors
    ///
    /// [`Error::End`] or [`Error::Wait`], with what the kernel answered.
    pub fn end(&mut self) -> Result<ChildStatus, Error> {
        if let Some(ended) = self.ended {
            return Ok(ended);
        }
        // One that ended by itself and is not waited for yet is still
        // there to be signalled, to no effect.
        pidfd_send_signal(&self.process, Signal::KILL).map_err(Error::End)?;
        let ended = again(|| waitid_pidfd(&self.process, WaitIdOptions::EXITED))
            .map_err(Error::Wait)?
            .ok_or(Error::Wait(Errno::CHILD))?;
        self.ended = Some(ended);
        Ok(ended)
    }
}

/// `call` made again for as long as a signal interrupts it (`EINTR`), so
/// that a signal the parent handles neither fails a wait nor leaves a
/// helper unwaited for.
fn again<T>(mut call: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        match call() {
            Err(Errno::INTR) => {}
            answered => return answered,
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        // Nothing to say it to: a helper the kernel would not end or let be
        // waited for is gone with its pidfd, and its parent's error, if
        // any, is the one the parent said.
        let _ = self.end();
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::io::Read as _;
    use std::os::fd::AsFd as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;
    use std::time::Duration;

    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;
    use atomos_testkit::timeout::Timeout;

    use super::{Error, Helper, Program, again, gone};

    #[test]
    fn a_wait_a_signal_interrupts_is_made_again_and_any_other_answer_is_kept() {
        let mut answers = vec![Ok(5), Err(Errno::INTR), Err(Errno::INTR)];
        assert_eq!(again(|| answers.pop().expect("an answer")), Ok(5));
        assert_eq!(answers, Vec::<Result<u8, Errno>>::new());
        assert_eq!(again(|| Err::<u8, _>(Errno::CHILD)), Err(Errno::CHILD));
    }

    /// A program of the system's, as a helper of the test's.
    fn program<'a>(path: &'a str, arguments: &'a [&'a OsStr]) -> Program<'a> {
        Program {
            path: Path::new(path),
            arguments,
            descriptors: &[],
            environment: &[],
        }
    }

    #[test]
    fn a_helper_is_started_with_its_arguments_and_descriptors_and_waited_for() {
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        // Its environment is the one written, and nothing of the test's: the
        // shell's `$HOME` is unset.
        let arguments = [
            OsStr::new("-c"),
            OsStr::new("echo \"$0 $1 [$HOME] $WHO\"; exit 3"),
            OsStr::new("first"),
            OsStr::new("second"),
        ];
        let mut helper = Helper::start(&Program {
            path: Path::new("/bin/sh"),
            arguments: &arguments,
            descriptors: &[(theirs.as_fd(), 1)],
            environment: &[OsStr::new("WHO=a helper")],
        })
        .expect("started");
        drop(theirs);
        let mut said = String::new();
        ours.read_to_string(&mut said).expect("read");
        assert_eq!(said, "first second [] a helper\n");
        let ended = helper
            .wait_within(Timeout::Start.duration())
            .expect("waited");
        assert_eq!(ended, Some(ChildStatus::Exited(3)));
        // Asked again, the same answer, and ending it ends nothing.
        assert_eq!(helper.wait_within(Duration::ZERO).expect("waited"), ended);
        assert_eq!(helper.end().expect("ended"), ChildStatus::Exited(3));
    }

    #[test]
    fn a_helper_still_working_is_waited_for_until_the_deadline_and_then_ended() {
        let arguments = [OsStr::new("60")];
        let mut helper = Helper::start(&program("/bin/sleep", &arguments)).expect("started");
        assert_eq!(helper.wait_within(Duration::ZERO).expect("waited"), None);
        assert_eq!(
            helper.end().expect("ended"),
            ChildStatus::Killed(Signal::KILL)
        );
        assert_eq!(
            helper.end().expect("ended"),
            ChildStatus::Killed(Signal::KILL)
        );
        // One that ended by itself is waited for, its own status kept.
        let mut done = Helper::start(&program("/bin/true", &[])).expect("started");
        let pidfd = done.pidfd();
        let mut ready = [atomos_syscall::event::PollFd::new(
            &pidfd,
            atomos_syscall::event::PollFlags::IN,
        )];
        atomos_syscall::event::poll(&mut ready, None).expect("it ended");
        // A wait that reaches past the clock's end is a wait without one.
        assert_eq!(
            done.wait_within(Duration::MAX).expect("waited"),
            Some(ChildStatus::Exited(0))
        );
        assert_eq!(done.end().expect("ended"), ChildStatus::Exited(0));
    }

    #[test]
    fn a_dropped_helper_is_ended_and_left_no_zombie() {
        let arguments = [OsStr::new("60")];
        let helper = Helper::start(&program("/bin/sleep", &arguments)).expect("started");
        let process = helper.pidfd().try_clone_to_owned().expect("a copy");
        drop(helper);
        // Waited for already: it is nobody's child any more.
        assert_eq!(
            atomos_syscall::process::waitid_pidfd(
                &process,
                atomos_syscall_process::process::WaitIdOptions::EXITED
            ),
            Err(Errno::CHILD)
        );
    }

    #[test]
    fn a_helper_that_cannot_be_started_is_said() {
        let relative = Helper::start(&program("bin/true", &[]));
        assert!(
            matches!(relative, Err(Error::Relative { .. })),
            "{relative:?}"
        );
        let nul = [OsStr::from_bytes(b"a\0b")];
        let refused = Helper::start(&program("/bin/true", &nul));
        assert!(matches!(refused, Err(Error::Nul { .. })), "{refused:?}");
        let refused = Helper::start(&Program {
            environment: &nul,
            ..program("/bin/true", &[])
        });
        assert!(matches!(refused, Err(Error::Nul { .. })), "{refused:?}");
        let missing = Helper::start(&program("/nonexistent/atomos-helper", &[]));
        assert!(
            matches!(
                missing,
                Err(Error::Start {
                    source: Errno::NOENT,
                    ..
                })
            ),
            "{missing:?}"
        );
        for (error, said) in [
            (
                Error::Relative {
                    path: "bin/true".to_owned(),
                },
                "the helper \"bin/true\" is no absolute path: a helper is a file of the image, never looked for",
            ),
            (
                Error::Nul {
                    path: "/bin/true".to_owned(),
                },
                "an argument or a variable of the helper \"/bin/true\" holds a NUL",
            ),
            (
                Error::Start {
                    path: "/x".to_owned(),
                    source: Errno::NOENT,
                },
                "the helper \"/x\" could not be started",
            ),
            (
                Error::Wait(Errno::CHILD),
                "the helper could not be waited for",
            ),
            (Error::End(Errno::PERM), "the helper could not be ended"),
            (
                Error::Copied(std::io::ErrorKind::Other.into()),
                "the helper's descriptors could not be copied",
            ),
            (
                Error::Thread(std::io::ErrorKind::Other.into()),
                "the thread helpers are started from could not be made",
            ),
            (Error::Gone, "the thread helpers are started from is gone"),
            (
                gone(std::sync::mpsc::RecvError),
                "the thread helpers are started from is gone",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
    }
}
