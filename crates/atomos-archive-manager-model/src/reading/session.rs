// SPDX-License-Identifier: GPL-3.0-or-later

//! One archive reader, as the engine holds it: the helper started with the
//! archive and its end of the channel, each message sent and each answer
//! waited for, and the helper ended by `SIGKILL` -- when its work is
//! stopped, when it says nothing for longer than its deadline, when it
//! answers out of turn, and when the archive it reads is closed (decision
//! 0139).

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_confinement::launch::{self, Helper, Program};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{AddressFamily, RecvFlags, SendFlags, SocketType, recv, sendmsg};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::control::Control;
use crate::protocol::{Answer, MAXIMUM_CHOSEN, MAXIMUM_MESSAGE, Malformed, Request};

/// How long a reader may say nothing while the engine waits for it, by
/// default: thirty seconds, decision 0114's amendment's deadline of no
/// progress. A reader that reads on sends a message at least every
/// mebibyte of the archive it reads, so that only one stuck -- in a loop
/// a hostile archive set, or stopped -- comes near it.
pub const QUIET: Duration = Duration::from_secs(30);

/// How often a wait looks at its operation's cancel flag: the longest a
/// person's Stop waits before the reader is ended.
const TICK: Duration = Duration::from_millis(50);

/// The archive reader the engine starts: its program, an absolute path,
/// and how long it may say nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reader {
    /// The program.
    program: PathBuf,
    /// How long it may say nothing while it is waited for.
    quiet: Duration,
}

impl Reader {
    /// The reader at `program`, which may say nothing for [`QUIET`].
    #[must_use]
    pub fn at(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            quiet: QUIET,
        }
    }

    /// The reader, which may say nothing for `quiet`.
    #[must_use]
    pub fn quiet_for(mut self, quiet: Duration) -> Self {
        self.quiet = quiet;
        self
    }
}

/// Why an archive reader failed the engine: never what the archive is,
/// which the reader answers as a [`crate::protocol::Failure`], but the helper
/// itself.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The reader could not be started.
    #[error("the archive reader could not be started")]
    Start(#[source] launch::Error),
    /// Its channel could not be made, written or read.
    #[error("the archive reader's channel failed")]
    Channel(#[source] Errno),
    /// It said nothing for longer than its deadline, and was ended.
    #[error("the archive reader said nothing for {quiet:?}, and was ended")]
    Deadline {
        /// The deadline.
        quiet: Duration,
    },
    /// It ended, or closed its channel, before its answer was whole: a
    /// limit or its filter ended it, or it crashed.
    #[error("the archive reader ended before it answered: {}", Ending(*.status))]
    Ended {
        /// How it ended.
        status: ChildStatus,
    },
    /// It could not be waited for or ended.
    #[error("the archive reader could not be waited for or ended")]
    Ending(#[source] launch::Error),
    /// Its answer does not read.
    #[error("the archive reader's answer does not read")]
    Malformed(#[source] Malformed),
    /// Its answer reads, and is not one it may give then.
    #[error("the archive reader answered out of turn: {said}")]
    OutOfTurn {
        /// What was wrong with it.
        said: &'static str,
    },
}

/// How a helper ended, as an error says it.
#[derive(Debug, Clone, Copy)]
struct Ending(ChildStatus);

impl fmt::Display for Ending {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ChildStatus::Exited(code) => write!(formatter, "it exited with {code}"),
            ChildStatus::Killed(signal) => {
                write!(formatter, "signal {} ended it", signal.as_raw())
            }
            ChildStatus::Dumped(signal) => {
                write!(formatter, "signal {} ended it with a dump", signal.as_raw())
            }
        }
    }
}

/// What waiting for an answer ended with, where it is no answer.
#[derive(Debug)]
pub(crate) enum Interrupted {
    /// The operation was stopped, and the reader ended.
    Cancelled,
    /// The reader failed.
    Failed(Failure),
}

impl From<Failure> for Interrupted {
    fn from(failure: Failure) -> Self {
        Self::Failed(failure)
    }
}

/// A started reader of one archive: the helper and the engine's end of
/// their channel. Dropped, it ends the helper and waits for it.
pub(crate) struct Session {
    /// The helper.
    helper: Helper,
    /// The engine's end of the channel: a `SOCK_SEQPACKET` socket.
    channel: OwnedFd,
    /// How long it may say nothing.
    quiet: Duration,
    /// The last message received, in the first `filled` bytes.
    buffer: Vec<u8>,
    /// How much of `buffer` the last message filled.
    filled: usize,
    /// Where its next answer not yet taken starts.
    at: usize,
    /// Where the data of the last [`Answer::Data`] taken lies in `buffer`.
    data: Range<usize>,
}

impl fmt::Debug for Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Session")
            .field("helper", &self.helper)
            .field("quiet", &self.quiet)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// The reader `reader` started on `archive`: handed the archive as
    /// descriptor 0, read-only, its end of the channel as 1 and the
    /// engine's standard error as 2, where a reader that could not confine
    /// itself says why; and an environment of nothing of the program's but
    /// where a build measured for coverage counts (decision 0139,
    /// "Coverage").
    #[expect(
        clippy::disallowed_methods,
        reason = "the engine's standard error is handed to the confined reader as its descriptor 2, where it says why it could not confine itself: a channel handed to a child (CONTRIBUTING.md §6b)"
    )]
    pub(crate) fn start(reader: &Reader, archive: &File) -> Result<Self, Failure> {
        let (channel, theirs) =
            atomos_syscall::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)
                .map_err(Failure::Channel)?;
        let environment = environment();
        let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
        let standard_error = io::stderr();
        let helper = Helper::start(&Program {
            path: &reader.program,
            arguments: &[],
            descriptors: &[
                (archive.as_fd(), 0),
                (theirs.as_fd(), 1),
                (standard_error.as_fd(), 2),
            ],
            environment: &environment,
        })
        .map_err(Failure::Start)?;
        Ok(Self {
            helper,
            channel,
            quiet: reader.quiet,
            buffer: vec![0; MAXIMUM_MESSAGE],
            filled: 0,
            at: 0,
            data: 0..0,
        })
    }

    /// `request` sent: a Choose too long for one message is sent as
    /// several. A reader that takes none of it for its deadline, or Stop,
    /// ends it, as a wait for an answer does.
    pub(crate) fn send(&mut self, request: &Request, control: &Control) -> Result<(), Interrupted> {
        if let Request::Choose { positions } = request {
            for part in positions.chunks(MAXIMUM_CHOSEN) {
                self.sent(
                    &Request::Choose {
                        positions: part.to_vec(),
                    },
                    control,
                )?;
            }
            return Ok(());
        }
        self.sent(request, control)
    }

    /// One message sent, once the channel has room for it. A reader that
    /// is gone is found so by the wait for its answer, which says how it
    /// ended: the send's own error says less.
    fn sent(&mut self, request: &Request, control: &Control) -> Result<(), Interrupted> {
        let message = request.bytes();
        let deadline = Instant::now().checked_add(self.quiet);
        let flags = SendFlags::NOSIGNAL | SendFlags::DONTWAIT;
        loop {
            match retry_on_intr(|| sendmsg(&self.channel, &message, &[], flags)) {
                // Sent, or refused by a channel the reader closed: the next
                // answer waited for finds it ended, and says how.
                Ok(_) | Err(Errno::PIPE | Errno::CONNRESET) => return Ok(()),
                Err(Errno::AGAIN) => self.waited(deadline, control, PollFlags::OUT)?,
                Err(error) => return Err(Failure::Channel(error).into()),
            }
        }
    }

    /// The reader's next answer, waited for until it comes, its deadline
    /// passes or `control` is cancelled -- the latter two end the reader.
    /// It is read where its message was received, an [`Answer::Data`]
    /// borrowing its bytes from it: [`Session::data`] holds them on until
    /// the next answer is taken.
    pub(crate) fn receive(&mut self, control: &Control) -> Result<Answer<'_>, Interrupted> {
        let deadline = Instant::now().checked_add(self.quiet);
        loop {
            self.stopped(control)?;
            if self.at < self.filled {
                let answer = Answer::read_at(&self.buffer[..self.filled], &mut self.at)
                    .map_err(Failure::Malformed)?;
                if let Answer::Data(bytes) = &answer {
                    self.data = self.at - bytes.len()..self.at;
                }
                return Ok(answer);
            }
            // A message that waits is taken at once: a reader that runs
            // ahead of the engine costs one call a message, not two.
            let flags = RecvFlags::TRUNC | RecvFlags::DONTWAIT;
            let (put, came) = match retry_on_intr(|| recv(&self.channel, &mut self.buffer, flags)) {
                Ok(received) => received,
                Err(Errno::AGAIN) => {
                    self.waited(deadline, control, PollFlags::IN)?;
                    continue;
                }
                // Closed with a request unread: as closed.
                Err(Errno::CONNRESET) => (0, 0),
                Err(error) => return Err(Failure::Channel(error).into()),
            };
            if came == 0 {
                // Closed: it ended, or ends at once.
                let status = self.helper.end().map_err(Failure::Ending)?;
                return Err(Failure::Ended { status }.into());
            }
            if came > put {
                return Err(Failure::Malformed(Malformed::Length { length: came }).into());
            }
            self.filled = put;
            self.at = 0;
        }
    }

    /// The data of the last [`Answer::Data`] taken, where its message was
    /// received.
    pub(crate) fn data(&self) -> &[u8] {
        &self.buffer[self.data.clone()]
    }

    /// Whether every answer received was taken: what follows a request's
    /// last answer in its message is out of turn.
    pub(crate) fn answered_all(&self) -> bool {
        self.at == self.filled
    }

    /// The reader ended where `control` was cancelled.
    fn stopped(&mut self, control: &Control) -> Result<(), Interrupted> {
        if control.is_cancelled() {
            self.helper.end().map_err(Failure::Ending)?;
            return Err(Interrupted::Cancelled);
        }
        Ok(())
    }

    /// A tick's wait at most for the channel to be `ready`, within the
    /// `deadline`: the reader ended where `control` was cancelled or the
    /// deadline passed.
    fn waited(
        &mut self,
        deadline: Option<Instant>,
        control: &Control,
        ready: PollFlags,
    ) -> Result<(), Interrupted> {
        self.stopped(control)?;
        let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        if left == Some(Duration::ZERO) {
            self.helper.end().map_err(Failure::Ending)?;
            return Err(Failure::Deadline { quiet: self.quiet }.into());
        }
        let wait = left.map_or(TICK, |left| left.min(TICK));
        let timeout = Timespec {
            tv_sec: i64::try_from(wait.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(wait.subsec_nanos()),
        };
        retry_on_intr(|| poll(&mut [PollFd::new(&self.channel, ready)], Some(&timeout)))
            .map_err(Failure::Channel)?;
        Ok(())
    }
}

/// The helper's environment: where a build measured for coverage counts,
/// if anywhere, and nothing else.
fn environment() -> Vec<OsString> {
    std::env::var_os("LLVM_PROFILE_FILE")
        .map(|file| {
            let mut variable = OsString::from("LLVM_PROFILE_FILE=");
            variable.push(file);
            variable
        })
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    //! How a reader's end is said, and a channel that fails as no closed
    //! one does. Technique: equivalence partitioning, one case of each way
    //! a process ends, and a channel that is no socket; oracle: the words
    //! the engine's error carries, and the channel's error as the kernel
    //! answered it.

    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::fd::OwnedFd;

    use atomos_confinement::launch::{Helper, Program};
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;

    use super::{Ending, Failure, Interrupted, QUIET, Session};
    use crate::control::Control;
    use crate::protocol::{MAXIMUM_MESSAGE, Request};

    #[test]
    fn a_channel_that_fails_otherwise_than_closed_is_said_as_its_failure() {
        // A helper that ends at once -- this binary, asked for its list of
        // tests -- and a channel that is no socket.
        let program = std::env::current_exe().expect("this binary");
        let arguments = [OsStr::new("--list")];
        let helper = Helper::start(&Program {
            path: &program,
            arguments: &arguments,
            descriptors: &[],
            environment: &[],
        })
        .expect("started");
        let channel = OwnedFd::from(File::open("/dev/null").expect("opened"));
        let mut session = Session {
            helper,
            channel,
            quiet: QUIET,
            buffer: vec![0; MAXIMUM_MESSAGE],
            filled: 0,
            at: 0,
            data: 0..0,
        };
        let list = Request::List {
            entries: 1,
            named: None,
        };
        assert!(matches!(
            session.sent(&list, &Control::new()),
            Err(Interrupted::Failed(Failure::Channel(Errno::NOTSOCK)))
        ));
        assert!(matches!(
            session.receive(&Control::new()),
            Err(Interrupted::Failed(Failure::Channel(Errno::NOTSOCK)))
        ));
    }

    #[test]
    fn each_way_a_reader_ends_is_said() {
        assert_eq!(
            Ending(ChildStatus::Exited(3)).to_string(),
            "it exited with 3"
        );
        assert_eq!(
            Ending(ChildStatus::Killed(Signal::KILL)).to_string(),
            "signal 9 ended it"
        );
        assert_eq!(
            Ending(ChildStatus::Dumped(Signal::SYS)).to_string(),
            "signal 31 ended it with a dump"
        );
    }
}
