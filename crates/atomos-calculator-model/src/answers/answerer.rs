// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Calculator's side of the answers helper: the helper started by the
//! desktop's helper mechanism (decision 0139) with one channel, a
//! `SOCK_SEQPACKET` socket pair, as its only descriptor beside its
//! standard error; each question sent and its answer waited for within a
//! deadline. A helper that does not answer within it, whose answer does
//! not read, or that ended, is ended and waited for, and the next question
//! starts another: a hung or crashed helper costs the one question it was
//! asked, never the search's section after it.
//!
//! The helper is kept running between questions -- research central-search
//! §4.2's answers kept warm -- for as long as the answerer lives; the
//! answerer's drop ends it.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_confinement::launch::{self, Ending, Helper, Program};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{AddressFamily, RecvFlags, SendFlags, SocketType, recv, sendmsg};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use super::answer::{self, Answer, MAXIMUM_ANSWER};
use super::question::Question;

/// How long a helper whose channel closed is waited for to end, at most.
const ENDING: Duration = Duration::from_secs(1);

/// Why a question was not answered.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The helper could not be started.
    #[error("the answers helper could not be started")]
    Start(#[source] launch::Error),
    /// The channel could not be made, or failed.
    #[error("the answers helper's channel failed")]
    Channel(#[source] Errno),
    /// No answer came within the deadline: the wait the question was given.
    #[error("the answers helper did not answer within {0:?}")]
    Deadline(Duration),
    /// The question's deadline passed before it was asked: it waited its
    /// time behind others, and the helper was not asked it.
    #[error("the question's time ran out before the answers helper was asked it")]
    Late,
    /// The helper ended without answering.
    #[error("the answers helper ended without an answer: {0}")]
    Ended(Ending),
    /// The answer does not read.
    #[error("the answers helper's answer does not read")]
    Malformed(#[source] answer::Malformed),
}

/// The helper running, and its channel.
#[derive(Debug)]
struct Running {
    /// The helper.
    helper: Helper,
    /// The answerer's end of the channel.
    channel: OwnedFd,
}

/// The Calculator's side of the answers helper.
#[derive(Debug)]
pub struct Answerer {
    /// The helper's program, an absolute path of the image.
    program: PathBuf,
    /// The helper, where one runs.
    running: Option<Running>,
    /// An answer as it is received.
    buffer: Vec<u8>,
}

impl Answerer {
    /// An answerer of the helper `program`, started at the first question.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            running: None,
            buffer: vec![0; MAXIMUM_ANSWER + 1],
        }
    }

    /// Whether a helper runs.
    #[must_use]
    pub const fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// The helper's answer to `question`, waited for `within` at most; the
    /// helper started first where none runs.
    ///
    /// # Errors
    ///
    /// [`Failure`], saying why no answer came; the helper is ended then,
    /// and the next question starts another.
    pub fn ask(&mut self, question: &Question, within: Duration) -> Result<Answer, Failure> {
        let deadline = Instant::now().checked_add(within);
        let asked = self.asked(question, deadline, within);
        if asked.is_err() {
            self.end();
        }
        asked
    }

    /// The helper's answer to `question` by `deadline`, the question's own
    /// -- the time it came and the wait it is given -- so that one that
    /// waited behind others is given what is left of its wait, not its
    /// whole wait again; the helper started first where none runs.
    ///
    /// # Errors
    ///
    /// [`Failure::Late`] where `deadline` passed before the question was
    /// asked: it is not asked, and the helper is left as it is. Else as
    /// [`Answerer::ask`], [`Failure::Deadline`] saying what was left.
    pub fn ask_by(&mut self, question: &Question, deadline: Instant) -> Result<Answer, Failure> {
        let within = deadline.saturating_duration_since(Instant::now());
        if within.is_zero() {
            return Err(Failure::Late);
        }
        let asked = self.asked(question, Some(deadline), within);
        if asked.is_err() {
            self.end();
        }
        asked
    }

    /// The helper ended, where one runs, and waited for.
    pub fn end(&mut self) {
        if let Some(mut running) = self.running.take() {
            // A helper the kernel no longer knows is ended all the same.
            let _ = running.helper.end();
        }
    }

    /// The answer to `question` by `deadline`.
    fn asked(
        &mut self,
        question: &Question,
        deadline: Option<Instant>,
        within: Duration,
    ) -> Result<Answer, Failure> {
        // A helper that ended while no question was asked -- the kernel's
        // out-of-memory killer ended it, say -- is waited for, and another
        // started, so that its end costs no question.
        let kept = self
            .running
            .take()
            .and_then(|mut running| (!ended(&mut running)).then_some(running));
        let running = match kept {
            Some(running) => running,
            None => start(&self.program)?,
        };
        let running = self.running.insert(running);
        // A question that could not be sent is found so by the wait: one
        // to a helper that closed its end by its end, one to a channel that
        // is full -- a helper that reads no more -- by the deadline.
        let _ = retry_on_intr(|| {
            sendmsg(
                &running.channel,
                &question.bytes(),
                &[],
                SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
            )
        });
        loop {
            let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
            if left == Some(Duration::ZERO) {
                return Err(Failure::Deadline(within));
            }
            let timeout = left.map(|left| Timespec {
                tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: i64::from(left.subsec_nanos()),
            });
            let mut ready = [PollFd::new(&running.channel, PollFlags::IN)];
            retry_on_intr(|| poll(&mut ready, timeout.as_ref())).map_err(Failure::Channel)?;
            let received =
                retry_on_intr(|| recv(&running.channel, &mut self.buffer, RecvFlags::DONTWAIT));
            if matches!(received, Ok((0, _)) | Err(Errno::CONNRESET)) {
                // The end of the channel, or an empty datagram from a
                // helper still running: its end is waited for within what
                // is left of the deadline, a second at most.
                let bound = deadline.map_or(ENDING, |deadline| {
                    deadline
                        .saturating_duration_since(Instant::now())
                        .min(ENDING)
                });
                let ended = running.helper.wait_within(bound).ok().flatten();
                return Err(ended.map_or(Failure::Channel(Errno::CONNRESET), |status| {
                    Failure::Ended(Ending(status))
                }));
            }
            // Nothing to read where the poll woke for no datagram: waited
            // for again.
            if received != Err(Errno::AGAIN) {
                let (came, length) = received.map_err(Failure::Channel)?;
                if length > MAXIMUM_ANSWER {
                    return Err(Failure::Malformed(answer::Malformed::Long(length)));
                }
                return answer::read(&self.buffer[..came]).map_err(Failure::Malformed);
            }
        }
    }
}

impl Drop for Answerer {
    fn drop(&mut self) {
        self.end();
    }
}

/// Whether `running`'s helper has ended, waited for now without waiting:
/// one the kernel would not let be waited for is taken for ended, and
/// another started in its place.
fn ended(running: &mut Running) -> bool {
    !matches!(running.helper.wait_within(Duration::ZERO), Ok(None))
}

/// The helper `program` started: its end of the channel as its descriptor
/// 0, the answerer's standard error as its own, where a
/// helper that could not confine itself says why; and an environment of
/// nothing of the program's but where a build measured for coverage
/// counts (decision 0139, "Coverage").
#[expect(
    clippy::disallowed_methods,
    reason = "the Calculator's standard error is handed to the confined helper as its descriptor 2, where it says why it could not confine itself: a channel handed to a child (CONTRIBUTING.md §6b)"
)]
fn start(program: &std::path::Path) -> Result<Running, Failure> {
    let (channel, theirs) =
        atomos_syscall::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)
            .map_err(Failure::Channel)?;
    let environment = launch::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let standard_error = io::stderr();
    let helper = Helper::start(&Program {
        path: program,
        arguments: &[],
        descriptors: &[(theirs.as_fd(), 0), (standard_error.as_fd(), 2)],
        environment: &environment,
    })
    .map_err(Failure::Start)?;
    Ok(Running { helper, channel })
}
