// SPDX-License-Identifier: GPL-3.0-or-later

//! One archive reader, as the engine holds it: the helper started on the
//! archive by the parent's side of the desktop's helpers (decision 0350),
//! each request sent and each message of answers waited for, and the
//! helper ended by `SIGKILL` -- when its work is stopped, at once, by the
//! cancel the wait watches; when it says nothing for longer than its
//! deadline; when it answers out of turn; and when the archive it reads is
//! closed (decisions 0139 and 0350).

use std::ffi::OsStr;
use std::fs::File;
use std::ops::Range;
use std::os::fd::AsFd as _;
use std::path::PathBuf;
use std::time::Duration;

use atomos_confinement::parent::{self, Deadline, Start, Started};

use crate::control::Control;
use crate::protocol::{Answer, Answers, MAXIMUM_CHOSEN, MAXIMUM_MESSAGE, Malformed, Request};

/// How long a reader may say nothing while the engine waits for it, by
/// default: thirty seconds, decision 0114's amendment's deadline of no
/// progress. A reader that reads on sends a message at least every
/// mebibyte of the archive it reads, so that only one stuck -- in a loop
/// a hostile archive set, or stopped -- comes near it.
pub const QUIET: Duration = Duration::from_secs(30);

/// The reader, as what the engine says of it names it.
pub const NAME: &str = "the archive reader";

/// The words the engine starts a reader with after its name: none -- the
/// reader takes no word of its own, what it reads comes on its
/// descriptors (`atomos_archive_reader::command_line`).
pub const ARGUMENTS: &[&OsStr] = &[];

/// The archive reader the engine starts: its program, an absolute path --
/// the programs table's row in an image --, and how long it may say
/// nothing.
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

atomos_error::error! {
    /// How an archive reader's answers break its protocol: never what the
    /// archive is, which the reader answers as a [`crate::protocol::Failure`].
    #[derive(Debug)]
    pub enum Breach {
        /// Its answers do not read.
        #[error("its answers do not read")]
        Malformed(#[from] Malformed),
        /// Its answer reads, and is not one it may give then.
        #[error("it answered out of turn: {said}")]
        OutOfTurn {
            /// What was wrong with it.
            said: &'static str,
        },
    }
}

/// Why an archive reader failed the engine, the helper itself: it could
/// not be started, its channel failed, it said nothing for its deadline,
/// it ended before its answer was whole -- a limit or its filter ended it,
/// or it crashed --, the operation was stopped, or it broke the channel or
/// its protocol. It was ended.
pub type Failure = parent::Failure<Breach>;

/// A started reader of one archive. Dropped, it ends the helper and waits
/// for it.
#[derive(Debug)]
pub(crate) struct Session {
    /// The helper, and the engine's end of its channel.
    started: Started,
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

impl Session {
    /// The reader `reader` started on `archive`, its input.
    pub(crate) fn start(reader: &Reader, archive: &File) -> Result<Self, Failure> {
        let started = Started::start(&Start {
            name: NAME,
            program: &reader.program,
            arguments: ARGUMENTS,
            input: Some(archive.as_fd()),
            further: &[],
        })?;
        Ok(Self {
            started,
            quiet: reader.quiet,
            buffer: Vec::with_capacity(MAXIMUM_MESSAGE),
            filled: 0,
            at: 0,
            data: 0..0,
        })
    }

    /// `request` sent: a Choose too long for one message is sent as
    /// several. A reader that takes none of it for its deadline, or Stop,
    /// ends it, as a wait for an answer does.
    pub(crate) fn send(&mut self, request: &Request, control: &Control) -> Result<(), Failure> {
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

    /// One message sent, once the channel has room for it.
    fn sent(&mut self, request: &Request, control: &Control) -> Result<(), Failure> {
        let deadline = Deadline::after(self.quiet);
        self.started
            .send(&request.bytes(), &[], &deadline, Some(control.cancelling()))
    }

    /// The reader's next answer, waited for until it comes, its deadline
    /// passes or `control` is cancelled -- the latter two end the reader.
    /// It is read where its message was received, an [`Answer::Data`]
    /// borrowing its bytes from it: [`Session::data`] holds them on until
    /// the next answer is taken.
    pub(crate) fn receive(&mut self, control: &Control) -> Result<Answer<'_>, Failure> {
        if control.is_cancelled() {
            return Err(self.started.cancelled());
        }
        if self.at >= self.filled {
            let deadline = Deadline::after(self.quiet);
            let received = self.started.receive::<Answers, Breach>(
                &mut self.buffer,
                &deadline,
                Some(control.cancelling()),
            )?;
            self.filled = received.message.len();
            self.at = 0;
        }
        let started = &mut self.started;
        let answer = Answer::read_at(&self.buffer[..self.filled], &mut self.at)
            .map_err(|malformed| started.breached(Breach::Malformed(malformed)))?;
        if let Answer::Data(bytes) = &answer {
            self.data = self.at - bytes.len()..self.at;
        }
        Ok(answer)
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
}

#[cfg(test)]
mod tests {
    //! A reader's end said. Technique: equivalence partitioning, each way
    //! a reader fails the engine; oracle: the parent's words for a
    //! failure (`atomos_confinement::parent::Failure`, each tested there)
    //! with the reader's name.

    use atomos_confinement::launch::Ending;
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::process::Signal;

    use super::{Breach, Failure, NAME};
    use crate::protocol::Malformed;

    #[test]
    fn a_reader_its_filter_ended_is_said_so() {
        assert_eq!(
            Failure::Ended {
                helper: NAME,
                ending: Ending(ChildStatus::Killed(Signal::SYS))
            }
            .to_string(),
            "the archive reader ended before it answered: its filter ended it at a system call \
             off its list (SIGSYS)"
        );
    }

    #[test]
    fn a_breach_of_the_readers_protocol_says_itself() {
        assert_eq!(
            Breach::OutOfTurn {
                said: "no format first"
            }
            .to_string(),
            "it answered out of turn: no format first"
        );
        assert_eq!(
            Breach::from(Malformed::Size).to_string(),
            "its answers do not read"
        );
    }
}
