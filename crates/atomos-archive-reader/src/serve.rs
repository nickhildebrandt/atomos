// SPDX-License-Identifier: GPL-3.0-or-later

//! The reader's work: each request of the engine read and answered, in
//! turn, until the engine closes its end or ends the reader.
//!
//! The archive is read at a place of the reader's own (`Positioned`), as
//! the engine shares the file's offset; every read of it is counted
//! (`channel::Counted`), so that the reader says how far it has come at
//! least every mebibyte. A request out of turn -- a read before any
//! choice, a place chosen that does not rise -- is refused, and the reader
//! waits for the next; one that breaks the channel or does not read ends
//! the work (decision 0350).

use std::fs::File;
use std::io::{self, BufReader};

use atomos_archive_manager_model::control::Limits;
use atomos_archive_manager_model::format::{Container, Format};
use atomos_archive_manager_model::protocol::{Answer, Failure, MAXIMUM_MESSAGE, Mode, Request};
use atomos_archive_manager_model::reading::Positioned;
use atomos_confinement::channel as framed;

use crate::channel::{Channel, Counted, Decoded, Gone};
use crate::{identify, sevenz, single, tar, zip};

/// Why a request was not answered whole.
#[derive(Debug)]
pub(crate) enum Step {
    /// What the reader answers: the request failed.
    Failed(Failure),
    /// The engine is gone, as the error says: nothing is answered, and the
    /// work ends.
    Gone(io::Error),
}

impl From<Gone> for Step {
    fn from(gone: Gone) -> Self {
        Self::Gone(gone.into())
    }
}

impl Step {
    /// The step of a read of the archive that failed: the engine gone
    /// where the channel broke under it -- the channel's own error kept
    /// under the broken pipe -- a damaged archive otherwise.
    pub(crate) fn of_io(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::BrokenPipe {
            Self::Gone(error)
        } else {
            Self::Failed(Failure::damaged(&atomos_error::said(&error)))
        }
    }
}

/// The archive, as the reader reads it: at its own place, every read
/// counted on the channel.
pub(crate) type Source<'s, 'f> = Counted<'s, &'s mut Positioned<&'f File>>;

/// What the reader holds between requests.
struct State<'a> {
    /// The archive.
    archive: Positioned<&'a File>,
    /// The places chosen for the next read, rising.
    chosen: Vec<u64>,
    /// The most entries the engine takes, as its last listing asked: a 7z
    /// archive's headers, read again at every read, are held to it.
    entries: u64,
}

/// The reader's work on `archive`, `length` bytes long, and its channel
/// `socket`: each request answered until the engine is gone, and why it
/// is gone returned -- the channel's error, an unexpected end of file
/// where the engine closed its end, or invalid data where a request broke
/// the channel or does not read. Neither is closed: a confined reader
/// closes nothing.
#[must_use]
pub fn serve(archive: &File, length: u64, socket: &dyn framed::Serving) -> io::Error {
    let channel = Channel::new(socket);
    let mut buffer = vec![0; MAXIMUM_MESSAGE];
    let mut state = State {
        archive: Positioned::new(archive, length),
        chosen: Vec::new(),
        entries: u64::try_from(Limits::default().entries).unwrap_or(u64::MAX),
    };
    loop {
        let request = match channel.request(&mut buffer) {
            Ok(request) => request,
            Err(gone) => return gone.into(),
        };
        let answered = match request {
            Request::List { entries, named } => state.list(&channel, entries, named),
            Request::Choose { positions } => state.choose(positions),
            Request::Read { mode, format } => state.read(&channel, mode, format),
        };
        match answered {
            Ok(()) => {}
            Err(Step::Gone(error)) => return error,
            Err(Step::Failed(failure)) => {
                state.chosen.clear();
                if let Err(gone) = channel.answer(&Answer::Failed(failure)) {
                    return gone.into();
                }
            }
        }
    }
}

impl State<'_> {
    /// The archive listed: its format, each entry, and the count of its
    /// places.
    fn list(
        &mut self,
        channel: &Channel<'_>,
        entries: u64,
        named: Option<Format>,
    ) -> Result<(), Step> {
        self.chosen.clear();
        self.entries = entries;
        channel.recount();
        let mut source = Counted {
            inner: &mut self.archive,
            channel,
        };
        let format = identify::identified(&mut source, named)
            .map_err(Step::of_io)?
            .ok_or(Step::Failed(Failure::Unsupported))?;
        channel.answer(&Answer::Format(format))?;
        let count = match format.container {
            Container::Tar => tar::list(source, format.compression, entries, channel)?,
            Container::Zip => zip::list(BufReader::new(source), entries, channel)?,
            Container::SevenZ => sevenz::list(source, entries, channel)?,
            Container::Single => single::list(channel)?,
        };
        channel.answer(&Answer::Listed { count })?;
        Ok(())
    }

    /// `positions` chosen for the next read, after those chosen before.
    fn choose(&mut self, positions: Vec<u64>) -> Result<(), Step> {
        let rising = self
            .chosen
            .last()
            .is_none_or(|last| positions.first().is_some_and(|first| first > last));
        if !rising {
            return Err(Step::Failed(Failure::Request));
        }
        self.chosen.extend(positions);
        Ok(())
    }

    /// The entries chosen read in `mode`, the archive of `format`; the
    /// choice is empty after.
    fn read(&mut self, channel: &Channel<'_>, mode: Mode, format: Format) -> Result<(), Step> {
        let chosen = std::mem::take(&mut self.chosen);
        if chosen.is_empty() {
            return Err(Step::Failed(Failure::Request));
        }
        channel.recount();
        // Read from its start, whatever the read before left.
        self.archive.restart();
        let source = Counted {
            inner: &mut self.archive,
            channel,
        };
        let mut read = Read {
            chosen: &chosen,
            mode,
            channel,
        };
        match format.container {
            Container::Tar => tar::read(source, format.compression, &mut read)?,
            Container::Zip => zip::read(source, &mut read)?,
            Container::SevenZ => sevenz::read(source, self.entries, &mut read)?,
            Container::Single => single::read(source, format.compression, &mut read)?,
        }
        channel.answer(&Answer::Done)?;
        Ok(())
    }
}

/// A read asked for: the places chosen, how, and where it is answered.
pub(crate) struct Read<'a> {
    /// The places, rising.
    pub(crate) chosen: &'a [u64],
    /// How.
    pub(crate) mode: Mode,
    /// Where it is answered.
    pub(crate) channel: &'a Channel<'a>,
}

impl Read<'_> {
    /// The entry at `position`'s data, from `data`: sent, or read through
    /// and checked where it is only checked, between its beginning and its
    /// end.
    pub(crate) fn entry(&mut self, position: u64, data: &mut dyn io::Read) -> Result<(), Step> {
        // Asked of a container that stores no entry on its own: no read of
        // it.
        if self.mode == Mode::Stored {
            return Err(Step::Failed(Failure::Request));
        }
        self.channel.answer(&Answer::Begin { position })?;
        if self.mode == Mode::Decoded {
            self.channel.data(data).map_err(Step::of_io)?;
        } else {
            let mut counted = Decoded {
                inner: data,
                channel: self.channel,
            };
            io::copy(&mut counted, &mut io::sink()).map_err(Step::of_io)?;
        }
        self.channel.answer(&Answer::End { position })?;
        Ok(())
    }
}
