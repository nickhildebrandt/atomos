// SPDX-License-Identifier: Apache-2.0

//! The downloads: each one's source, the file it is written to, how far
//! it has come, and the verdict on its danger.
//!
//! **The verdict** is the protection's (`atomos-web-safety`, browserdesign
//! §4.1): the download's address checked against the dangerous sites' list
//! and its file's type against the danger table. A download is unchecked
//! until it is judged; one judged dangerous is refused and stays so; one
//! whose type asks -- a program, a script -- waits for the person, who
//! keeps it once ([`Downloads::keep`]) or throws it away.
//!
//! **Kept and private**: a download started in a private window is listed
//! while the browser runs and never written ([`Downloads::written`]). A
//! download written while it ran is read back interrupted: the engine that
//! wrote it is gone.

use std::collections::BTreeSet;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_cbor::Value;

use crate::address::Address;
use crate::moment::Moment;
use crate::session::Kind;
use crate::stored::{
    Error, Fields, Format, address_of, address_value, map, moment_of, moment_value, number,
    optional_text_value, text_value,
};

/// The format: its name, and at most 64 MiB.
const FORMAT: Format = Format {
    magic: b"atomos-web-downloads\n",
    most: 64 * 1024 * 1024,
};

/// A download, by a number the list gives it and never gives again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DownloadId(u64);

impl DownloadId {
    /// Its number.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }
}

/// How far a download has come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// Being received.
    Running {
        /// The bytes received.
        received: u64,
        /// The bytes it has, where the server said.
        total: Option<u64>,
    },
    /// Paused by the person.
    Paused {
        /// The bytes received.
        received: u64,
        /// The bytes it has, where the server said.
        total: Option<u64>,
    },
    /// Received whole.
    Done {
        /// Its bytes.
        size: u64,
    },
    /// Ended by a fault.
    Failed {
        /// The engine's reason.
        reason: String,
    },
    /// Ended by the person.
    Cancelled,
    /// Ended as the browser ended while it ran.
    Interrupted,
}

/// Why a download is dangerous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// Its address is on the dangerous sites' list.
    Site,
    /// Its file's type is dangerous in itself.
    FileType,
}

/// The verdict on a download's danger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// Not judged yet.
    Unchecked,
    /// Safe.
    Safe,
    /// A program or a script: kept only if the person keeps it.
    Asks,
    /// Kept by the person, who was asked.
    Kept,
    /// Dangerous, and refused.
    Dangerous(Reason),
}

impl Verdict {
    /// The word it is written with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Unchecked => "unchecked",
            Self::Safe => "safe",
            Self::Asks => "asks",
            Self::Kept => "kept",
            Self::Dangerous(Reason::Site) => "dangerous-site",
            Self::Dangerous(Reason::FileType) => "dangerous-file-type",
        }
    }

    /// The verdict written as `word`.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        [
            Self::Unchecked,
            Self::Safe,
            Self::Asks,
            Self::Kept,
            Self::Dangerous(Reason::Site),
            Self::Dangerous(Reason::FileType),
        ]
        .into_iter()
        .find(|verdict| verdict.word() == word)
    }
}

/// A download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    /// Its number.
    id: DownloadId,
    /// Where it comes from.
    source: Address,
    /// The file it is written to.
    target: PathBuf,
    /// When it began.
    started: Moment,
    /// How far it has come.
    state: State,
    /// The verdict on its danger.
    verdict: Verdict,
    /// Kept or private.
    kind: Kind,
}

impl Download {
    /// Its number.
    #[must_use]
    pub const fn id(&self) -> DownloadId {
        self.id
    }

    /// Where it comes from.
    #[must_use]
    pub const fn source(&self) -> &Address {
        &self.source
    }

    /// The file it is written to.
    #[must_use]
    pub fn target(&self) -> &Path {
        &self.target
    }

    /// When it began.
    #[must_use]
    pub const fn started(&self) -> Moment {
        self.started
    }

    /// How far it has come.
    #[must_use]
    pub const fn state(&self) -> &State {
        &self.state
    }

    /// The verdict on its danger.
    #[must_use]
    pub const fn verdict(&self) -> Verdict {
        self.verdict
    }

    /// Whether it is over: done, failed, cancelled or interrupted.
    #[must_use]
    pub const fn ended(&self) -> bool {
        !matches!(self.state, State::Running { .. } | State::Paused { .. })
    }
}

atomos_error::error! {
    /// Why a change to a download was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// No such download.
        #[error("there is no download {0}")]
        Absent(u64),
        /// The download has ended.
        #[error("download {0} has ended")]
        Ended(u64),
        /// A dangerous download kept, or a verdict changed after it was given.
        #[error("download {0}'s verdict is given and stays")]
        Judged(u64),
    }
}

/// The downloads, the newest last.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Downloads {
    /// The downloads, in the order they began.
    list: Vec<Download>,
    /// The next number to give.
    next: u64,
}

impl Downloads {
    /// No download.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The downloads, in the order they began.
    #[must_use]
    pub fn list(&self) -> &[Download] {
        &self.list
    }

    /// The download `id`.
    #[must_use]
    pub fn get(&self, id: DownloadId) -> Option<&Download> {
        self.list.iter().find(|download| download.id == id)
    }

    /// A download from `source` into `target`, begun at `now` in a window
    /// of `kind`, unchecked.
    pub fn start(
        &mut self,
        source: Address,
        target: PathBuf,
        now: Moment,
        kind: Kind,
    ) -> DownloadId {
        let id = DownloadId(self.next);
        self.next += 1;
        self.list.push(Download {
            id,
            source,
            target,
            started: now,
            state: State::Running {
                received: 0,
                total: None,
            },
            verdict: Verdict::Unchecked,
            kind,
        });
        id
    }

    /// The download `id`, to change, where it has not ended.
    fn running(&mut self, id: DownloadId) -> Result<&mut Download, Refused> {
        let download = self
            .list
            .iter_mut()
            .find(|download| download.id == id)
            .ok_or(Refused::Absent(id.0))?;
        if download.ended() {
            return Err(Refused::Ended(id.0));
        }
        Ok(download)
    }

    /// The download `id` given `state`: its progress, a pause, its end.
    ///
    /// # Errors
    ///
    /// Where there is no such download, or it has ended.
    pub fn set_state(&mut self, id: DownloadId, state: State) -> Result<(), Refused> {
        self.running(id)?.state = state;
        Ok(())
    }

    /// The download `id` judged: a verdict on one unchecked, given once.
    /// One judged dangerous is cancelled with it.
    ///
    /// # Errors
    ///
    /// Where there is no such download, or it was judged before.
    pub fn judge(&mut self, id: DownloadId, verdict: Verdict) -> Result<(), Refused> {
        let download = self
            .list
            .iter_mut()
            .find(|download| download.id == id)
            .ok_or(Refused::Absent(id.0))?;
        if download.verdict != Verdict::Unchecked
            || matches!(verdict, Verdict::Unchecked | Verdict::Kept)
        {
            return Err(Refused::Judged(id.0));
        }
        download.verdict = verdict;
        if matches!(verdict, Verdict::Dangerous(_)) && !download.ended() {
            download.state = State::Cancelled;
        }
        Ok(())
    }

    /// The download `id`, which asked, kept by the person.
    ///
    /// # Errors
    ///
    /// Where there is no such download, or it did not ask.
    pub fn keep(&mut self, id: DownloadId) -> Result<(), Refused> {
        let download = self
            .list
            .iter_mut()
            .find(|download| download.id == id)
            .ok_or(Refused::Absent(id.0))?;
        if download.verdict != Verdict::Asks {
            return Err(Refused::Judged(id.0));
        }
        download.verdict = Verdict::Kept;
        Ok(())
    }

    /// The download `id` taken off the list. Whether there was one.
    pub fn remove(&mut self, id: DownloadId) -> bool {
        let before = self.list.len();
        self.list.retain(|download| download.id != id);
        before != self.list.len()
    }

    /// Every download that has ended taken off the list.
    pub fn clear_ended(&mut self) {
        self.list.retain(|download| !download.ended());
    }

    /// The downloads `bytes` hold, each that ran read back interrupted.
    ///
    /// # Errors
    ///
    /// Where they are no downloads' file.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let value = FORMAT.read(bytes)?;
        let fields = Fields::of(&value, "downloads")?;
        let next = fields.next()?;
        let mut downloads = Self {
            list: Vec::new(),
            next,
        };
        let mut given = BTreeSet::new();
        for (index, value) in fields.array("list")?.iter().enumerate() {
            let place = format!("downloads.list[{index}]");
            let download = Fields::of(value, &place)?;
            let id: u64 = download.integer("id")?;
            if id >= next || !given.insert(id) {
                return Err(Error::malformed(
                    format!("{place}.id"),
                    "a number given once and below the next",
                ));
            }
            let state = match download.text("state")? {
                "done" => State::Done {
                    size: download.integer("size")?,
                },
                "failed" => State::Failed {
                    reason: download.text("reason")?.to_owned(),
                },
                "cancelled" => State::Cancelled,
                "interrupted" => State::Interrupted,
                _ => {
                    return Err(Error::malformed(
                        format!("{place}.state"),
                        "a download's state",
                    ));
                }
            };
            downloads.list.push(Download {
                id: DownloadId(id),
                source: address_of(download.get("source")?, &format!("{place}.source"))?,
                target: PathBuf::from(std::ffi::OsStr::from_bytes(download.bytes("target")?)),
                started: moment_of(download.get("started")?, &format!("{place}.started"))?,
                state,
                verdict: Verdict::of_word(download.text("verdict")?)
                    .ok_or_else(|| Error::malformed(format!("{place}.verdict"), "a verdict"))?,
                kind: Kind::Kept,
            });
        }
        Ok(downloads)
    }

    /// The bytes of the downloads' file: the kept windows' downloads, each
    /// running or paused one as interrupted.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let list = self
            .list
            .iter()
            .filter(|download| download.kind == Kind::Kept)
            .map(|download| {
                let (state, size, reason) = match &download.state {
                    State::Done { size } => ("done", number(*size), None),
                    State::Failed { reason } => ("failed", Value::Null, Some(reason.as_str())),
                    State::Cancelled => ("cancelled", Value::Null, None),
                    State::Running { .. } | State::Paused { .. } | State::Interrupted => {
                        ("interrupted", Value::Null, None)
                    }
                };
                map([
                    ("id", number(download.id.0)),
                    ("reason", optional_text_value(reason)),
                    ("size", size),
                    ("source", address_value(&download.source)),
                    ("started", moment_value(download.started)),
                    ("state", text_value(state)),
                    (
                        "target",
                        Value::Bytes(download.target.as_os_str().as_bytes().to_vec()),
                    ),
                    ("verdict", text_value(download.verdict.word())),
                ])
            })
            .collect();
        FORMAT.written(&map([
            ("list", Value::Array(list)),
            ("next", number(self.next)),
        ]))
    }

    /// The downloads the file at `path` holds; none where there is no file.
    ///
    /// # Errors
    ///
    /// Where the file cannot be read, or is no downloads' file.
    pub fn open(path: &Path) -> Result<Self, Error> {
        FORMAT
            .contents(path)?
            .map_or_else(|| Ok(Self::new()), |bytes| Self::read(&bytes))
    }

    /// The downloads written to the file at `path`, replacing it whole.
    ///
    /// # Errors
    ///
    /// Where they cannot be written, or would be larger than their file
    /// may be ([`Error::TooLarge`]); the file is then as it was.
    pub fn write(&self, path: &Path) -> Result<(), Error> {
        FORMAT.replace(path, &self.written())
    }
}

#[cfg(test)]
mod tests;
