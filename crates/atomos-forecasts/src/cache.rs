// SPDX-License-Identifier: Apache-2.0

//! The forecasts the service holds, in its cache directory -- systemd's
//! `CacheDirectory=atomos-forecasts`, which it names in `CACHE_DIRECTORY`
//! -- each person's apart, and the service's own [`crate::state`] beside
//! them (decision 0206, point 2, as amended on 2026-12-22).
//!
//! **Each person's own.** A forecast is held for the user whose program
//! asked for it, in a directory of that user's alone, named by its number
//! and its account's name (`1000-alice/59.92,10.76.json`,
//! [`crate::accounts`]), and is never read for another: a call reads and
//! writes the directory of its caller's account and no other, so that
//! neither a forecast's content, nor its `fetched`, nor whether a call is
//! answered from what is held -- and so how long it takes -- says anything
//! of what another person asked for. Two people asking for one cell cost
//! MET two requests; that is the price of it.
//!
//! **A cell's file** holds its forecast as the interface writes it and the
//! `Last-Modified` MET gave it ([`Kept`]). [`read`] is its reader, held to
//! the forecast's bounds and to its name: the forecast's position is its
//! cell's centre. One that does not read is taken away by the call that
//! may write it, so that it is fetched again. When the person last asked
//! for the cell is the file's time of modification: set when MET's answer
//! is written, and when a `Forecast` is answered from it while it is
//! current ([`Cache::asked`]) -- never by a `Forecast` answered from it
//! because MET could not be asked, nor by `Held`, which writes nothing.
//!
//! **Kept a day.** A file is kept for [`HELD_FOR`] after its person last
//! asked for its cell -- long enough for a search to describe the places
//! a person looked at today -- and taken away then, at the next write to
//! the person's directory or the service's next start, which the hourly
//! timer makes. A person's directory left empty is taken away by the
//! start's sweep, so that a person who stopped asking leaves nothing; and
//! so is, whole, the directory of an account the machine no longer has --
//! or whose number another account has now -- so that nobody is ever
//! answered from it. A caller of no account has nothing held, and so is
//! fetched nothing ([`crate::service`]).
//! No forecast answered is older than a day and six hours: one is marked
//! asked only while it is current, at most six hours after its request.
//!
//! **Written whole or not at all** ([`Replacement`]): unnamed beside the
//! cell's file where the file system has such files, else under a name of
//! the replacement's own ([`STAGING_PREFIX`]), synchronised before it takes
//! the cell's name, and the directory synchronised after; a file of such a
//! name a stop left behind is taken away by the next start's sweep, before
//! any call writes, never by a write, which could take away another call's
//! file before it is named. A reader therefore reads a whole file, the one
//! before or the one after, and needs no lock against the writer
//! ([`Cache::held`]).
//!
//! **Bounded**: at most [`CELLS`] cells a person, the least recently asked
//! taken away first. Across persons the bound is the requests to MET each
//! file needs: a file is written by a request, marked asked only while
//! its forecast is current -- at most six hours after the request -- and
//! kept a day after that, so that it lives at most a day and six hours
//! after its last request; and the service asks MET for at most
//! [`crate::service::CELLS_AN_HOUR`] cells of persons in an hour. At most
//! 60 x 30 = 1,800 files are held, at most a mebibyte each. No person's
//! files are ever taken away for another's, which would tell the one how
//! much the other asked.

use std::fs::{DirBuilder, File};
use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use atomos_forecasts_interface::forecast::{self, Forecast, LARGEST, invalid, object};
use atomos_json::{Map, Value};
use atomos_syscall_process::bounded;
use atomos_syscall_process::replacement::{
    Attributes, Existing, Name, Replacement, STAGING_PREFIX, directory_synced,
};

use crate::accounts::Accounts;
use crate::cell::Cell;
use crate::state::{self, State};

/// The most cells held for one person: as many places as the Weather
/// keeps (`atomos_weather_model::kept::LIMIT`).
pub const CELLS: usize = 64;

/// How long a person's forecast of a cell is kept after the person last
/// asked for it, in seconds: a day -- long enough for a search to describe
/// the places a person looked at today, and no longer.
pub const HELD_FOR: i64 = 86_400;

/// The name of the service's own state, in the cache directory.
pub const STATE: &str = "state.json";

/// What ends the name of a cell's file.
const SUFFIX: &str = ".json";

/// A forecast held, with what MET is asked whether it changed with.
#[derive(Debug, Clone, PartialEq)]
pub struct Kept {
    /// The forecast.
    pub forecast: Forecast,
    /// The `Last-Modified` MET gave it, where it gave one.
    pub modified: Option<String>,
}

impl Kept {
    /// The cell its forecast is of: its position is a cell's centre.
    #[must_use]
    pub fn cell(&self) -> Option<Cell> {
        Cell::centred_at(self.forecast.latitude, self.forecast.longitude)
    }

    /// The file it is kept as.
    #[must_use]
    pub fn json(&self) -> Vec<u8> {
        let mut object = Map::new();
        if let Some(modified) = &self.modified {
            object.insert("modified".to_owned(), Value::from(modified.as_str()));
        }
        object.insert("forecast".to_owned(), self.forecast.json());
        Value::Object(object).to_string().into_bytes()
    }
}

/// A cell's file, at most [`LARGEST`] bytes: its forecast, whose position
/// is a cell's centre, and the `Last-Modified` it was given, an HTTP date
/// read at the moment it was fetched.
///
/// # Errors
///
/// [`forecast::Error`]: too long, no JSON, or a value that breaks a bound,
/// named.
pub fn read(input: &[u8]) -> Result<Kept, forecast::Error> {
    if input.len() > LARGEST {
        return Err(forecast::Error::TooLarge);
    }
    let value: Value = atomos_json::from_slice(input).map_err(forecast::Error::Json)?;
    let root = object(&value, "kept")?;
    if let Some(key) = root
        .keys()
        .find(|key| !["modified", "forecast"].contains(&key.as_str()))
    {
        return Err(invalid(
            &format!("kept.{key}"),
            "is no field of a kept forecast",
        ));
    }
    let forecast =
        forecast::from_value(forecast::field(root, "forecast", "kept")?, "kept.forecast")?;
    let modified = match root.get("modified") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|text| crate::time::http_date(text, forecast.fetched).is_some())
                .ok_or_else(|| invalid("kept.modified", "is no HTTP date"))?
                .to_owned(),
        ),
    };
    let kept = Kept { forecast, modified };
    if kept.cell().is_none() {
        return Err(invalid("kept.forecast", "is of no cell's centre"));
    }
    Ok(kept)
}

atomos_error::error! {
    /// What of the cache an [`Error`] is of: its role, and never its name --
    /// which would name a person by the user's number and a place by its
    /// cell -- so that no line said of the cache names either.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Part {
        /// The cache directory itself.
        #[error("the cache directory")]
        Directory,
        /// A person's directory in it.
        #[error("a person's directory")]
        Person,
        /// A person's file of a cell.
        #[error("a person's forecast")]
        Forecast,
        /// A file being written, before it takes its name.
        #[error("a file being written")]
        Partial,
        /// The service's own state.
        #[error("the state")]
        State,
    }
}

atomos_error::error! {
    /// Why a file holds nothing that reads, as it is said: what kind of fault
    /// it is, and no value of the file's.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unread {
        /// It is longer than any file the service writes.
        #[error("it is longer than any the service writes")]
        TooLarge,
        /// It is no JSON.
        #[error("it is no JSON")]
        Json,
        /// A value is not as it must be: what is wrong with it.
        #[error("a value {0}")]
        Invalid(&'static str),
    }
}

impl From<&forecast::Error> for Unread {
    fn from(error: &forecast::Error) -> Self {
        match error {
            forecast::Error::TooLarge => Self::TooLarge,
            forecast::Error::Json(_) => Self::Json,
            forecast::Error::Invalid { why, .. } => Self::Invalid(why),
        }
    }
}

atomos_error::error! {
    /// Why the cache could not be read or written, as the journal is told it:
    /// the [`Part`] of the cache, and the kind of the fault. It has no field
    /// for a file's name, a user or a cell, so that nothing said of the cache
    /// can name a person or a place (decision 0206, as amended on 2026-12-22).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A file or directory could not be read, written or taken away.
        #[error("{part} could not be read or written: {kind}")]
        File {
            /// What of the cache.
            part: Part,
            /// The kind of the system's error.
            kind: std::io::ErrorKind,
        },
        /// A file holds no forecast of its cell, or no state: taken away, but
        /// by [`Cache::held`] and the state by [`Cache::state`].
        #[error("{part} holds nothing that reads: {why}")]
        Unreadable {
            /// What of the cache.
            part: Part,
            /// Why.
            why: Unread,
        },
    }
}

/// Whether a person who last asked for a cell `asked` is still held to
/// have at `now`: less than [`HELD_FOR`] before -- or after, for a clock
/// set back by less -- so that a clock set back a year does not keep a
/// file a year.
#[must_use]
pub fn within_the_day(asked: i64, now: i64) -> bool {
    now.saturating_sub(asked).saturating_abs() < HELD_FOR
}

/// The cells to take away of a person's `held` -- each a file's name and
/// when the person last asked for it -- at `now`: those not asked within
/// the day ([`within_the_day`]), and of the rest the least recently asked
/// beyond [`CELLS`] -- the furthest from `now` either way, so that one a
/// clock since set back marks ahead of `now` does not outrank the one
/// asked now -- two as far in the order of their names. A pure function
/// of the entries, in whatever order the directory lists them (§5d rule
/// 41).
#[must_use]
pub fn evicted(held: &[(String, i64)], now: i64) -> Vec<String> {
    let mut held = held.to_vec();
    held.sort_by(|one, other| {
        now.abs_diff(one.1)
            .cmp(&now.abs_diff(other.1))
            .then_with(|| one.0.cmp(&other.0))
    });
    let mut taken: Vec<String> = Vec::new();
    let mut kept = 0;
    for (name, asked) in held {
        if !within_the_day(asked, now) || kept >= CELLS {
            taken.push(name);
        } else {
            kept += 1;
        }
    }
    taken.sort();
    taken
}

/// What a sweep of the cache did: how many cells' files it took away, how
/// many directories of no account's, and why each entry it could not sweep
/// was not.
#[derive(Debug, Default)]
pub struct Swept {
    /// The cells' files taken away: asked a day ago or longer, or past a
    /// person's bound.
    pub taken: usize,
    /// The directories taken away whole, as no account of the machine has
    /// them: an account removed, or a number another account has now.
    pub gone: usize,
    /// Why each entry that could not be swept was not.
    pub failed: Vec<Error>,
}

/// Where the service keeps what it holds: [`Cache`] on a machine, and what
/// a test puts in its place to see which files a call touches. Every call
/// of a cell names the user whose program asked, whose files alone it
/// reads and writes.
pub trait Store: std::fmt::Debug + Send + Sync {
    /// [`Cache::holds`].
    fn holds(&self, uid: u32) -> bool;

    /// [`Cache::sweep`].
    ///
    /// # Errors
    ///
    /// As [`Cache::sweep`].
    fn sweep(&self, now: i64) -> Result<Swept, Error>;

    /// [`Cache::held`].
    ///
    /// # Errors
    ///
    /// As [`Cache::held`].
    fn held(&self, uid: u32, cell: &Cell, now: i64) -> Result<Option<Kept>, Error>;

    /// [`Cache::forecast`].
    ///
    /// # Errors
    ///
    /// As [`Cache::forecast`].
    fn forecast(&self, uid: u32, cell: &Cell, now: i64) -> Result<Option<(Kept, i64)>, Error>;

    /// [`Cache::asked`].
    ///
    /// # Errors
    ///
    /// As [`Cache::asked`].
    fn asked(&self, uid: u32, cell: &Cell, now: i64) -> Result<(), Error>;

    /// [`Cache::keep`].
    ///
    /// # Errors
    ///
    /// As [`Cache::keep`].
    fn keep(&self, uid: u32, cell: &Cell, kept: &Kept, now: i64) -> Result<(), Error>;

    /// [`Cache::state`].
    ///
    /// # Errors
    ///
    /// As [`Cache::state`].
    fn state(&self) -> Result<State, Error>;

    /// [`Cache::keep_state`].
    ///
    /// # Errors
    ///
    /// As [`Cache::keep_state`].
    fn keep_state(&self, state: &State, now: i64) -> Result<(), Error>;
}

impl Store for Cache {
    fn holds(&self, uid: u32) -> bool {
        Cache::holds(self, uid)
    }

    fn sweep(&self, now: i64) -> Result<Swept, Error> {
        Cache::sweep(self, now)
    }

    fn held(&self, uid: u32, cell: &Cell, now: i64) -> Result<Option<Kept>, Error> {
        Cache::held(self, uid, cell, now)
    }

    fn forecast(&self, uid: u32, cell: &Cell, now: i64) -> Result<Option<(Kept, i64)>, Error> {
        Cache::forecast(self, uid, cell, now)
    }

    fn asked(&self, uid: u32, cell: &Cell, now: i64) -> Result<(), Error> {
        Cache::asked(self, uid, cell, now)
    }

    fn keep(&self, uid: u32, cell: &Cell, kept: &Kept, now: i64) -> Result<(), Error> {
        Cache::keep(self, uid, cell, kept, now)
    }

    fn state(&self) -> Result<State, Error> {
        Cache::state(self)
    }

    fn keep_state(&self, state: &State, now: i64) -> Result<(), Error> {
        Cache::keep_state(self, state, now)
    }
}

/// `result`, of a file's call: none where the file is gone, which a call
/// that takes it away beside another finds.
fn present<T>(result: Result<T, std::io::Error>) -> Result<Option<T>, std::io::Error> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(why) => Err(why),
    }
}

/// What a cell's file read whole is: its bytes, and when its person last
/// asked for it.
struct Read {
    bytes: Vec<u8>,
    asked: i64,
}

/// The cache directory, and the accounts whose persons it holds for.
#[derive(Debug, Clone)]
pub struct Cache {
    directory: PathBuf,
    accounts: Accounts,
}

impl Cache {
    /// The cache in `directory`, of the persons of `accounts`.
    #[must_use]
    pub fn new(directory: PathBuf, accounts: Accounts) -> Self {
        Self {
            directory,
            accounts,
        }
    }

    /// The directory.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// The directory of the user `uid`'s forecasts: none where no account
    /// has the number.
    #[must_use]
    pub fn person(&self, uid: u32) -> Option<PathBuf> {
        self.accounts
            .directory(uid)
            .map(|name| self.directory.join(name))
    }

    /// Whether forecasts are held for `uid`: whether an account of the
    /// machine has the number.
    #[must_use]
    pub fn holds(&self, uid: u32) -> bool {
        self.accounts.directory(uid).is_some()
    }

    /// The file of `uid`'s forecast of `cell`: none where no account has
    /// the number.
    fn file(&self, uid: u32, cell: &Cell) -> Option<PathBuf> {
        self.person(uid).map(|person| person.join(cell.file_name()))
    }

    /// The error of `part` for `why`: its kind alone.
    fn failed(part: Part) -> impl FnOnce(std::io::Error) -> Error {
        move |why| Error::File {
            part,
            kind: why.kind(),
        }
    }

    /// The bytes of `path`, `part` of the cache, read through the one
    /// bounded read (`atomos_syscall_process::bounded`) to `most`, and its
    /// time of modification, read from the one file opened; none where it
    /// is not there, and [`Unread::TooLarge`] where it is longer.
    fn bytes(path: &Path, part: Part, most: usize) -> Result<Option<Read>, Error> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(why) => return Err(Self::failed(part)(why)),
        };
        let asked = file
            .metadata()
            .and_then(|metadata| metadata.modified())
            .map_err(Self::failed(part))?;
        let bytes = match bounded::read(file, u64::try_from(most).unwrap_or(u64::MAX)) {
            Err(bounded::Error::Longer { .. }) => {
                return Err(Error::Unreadable {
                    part,
                    why: Unread::TooLarge,
                });
            }
            other => other.map_err(|error| Self::failed(part)(error.into()))?,
        };
        Ok(Some(Read {
            bytes,
            asked: crate::time::since_1970(asked),
        }))
    }

    /// A person's forecast at `path` taken away, as `why` does not read,
    /// and the error that says why.
    fn unreadable(path: &Path, why: Unread) -> Error {
        match std::fs::remove_file(path) {
            Ok(()) => Error::Unreadable {
                part: Part::Forecast,
                why,
            },
            Err(removing) => Self::failed(Part::Forecast)(removing),
        }
    }

    /// The forecast in `path`, the file of `cell`, read whole, and when its
    /// person last asked for it: none where there is no file.
    fn loaded(path: &Path, cell: &Cell) -> Result<Option<(Kept, i64)>, Error> {
        let Some(Read { bytes, asked }) = Self::bytes(path, Part::Forecast, LARGEST)? else {
            return Ok(None);
        };
        let unreadable = |why| Error::Unreadable {
            part: Part::Forecast,
            why,
        };
        match read(&bytes) {
            Ok(kept) if kept.cell() == Some(*cell) => Ok(Some((kept, asked))),
            Ok(_) => Err(unreadable(Unread::Invalid(
                "is of another cell than its file's name",
            ))),
            Err(why) => Err(unreadable(Unread::from(&why))),
        }
    }

    /// The forecast held for `uid` of `cell` at `now`, and nothing written
    /// or marked: none where none is, or `uid` last asked for it a day ago
    /// or longer ([`within_the_day`]). What `Held`
    /// reads, which runs beside a request for the same cell: what it reads
    /// is the file before that request's or the one after, whole.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] where the file holds no forecast of `cell`,
    /// which is left for the call that writes; [`Error::File`] where it
    /// could not be read.
    pub fn held(&self, uid: u32, cell: &Cell, now: i64) -> Result<Option<Kept>, Error> {
        let Some(path) = self.file(uid, cell) else {
            return Ok(None);
        };
        Ok(Self::loaded(&path, cell)?
            .filter(|(_, asked)| within_the_day(*asked, now))
            .map(|(kept, _)| kept))
    }

    /// The forecast held for `uid` of `cell` at `now`, and when `uid` last
    /// asked for it, nothing marked: none where none is, or it is not
    /// answered ([`Cache::held`]), which is taken away. The reader of the
    /// one call that may write the file, `Forecast`'s, which marks it asked
    /// ([`Cache::asked`]) where it answers with it as current and it was
    /// last marked long enough ago.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] where the file holds no forecast of `cell`,
    /// taken away; [`Error::File`] where it could not be read or taken
    /// away.
    pub fn forecast(&self, uid: u32, cell: &Cell, now: i64) -> Result<Option<(Kept, i64)>, Error> {
        let Some(path) = self.file(uid, cell) else {
            return Ok(None);
        };
        let (kept, asked) = match Self::loaded(&path, cell) {
            Ok(Some(loaded)) => loaded,
            Ok(None) => return Ok(None),
            Err(Error::Unreadable { why, .. }) => return Err(Self::unreadable(&path, why)),
            Err(error) => return Err(error),
        };
        if !within_the_day(asked, now) {
            std::fs::remove_file(&path).map_err(Self::failed(Part::Forecast))?;
            return Ok(None);
        }
        Ok(Some((kept, asked)))
    }

    /// `uid`'s file of `cell` marked asked at `now`: its day begins anew.
    /// A caller of no account has none to mark.
    ///
    /// # Errors
    ///
    /// [`Error::File`] where it could not be marked, or is gone.
    pub fn asked(&self, uid: u32, cell: &Cell, now: i64) -> Result<(), Error> {
        let Some(path) = self.file(uid, cell) else {
            return Ok(());
        };
        File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(crate::time::at(now)))
            .map_err(Self::failed(Part::Forecast))
    }

    /// `bytes` written to `name` -- `part` of the cache -- in `directory`,
    /// whole or not at all, the service's alone, marked asked at `now`.
    fn written(
        directory: &Path,
        (name, part): (&str, Part),
        bytes: &[u8],
        now: i64,
    ) -> Result<(), Error> {
        let replacement = Replacement::beside(
            &directory.join(name),
            Attributes::mode(0o600),
            Existing::Replaced,
        )
        .map_err(Self::failed(Part::Partial))?;
        let mut file = replacement.file();
        file.write_all(bytes)
            .and_then(|()| file.set_modified(crate::time::at(now)))
            .map_err(Self::failed(Part::Partial))?;
        replacement.commit().map_err(Self::failed(part))
    }

    /// `directory` -- `part` of the cache -- synchronised by the one
    /// directory sync (CONTRIBUTING.md §5d rule 52), so that what was made
    /// in it stays across a loss of power.
    fn synchronised(directory: &Path, part: Part) -> Result<(), Error> {
        directory_synced(Name::path(directory)).map_err(Self::failed(part))
    }

    /// `kept` held for `uid` of `cell` at `now`, in `uid`'s directory --
    /// made, the service's alone, where it is not yet -- and the cells of
    /// `uid`'s past the bounds taken away; no other person's. Nothing is
    /// held for a caller of no account.
    ///
    /// # Errors
    ///
    /// [`Error::File`], where it could not be written or the directory not
    /// be made or listed.
    pub fn keep(&self, uid: u32, cell: &Cell, kept: &Kept, now: i64) -> Result<(), Error> {
        let Some(person) = self.person(uid) else {
            return Ok(());
        };
        match DirBuilder::new().mode(0o700).create(&person) {
            Ok(()) => Self::synchronised(&self.directory, Part::Directory)?,
            Err(why) if why.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(why) => return Err(Self::failed(Part::Person)(why)),
        }
        Self::written(
            &person,
            (&cell.file_name(), Part::Forecast),
            &kept.json(),
            now,
        )?;
        Self::pruned(&person, now).map(drop)
    }

    /// The cells in a person's `directory` past the bounds at `now` taken
    /// away, by their files' names: cells' files alone. A temporary file
    /// is another call's write, still being written, and is left to it; a
    /// file another call took away since the directory was listed is gone
    /// already, which is no failure.
    fn pruned(directory: &Path, now: i64) -> Result<usize, Error> {
        let mut held = Vec::new();
        for entry in std::fs::read_dir(directory).map_err(Self::failed(Part::Person))? {
            let entry = entry.map_err(Self::failed(Part::Person))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || !name.ends_with(SUFFIX) {
                continue;
            }
            let asked = present(entry.metadata().and_then(|metadata| metadata.modified()))
                .map_err(Self::failed(Part::Forecast))?;
            held.extend(asked.map(|asked| (name, crate::time::since_1970(asked))));
        }
        let taken = evicted(&held, now);
        for name in &taken {
            present(std::fs::remove_file(directory.join(name)))
                .map_err(Self::failed(Part::Forecast))?;
        }
        Ok(taken.len())
    }

    /// The sweep each start of the service makes before it serves, so that
    /// no call writes beside it: in each person's directory, a temporary
    /// file a stop left behind taken away, and the cells past the bounds
    /// -- asked a day ago or longer, or past [`CELLS`] -- and then the
    /// directory itself where it is left empty; every other directory --
    /// an account's the machine no longer has, or whose number another
    /// account has now -- taken away whole; a temporary file of the
    /// state's taken away. It reads no forecast: a file that does not read
    /// is taken away by the call that reads it, or a day on. An entry that
    /// could not be swept is one of [`Swept::failed`], and the others are
    /// swept all the same; a file or link that is not the state's is left
    /// as it is. So no forecast of a person is kept longer than
    /// [`HELD_FOR`] after the person last asked for it, nor after the
    /// person's account is gone, by more than the time until the service
    /// next starts.
    ///
    /// # Errors
    ///
    /// [`Error::File`], where the directory could not be listed.
    pub fn sweep(&self, now: i64) -> Result<Swept, Error> {
        let mut swept = Swept::default();
        for entry in std::fs::read_dir(&self.directory).map_err(Self::failed(Part::Directory))? {
            let entry = entry.map_err(Self::failed(Part::Directory))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let result = if name.starts_with(STAGING_PREFIX) {
                present(std::fs::remove_file(&path))
                    .map(drop)
                    .map_err(Self::failed(Part::Partial))
            } else if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                Ok(())
            } else if self.accounts.holds(&name) {
                Self::swept(&path, now).map(|taken| swept.taken += taken)
            } else {
                std::fs::remove_dir_all(&path)
                    .map(|()| swept.gone += 1)
                    .map_err(Self::failed(Part::Person))
            };
            if let Err(error) = result {
                swept.failed.push(error);
            }
        }
        Ok(swept)
    }

    /// A person's `directory` swept at `now`: how many cells' files were
    /// taken away.
    fn swept(directory: &Path, now: i64) -> Result<usize, Error> {
        for entry in std::fs::read_dir(directory).map_err(Self::failed(Part::Person))? {
            let entry = entry.map_err(Self::failed(Part::Person))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(STAGING_PREFIX) {
                present(std::fs::remove_file(entry.path())).map_err(Self::failed(Part::Partial))?;
            }
        }
        let taken = Self::pruned(directory, now)?;
        match std::fs::remove_dir(directory) {
            // Kept where it is not empty, by either number a file system
            // answers.
            Err(why) if !atomos_syscall_process::Errno::says_directory_not_empty(&why) => {
                Err(Self::failed(Part::Person)(why))
            }
            _ => Ok(taken),
        }
    }

    /// The service's own state: none kept is a state of nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] where what is kept does not read, which is left
    /// as it is -- taken away, it would be a state of nothing at the next
    /// start, which lifts every limit -- until a state is kept over it;
    /// [`Error::File`] where it could not be read.
    pub fn state(&self) -> Result<State, Error> {
        let path = self.directory.join(STATE);
        match Self::bytes(&path, Part::State, state::LARGEST)? {
            None => Ok(State::default()),
            Some(Read { bytes, .. }) => state::read(&bytes).map_err(|why| Error::Unreadable {
                part: Part::State,
                why: Unread::from(&why),
            }),
        }
    }

    /// `state` kept, at `now`.
    ///
    /// # Errors
    ///
    /// [`Error::File`], where it could not be written.
    pub fn keep_state(&self, state: &State, now: i64) -> Result<(), Error> {
        Self::written(&self.directory, (STATE, Part::State), &state.json(), now)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_forecasts_interface::forecast::{self, Forecast, Step};
    use atomos_syscall_process::replacement::STAGING_PREFIX;
    use proptest::prelude::*;

    use super::{
        CELLS, Cache, Error, HELD_FOR, Kept, LARGEST, Part, STATE, Unread, evicted, read,
        within_the_day,
    };
    use crate::accounts::Accounts;
    use crate::cell::Cell;
    use crate::state::{Asked, Backoff, State};

    /// A moment of the tests', in seconds since 1970.
    const NOW: i64 = 1_797_816_664;

    /// The person whose program asks.
    const USER: u32 = 1_000;

    /// Another person of the machine.
    const OTHER: u32 = 2_000;

    fn oslo() -> Cell {
        Cell::of(59.91, 10.75).expect("a cell")
    }

    fn berlin() -> Cell {
        Cell::of(52.52, 13.405).expect("a cell")
    }

    /// A forecast of `cell` fetched at `fetched`.
    fn kept(cell: &Cell, fetched: i64) -> Kept {
        Kept {
            forecast: Forecast {
                latitude: cell.latitude(),
                longitude: cell.longitude(),
                altitude: Some(3.0),
                updated: fetched - 600,
                fetched,
                expires: fetched + 1_800,
                steps: vec![Step {
                    time: fetched,
                    temperature: 3.4,
                    ..Step::default()
                }],
            },
            modified: Some("Mon, 21 Dec 2026 01:07:01 GMT".to_owned()),
        }
    }

    fn directory() -> tempfile::TempDir {
        tempfile::tempdir().expect("a directory")
    }

    /// The accounts of the tests' machine: [`USER`]'s and [`OTHER`]'s.
    fn people() -> Accounts {
        Accounts::read("user:x:1000:1000::/home/user:/bin/bash\nother:x:2000:2000::/:/bin/bash\n")
    }

    /// The directory of `uid`'s forecasts, an account's.
    fn own(cache: &Cache, uid: u32) -> std::path::PathBuf {
        cache.person(uid).expect("an account's")
    }

    /// The names in `directory`, in order.
    fn names(directory: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// When `path` was last asked: its time of modification.
    fn asked(path: &std::path::Path) -> i64 {
        crate::time::since_1970(
            std::fs::metadata(path)
                .and_then(|metadata| metadata.modified())
                .expect("its time"),
        )
    }

    /// The mode of `path`, set.
    fn mode(path: &std::path::Path, mode: u32) {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: a file or directory of the test's own temporary tree"
        )]
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("its mode");
    }

    #[test]
    fn a_forecast_kept_is_held_for_its_person_and_cell_alone() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        assert_eq!(cache.directory(), directory.path());
        assert_eq!(cache.forecast(USER, &oslo(), NOW).expect("read"), None);
        cache
            .keep(USER, &oslo(), &kept(&oslo(), NOW), NOW)
            .expect("kept");
        assert_eq!(names(directory.path()), ["1000-user"]);
        assert_eq!(names(&own(&cache, USER)), ["59.92,10.76.json"]);
        assert_eq!(
            cache.forecast(USER, &oslo(), NOW + 60).expect("read"),
            Some((kept(&oslo(), NOW), NOW))
        );
        assert_eq!(cache.forecast(USER, &berlin(), NOW).expect("read"), None);
        // Another person holds nothing of it, and reading looks only in
        // that person's directory, which is not made by reading.
        assert_eq!(cache.forecast(OTHER, &oslo(), NOW).expect("read"), None);
        assert_eq!(cache.held(OTHER, &oslo(), NOW).expect("read"), None);
        assert_eq!(names(directory.path()), ["1000-user"]);
        // The directory and the file are the service's alone.
        let permissions = |path: &std::path::Path| {
            std::fs::metadata(path)
                .expect("its metadata")
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(permissions(&own(&cache, USER)), 0o700);
        assert_eq!(
            permissions(&own(&cache, USER).join("59.92,10.76.json")),
            0o600
        );
        // Each person's is apart: the other's own write is its own file.
        cache
            .keep(OTHER, &oslo(), &kept(&oslo(), NOW + 5), NOW + 5)
            .expect("kept");
        assert_eq!(names(directory.path()), ["1000-user", "2000-other"]);
        assert_eq!(
            cache.forecast(USER, &oslo(), NOW + 60).expect("read"),
            Some((kept(&oslo(), NOW), NOW))
        );
        assert_eq!(
            cache.forecast(OTHER, &oslo(), NOW + 60).expect("read"),
            Some((kept(&oslo(), NOW + 5), NOW + 5))
        );
    }

    #[test]
    fn a_number_another_account_has_now_finds_nothing_of_the_one_before() {
        let directory = directory();
        let before = Cache::new(
            directory.path().to_owned(),
            Accounts::read("alice:x:1000:1000::/home/alice:/bin/bash\n"),
        );
        before
            .keep(USER, &oslo(), &kept(&oslo(), NOW), NOW)
            .expect("kept");
        // A version later, alice is removed and bob has her number: bob is
        // answered nothing of hers, and nothing of hers is marked for him.
        let after = Cache::new(
            directory.path().to_owned(),
            Accounts::read("bob:x:1000:1000::/home/bob:/bin/bash\n"),
        );
        assert_eq!(after.held(USER, &oslo(), NOW + 60).expect("read"), None);
        assert_eq!(after.forecast(USER, &oslo(), NOW + 60).expect("read"), None);
        assert_eq!(names(directory.path()), ["1000-alice"]);
        assert_eq!(asked(&own(&before, USER).join(oslo().file_name())), NOW);
        // And the start's sweep takes her directory away whole.
        let swept = after.sweep(NOW + 60).expect("swept");
        assert_eq!((swept.taken, swept.gone), (0, 1), "{swept:?}");
        assert_eq!(names(directory.path()), Vec::<String>::new());
    }

    #[test]
    fn nothing_is_held_for_a_caller_of_no_account() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        // A user of the moment's number, which systemd hands the next
        // service within the same run.
        let momentary = 61_184;
        assert_eq!(cache.person(momentary), None);
        cache
            .keep(momentary, &oslo(), &kept(&oslo(), NOW), NOW)
            .expect("nothing to keep");
        cache
            .asked(momentary, &oslo(), NOW)
            .expect("nothing to mark");
        assert_eq!(cache.held(momentary, &oslo(), NOW).expect("read"), None);
        assert_eq!(cache.forecast(momentary, &oslo(), NOW).expect("read"), None);
        assert_eq!(names(directory.path()), Vec::<String>::new());
    }

    #[test]
    fn a_person_is_held_to_have_asked_for_a_day_either_way_of_the_clock() {
        assert!(within_the_day(NOW, NOW));
        assert!(within_the_day(NOW, NOW + HELD_FOR - 1));
        assert!(!within_the_day(NOW, NOW + HELD_FOR));
        // A clock set back by a day or more holds it no longer either.
        assert!(within_the_day(NOW, NOW - HELD_FOR + 1));
        assert!(!within_the_day(NOW, NOW - HELD_FOR));
        assert!(!within_the_day(i64::MIN, i64::MAX));
    }

    #[test]
    fn held_reads_and_neither_marks_nor_takes_away() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        assert_eq!(cache.held(USER, &oslo(), NOW).expect("read"), None);
        cache
            .keep(USER, &oslo(), &kept(&oslo(), NOW), NOW)
            .expect("kept");
        let path = own(&cache, USER).join(oslo().file_name());
        assert_eq!(
            cache.held(USER, &oslo(), NOW + 5).expect("read"),
            Some(kept(&oslo(), NOW))
        );
        assert_eq!(asked(&path), NOW);
        // A day after it was asked: not answered, and left for the call
        // that writes.
        assert_eq!(
            cache.held(USER, &oslo(), NOW + HELD_FOR - 1).expect("read"),
            Some(kept(&oslo(), NOW))
        );
        assert_eq!(
            cache.held(USER, &oslo(), NOW + HELD_FOR).expect("read"),
            None
        );
        assert!(path.exists());
        // Not read: said, and left.
        std::fs::write(&path, b"[]").expect("written");
        assert!(matches!(
            cache.held(USER, &oslo(), NOW),
            Err(Error::Unreadable { .. })
        ));
        assert!(path.exists());
        std::fs::write(&path, kept(&berlin(), NOW).json()).expect("written");
        assert!(matches!(
            cache.held(USER, &oslo(), NOW),
            Err(Error::Unreadable { .. })
        ));
        assert!(path.exists());
        // A file it may only read is read all the same: nothing is marked.
        std::fs::write(&path, kept(&oslo(), NOW).json()).expect("written");
        std::fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(crate::time::at(NOW)))
            .expect("its time");
        mode(&path, 0o400);
        assert!(cache.held(USER, &oslo(), NOW).expect("read").is_some());
        mode(&path, 0o600);
    }

    #[test]
    fn a_file_marked_asked_begins_its_day_anew_and_one_a_day_unasked_is_taken_away() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        cache
            .keep(USER, &oslo(), &kept(&oslo(), NOW), NOW)
            .expect("kept");
        let path = own(&cache, USER).join(oslo().file_name());
        // Read for a Forecast, it is not marked: that is the call's to do
        // where it answers with it as current.
        assert!(
            cache
                .forecast(USER, &oslo(), NOW + HELD_FOR - 1)
                .expect("read")
                .is_some()
        );
        assert_eq!(asked(&path), NOW);
        cache
            .asked(USER, &oslo(), NOW + HELD_FOR - 1)
            .expect("marked");
        assert_eq!(asked(&path), NOW + HELD_FOR - 1);
        // Asked a day ago now: taken away, unanswered; and gone, it cannot
        // be marked.
        assert_eq!(
            cache
                .forecast(USER, &oslo(), NOW + 2 * HELD_FOR - 1)
                .expect("read"),
            None
        );
        assert!(!path.exists());
        assert!(matches!(
            cache.asked(USER, &oslo(), NOW),
            Err(Error::File { .. })
        ));
    }

    #[test]
    fn an_error_is_said_by_the_role_of_what_failed_and_the_kind_of_the_fault_alone() {
        for (part, role) in [
            (Part::Directory, "the cache directory"),
            (Part::Person, "a person's directory"),
            (Part::Forecast, "a person's forecast"),
            (Part::Partial, "a file being written"),
            (Part::State, "the state"),
        ] {
            let failed = Error::File {
                part,
                kind: std::io::ErrorKind::PermissionDenied,
            };
            assert_eq!(
                atomos_error::said(&failed),
                format!("{role} could not be read or written: permission denied")
            );
        }
        // A state that does not read: what is wrong with it, and no value.
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        std::fs::write(directory.path().join(STATE), b"[]").expect("written");
        let error = cache.state().expect_err("unreadable");
        assert_eq!(
            error,
            Error::Unreadable {
                part: Part::State,
                why: Unread::Invalid("is no object"),
            }
        );
        assert_eq!(
            atomos_error::said(&error),
            "the state holds nothing that reads: a value is no object"
        );
        assert_eq!(
            Unread::TooLarge.to_string(),
            "it is longer than any the service writes"
        );
    }

    #[test]
    fn a_file_that_does_not_read_or_is_another_cell_s_is_taken_away() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        std::fs::create_dir(own(&cache, USER)).expect("made");
        let path = own(&cache, USER).join(oslo().file_name());
        std::fs::write(&path, b"{\"forecast\":").expect("written");
        let error = cache.forecast(USER, &oslo(), NOW).expect_err("unreadable");
        assert_eq!(
            error,
            Error::Unreadable {
                part: Part::Forecast,
                why: Unread::Json,
            }
        );
        assert_eq!(
            atomos_error::said(&error),
            "a person's forecast holds nothing that reads: it is no JSON"
        );
        assert!(!path.exists());
        std::fs::write(&path, kept(&berlin(), NOW).json()).expect("written");
        let error = cache
            .forecast(USER, &oslo(), NOW)
            .expect_err("another cell's");
        assert_eq!(
            atomos_error::said(&error),
            "a person's forecast holds nothing that reads: a value is of another cell than \
             its file's name"
        );
        assert!(!path.exists());
        // Longer than any forecast written.
        std::fs::write(&path, vec![b' '; LARGEST + 1]).expect("written");
        assert_eq!(
            cache.forecast(USER, &oslo(), NOW),
            Err(Error::Unreadable {
                part: Part::Forecast,
                why: Unread::TooLarge,
            })
        );
    }

    #[test]
    fn a_file_that_cannot_be_read_marked_or_taken_away_is_said() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        // A directory where a cell's file would be: no file to read.
        std::fs::create_dir_all(own(&cache, USER).join(oslo().file_name())).expect("made");
        let error = cache.forecast(USER, &oslo(), NOW).expect_err("unread");
        assert_eq!(
            error,
            Error::File {
                part: Part::Forecast,
                kind: std::io::ErrorKind::IsADirectory,
            }
        );
        // Said by its role and the kind of the fault: neither the user nor
        // the cell its name holds.
        assert_eq!(
            atomos_error::said(&error),
            "a person's forecast could not be read or written: is a directory"
        );
        std::fs::remove_dir(own(&cache, USER).join(oslo().file_name())).expect("removed");
        // A cache whose directory is a file: nothing in it can be opened,
        // made or written.
        let file = directory.path().join("file");
        std::fs::write(&file, b"").expect("written");
        let within = Cache::new(file, people());
        assert!(matches!(
            within.forecast(USER, &oslo(), NOW),
            Err(Error::File { .. })
        ));
        assert!(matches!(within.state(), Err(Error::File { .. })));
        assert!(matches!(
            within.keep(USER, &oslo(), &kept(&oslo(), NOW), NOW),
            Err(Error::File { .. })
        ));
        assert!(matches!(
            within.keep_state(&State::default(), NOW),
            Err(Error::File { .. })
        ));
        // A state that is a directory.
        std::fs::create_dir(directory.path().join(STATE)).expect("made");
        assert!(matches!(cache.state(), Err(Error::File { .. })));
        // A file it may not write: it cannot be marked asked.
        cache
            .keep(USER, &oslo(), &kept(&oslo(), NOW), NOW)
            .expect("kept");
        let held = own(&cache, USER).join(oslo().file_name());
        mode(&held, 0o400);
        assert!(matches!(
            cache.asked(USER, &oslo(), NOW),
            Err(Error::File { .. })
        ));
        mode(&held, 0o600);
        // A directory it may not write: nothing is taken away, and nothing
        // written into it.
        let bad = Cell::of(1.0, 1.0).expect("a cell");
        std::fs::write(own(&cache, USER).join(bad.file_name()), b"[]").expect("written");
        mode(&own(&cache, USER), 0o500);
        let unremoved = cache.forecast(USER, &bad, NOW);
        let old = cache.forecast(USER, &oslo(), NOW + HELD_FOR);
        let unwritten = cache.keep(USER, &berlin(), &kept(&berlin(), NOW), NOW);
        mode(&own(&cache, USER), 0o700);
        assert!(matches!(unremoved, Err(Error::File { .. })));
        assert!(matches!(old, Err(Error::File { .. })));
        assert!(matches!(unwritten, Err(Error::File { .. })));
        // A directory it may not list, and so not open, which a file is
        // written beside its name through: nothing written.
        mode(&own(&cache, USER), 0o300);
        let unlisted = cache.keep(USER, &berlin(), &kept(&berlin(), NOW), NOW);
        mode(&own(&cache, USER), 0o700);
        assert!(matches!(unlisted, Err(Error::File { .. })));
        // A person's directory that cannot be made: the cache's own
        // directory may not be written.
        mode(directory.path(), 0o500);
        let unmade = cache.keep(OTHER, &oslo(), &kept(&oslo(), NOW), NOW);
        mode(directory.path(), 0o700);
        assert!(matches!(unmade, Err(Error::File { .. })));
    }

    #[test]
    fn the_least_recently_asked_of_a_person_s_cells_is_taken_away_past_the_bound_and_no_other_s() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        cache
            .keep(OTHER, &oslo(), &kept(&oslo(), NOW), NOW - 10)
            .expect("kept");
        let cells: Vec<Cell> = (0..=CELLS)
            .map(|index| {
                Cell::of(f64::from(u32::try_from(index).expect("a count")) * 0.1, 0.0)
                    .expect("a cell")
            })
            .collect();
        for (cell, at) in cells.iter().zip(NOW..) {
            cache.keep(USER, cell, &kept(cell, NOW), at).expect("kept");
            if at == NOW + 1 {
                // The first asked again, after the second was kept.
                cache.asked(USER, &cells[0], NOW + 2).expect("marked");
            }
        }
        // The second, asked least recently, is gone; the first stays.
        assert!(
            cache
                .forecast(USER, &cells[1], NOW + 300)
                .expect("read")
                .is_none()
        );
        assert!(
            cache
                .forecast(USER, &cells[0], NOW + 300)
                .expect("read")
                .is_some()
        );
        assert_eq!(names(&own(&cache, USER)).len(), CELLS);
        // The other person's cell, asked before all of them, stays.
        assert!(
            cache
                .forecast(OTHER, &oslo(), NOW + 300)
                .expect("read")
                .is_some()
        );
    }

    #[test]
    fn a_start_s_sweep_takes_away_what_a_day_has_passed_and_the_persons_left_empty() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        cache
            .keep(USER, &oslo(), &kept(&oslo(), NOW), NOW)
            .expect("kept");
        cache
            .keep(USER, &berlin(), &kept(&berlin(), NOW), NOW + 10)
            .expect("kept");
        cache
            .keep(OTHER, &oslo(), &kept(&oslo(), NOW), NOW + 20)
            .expect("kept");
        cache.keep_state(&State::default(), NOW).expect("kept");
        let path = |name: &str| directory.path().join(name);
        // A stop's leftover writes, of the state and of a cell's; a dot
        // file of no write; files and a link, which are left as they are.
        let leftover = format!("{STAGING_PREFIX}00000000000000a1");
        std::fs::write(path(&leftover), b"{").expect("written");
        std::fs::write(own(&cache, USER).join(&leftover), b"[").expect("written");
        std::fs::write(own(&cache, USER).join(".hidden.json"), b"[]").expect("written");
        std::fs::write(path("3000-file"), b"").expect("written");
        std::os::unix::fs::symlink(own(&cache, USER), path("4000-link")).expect("linked");
        // Directories no account of the machine has: of a number alone, of
        // USER's number under another name -- the account that had it
        // before -- of an account removed, and named otherwise. Each is
        // taken away whole, within the day as after it.
        for gone in [
            "1000",
            "1000-before",
            "3000-removed",
            "01000-user",
            "lost+found",
        ] {
            std::fs::create_dir(path(gone)).expect("made");
            std::fs::write(path(gone).join(oslo().file_name()), b"{}").expect("written");
        }
        // Within the day, nothing of a person's is taken away but what a
        // stop left.
        let swept = cache.sweep(NOW + HELD_FOR - 1).expect("swept");
        assert_eq!(
            (swept.taken, swept.gone, swept.failed.len()),
            (0, 5, 0),
            "{swept:?}"
        );
        assert!(!path(&leftover).exists());
        assert_eq!(
            names(directory.path()),
            ["1000-user", "2000-other", "3000-file", "4000-link", STATE]
        );
        assert_eq!(
            names(&own(&cache, USER)),
            [".hidden.json", "52.52,13.4.json", "59.92,10.76.json"]
        );
        // A day after each was asked, each is taken away: the other
        // person's directory, empty, with it; the user's, which holds a
        // file of no cell, stays.
        let swept = cache.sweep(NOW + 20 + HELD_FOR).expect("swept");
        assert_eq!(
            (swept.taken, swept.gone, swept.failed.len()),
            (3, 0, 0),
            "{swept:?}"
        );
        assert_eq!(names(&own(&cache, USER)), [".hidden.json"]);
        assert_eq!(
            names(directory.path()),
            ["1000-user", "3000-file", "4000-link", STATE]
        );
        std::fs::remove_file(own(&cache, USER).join(".hidden.json")).expect("removed");
        let swept = cache.sweep(NOW + 20 + HELD_FOR).expect("swept");
        assert_eq!((swept.taken, swept.failed.len()), (0, 0), "{swept:?}");
        assert_eq!(names(directory.path()), ["3000-file", "4000-link", STATE]);
        // A directory that cannot be listed is said.
        let gone = Cache::new(directory.path().join("gone"), people());
        assert!(matches!(gone.sweep(NOW), Err(Error::File { .. })));
    }

    #[test]
    fn a_sweep_says_what_it_could_not_sweep_and_sweeps_on() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        cache
            .keep(USER, &oslo(), &kept(&oslo(), NOW), NOW)
            .expect("kept");
        cache
            .keep(OTHER, &oslo(), &kept(&oslo(), NOW), NOW)
            .expect("kept");
        // A person's directory it may not list, and a leftover write of the
        // state's that is a directory.
        mode(&own(&cache, USER), 0o300);
        let stuck = directory
            .path()
            .join(format!("{STAGING_PREFIX}00000000000000a2"));
        std::fs::create_dir(&stuck).expect("made");
        let swept = cache.sweep(NOW + HELD_FOR);
        mode(&own(&cache, USER), 0o700);
        let swept = swept.expect("swept");
        assert_eq!(swept.taken, 1, "{swept:?}");
        assert_eq!(swept.failed.len(), 2, "{swept:?}");
        let mut said: Vec<String> = swept
            .failed
            .iter()
            .map(|error| atomos_error::said(error))
            .collect();
        said.sort();
        assert_eq!(
            said,
            [
                "a file being written could not be read or written: is a directory",
                "a person's directory could not be read or written: permission denied",
            ]
        );
        assert!(!own(&cache, OTHER).exists());
        std::fs::remove_dir(&stuck).expect("removed");
        // A person's leftover write that is a directory, and a person's
        // directory whose files may not be taken away: each said.
        let leftover = own(&cache, USER).join(format!("{STAGING_PREFIX}00000000000000a3"));
        std::fs::create_dir(&leftover).expect("made");
        let swept = cache.sweep(NOW + HELD_FOR).expect("swept");
        assert_eq!(swept.failed.len(), 1, "{swept:?}");
        std::fs::remove_dir(&leftover).expect("removed");
        mode(&own(&cache, USER), 0o500);
        let swept = cache.sweep(NOW + HELD_FOR);
        mode(&own(&cache, USER), 0o700);
        let swept = swept.expect("swept");
        assert_eq!(swept.failed.len(), 1, "{swept:?}");
        // The cache's own directory may not be written: neither an empty
        // person's directory nor one of no account's can be taken away.
        let swept = cache.sweep(NOW + HELD_FOR).expect("swept");
        assert_eq!((swept.taken, swept.failed.len()), (1, 0), "{swept:?}");
        std::fs::create_dir(own(&cache, OTHER)).expect("made");
        let removed = directory.path().join("3000-removed");
        std::fs::create_dir(&removed).expect("made");
        mode(directory.path(), 0o500);
        let swept = cache.sweep(NOW);
        mode(directory.path(), 0o700);
        let swept = swept.expect("swept");
        assert_eq!((swept.gone, swept.failed.len()), (0, 2), "{swept:?}");
        assert!(own(&cache, OTHER).exists());
        assert!(removed.exists());
    }

    #[test]
    fn a_write_leaves_another_write_s_temporary_file_and_a_file_gone_is_no_failure() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        std::fs::create_dir(own(&cache, USER)).expect("made");
        // Another call's write of a cell, before it takes its name: a
        // cell's write beside it leaves it be.
        let writing = own(&cache, USER).join(format!("{STAGING_PREFIX}00000000000000a4"));
        std::fs::write(&writing, b"{").expect("written");
        cache
            .keep(USER, &oslo(), &kept(&oslo(), NOW), NOW)
            .expect("kept");
        assert!(writing.exists());
        // A file another call took away is gone, and nothing failed.
        let missing = directory.path().join("gone.json");
        assert!(matches!(
            super::present(std::fs::metadata(&missing)),
            Ok(None)
        ));
        assert!(super::present(std::fs::read_dir(&writing)).is_err());
    }

    #[test]
    fn a_file_left_half_written_is_never_read_and_taken_away_by_the_next_start() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        cache
            .keep(USER, &oslo(), &kept(&oslo(), NOW), NOW)
            .expect("kept");
        // A stop halfway through the next write: its file of the
        // replacement's own name alone.
        let partial = own(&cache, USER).join(format!("{STAGING_PREFIX}00000000000000a5"));
        std::fs::write(&partial, b"{\"forec").expect("written");
        assert_eq!(
            cache.forecast(USER, &oslo(), NOW).expect("read"),
            Some((kept(&oslo(), NOW), NOW))
        );
        cache
            .keep(USER, &berlin(), &kept(&berlin(), NOW), NOW)
            .expect("kept");
        cache.sweep(NOW).expect("swept");
        assert_eq!(
            names(&own(&cache, USER)),
            ["52.52,13.4.json", "59.92,10.76.json"]
        );
    }

    #[test]
    fn the_state_is_kept_whole_and_one_that_does_not_read_left_until_kept_over() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned(), people());
        assert_eq!(cache.state().expect("none kept"), State::default());
        let state = State {
            backoff: Some(Backoff {
                status: 403,
                until: NOW + 3_600,
            }),
            fetched: vec![Asked {
                cell: oslo(),
                uid: USER,
                at: NOW,
            }],
            ..State::default()
        };
        cache.keep_state(&state, NOW).expect("kept");
        assert_eq!(cache.state().expect("read"), state);
        // The state is no person's, and never swept as one.
        cache.sweep(NOW + 2 * HELD_FOR).expect("swept");
        assert_eq!(cache.state().expect("read"), state);
        std::fs::write(directory.path().join(STATE), b"[]").expect("written");
        // One that does not read stays, so that every start until one is
        // kept over it finds it so, and never a state of nothing.
        assert!(matches!(cache.state(), Err(Error::Unreadable { .. })));
        assert!(matches!(cache.state(), Err(Error::Unreadable { .. })));
        cache.keep_state(&state, NOW).expect("kept");
        assert_eq!(cache.state().expect("read"), state);
    }

    #[test]
    fn a_kept_file_reads_back_as_itself_and_one_that_breaks_a_bound_is_refused() {
        let held = kept(&oslo(), NOW);
        assert_eq!(read(&held.json()).expect("read back"), held);
        let without = Kept {
            modified: None,
            ..held.clone()
        };
        assert_eq!(read(&without.json()).expect("read back"), without);
        let said = |bytes: &[u8]| atomos_error::said(&read(bytes).expect_err("refused"));
        assert_eq!(said(b"[]"), "kept is no object");
        // A file that names who asked is refused: a forecast is its
        // person's alone, by where it is kept.
        assert_eq!(
            said(br#"{"askers":[]}"#),
            "kept.askers is no field of a kept forecast"
        );
        let mut undated: atomos_json::Value = atomos_json::from_slice(&held.json()).expect("JSON");
        undated["modified"] = atomos_json::json!("soon");
        assert_eq!(
            said(undated.to_string().as_bytes()),
            "kept.modified is no HTTP date"
        );
        assert_eq!(said(br"{}"), "kept.forecast is missing");
        // A Last-Modified is read at the moment its forecast was fetched:
        // the `26` of HTTP's RFC 850 form (RFC 9110 section 5.6.7) is 2026 then.
        let mut rfc_850 = held.clone();
        rfc_850.modified = Some("Monday, 21-Dec-26 01:07:01 GMT".to_owned());
        assert_eq!(read(&rfc_850.json()).expect("read back"), rfc_850);
        let mut off = held.clone();
        off.forecast.latitude = 59.913;
        assert_eq!(said(&off.json()), "kept.forecast is of no cell's centre");
        assert!(matches!(
            read(&vec![b' '; forecast::LARGEST + 1]),
            Err(forecast::Error::TooLarge)
        ));
        assert!(matches!(read(b"{"), Err(forecast::Error::Json(_))));
    }

    #[test]
    fn eviction_takes_the_unasked_and_the_least_recently_asked_by_name_on_a_tie() {
        let held: Vec<(String, i64)> = vec![
            ("b".to_owned(), NOW),
            ("a".to_owned(), NOW),
            ("old".to_owned(), NOW - HELD_FOR),
            ("edge".to_owned(), NOW - HELD_FOR + 1),
            ("ahead".to_owned(), NOW + HELD_FOR),
        ];
        assert_eq!(evicted(&held, NOW), ["ahead", "old"]);
        // Past the bound, marked ahead of now by a clock since set back:
        // the furthest from now goes, never the one asked now.
        let mut ahead: Vec<(String, i64)> = (0..CELLS)
            .map(|index| {
                let index = i64::try_from(index).expect("a count");
                (format!("{index:03}"), NOW + 3_600 + index)
            })
            .collect();
        ahead.push(("now".to_owned(), NOW));
        assert_eq!(evicted(&ahead, NOW), ["063"]);
        let many: Vec<(String, i64)> = (0..CELLS + 2)
            .map(|index| (format!("{index:03}"), NOW))
            .collect();
        // All asked at one moment: the names last in order go.
        assert_eq!(evicted(&many, NOW), ["064", "065"]);
    }

    /// A person's request for a cell's forecast: whose, and the cell's row
    /// and column.
    #[derive(Debug, Clone, PartialEq)]
    struct Request {
        uid: u32,
        row: i64,
        column: i64,
    }

    impl Request {
        /// The cell asked for: of the row's latitude, and of the longitude
        /// of the column's centre in that row.
        fn cell(&self) -> Cell {
            #[expect(
                clippy::cast_precision_loss,
                reason = "at most 18000 hundredths, exact in a double"
            )]
            let degrees = |hundredths: i64| hundredths as f64 / 100.0;
            let latitude = degrees(2 * self.row);
            let width = Cell::of(latitude, 0.0).expect("a row").width_hundredths();
            Cell::of(latitude, degrees(self.column * width)).expect("a cell")
        }
    }

    /// Where the forecast a [`Request`] is answered from is kept, and found
    /// again ([`Cache::held`]): the person's own directory, and the cell's
    /// file in it -- what `loaded` holds to the cell whole besides.
    struct KeptIn;

    impl atomos_testkit::cache_key::Keyed for KeptIn {
        type Inputs = Request;
        type Key = Option<std::path::PathBuf>;

        fn unset(&self) -> Request {
            Request {
                uid: USER,
                row: 0,
                column: 0,
            }
        }

        fn inputs(&self) -> Vec<atomos_testkit::cache_key::Input<Request>> {
            use atomos_testkit::cache_key::Input;
            vec![
                Input::new(
                    "the person",
                    prop_oneof![Just(USER), Just(OTHER)],
                    |request: &mut Request, uid| request.uid = uid,
                ),
                Input::new(
                    "the row",
                    -4_500_i64..=4_500,
                    |request: &mut Request, row| {
                        request.row = row;
                    },
                ),
                // The columns every row has: a row of the widest cells has
                // a hundred either side of naught.
                Input::new(
                    "the column",
                    -100_i64..100,
                    |request: &mut Request, column| {
                        request.column = column;
                    },
                ),
            ]
        }

        fn key(&self, request: &Request) -> Option<std::path::PathBuf> {
            Cache::new("/cache".into(), people()).file(request.uid, &request.cell())
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NET-729. Technique: property (the person and the
        /// cell's row and column, each changed alone). Oracle: relation --
        /// MET is asked of the cell, for its person, so another of either
        /// is another forecast, kept in another file (CONTRIBUTING §13, a
        /// kept answer's key).
        #[test]
        fn every_input_of_a_forecast_reaches_the_file_it_is_kept_in(
            case in atomos_testkit::cache_key::cases(&KeptIn),
        ) {
            atomos_testkit::cache_key::held(&KeptIn, &case)?;
        }

        #[test]
        fn eviction_is_the_same_in_every_order_the_directory_lists(
            (held, shuffled) in proptest::collection::vec((0_u16..400, 0_i64..20), 0..300)
                .prop_map(|entries| entries
                    .into_iter()
                    .map(|(name, age)| (format!("{name}.json"), NOW - age * 6_000))
                    .collect::<Vec<_>>())
                .prop_flat_map(|held| (Just(held.clone()), Just(held).prop_shuffle())),
        ) {
            prop_assert_eq!(evicted(&held, NOW), evicted(&shuffled, NOW));
            let kept = held.len() - evicted(&held, NOW).len();
            prop_assert!(kept <= CELLS);
        }

        #[test]
        fn any_bytes_are_a_kept_forecast_or_refused_and_never_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let _ = read(&bytes);
        }
    }
}
