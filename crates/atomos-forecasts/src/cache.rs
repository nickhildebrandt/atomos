// SPDX-License-Identifier: Apache-2.0

//! The forecasts the service holds, in its cache directory -- systemd's
//! `CacheDirectory=atomos-forecasts`, which it names in `CACHE_DIRECTORY`
//! -- one file a cell, and the service's own [`crate::state`] beside them.
//!
//! **A cell's file** (`59.92,10.76.json`) holds its forecast as the
//! interface writes it, the `Last-Modified` MET gave it, and the users
//! whose programs asked for it ([`Kept`]), each with the moment it last
//! did -- at most [`ASKERS`], the longest since asking forgotten first; it
//! is told to them alone. A user is named for [`ASKED_FOR`] after it last
//! asked, and forgotten then: never told the forecast again, and taken out
//! of the file at its next write or at the service's next start
//! ([`Cache::forget`]). [`read`] is its reader, held to the forecast's
//! bounds and to its name: the forecast's position is its cell's centre.
//! One that does not read is taken away, so that it is fetched again.
//!
//! **Written whole or not at all**: into a temporary file beside it,
//! synchronised, renamed over the cell's, and the directory synchronised;
//! a temporary file a stop left behind is taken away by the next start's
//! sweep, before any call writes, never by a write, which could take away
//! another call's file between its write and its rename. A
//! reader therefore reads a whole file, the one before or the one after,
//! and needs no lock against the writer ([`Cache::peek`]).
//!
//! **Bounded**: at most [`CELLS`] cells, the least recently asked taken
//! away first, and none older than [`OLDEST`] -- a forecast fetched longer
//! ago is not answered, and a file not asked for as long is taken away.
//! When a cell was last asked is its file's time of modification, set to
//! the moment each call for it is answered from it.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::cell::Cell;
use crate::forecast::{self, Forecast, LARGEST, invalid, object};
use crate::state::{self, State};

/// The most cells held.
pub const CELLS: usize = 256;

/// The longest a forecast is held, in seconds: seven days.
pub const OLDEST: i64 = 7 * 86_400;

/// The most users a cell's file names as having asked for it.
pub const ASKERS: usize = 16;

/// How long a user is named as having asked for a cell after it last did,
/// in seconds: a day -- long enough for a search to describe the places a
/// person looked at today, and no longer.
pub const ASKED_FOR: i64 = 86_400;

/// The name of the service's own state, in the cache directory.
pub const STATE: &str = "state.json";

/// What ends the name of a cell's file.
const SUFFIX: &str = ".json";

/// What ends the name of a temporary file, before it is renamed.
const PARTIAL: &str = ".partial";

/// A user whose program asked for a cell, and when it last did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asker {
    /// The user, by number.
    pub uid: u32,
    /// When it last asked, in seconds since 1970.
    pub at: i64,
}

impl Asker {
    /// Whether it is still named at `now`: it asked less than
    /// [`ASKED_FOR`] before -- or after, for a clock set back by less --
    /// so that a clock set back a year does not keep it a year.
    #[must_use]
    pub fn named(&self, now: i64) -> bool {
        now.saturating_sub(self.at).saturating_abs() < ASKED_FOR
    }
}

/// A forecast held, with what MET is asked whether it changed with, and
/// whom it may be told to.
#[derive(Debug, Clone, PartialEq)]
pub struct Kept {
    /// The forecast.
    pub forecast: Forecast,
    /// The `Last-Modified` MET gave it, where it gave one.
    pub modified: Option<String>,
    /// The users whose programs asked for it, the longest since asking
    /// first: at most [`ASKERS`].
    pub askers: Vec<Asker>,
}

impl Kept {
    /// Whether the user `uid` asked for it within [`ASKED_FOR`] of `now`.
    #[must_use]
    pub fn asked_by(&self, uid: u32, now: i64) -> bool {
        self.askers
            .iter()
            .any(|asker| asker.uid == uid && asker.named(now))
    }

    /// Whether the user `uid` asked for it less than `span` seconds before
    /// `now`.
    #[must_use]
    pub fn asked_within(&self, uid: u32, now: i64, span: i64) -> bool {
        self.askers
            .iter()
            .any(|asker| asker.uid == uid && (0..span).contains(&now.saturating_sub(asker.at)))
    }

    /// The user `uid` named as having asked for it at `now`, last: those
    /// no longer named forgotten, and the one that asked longest ago past
    /// [`ASKERS`].
    pub fn ask(&mut self, uid: u32, now: i64) {
        self.forget(now);
        self.askers.retain(|asker| asker.uid != uid);
        self.askers.push(Asker { uid, at: now });
        if self.askers.len() > ASKERS {
            self.askers.remove(0);
        }
    }

    /// The users no longer named at `now` forgotten: whether any was.
    pub fn forget(&mut self, now: i64) -> bool {
        let before = self.askers.len();
        self.askers.retain(|asker| asker.named(now));
        self.askers.len() != before
    }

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
        let askers = self
            .askers
            .iter()
            .map(|asker| {
                let mut entry = Map::new();
                entry.insert("uid".to_owned(), Value::from(asker.uid));
                entry.insert("at".to_owned(), Value::from(asker.at));
                Value::Object(entry)
            })
            .collect();
        object.insert("askers".to_owned(), Value::Array(askers));
        object.insert("forecast".to_owned(), self.forecast.json());
        Value::Object(object).to_string().into_bytes()
    }
}

/// A cell's file, at most [`LARGEST`] bytes: its forecast, whose position
/// is a cell's centre, the `Last-Modified` it was given, an HTTP date read
/// at the moment it was fetched, and its askers.
///
/// # Errors
///
/// [`forecast::Error`]: too long, no JSON, or a value that breaks a bound,
/// named.
pub fn read(input: &[u8]) -> Result<Kept, forecast::Error> {
    if input.len() > LARGEST {
        return Err(forecast::Error::TooLarge);
    }
    let value: Value = serde_json::from_slice(input).map_err(forecast::Error::Json)?;
    let root = object(&value, "kept")?;
    if let Some(key) = root
        .keys()
        .find(|key| !["modified", "askers", "forecast"].contains(&key.as_str()))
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
    let Value::Array(listed) = forecast::field(root, "askers", "kept")? else {
        return Err(invalid("kept.askers", "is no list"));
    };
    if listed.len() > ASKERS {
        return Err(invalid("kept.askers", "names more than 16 users"));
    }
    let askers = listed
        .iter()
        .enumerate()
        .map(|(index, entry)| asker(entry, &format!("kept.askers[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    let kept = Kept {
        forecast,
        modified,
        askers,
    };
    if kept.cell().is_none() {
        return Err(invalid("kept.forecast", "is of no cell's centre"));
    }
    Ok(kept)
}

/// An asker of a cell's file, at `path`: an object of a user's number and
/// a moment, and nothing else.
fn asker(entry: &Value, path: &str) -> Result<Asker, forecast::Error> {
    let fields = object(entry, path)?;
    if let Some(key) = fields
        .keys()
        .find(|key| !["uid", "at"].contains(&key.as_str()))
    {
        return Err(invalid(&format!("{path}.{key}"), "is no field of an asker"));
    }
    let uid = forecast::field(fields, "uid", path)?
        .as_u64()
        .and_then(|uid| u32::try_from(uid).ok())
        .ok_or_else(|| invalid(&format!("{path}.uid"), "is no user's number"))?;
    let at = forecast::field(fields, "at", path)?
        .as_i64()
        .filter(|at| *at >= 0)
        .ok_or_else(|| invalid(&format!("{path}.at"), "is no moment"))?;
    Ok(Asker { uid, at })
}

/// Why the cache could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file could not be read, written or taken away.
    #[error("{} could not be read or written", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        why: std::io::Error,
    },
    /// A file holds no forecast of its cell, or no state: taken away, but
    /// by [`Cache::peek`] and the state by [`Cache::state`].
    #[error("{} holds nothing that reads", path.display())]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        why: forecast::Error,
    },
}

/// The cells to take away of those `held` -- each a file's name and when it
/// was last asked -- at `now`: those not asked for [`OLDEST`], and of the
/// rest the least recently asked beyond [`CELLS`], two asked at one moment
/// in the order of their names. A pure function of the entries, in
/// whatever order the directory lists them (§5d rule 41).
#[must_use]
pub fn evicted(held: &[(String, i64)], now: i64) -> Vec<String> {
    let mut held = held.to_vec();
    held.sort_by(|one, other| other.1.cmp(&one.1).then_with(|| one.0.cmp(&other.0)));
    let mut taken: Vec<String> = Vec::new();
    let mut kept = 0;
    for (name, asked) in held {
        if now.saturating_sub(asked) > OLDEST || kept >= CELLS {
            taken.push(name);
        } else {
            kept += 1;
        }
    }
    taken.sort();
    taken
}

/// What a sweep of the cache did: how many cells' files it wrote again,
/// why each file it could not sweep was not, and the users each cell's
/// file it left names.
#[derive(Debug, Default)]
pub struct Swept {
    /// The files written again, rid of users no longer named.
    pub forgotten: usize,
    /// Why each file that could not be swept was not.
    pub failed: Vec<Error>,
    /// The users each cell's file left names, as the file names them.
    pub askers: BTreeMap<Cell, Vec<Asker>>,
}

/// Where the service keeps what it holds: [`Cache`] on a machine, and what
/// a test puts in its place to see which files a call touches.
pub trait Store: std::fmt::Debug + Send + Sync {
    /// [`Cache::forget`].
    ///
    /// # Errors
    ///
    /// As [`Cache::forget`].
    fn forget(&self, now: i64) -> Result<Swept, Error>;

    /// [`Cache::peek`].
    ///
    /// # Errors
    ///
    /// As [`Cache::peek`].
    fn peek(&self, cell: &Cell, now: i64) -> Result<Option<Kept>, Error>;

    /// [`Cache::held`].
    ///
    /// # Errors
    ///
    /// As [`Cache::held`].
    fn held(&self, cell: &Cell, now: i64) -> Result<Option<Kept>, Error>;

    /// [`Cache::keep`].
    ///
    /// # Errors
    ///
    /// As [`Cache::keep`].
    fn keep(&self, cell: &Cell, kept: &Kept, now: i64) -> Result<(), Error>;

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
    fn forget(&self, now: i64) -> Result<Swept, Error> {
        Cache::forget(self, now)
    }

    fn peek(&self, cell: &Cell, now: i64) -> Result<Option<Kept>, Error> {
        Cache::peek(self, cell, now)
    }

    fn held(&self, cell: &Cell, now: i64) -> Result<Option<Kept>, Error> {
        Cache::held(self, cell, now)
    }

    fn keep(&self, cell: &Cell, kept: &Kept, now: i64) -> Result<(), Error> {
        Cache::keep(self, cell, kept, now)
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
fn present<T>(result: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(why) => Err(why),
    }
}

/// The cache directory.
#[derive(Debug, Clone)]
pub struct Cache {
    directory: PathBuf,
}

impl Cache {
    /// The cache in `directory`.
    #[must_use]
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    /// The directory.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// The error of `path` for `why`.
    fn failed(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
        move |why| Error::File {
            path: path.to_owned(),
            why,
        }
    }

    /// The bytes of `path`, at most `most` and one more; none where it is
    /// not there.
    fn bytes(path: &Path, most: usize) -> Result<Option<Vec<u8>>, Error> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(why) => return Err(Self::failed(path)(why)),
        };
        let mut bytes = Vec::new();
        file.take(u64::try_from(most).unwrap_or(u64::MAX) + 1)
            .read_to_end(&mut bytes)
            .map_err(Self::failed(path))?;
        Ok(Some(bytes))
    }

    /// `path` taken away, and the error that says why.
    fn unreadable(path: PathBuf, why: forecast::Error) -> Error {
        match std::fs::remove_file(&path) {
            Ok(()) => Error::Unreadable { path, why },
            Err(removing) => Error::File {
                path,
                why: removing,
            },
        }
    }

    /// The forecast in `cell`'s file, read whole: none where there is no
    /// file.
    fn loaded(&self, cell: &Cell) -> Result<Option<(PathBuf, Kept)>, Error> {
        let path = self.directory.join(cell.file_name());
        let Some(bytes) = Self::bytes(&path, LARGEST)? else {
            return Ok(None);
        };
        match read(&bytes) {
            Ok(kept) if kept.cell() == Some(*cell) => Ok(Some((path, kept))),
            Ok(_) => Err(Error::Unreadable {
                path,
                why: invalid("kept.forecast", "is of another cell than its file's name"),
            }),
            Err(why) => Err(Error::Unreadable { path, why }),
        }
    }

    /// `path` marked asked at `now`.
    fn marked(path: &Path, now: i64) -> Result<(), Error> {
        File::options()
            .write(true)
            .open(path)
            .and_then(|file| file.set_modified(crate::time::at(now)))
            .map_err(Self::failed(path))
    }

    /// The forecast held for `cell` at `now`, its file marked asked, and
    /// nothing else written: none where none is, or the one held was
    /// fetched longer than [`OLDEST`] ago. The reader of a call that never
    /// fetches, which runs beside a request for the same cell: what it
    /// reads is the file before that request's or the one after, whole.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] where the file holds no forecast of `cell`;
    /// [`Error::File`] where it could not be read or marked.
    pub fn peek(&self, cell: &Cell, now: i64) -> Result<Option<Kept>, Error> {
        let Some((path, kept)) = self.loaded(cell)? else {
            return Ok(None);
        };
        if now.saturating_sub(kept.forecast.fetched) > OLDEST {
            return Ok(None);
        }
        Self::marked(&path, now)?;
        Ok(Some(kept))
    }

    /// The forecast held for `cell` at `now`, its file marked asked: none
    /// where none is, or the one held was fetched longer than [`OLDEST`]
    /// ago, which is taken away. The reader of the one call that may
    /// write `cell`'s file.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] where the file holds no forecast of `cell`,
    /// taken away; [`Error::File`] where it could not be read.
    pub fn held(&self, cell: &Cell, now: i64) -> Result<Option<Kept>, Error> {
        let (path, kept) = match self.loaded(cell) {
            Ok(Some(loaded)) => loaded,
            Ok(None) => return Ok(None),
            Err(Error::Unreadable { path, why }) => return Err(Self::unreadable(path, why)),
            Err(error) => return Err(error),
        };
        if now.saturating_sub(kept.forecast.fetched) > OLDEST {
            std::fs::remove_file(&path).map_err(Self::failed(&path))?;
            return Ok(None);
        }
        Self::marked(&path, now)?;
        Ok(Some(kept))
    }

    /// `bytes` written to `name` in the directory whole or not at all,
    /// marked asked at `now`.
    fn written(&self, name: &str, bytes: &[u8], now: i64) -> Result<(), Error> {
        let path = self.directory.join(name);
        let partial = self.directory.join(format!(".{name}{PARTIAL}"));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&partial)
            .map_err(Self::failed(&partial))?;
        file.write_all(bytes)
            .and_then(|()| file.set_modified(crate::time::at(now)))
            .and_then(|()| file.sync_all())
            .map_err(Self::failed(&partial))?;
        std::fs::rename(&partial, &path).map_err(Self::failed(&path))?;
        File::open(&self.directory)
            .and_then(|directory| directory.sync_all())
            .map_err(Self::failed(&self.directory))
    }

    /// `kept` held for its cell at `now`, and the cells past the bounds
    /// taken away.
    ///
    /// # Errors
    ///
    /// [`Error::File`], where it could not be written or the directory not
    /// be listed.
    pub fn keep(&self, cell: &Cell, kept: &Kept, now: i64) -> Result<(), Error> {
        self.written(&cell.file_name(), &kept.json(), now)?;
        self.pruned(now).map(drop)
    }

    /// The cells past the bounds at `now` taken away, by their files'
    /// names: cells' files alone. A temporary file is another call's
    /// write, still being written, and is left to it; a file another call
    /// took away since the directory was listed is gone already, which is
    /// no failure.
    fn pruned(&self, now: i64) -> Result<Vec<String>, Error> {
        let mut held = Vec::new();
        for entry in std::fs::read_dir(&self.directory).map_err(Self::failed(&self.directory))? {
            let entry = entry.map_err(Self::failed(&self.directory))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || !name.ends_with(SUFFIX) || name == STATE {
                continue;
            }
            let path = entry.path();
            let asked = present(entry.metadata().and_then(|metadata| metadata.modified()))
                .map_err(Self::failed(&path))?;
            held.extend(asked.map(|asked| (name, crate::time::since_1970(asked))));
        }
        let taken = evicted(&held, now);
        for name in &taken {
            let path = self.directory.join(name);
            present(std::fs::remove_file(&path)).map_err(Self::failed(&path))?;
        }
        Ok(taken)
    }

    /// The sweep each start of the service makes before it serves, so that
    /// no call writes beside it: every cell's file rid of the users no
    /// longer named at `now` ([`Kept::forget`]), each such file written
    /// again whole with the moment it was last asked kept; a file that does
    /// not read, and a temporary file a stop left behind, taken away; and
    /// then the cells past the bounds. A file that could not be swept is
    /// one of [`Swept::failed`], and the others are swept all the same. So
    /// no file names a user longer than [`ASKED_FOR`], and no cell is held
    /// longer than [`OLDEST`] after it was last asked, by more than the
    /// time until the service next starts. The users each cell's file left
    /// names are [`Swept::askers`]: what the service knows of who asked,
    /// before it reads any cell's file for a call.
    ///
    /// # Errors
    ///
    /// [`Error::File`], where the directory could not be listed.
    pub fn forget(&self, now: i64) -> Result<Swept, Error> {
        let mut swept = Swept::default();
        let mut left = BTreeMap::new();
        for entry in std::fs::read_dir(&self.directory).map_err(Self::failed(&self.directory))? {
            let entry = entry.map_err(Self::failed(&self.directory))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            match self.swept(&entry, &name, now) {
                Ok(Some((written, cell, askers))) => {
                    swept.forgotten += usize::from(written);
                    left.insert(name, (cell, askers));
                }
                Ok(None) => {}
                Err(error) => swept.failed.push(error),
            }
        }
        match self.pruned(now) {
            Ok(taken) => {
                for name in taken {
                    left.remove(&name);
                }
            }
            Err(error) => swept.failed.push(error),
        }
        swept.askers = left.into_values().collect();
        Ok(swept)
    }

    /// `entry` of the directory, `name`, swept at `now`: where it is a
    /// cell's file left, whether it was written again, its cell, and the
    /// users it names. One that does not read, or holds another cell than
    /// its name, is taken away.
    fn swept(
        &self,
        entry: &std::fs::DirEntry,
        name: &str,
        now: i64,
    ) -> Result<Option<(bool, Cell, Vec<Asker>)>, Error> {
        let path = entry.path();
        if name.starts_with('.') && name.ends_with(PARTIAL) {
            return present(std::fs::remove_file(&path))
                .map(|_| None)
                .map_err(Self::failed(&path));
        }
        if name.starts_with('.') || !name.ends_with(SUFFIX) || name == STATE {
            return Ok(None);
        }
        let asked = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .map_err(Self::failed(&path))?;
        let Some(bytes) = Self::bytes(&path, LARGEST)? else {
            return Ok(None);
        };
        let read = read(&bytes).ok().and_then(|kept| {
            kept.cell()
                .filter(|cell| cell.file_name() == name)
                .map(|cell| (cell, kept))
        });
        let Some((cell, mut kept)) = read else {
            return std::fs::remove_file(&path)
                .map(|()| None)
                .map_err(Self::failed(&path));
        };
        let forgotten = kept.forget(now);
        if forgotten {
            self.written(name, &kept.json(), crate::time::since_1970(asked))?;
        }
        Ok(Some((forgotten, cell, kept.askers)))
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
        match Self::bytes(&path, state::LARGEST)? {
            None => Ok(State::default()),
            Some(bytes) => state::read(&bytes).map_err(|why| Error::Unreadable { path, why }),
        }
    }

    /// `state` kept, at `now`.
    ///
    /// # Errors
    ///
    /// [`Error::File`], where it could not be written.
    pub fn keep_state(&self, state: &State, now: i64) -> Result<(), Error> {
        self.written(STATE, &state.json(), now)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;

    use proptest::prelude::*;

    use super::{
        ASKED_FOR, ASKERS, Asker, CELLS, Cache, Error, Kept, OLDEST, STATE, evicted, read,
    };
    use crate::cell::Cell;
    use crate::forecast::{self, Forecast, Step};
    use crate::state::{Backoff, State};

    /// A moment of the tests', in seconds since 1970.
    const NOW: i64 = 1_797_816_664;

    fn oslo() -> Cell {
        Cell::of(59.91, 10.75).expect("a cell")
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
            askers: vec![Asker {
                uid: 1_000,
                at: fetched,
            }],
        }
    }

    fn directory() -> tempfile::TempDir {
        tempfile::tempdir().expect("a directory")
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

    #[test]
    fn a_forecast_kept_is_held_for_its_cell_and_no_other() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        assert_eq!(cache.directory(), directory.path());
        assert_eq!(cache.held(&oslo(), NOW).expect("read"), None);
        cache.keep(&oslo(), &kept(&oslo(), NOW), NOW).expect("kept");
        assert_eq!(names(directory.path()), ["59.92,10.76.json"]);
        assert_eq!(
            cache.held(&oslo(), NOW + 60).expect("read"),
            Some(kept(&oslo(), NOW))
        );
        let other = Cell::of(52.52, 13.405).expect("a cell");
        assert_eq!(cache.held(&other, NOW).expect("read"), None);
        // The file is the service's alone.
        let mode = std::fs::metadata(directory.path().join("59.92,10.76.json"))
            .expect("its metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_forecast_s_askers_are_the_latest_sixteen_each_once() {
        let mut held = kept(&oslo(), NOW);
        assert!(held.asked_by(1_000, NOW));
        assert!(!held.asked_by(1_001, NOW));
        held.ask(1_000, NOW + 1);
        assert_eq!(
            held.askers,
            [Asker {
                uid: 1_000,
                at: NOW + 1
            }]
        );
        for uid in 2_000..2_000 + u32::try_from(ASKERS).expect("sixteen") {
            held.ask(uid, NOW + 2);
        }
        // The first asked longest ago, and is forgotten.
        assert_eq!(held.askers.len(), ASKERS);
        assert!(!held.asked_by(1_000, NOW + 2));
        // One asking again is the latest.
        held.ask(2_000, NOW + 3);
        assert_eq!(held.askers.last().map(|asker| asker.uid), Some(2_000));
        assert_eq!(held.askers.len(), ASKERS);
    }

    #[test]
    fn an_asker_is_named_for_a_day_and_then_forgotten() {
        let mut held = kept(&oslo(), NOW);
        // A day less a second after it asked, it is named; a day after, it
        // is not, and forgetting takes it out.
        assert!(held.asked_by(1_000, NOW + ASKED_FOR - 1));
        assert!(!held.asked_by(1_000, NOW + ASKED_FOR));
        assert!(!held.forget(NOW + ASKED_FOR - 1));
        assert!(held.forget(NOW + ASKED_FOR));
        assert_eq!(held.askers, []);
        // A clock set back by a day or more names it no longer either.
        let mut back = kept(&oslo(), NOW);
        assert!(back.asked_by(1_000, NOW - ASKED_FOR + 1));
        assert!(!back.asked_by(1_000, NOW - ASKED_FOR));
        // Asking forgets those no longer named, and names the one asking.
        let mut asked = kept(&oslo(), NOW);
        asked.ask(2_000, NOW + ASKED_FOR);
        assert_eq!(
            asked.askers,
            [Asker {
                uid: 2_000,
                at: NOW + ASKED_FOR
            }]
        );
        back.askers.clear();
        assert!(!back.forget(NOW));
    }

    #[test]
    fn a_start_s_sweep_takes_the_forgotten_out_of_every_file_and_keeps_when_asked() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        let berlin = Cell::of(52.52, 13.405).expect("a cell");
        let mut both = kept(&berlin, NOW);
        both.ask(2_000, NOW + 10);
        cache
            .keep(&oslo(), &kept(&oslo(), NOW), NOW + 10)
            .expect("kept");
        cache.keep(&berlin, &both, NOW + 20).expect("kept");
        cache.keep_state(&State::default(), NOW).expect("kept");
        let path = |name: &str| directory.path().join(name);
        std::fs::write(path("0.00,0.00.json"), b"[]").expect("written");
        // A stop's leftover write, a dot file of no write, a link to
        // nothing and a directory named as a cell's file.
        std::fs::write(path(".0.10,0.00.json.partial"), b"[").expect("written");
        std::fs::write(path(".hidden.json"), b"[]").expect("written");
        std::os::unix::fs::symlink(path("nowhere"), path("0.20,0.00.json")).expect("linked");
        std::fs::create_dir(path("0.30,0.00.json")).expect("a directory");
        // A cell's file under another cell's name.
        std::fs::write(path("0.40,0.00.json"), kept(&oslo(), NOW).json()).expect("written");
        // Within the day, nothing is written again; what does not read, what
        // is of another cell than its name and what a stop left is taken
        // away; the directory is said and the rest swept all the same. Who
        // asked is told as each file left names it.
        let swept = cache.forget(NOW + ASKED_FOR - 1).expect("swept");
        assert_eq!(swept.forgotten, 0);
        assert!(!path("0.40,0.00.json").exists());
        assert_eq!(
            swept.askers,
            BTreeMap::from([
                (oslo(), kept(&oslo(), NOW).askers),
                (berlin, both.askers.clone())
            ])
        );
        assert_eq!(swept.failed.len(), 1, "{swept:?}");
        assert!(
            atomos_journal::said(&swept.failed[0]).contains("0.30,0.00.json"),
            "{swept:?}"
        );
        assert!(!path("0.00,0.00.json").exists());
        assert!(!path(".0.10,0.00.json.partial").exists());
        assert!(path(".hidden.json").exists());
        std::fs::remove_dir(path("0.30,0.00.json")).expect("removed");
        // A day on, Oslo's one asker and Berlin's first are taken out;
        // Berlin's second stays; when each was asked stays as it was.
        let swept = cache.forget(NOW + ASKED_FOR).expect("swept");
        assert_eq!(swept.forgotten, 2);
        let berlin_s = [Asker {
            uid: 2_000,
            at: NOW + 10,
        }];
        assert_eq!(
            swept.askers,
            BTreeMap::from([(oslo(), Vec::new()), (berlin, berlin_s.to_vec())])
        );
        let read_back = |cell: &Cell| {
            read(&std::fs::read(directory.path().join(cell.file_name())).expect("read"))
                .expect("a kept forecast")
                .askers
        };
        assert_eq!(read_back(&oslo()), []);
        assert_eq!(read_back(&berlin), berlin_s);
        let asked = |cell: &Cell| {
            crate::time::since_1970(
                std::fs::metadata(directory.path().join(cell.file_name()))
                    .and_then(|metadata| metadata.modified())
                    .expect("its time"),
            )
        };
        assert_eq!((asked(&oslo()), asked(&berlin)), (NOW + 10, NOW + 20));
        // Seven days after Oslo was last asked, the sweep takes it away, and
        // tells no asker of it; Berlin, asked later, stays a little longer.
        let swept = cache.forget(NOW + 10 + OLDEST + 1).expect("swept");
        assert_eq!(swept.forgotten, 1);
        assert_eq!(swept.askers, BTreeMap::from([(berlin, Vec::new())]));
        assert!(!directory.path().join(oslo().file_name()).exists());
        assert!(directory.path().join(berlin.file_name()).exists());
        // A directory that cannot be listed is said.
        let gone = Cache::new(directory.path().join("gone"));
        assert!(matches!(gone.forget(NOW), Err(Error::File { .. })));
    }

    #[test]
    fn a_sweep_says_a_cell_past_its_bounds_it_could_not_take_away_and_sweeps_on() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        cache.keep(&oslo(), &kept(&oslo(), NOW), NOW).expect("kept");
        // A directory named as a cell's file, last changed longer than the
        // bound ago: it neither reads nor is taken away as a file is.
        let stuck = directory.path().join("0.30,0.00.json");
        std::fs::create_dir(&stuck).expect("a directory");
        std::fs::File::open(&stuck)
            .and_then(|file| file.set_modified(crate::time::at(NOW - OLDEST - 1)))
            .expect("its time");
        // A day on, Oslo's asker is taken out all the same; the directory is
        // said twice, once as a file that does not read and once as a cell
        // past the bound that could not be taken away.
        let swept = cache.forget(NOW + ASKED_FOR).expect("swept");
        assert_eq!(swept.forgotten, 1, "{swept:?}");
        assert_eq!(swept.failed.len(), 2, "{swept:?}");
        assert!(
            swept
                .failed
                .iter()
                .all(|error| atomos_journal::said(error).contains("0.30,0.00.json")),
            "{swept:?}"
        );
        assert!(stuck.exists());
        std::fs::remove_dir(&stuck).expect("removed");
    }

    #[test]
    fn a_write_leaves_another_write_s_temporary_file_and_a_file_gone_is_no_failure() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        // Another call's write of the state, between its write and its
        // rename: a cell's write beside it leaves it be.
        let writing = directory.path().join(".state.json.partial");
        std::fs::write(&writing, b"{").expect("written");
        cache.keep(&oslo(), &kept(&oslo(), NOW), NOW).expect("kept");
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
    fn a_peek_reads_and_marks_and_never_takes_away() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        assert_eq!(cache.peek(&oslo(), NOW).expect("read"), None);
        cache.keep(&oslo(), &kept(&oslo(), NOW), NOW).expect("kept");
        assert_eq!(
            cache.peek(&oslo(), NOW + 5).expect("read"),
            Some(kept(&oslo(), NOW))
        );
        let path = directory.path().join(oslo().file_name());
        let asked = std::fs::metadata(&path)
            .and_then(|metadata| metadata.modified())
            .expect("its time");
        assert_eq!(crate::time::since_1970(asked), NOW + 5);
        // Too old: not answered, and left for the call that writes.
        assert_eq!(cache.peek(&oslo(), NOW + OLDEST + 1).expect("read"), None);
        assert!(path.exists());
        // Not read: said, and left.
        std::fs::write(&path, b"[]").expect("written");
        assert!(matches!(
            cache.peek(&oslo(), NOW),
            Err(Error::Unreadable { .. })
        ));
        assert!(path.exists());
        let berlin = Cell::of(52.52, 13.405).expect("a cell");
        std::fs::write(&path, kept(&berlin, NOW).json()).expect("written");
        assert!(matches!(
            cache.peek(&oslo(), NOW),
            Err(Error::Unreadable { .. })
        ));
        assert!(path.exists());
        // Not markable: said.
        std::fs::write(&path, kept(&oslo(), NOW).json()).expect("written");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).expect("its mode");
        assert!(matches!(cache.peek(&oslo(), NOW), Err(Error::File { .. })));
    }

    #[test]
    fn a_forecast_older_than_seven_days_is_taken_away_unanswered() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        cache.keep(&oslo(), &kept(&oslo(), NOW), NOW).expect("kept");
        assert!(cache.held(&oslo(), NOW + OLDEST).expect("read").is_some());
        assert_eq!(cache.held(&oslo(), NOW + OLDEST + 1).expect("read"), None);
        assert_eq!(names(directory.path()), Vec::<String>::new());
    }

    #[test]
    fn a_file_that_does_not_read_or_is_another_cell_s_is_taken_away() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        let path = directory.path().join(oslo().file_name());
        std::fs::write(&path, b"{\"forecast\":").expect("written");
        let error = cache.held(&oslo(), NOW).expect_err("unreadable");
        assert!(matches!(error, Error::Unreadable { .. }));
        assert!(
            atomos_journal::said(&error).ends_with(
                "59.92,10.76.json holds nothing that reads: it is no JSON: \
                 EOF while parsing a value at line 1 column 12"
            ),
            "{}",
            atomos_journal::said(&error)
        );
        assert!(!path.exists());
        let berlin = Cell::of(52.52, 13.405).expect("a cell");
        std::fs::write(&path, kept(&berlin, NOW).json()).expect("written");
        let error = cache.held(&oslo(), NOW).expect_err("another cell's");
        assert!(
            atomos_journal::said(&error)
                .ends_with("kept.forecast is of another cell than its file's name"),
            "{}",
            atomos_journal::said(&error)
        );
        assert!(!path.exists());
    }

    #[test]
    fn a_file_that_cannot_be_read_or_taken_away_is_said() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        // A directory where a cell's file would be: no file to read.
        std::fs::create_dir(directory.path().join(oslo().file_name())).expect("made");
        let error = cache.held(&oslo(), NOW).expect_err("unread");
        assert!(
            matches!(error, Error::File { .. }),
            "{}",
            atomos_journal::said(&error)
        );
        assert!(
            atomos_journal::said(&error).contains("59.92,10.76.json could not be read or written"),
            "{}",
            atomos_journal::said(&error)
        );
        // Nowhere to write.
        let gone = Cache::new(directory.path().join("gone"));
        assert!(matches!(
            gone.keep(&oslo(), &kept(&oslo(), NOW), NOW),
            Err(Error::File { .. })
        ));
        assert!(matches!(
            gone.keep_state(&State::default(), NOW),
            Err(Error::File { .. })
        ));
        // A state that is a directory.
        std::fs::create_dir(directory.path().join(STATE)).expect("made");
        assert!(matches!(cache.state(), Err(Error::File { .. })));
    }

    #[test]
    fn a_file_that_cannot_be_opened_taken_away_or_marked_is_said() {
        let directory = directory();
        // A cache whose directory is a file: nothing in it can be opened.
        let file = directory.path().join("file");
        std::fs::write(&file, b"").expect("written");
        let within = Cache::new(file);
        assert!(matches!(within.held(&oslo(), NOW), Err(Error::File { .. })));
        assert!(matches!(within.state(), Err(Error::File { .. })));
        let cache = Cache::new(directory.path().to_owned());
        let mode = |path: &std::path::Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .expect("its mode");
        };
        // A file it may not write: it cannot be marked asked.
        cache.keep(&oslo(), &kept(&oslo(), NOW), NOW).expect("kept");
        let held = directory.path().join(oslo().file_name());
        mode(&held, 0o400);
        assert!(matches!(cache.held(&oslo(), NOW), Err(Error::File { .. })));
        mode(&held, 0o600);
        // A directory it may not write: nothing is taken away.
        let bad = Cell::of(1.0, 1.0).expect("a cell");
        std::fs::write(directory.path().join(bad.file_name()), b"[]").expect("written");
        mode(directory.path(), 0o500);
        let unremoved = cache.held(&bad, NOW);
        let old = cache.held(&oslo(), NOW + OLDEST + 1);
        mode(directory.path(), 0o700);
        assert!(matches!(unremoved, Err(Error::File { .. })));
        assert!(matches!(old, Err(Error::File { .. })));
    }

    #[test]
    fn a_file_left_half_written_is_never_read_and_taken_away_by_the_next_start() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        cache.keep(&oslo(), &kept(&oslo(), NOW), NOW).expect("kept");
        // A stop halfway through the next write: its temporary file alone.
        let partial = directory.path().join(".59.92,10.76.json.partial");
        std::fs::write(&partial, b"{\"forec").expect("written");
        assert_eq!(
            cache.held(&oslo(), NOW).expect("read"),
            Some(kept(&oslo(), NOW))
        );
        let berlin = Cell::of(52.52, 13.405).expect("a cell");
        cache.keep(&berlin, &kept(&berlin, NOW), NOW).expect("kept");
        cache.forget(NOW).expect("swept");
        assert_eq!(
            names(directory.path()),
            ["52.52,13.4.json", "59.92,10.76.json"]
        );
    }

    #[test]
    fn the_least_recently_asked_cell_is_taken_away_past_the_bound() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        let cells: Vec<Cell> = (0..=CELLS)
            .map(|index| {
                Cell::of(f64::from(u32::try_from(index).expect("a count")) * 0.1, 0.0)
                    .expect("a cell")
            })
            .collect();
        for (cell, at) in cells.iter().zip(NOW..) {
            cache.keep(cell, &kept(cell, NOW), at).expect("kept");
            if at == NOW + 1 {
                // The first asked again, after the second was kept.
                assert!(cache.held(&cells[0], NOW + 2).expect("read").is_some());
            }
        }
        // The second, asked least recently, is gone; the first stays.
        assert!(cache.held(&cells[1], NOW + 300).expect("read").is_none());
        assert!(cache.held(&cells[0], NOW + 300).expect("read").is_some());
        assert_eq!(names(directory.path()).len(), CELLS);
    }

    #[test]
    fn the_state_is_kept_whole_and_one_that_does_not_read_left_until_kept_over() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        assert_eq!(cache.state().expect("none kept"), State::default());
        let state = State {
            backoff: Some(Backoff {
                status: 403,
                until: NOW + 3_600,
            }),
            fetched: vec![(oslo(), NOW)],
            ..State::default()
        };
        cache.keep_state(&state, NOW).expect("kept");
        assert_eq!(cache.state().expect("read"), state);
        // The state is no cell, and never taken away as one.
        let cell = Cell::of(1.0, 1.0).expect("a cell");
        cache
            .keep(&cell, &kept(&cell, NOW), NOW + OLDEST + 10)
            .expect("kept");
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
        let said = |bytes: &[u8]| atomos_journal::said(&read(bytes).expect_err("refused"));
        assert_eq!(said(b"[]"), "kept is no object");
        assert_eq!(
            said(br#"{"extra":1}"#),
            "kept.extra is no field of a kept forecast"
        );
        let mut undated: serde_json::Value = serde_json::from_slice(&held.json()).expect("JSON");
        undated["modified"] = serde_json::json!("soon");
        assert_eq!(
            said(undated.to_string().as_bytes()),
            "kept.modified is no HTTP date"
        );
        assert_eq!(said(br"{}"), "kept.forecast is missing");
        let mut listed: serde_json::Value = serde_json::from_slice(&held.json()).expect("JSON");
        for (askers, why) in [
            (serde_json::json!(null), "kept.askers is missing"),
            (serde_json::json!({}), "kept.askers is no list"),
            (serde_json::json!([1]), "kept.askers[0] is no object"),
            (
                serde_json::json!([{"uid": 1, "at": 0}, {"uid": -1, "at": 0}]),
                "kept.askers[1].uid is no user's number",
            ),
            (
                serde_json::json!([{"uid": 4_294_967_296_u64, "at": 0}]),
                "kept.askers[0].uid is no user's number",
            ),
            (
                serde_json::json!([{"at": 0}]),
                "kept.askers[0].uid is missing",
            ),
            (
                serde_json::json!([{"uid": 1}]),
                "kept.askers[0].at is missing",
            ),
            (
                serde_json::json!([{"uid": 1, "at": -1}]),
                "kept.askers[0].at is no moment",
            ),
            (
                serde_json::json!([{"uid": 1, "at": "noon"}]),
                "kept.askers[0].at is no moment",
            ),
            (
                serde_json::json!([{"uid": 1, "at": 0, "name": "x"}]),
                "kept.askers[0].name is no field of an asker",
            ),
            (
                serde_json::json!(vec![serde_json::json!({"uid": 1, "at": 0}); ASKERS + 1]),
                "kept.askers names more than 16 users",
            ),
        ] {
            if askers.is_null() {
                listed.as_object_mut().expect("an object").remove("askers");
            } else {
                listed["askers"] = askers;
            }
            assert_eq!(said(listed.to_string().as_bytes()), why);
        }
        // A Last-Modified is read at the moment its forecast was fetched:
        // RFC 850's `26` is 2026 then.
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
    fn eviction_takes_the_old_and_the_least_recently_asked_by_name_on_a_tie() {
        let held: Vec<(String, i64)> = vec![
            ("b".to_owned(), NOW),
            ("a".to_owned(), NOW),
            ("old".to_owned(), NOW - OLDEST - 1),
            ("edge".to_owned(), NOW - OLDEST),
        ];
        assert_eq!(evicted(&held, NOW), ["old"]);
        let many: Vec<(String, i64)> = (0..CELLS + 2)
            .map(|index| (format!("{index:03}"), NOW))
            .collect();
        // All asked at one moment: the names last in order go.
        assert_eq!(evicted(&many, NOW), ["256", "257"]);
    }

    proptest! {
        #[test]
        fn eviction_is_the_same_in_every_order_the_directory_lists(
            (held, shuffled) in proptest::collection::vec((0_u16..400, 0_i64..20), 0..300)
                .prop_map(|entries| entries
                    .into_iter()
                    .map(|(name, age)| (format!("{name}.json"), NOW - age * 40_000))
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
