// SPDX-License-Identifier: Apache-2.0

//! The applications installed: one table of the desktop entries under the
//! XDG data directories' `applications`, read once and renewed only when
//! the file system says one of them changed -- what GIO's
//! `g_app_info_get_all` and `GAppInfoMonitor` were to a GLib program, for
//! every program of atomos's (decision 0393). The shell's list of apps, its
//! providers and its search, and the file actions of Files and the
//! viewers, each read this table, and none opens an entry's file again
//! while it answers a person (the rulebook, R12.4).
//!
//! **Which entry an ID is.** A desktop file ID is the entry's path below
//! an `applications` directory, each `/` written `-` ("Desktop File ID" of
//! the Desktop Entry Specification 1.5); the directories are searched in
//! the XDG Base Directory Specification's order of precedence -- the
//! person's data home first, then each of `XDG_DATA_DIRS` in its order
//! ([`directories`]) -- and the first file found for an ID is that ID's:
//! one in a later directory is passed over, whatever it holds. So an
//! entry that says `Hidden=true` is, as the specification says, "as if
//! deleted": it masks the entries of its ID below it and is itself no
//! application; one that does not read is refused ([`Refusal`]), said to
//! the caller, and masks them too, so that what a person's own file meant
//! to override never comes back by its fault; and an entry of a `Type`
//! other than `Application` -- a link, a menu's directory -- is none of
//! the table's, as GIO lists none. Nor is an entry whose `TryExec` names a
//! program that is not there, as `g_app_info_get_all` leaves it out: an
//! absolute path that is no executable file, or a name no directory of
//! `PATH` holds an executable file of -- looked for as the table is read,
//! never as a person is answered.
//!
//! **Whether an app is shown** ([`App::shown`]) is GIO's
//! `g_app_info_should_show`: not where it says `NoDisplay=true`, and, of
//! the desktops the session names (`XDG_CURRENT_DESKTOP`,
//! [`current_desktops`]) in their order, the first that `OnlyShowIn` or
//! `NotShowIn` names deciding, and, where neither names one, shown unless
//! `OnlyShowIn` is given.
//!
//! **Read with bounds.** A directory is read at most [`DEPTH`] levels
//! down, a symbolic link to a directory is not followed, an entry's file
//! is read to the key file's bound at most ([`crate::keyfile::LONGEST`]),
//! and only a regular file is opened -- a pipe or a device named as an
//! entry is refused unopened ([`Refusal::NoFile`]), so that none holds the
//! reader: what the person's own data directory holds makes no entry
//! unbounded, though as many entries as it holds are read. Each file read is counted
//! ([`reads`]), so that a test holds a caller to reading none while it
//! answers.
//!
//! **Followed** ([`follow`]) on atomos's event loop: every directory the
//! table was read from watched ([`FileWatch`]), and a directory that is not
//! there yet through the nearest directory above it that is
//! ([`existing_above`]); whatever they say changed is told to one
//! wakeup, and the table read again once for all that one dispatch told,
//! and handed to the caller. Nothing polls.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_event_loop::{FileWatch, LoopHandle, RegistrationToken, make_ping};

use crate::entry::{self, Entry, Flag, Kind, List};
use crate::keyfile::{self, Locale};

/// The directory below each data directory the entries are in.
pub const APPLICATIONS: &str = "applications";

/// The suffix of a desktop entry's file and its ID.
pub const SUFFIX: &str = ".desktop";

/// The most levels of directories below `applications` an ID is read from.
pub const DEPTH: usize = 8;

/// The variable that names the desktops of the session, separated by `:`.
pub const CURRENT_DESKTOP: &str = "XDG_CURRENT_DESKTOP";

/// The variable of the directories a program's name is looked for in.
const PATH: &str = "PATH";

/// The key of the program an entry's app needs, which the table looks for.
const TRY_EXEC: &str = "TryExec";

thread_local! {
    /// The entries' files this thread read.
    static READS: Cell<u64> = const { Cell::new(0) };
}

/// How many entries' files this thread has read to make its tables: what
/// a test holds a caller to, that a person's question opens none.
#[must_use]
pub fn reads() -> u64 {
    READS.with(Cell::get)
}

/// An application installed: its desktop file ID, its entry's file, and
/// the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    id: String,
    file: PathBuf,
    entry: Entry,
}

impl App {
    /// Its desktop file ID, `.desktop` and all.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Its file.
    #[must_use]
    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Its entry.
    #[must_use]
    pub const fn entry(&self) -> &Entry {
        &self.entry
    }

    /// Its name in `locale`, where the entry translates it, else as it is
    /// written.
    #[must_use]
    pub fn name(&self, locale: Option<&Locale>) -> String {
        self.entry.string("Name", locale).unwrap_or_default()
    }

    /// Whether a person is shown it in the desktops `desktops` -- each as
    /// [`current_desktops`] names them: GIO's `g_app_info_should_show`.
    #[must_use]
    pub fn shown(&self, desktops: &[String]) -> bool {
        if self.entry.is(Flag::NoDisplay) {
            return false;
        }
        let (only, not) = (
            self.entry.list(List::OnlyShowIn),
            self.entry.list(List::NotShowIn),
        );
        // The session's desktops in their order, the first either list
        // names deciding, as GIO's `g_desktop_app_info_get_show_in` goes.
        for desktop in desktops {
            if only.contains(desktop) {
                return true;
            }
            if not.contains(desktop) {
                return false;
            }
        }
        only.is_empty()
    }
}

/// The desktops of the session `variable` names -- the value of
/// [`CURRENT_DESKTOP`] --, in its order; none where it names none.
#[must_use]
pub fn current_desktops(variable: Option<&str>) -> Vec<String> {
    variable
        .unwrap_or_default()
        .split(':')
        .filter(|desktop| !desktop.is_empty())
        .map(str::to_owned)
        .collect()
}

/// An entry that was found and not taken.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// Its file could not be read.
    #[error("the desktop entry {} could not be read", file.display())]
    Unread {
        /// The file.
        file: PathBuf,
        /// What the system said.
        #[source]
        source: io::Error,
    },
    /// It names no regular file: a pipe, a device, a socket, which is not
    /// opened.
    #[error("the desktop entry {} is no regular file", file.display())]
    NoFile {
        /// The file.
        file: PathBuf,
    },
    /// Its file is longer than a key file may be.
    #[error("the desktop entry {} is longer than {} bytes", file.display(), keyfile::LONGEST)]
    TooLong {
        /// The file.
        file: PathBuf,
    },
    /// Its text is no desktop entry.
    #[error("the desktop entry {} is refused", file.display())]
    Refused {
        /// The file.
        file: PathBuf,
        /// What is wrong with it.
        #[source]
        source: entry::Error,
    },
}

/// The applications installed, each under its desktop file ID.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Installed {
    /// The apps, in the order of their IDs.
    apps: Vec<App>,
}

impl Installed {
    /// The applications whose entries lie in `directories`, the first of
    /// which takes precedence ([`directories`]), and each entry refused.
    #[must_use]
    pub fn read(directories: &[PathBuf]) -> (Self, Vec<Refusal>) {
        let mut found: BTreeMap<String, PathBuf> = BTreeMap::new();
        for directory in directories {
            let mut here = Vec::new();
            listed(directory, "", 0, &mut here);
            for (id, file) in here {
                found.entry(id).or_insert(file);
            }
        }
        let mut apps = Vec::new();
        let mut refused = Vec::new();
        let path = std::env::var_os(PATH);
        for (id, file) in found {
            match read_entry(&file) {
                Ok(entry)
                    if entry.kind() == Kind::Application
                        && !entry.is(Flag::Hidden)
                        && tried(&entry, path.as_deref()) =>
                {
                    apps.push(App { id, file, entry });
                }
                Ok(_) => {}
                Err(refusal) => refused.push(refusal),
            }
        }
        (Self { apps }, refused)
    }

    /// Every app, in the order of their IDs.
    #[must_use]
    pub fn apps(&self) -> &[App] {
        &self.apps
    }

    /// The app of the desktop file ID `id`.
    #[must_use]
    pub fn app(&self, id: &str) -> Option<&App> {
        self.apps
            .binary_search_by(|app| app.id.as_str().cmp(id))
            .ok()
            .and_then(|index| self.apps.get(index))
    }
}

/// Whether the program `entry`'s `TryExec` names is there, as
/// `g_app_info_get_all` asks it: an entry that names none, or an empty
/// one, is taken.
fn tried(entry: &Entry, path: Option<&OsStr>) -> bool {
    entry
        .string(TRY_EXEC, None)
        .filter(|program| !program.is_empty())
        .is_none_or(|program| found_program(Path::new(&program), path))
}

/// Whether `program` is an executable file: an absolute path as it is, a
/// name in one of the directories of `path` (`PATH`'s value).
fn found_program(program: &Path, path: Option<&OsStr>) -> bool {
    if program.is_absolute() {
        return executable(program);
    }
    path.into_iter()
        .flat_map(std::env::split_paths)
        .any(|directory| executable(&directory.join(program)))
}

/// Whether `file` is a regular file some may execute.
fn executable(file: &Path) -> bool {
    fs::metadata(file).is_ok_and(|kind| kind.is_file() && kind.permissions().mode() & 0o111 != 0)
}

/// The `applications` directory of each of `data`, the data directories in
/// their order of precedence: the person's data home, then each of
/// `XDG_DATA_DIRS` (`atomos_directories::Directories::search` of
/// `Base::Data`).
#[must_use]
pub fn directories(data: &[&Path]) -> Vec<PathBuf> {
    data.iter()
        .map(|directory| directory.join(APPLICATIONS))
        .collect()
}

/// Each entry's ID and file below `directory`, whose IDs begin with
/// `prefix`, `depth` levels below an `applications` directory: a
/// directory that cannot be read holds none.
fn listed(directory: &Path, prefix: &str, depth: usize, found: &mut Vec<(String, PathBuf)>) {
    let Ok(names) = fs::read_dir(directory) else {
        return;
    };
    let mut names: Vec<fs::DirEntry> = names.filter_map(Result::ok).collect();
    names.sort_by_key(fs::DirEntry::file_name);
    for name in names {
        let Some(text) = name.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let directory = name.file_type().is_ok_and(|kind| kind.is_dir());
        if directory {
            if depth + 1 < DEPTH {
                listed(&name.path(), &format!("{prefix}{text}-"), depth + 1, found);
            }
        } else if text.ends_with(SUFFIX) && text.len() > SUFFIX.len() {
            found.push((format!("{prefix}{text}"), name.path()));
        }
    }
}

/// The entry of `file`, read to the key file's bound at most.
fn read_entry(file: &Path) -> Result<Entry, Refusal> {
    READS.with(|reads| reads.set(reads.get() + 1));
    let unread = |source| Refusal::Unread {
        file: file.to_owned(),
        source,
    };
    // Followed through a symbolic link, as the open is: a pipe would
    // hold the open until a writer came.
    if !fs::metadata(file).map_err(unread)?.is_file() {
        return Err(Refusal::NoFile {
            file: file.to_owned(),
        });
    }
    let mut text = String::new();
    let limit = u64::try_from(keyfile::LONGEST).unwrap_or(u64::MAX);
    fs::File::open(file)
        .and_then(|opened| opened.take(limit + 1).read_to_string(&mut text))
        .map_err(unread)?;
    if text.len() > keyfile::LONGEST {
        return Err(Refusal::TooLong {
            file: file.to_owned(),
        });
    }
    entry::read(&text).map_err(|source| Refusal::Refused {
        file: file.to_owned(),
        source,
    })
}

/// What a follow tells each table read, and what it refused.
type Told = RefCell<dyn FnMut(Installed, Vec<Refusal>)>;

/// The table followed: each watch and the wakeup, taken out of the loop as
/// it is dropped.
pub struct Following<Data: 'static> {
    shared: Rc<Shared<Data>>,
}

impl<Data> std::fmt::Debug for Following<Data> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Following")
            .field("directories", &self.shared.directories)
            .field("watches", &self.shared.watches.borrow().len())
            .finish_non_exhaustive()
    }
}

/// What a table followed keeps.
struct Shared<Data: 'static> {
    /// The loop its sources are in.
    handle: LoopHandle<Data>,
    /// The directories it is read from.
    directories: Vec<PathBuf>,
    /// The watches, renewed at each read.
    watches: RefCell<Vec<RegistrationToken>>,
    /// The wakeup's source.
    wakeup: Cell<Option<RegistrationToken>>,
}

impl<Data> Drop for Following<Data> {
    fn drop(&mut self) {
        // A source the loop has let go already is none to take out.
        let wakeup = self.shared.wakeup.take();
        for token in self.shared.watches.take().into_iter().chain(wakeup) {
            let _ = self.shared.handle.remove(token);
        }
    }
}

/// The table of `directories` ([`Installed::read`]) followed on the loop of
/// `handle`: `told` handed it, and what was refused, at once and again
/// after every change the file system says of one of the directories,
/// once for what one dispatch told.
///
/// # Errors
///
/// The loop's, where its wakeup could not be made or inserted; a
/// directory that cannot be watched is read all the same, and followed
/// where it is made.
pub fn follow<Data: 'static>(
    handle: &LoopHandle<Data>,
    directories: Vec<PathBuf>,
    told: impl FnMut(Installed, Vec<Refusal>) + 'static,
) -> Result<Following<Data>, atomos_event_loop::Error> {
    let (ping, source) = make_ping()?;
    let shared = Rc::new(Shared {
        handle: handle.clone(),
        directories,
        watches: RefCell::new(Vec::new()),
        wakeup: Cell::new(None),
    });
    let told: Rc<Told> = Rc::new(RefCell::new(told));
    // The loop holds the wakeup's callback and with it what it reads; the
    // handle takes the callback out as it is dropped.
    let held = Rc::clone(&shared);
    let reread = move || {
        renew(&held, &ping);
        let (installed, refused) = Installed::read(&held.directories);
        (told.borrow_mut())(installed, refused);
    };
    reread();
    let wakeup = handle.insert_source(source, move |(), _| reread())?;
    shared.wakeup.set(Some(wakeup));
    Ok(Following { shared })
}

/// The watches of `shared` made again for the directories there are now:
/// each directory an ID is read from, and the nearest there is above one
/// that is not there yet; each change they tell wakes the table by `ping`.
fn renew<Data: 'static>(shared: &Shared<Data>, ping: &atomos_event_loop::Ping) {
    for token in shared.watches.take() {
        let _ = shared.handle.remove(token);
    }
    // A directory that cannot be watched, gone since it was listed, is
    // read all the same; its parent's watch tells when it is made again.
    let tokens = watched(&shared.directories)
        .iter()
        .filter_map(|directory| FileWatch::directory(directory).ok())
        .filter_map(|watch| {
            let ping = ping.clone();
            shared
                .handle
                .insert_source(watch, move |_, _| ping.ping())
                .ok()
        })
        .collect();
    shared.watches.replace(tokens);
}

/// What a follow of the table of `directories` watches, as they are now:
/// each directory an ID is read from -- each of `directories` and the
/// directories below it, [`DEPTH`] levels deep -- and, for one that is
/// not there yet, the nearest directory above it that is
/// ([`existing_above`]), whose change tells when the next one down is
/// made.
#[must_use]
pub fn watched(directories: &[PathBuf]) -> Vec<PathBuf> {
    let mut watched = Vec::new();
    for directory in directories {
        watched_below(directory, 0, &mut watched);
        if !directory.is_dir() {
            watched.extend(existing_above(directory));
        }
    }
    watched
}

/// The nearest directory above `path` that is there, where one is: what a
/// follow watches for a directory not there yet -- a data directory of
/// `XDG_DATA_DIRS` the system lacks, or its `applications` --, never the
/// missing path itself, which inotify does not take and GIO's file
/// monitor polls every few seconds until it appears.
#[must_use]
pub fn existing_above(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .skip(1)
        .find(|ancestor| ancestor.is_dir())
        .map(Path::to_path_buf)
}

/// `directory` and each directory below it an ID is read from.
fn watched_below(directory: &Path, depth: usize, watched: &mut Vec<PathBuf>) {
    let Ok(names) = fs::read_dir(directory) else {
        return;
    };
    watched.push(directory.to_owned());
    for name in names.filter_map(Result::ok) {
        if name.file_type().is_ok_and(|kind| kind.is_dir()) && depth + 1 < DEPTH {
            watched_below(&name.path(), depth + 1, watched);
        }
    }
}

#[cfg(test)]
mod tests;
