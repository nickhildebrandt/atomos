// SPDX-License-Identifier: Apache-2.0

//! A person's preferences of an atomos program, kept by the program itself
//! (decision 0398): no service. The values the person set are one file of
//! the program's own, `$XDG_CONFIG_HOME/<identifier>/preferences`, written
//! whole and watched; the project's presets, locks, offers and values lie
//! beneath, from the image's settings file,
//! `/usr/share/atomos/settings/<identifier>`; every value is resolved with
//! its source by atomos-preferences-model's one resolution (decision 0410).
//!
//! - **Opening reads without the lock** ([`Preferences::open`]): a file
//!   `replacement` wrote is always whole, so nothing on the way to a
//!   program's first frame waits for another (the coordinator's condition (c) of 2026-12-26).
//! - **A change** ([`Preferences::set`], [`Preferences::reset`]) is in
//!   force at once, and written whole under `flock(2)` on the program's
//!   directory -- no lock file --, the file read again first where another
//!   wrote it since, so that two writers lose nothing. The lock is tried
//!   without waiting; where another holds it, the change waits
//!   ([`Change::Waiting`]) for the program to wait off its first frame's
//!   path, on a thread whose end its event loop hears
//!   ([`Preferences::lock_waiter`]).
//! - **What cannot be read is never lost** (the coordinator's condition
//!   (a) of 2026-12-26): an entry not understood is left out of use,
//!   said in the journal, and written again unchanged; a file that is no
//!   file of preferences is set aside under a dated name and begun anew,
//!   and the program is told ([`Opened`], [`Changed`]); a write that
//!   fails -- a full disk -- leaves the old file, keeps the change in
//!   force, and is said.
//! - **The watch** ([`Preferences::watch`]) is the one watch of
//!   atomos-event-loop on the file; told a change, [`Preferences::changed`]
//!   reads the file again where another wrote it, and names the settings
//!   whose value in force changed. The program's own writes are told apart
//!   by the file's identity. A program whose preferences could not be
//!   opened watches the file all the same ([`Places::watch`]) and opens
//!   them again on its word.
//! - **A lock holds below every writer**: a locked setting is refused for
//!   change, and a value written round the library changes nothing any
//!   reader gets.
//!
//! ```
//! use atomos_gettext::Message;
//! use atomos_preferences::{Change, Places, Preferences};
//! use atomos_preferences_model::{
//!     Admission, Applies, Constant, DecidedBy, Definition, Evidence, Kind, Person, Preference,
//!     Serves, Setting, Source, Travels, Way,
//! };
//!
//! static DEFINITIONS: [Definition; 1] = [Definition {
//!     name: "dark",
//!     kind: Kind::Boolean,
//!     summary: Message::new("Dark appearance"),
//!     decided_by: DecidedBy::Person(Person {
//!         initial: Constant::Boolean(false),
//!         source: Evidence::gnome("50"),
//!         travels: Travels::Yes,
//!         serves: Serves::Way(Way::Work),
//!         admitted_by: Admission::Record("0410"),
//!         private: false,
//!         executes: false,
//!         command_only: None,
//!         offer: None,
//!     }),
//!     applies: Applies::Live,
//! }];
//! const DARK: Preference<bool> = Preference::new(&DEFINITIONS[0]);
//!
//! let home = tempfile::tempdir()?;
//! let places = Places::at(home.path().join(".config"), home.path().join("image"));
//! let journal = Box::new(atomos_journal::Recording::default());
//! let opened = Preferences::open("de.ts13.atomos.Example", &DEFINITIONS, &places, journal)?;
//! let mut preferences = opened.preferences;
//! assert_eq!(preferences.get(DARK.setting())?, (false, Source::InitialValue));
//! assert_eq!(preferences.set(DARK, true)?, Change::Written);
//! assert_eq!(preferences.get(DARK.setting())?, (true, Source::Person));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use atomos_directories::{Base, Directories};
use atomos_event_loop::{FileChange, FileWatch};
use atomos_journal::message::preferences::{
    PREFERENCE_NOT_IN_FORCE, PREFERENCE_NOT_UNDERSTOOD, PREFERENCES_NOT_WRITTEN,
    PREFERENCES_SET_ASIDE,
};
use atomos_journal::{Journal, Priority};
use atomos_preferences_model::image_file::{self, Holder, Image, Layer};
use atomos_preferences_model::person_file::{self, Kept};
use atomos_preferences_model::{
    DecidedBy, Definition, ObjectName, Picture, Preference, Refused, Resolved, Setting, Source,
    Typed, Unresolved, Value, Values, resolve,
};
use atomos_syscall_process::locked::{Locked, Untaken};

use crate::file::{Found, Identity};

mod file;

/// The name of the person's file in the program's directory.
pub const FILE: &str = "preferences";

/// The directory below the program's own the pictures a person chose are
/// kept in, each an object named by its SHA-256.
pub const PICTURES: &str = "pictures";

/// The most bytes a picture chosen may take.
pub const PICTURE_BOUND: usize = 64 * 1024 * 1024;

/// Where the files are: the person's configuration directory, and the
/// directory of the image's settings files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The person's configuration directory, `$XDG_CONFIG_HOME`.
    config_home: PathBuf,
    /// The image's settings files' directory.
    image_settings: PathBuf,
}

impl Places {
    /// The places of a running program: the person's configuration
    /// directory as `directories` says it, and
    /// [`image_file::DIRECTORY`].
    ///
    /// # Errors
    ///
    /// Where the configuration directory is not known.
    pub fn of(directories: &Directories) -> Result<Self, atomos_directories::Error> {
        Ok(Self {
            config_home: directories.base(Base::Config)?.to_path_buf(),
            image_settings: PathBuf::from(image_file::DIRECTORY),
        })
    }

    /// The places at `config_home` and `image_settings`: a test's.
    #[must_use]
    pub fn at(config_home: impl Into<PathBuf>, image_settings: impl Into<PathBuf>) -> Self {
        Self {
            config_home: config_home.into(),
            image_settings: image_settings.into(),
        }
    }

    /// The watch on the person's file of the program `identifier`, as
    /// [`Preferences::watch`] makes it, for a program whose preferences
    /// could not be opened -- the image's settings file refused, say -- and
    /// that opens them again on the watch's word. The program's directory
    /// is made where it is not.
    ///
    /// # Errors
    ///
    /// [`Error::Identifier`] where the identifier names no directory;
    /// [`Error::Unwritten`] where the directory cannot be made; and what
    /// the watch answered, as [`Error::Unread`].
    pub fn watch(&self, identifier: &str) -> Result<FileWatch, Error> {
        named(identifier)?;
        let directory = self.config_home.join(identifier);
        let path = directory.join(FILE);
        made(&directory).map_err(|source| Error::Unwritten {
            path: path.clone(),
            source,
        })?;
        watched(path)
    }
}

atomos_error::error! {
    /// Why the preferences could not be opened, or a change not made.
    #[derive(Debug)]
    pub enum Error {
        /// The identifier names no directory of a program's.
        #[error("{0:?} names no program's directory")]
        Identifier(String),
        /// The image's settings file is there and could not be read.
        #[error("the image's settings file {path} could not be read", path = path.display())]
        ImageUnread {
            /// The file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// The image's settings file is no image's: refused whole.
        #[error("the image's settings file {path} is refused", path = path.display())]
        ImageRefused {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: image_file::Refused,
        },
        /// The person's file is there and could not be read.
        #[error("the person's preferences {path} could not be read", path = path.display())]
        Unread {
            /// The file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// The person's file could not be set aside.
        #[error("the person's preferences {path}, unreadable, could not be set aside", path = path.display())]
        NotSetAside {
            /// The file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// The person's file could not be written: the change is in force and
        /// written with the next.
        #[error("the person's preferences {path} could not be written", path = path.display())]
        Unwritten {
            /// The file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// The values would pass the file's bound.
        #[error("the person's preferences would pass the file's bound")]
        TooLarge(#[source] person_file::Unwritten),
        /// The setting is locked by the project.
        #[error("the setting {setting} is locked: Set by {holder}")]
        Locked {
            /// The setting.
            setting: &'static str,
            /// Who holds the lock.
            holder: Holder,
        },
        /// The value is no value of the setting.
        #[error("the setting {setting} does not take the value")]
        Refused {
            /// The setting.
            setting: &'static str,
            /// Why.
            #[source]
            refused: Refused,
        },
        /// The value is the setting's, and the image does not offer it.
        #[error("the setting {setting} is not offered that value")]
        NotOffered {
            /// The setting.
            setting: &'static str,
        },
        /// The lock handed to [`Preferences::write_taken`] is another
        /// directory's.
        #[error("the lock handed over is the lock of {directory}, not of these preferences", directory = directory.display())]
        ForeignLock {
            /// The directory the lock is of.
            directory: PathBuf,
        },
        /// The setting has no value: a machine's setting without one.
        #[error(transparent)]
        Unresolved(#[from] Unresolved),
        /// A picture chosen could not be kept.
        #[error("the picture {path} could not be kept", path = path.display())]
        Picture {
            /// The picture chosen.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
    }
}

/// A change's fate on the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// In force and written.
    Written,
    /// In force; another holds the lock, so it waits to be written
    /// ([`Preferences::lock_waiter`]).
    Waiting,
}

/// The preferences opened, and what the program tells the person.
#[derive(Debug)]
pub struct Opened {
    /// The preferences.
    pub preferences: Preferences,
    /// Where the person's file was set aside, where it was no file of
    /// preferences: the program tells the person, with the way to restore
    /// it (set-2).
    pub set_aside: Option<PathBuf>,
}

/// What changed since the program last asked ([`Preferences::changed`]).
#[derive(Debug, PartialEq, Eq, Default)]
pub struct Changed {
    /// The settings whose value in force changed: by another writer's
    /// file, read again on the watch's word or before a write of this
    /// process's own.
    pub settings: Vec<&'static str>,
    /// Where the person's file was set aside, where it became no file of
    /// preferences since: the program tells the person, as at the opening.
    pub set_aside: Option<PathBuf>,
}

/// A person's preferences of one program.
pub struct Preferences {
    /// The program's identifier, its directory's name.
    identifier: String,
    /// Its directory, `<config home>/<identifier>`.
    directory: PathBuf,
    /// What the project decided.
    image: Image,
    /// The values the person set, as read and changed.
    person: Values,
    /// The entries of the file not understood, kept for the next write.
    kept: Kept,
    /// The file as this process last read or wrote it.
    seen: Option<Identity>,
    /// The changes not yet written: a value set, or none for one reset.
    pending: BTreeMap<&'static str, Option<Value>>,
    /// The names of the entries not understood that the journal was told
    /// of, each said once ([`Dropped::name`]).
    said: BTreeSet<Option<String>>,
    /// The settings whose value in force changed by a file read again and
    /// not yet reported by [`Preferences::changed`].
    unreported: BTreeSet<&'static str>,
    /// Where the file was set aside since the opening, not yet reported.
    set_aside: Option<PathBuf>,
    /// The journal every entry is said in.
    journal: Box<dyn Journal + Send>,
}

impl std::fmt::Debug for Preferences {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Preferences")
            .field("identifier", &self.identifier)
            .field("directory", &self.directory)
            .finish_non_exhaustive()
    }
}

/// The lock on a program's directory, taken by a [`LockWaiter`] off the
/// program's first frame's path, to be handed to
/// [`Preferences::write_taken`].
#[derive(Debug)]
pub struct Taken {
    /// The lock, held for its drop: it lasts as long as the value.
    #[expect(
        dead_code,
        reason = "held for its drop: the lock lasts as long as the value"
    )]
    locked: Locked,
    /// The directory it locks.
    directory: PathBuf,
}

/// A wait for the lock on a program's directory: sent to a thread, whose
/// end the program's event loop hears through a channel.
#[derive(Debug)]
pub struct LockWaiter {
    /// The directory, opened.
    opened: File,
    /// Its path.
    directory: PathBuf,
}

impl LockWaiter {
    /// The lock, waited for as long as another holds it.
    ///
    /// # Errors
    ///
    /// What the kernel said where it could not be locked.
    pub fn wait(self) -> Result<Taken, io::Error> {
        let directory = self.directory;
        Locked::exclusive(self.opened).map(|locked| Taken { locked, directory })
    }
}

/// What came of setting aside a file judged no file of preferences.
enum Aside {
    /// Set aside, under this name.
    Done(PathBuf),
    /// Another holds the lock: its writer sets it aside or writes anew.
    Held,
    /// The file is no longer the one judged: it is read again.
    Moved,
}

impl Preferences {
    /// The preferences of the program `identifier`, declared by
    /// `definitions`, at `places`, every entry said in `journal`: the
    /// image's settings file and the person's file read, without the lock.
    /// A person's file that is no file of preferences is set aside and
    /// begun anew ([`Opened::set_aside`]).
    ///
    /// # Errors
    ///
    /// [`Error::Identifier`] where the identifier names no directory; the
    /// image's settings file unreadable or refused; the person's file there
    /// and unreadable, or not set aside.
    pub fn open(
        identifier: &str,
        definitions: &'static [Definition],
        places: &Places,
        journal: Box<dyn Journal + Send>,
    ) -> Result<Opened, Error> {
        named(identifier)?;
        let image = image_read(&places.image_settings.join(identifier), definitions)?;
        let mut preferences = Self {
            identifier: identifier.to_owned(),
            directory: places.config_home.join(identifier),
            image,
            person: Values::new(definitions),
            kept: Kept::default(),
            seen: None,
            pending: BTreeMap::new(),
            said: BTreeSet::new(),
            unreported: BTreeSet::new(),
            set_aside: None,
            journal,
        };
        let set_aside = preferences.read_again(false)?;
        for definition in definitions {
            preferences.say_not_in_force(definition);
        }
        Ok(Opened {
            preferences,
            set_aside,
        })
    }

    /// The person's file.
    fn path(&self) -> PathBuf {
        self.directory.join(FILE)
    }

    /// The person's file read again, the changes not yet written laid over
    /// it; where it is no file of preferences, set aside -- under the lock,
    /// held already where `locked` says so, and only while it is the file
    /// judged -- and begun anew: where it went.
    fn read_again(&mut self, locked: bool) -> Result<Option<PathBuf>, Error> {
        let path = self.path();
        let definitions = self.person.definitions();
        let mut set_aside = None;
        let mut attempts = 0_u8;
        let (mut person, mut kept, seen) = loop {
            let found = file::read(&path, definitions).map_err(|source| Error::Unread {
                path: path.clone(),
                source,
            })?;
            match found {
                Found::Nothing => break (Values::new(definitions), Kept::default(), None),
                Found::Read(read, identity) => {
                    self.say_dropped(&read.dropped);
                    break (read.values, read.kept, Some(identity));
                }
                Found::Unreadable(what, identity) => match self.aside(&path, identity, locked)? {
                    Aside::Done(aside) => {
                        self.journal.say(
                            Priority::Warning,
                            &PREFERENCES_SET_ASIDE,
                            format_args!(
                                "{}: the preferences were {what}, set aside as {}",
                                self.identifier,
                                aside.display()
                            ),
                        );
                        set_aside = Some(aside);
                        break (Values::new(definitions), Kept::default(), None);
                    }
                    Aside::Moved if attempts < 2 => attempts += 1,
                    // Not seen, where another holds the lock: the next write
                    // reads it again under the lock and sets it aside, said,
                    // rather than writing over it unsaid.
                    Aside::Held | Aside::Moved => {
                        break (Values::new(definitions), Kept::default(), None);
                    }
                },
            }
        };
        for (&name, change) in &self.pending {
            kept.remove(name);
            match change {
                Some(value) => {
                    // A value set here was held to its definition then.
                    let _taken = person.insert(name, value.clone());
                }
                None => {
                    person.remove(name);
                }
            }
        }
        self.person = person;
        self.kept = kept;
        self.seen = seen;
        Ok(set_aside)
    }

    /// Each entry not understood said in the journal, once a name.
    fn say_dropped(&mut self, dropped: &[person_file::Dropped]) {
        for dropped in dropped {
            if !self.said.insert(dropped.name.clone()) {
                continue;
            }
            self.journal.say(
                Priority::Warning,
                &PREFERENCE_NOT_UNDERSTOOD,
                format_args!(
                    "{}: the setting {} is not used: {}",
                    self.identifier,
                    dropped
                        .name
                        .as_deref()
                        .map_or_else(|| String::from("of no name"), |name| format!("{name:?}")),
                    dropped.why
                ),
            );
        }
    }

    /// The file at `path`, judged no file of preferences while it was
    /// `judged`, set aside under the directory's lock -- taken here unless
    /// `locked` -- where it is still that file.
    fn aside(
        &mut self,
        path: &Path,
        judged: Option<Identity>,
        locked: bool,
    ) -> Result<Aside, Error> {
        let failed = |source| Error::NotSetAside {
            path: path.to_path_buf(),
            source,
        };
        let _lock = if locked {
            None
        } else {
            match Locked::try_exclusive(File::open(&self.directory).map_err(failed)?) {
                Ok(lock) => Some(lock),
                Err(Untaken::Held(_)) => return Ok(Aside::Held),
                Err(Untaken::Failed(source)) => return Err(failed(source)),
            }
        };
        if Identity::at(path) != judged {
            return Ok(Aside::Moved);
        }
        match file::set_aside(path) {
            Ok(aside) => Ok(Aside::Done(aside)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Aside::Moved),
            Err(source) => Err(failed(source)),
        }
    }

    /// The value in force of each setting, in the definitions' order.
    fn in_force(&self) -> Vec<Option<Value>> {
        self.person
            .definitions()
            .iter()
            .map(|definition| {
                self.resolved(definition, None)
                    .ok()
                    .map(|resolved| resolved.value)
            })
            .collect()
    }

    /// The file read again as [`Preferences::read_again`] does, each
    /// setting whose value in force changed and where it was set aside kept
    /// for [`Preferences::changed`] to report.
    fn reread(&mut self, locked: bool) -> Result<(), Error> {
        let before = self.in_force();
        if let Some(aside) = self.read_again(locked)? {
            self.set_aside = Some(aside);
        }
        let now = self.in_force();
        for ((definition, before), now) in self.person.definitions().iter().zip(before).zip(now) {
            if before != now {
                self.unreported.insert(definition.name);
            }
        }
        Ok(())
    }

    /// Says once that the person's value of `definition` is kept but not in
    /// force, where it is.
    fn say_not_in_force(&mut self, definition: &'static Definition) {
        if let Ok(Resolved {
            unread: Some(unread),
            ..
        }) = self.resolved(definition, None)
        {
            self.journal.say(
                Priority::Notice,
                &PREFERENCE_NOT_IN_FORCE,
                format_args!(
                    "{}: the person's value of {} is kept but not in force: {}",
                    self.identifier,
                    definition.name,
                    match unread {
                        atomos_preferences_model::Unread::UnderLock => "the setting is locked",
                        atomos_preferences_model::Unread::OutsideOffer =>
                            "the image does not offer it",
                    }
                ),
            );
        }
    }

    /// The value of `definition` in force, its source and what is kept
    /// unread: the person's value for a person's setting, `selection` --
    /// the machine's, which its one writer keeps -- for a machine's.
    ///
    /// # Errors
    ///
    /// [`Unresolved`] for a machine's setting with no value.
    pub fn resolved(
        &self,
        definition: &Definition,
        selection: Option<&Value>,
    ) -> Result<Resolved, Unresolved> {
        let own = match definition.decided_by {
            DecidedBy::Person(_) => self.person.get(definition.name),
            DecidedBy::Machine(_) => selection,
            DecidedBy::Product(_) | DecidedBy::Project(_) => None,
        };
        resolve(definition, &self.image, own)
    }

    /// The value of `setting` in force, as its type, and its source. A
    /// machine's setting is answered without the machine's selection -- its
    /// lock, its one value offered or its preset --: a program that reads
    /// the selection, which the machine's one writer keeps, asks
    /// [`Preferences::resolved`] with it.
    ///
    /// # Errors
    ///
    /// [`Unresolved`] for a machine's setting with no value.
    pub fn get<T: Typed>(&self, setting: Setting<T>) -> Result<(T, Source), Unresolved> {
        let resolved = self.resolved(setting.definition(), None)?;
        T::from_value(&resolved.value)
            .map(|value| (value, resolved.source))
            .ok_or(Unresolved)
    }

    /// The person's `value` of `preference`, in force at once and written.
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] where the project locks it, [`Error::Refused`]
    /// where the value is none of it, [`Error::NotOffered`] where the image
    /// does not offer it -- nothing changed in each case --, and those of a
    /// write: the change stays in force.
    pub fn set<T: Typed>(&mut self, preference: Preference<T>, value: T) -> Result<Change, Error> {
        let definition = self.unlocked(preference.definition())?;
        let value = value.into_value();
        // A setting bounded by an offer the image does not give is offered
        // nothing, as its resolution reads it.
        let offered = match self
            .image
            .entry(definition.name)
            .and_then(|entry| entry.offer.as_ref())
        {
            Some(offer) => offer.contains(&value),
            None => {
                !matches!(definition.decided_by, DecidedBy::Person(person) if person.offer.is_some())
            }
        };
        if !offered {
            return Err(Error::NotOffered {
                setting: definition.name,
            });
        }
        self.person
            .insert(definition.name, value)
            .map_err(|refused| Error::Refused {
                setting: definition.name,
                refused,
            })?;
        self.changed_to(definition)
    }

    /// The person's value of `preference` taken away: the preset or the
    /// initial value in force again.
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] where the project locks it, and those of a write.
    pub fn reset<T: Typed>(&mut self, preference: Preference<T>) -> Result<Change, Error> {
        let definition = self.unlocked(preference.definition())?;
        self.person.remove(definition.name);
        self.changed_to(definition)
    }

    /// The picture at `path` chosen for `preference`: copied into the
    /// program's own directory as an object named by its SHA-256, and the
    /// setting given that name, never the path (decision 0410).
    ///
    /// # Errors
    ///
    /// [`Error::Picture`] where it could not be read or kept, and those of
    /// [`Preferences::set`].
    pub fn choose_picture(
        &mut self,
        preference: Preference<Picture>,
        path: &Path,
    ) -> Result<Change, Error> {
        self.unlocked(preference.definition())?;
        let failed = |source| Error::Picture {
            path: path.to_path_buf(),
            source,
        };
        // The link the person chose followed to its file, which is read
        // through no further link and never waits on a pipe.
        let chosen = std::fs::canonicalize(path).map_err(failed)?;
        let bytes = file::bounded(&chosen, PICTURE_BOUND).map_err(failed)?;
        let mut hashing = atomos_cryptography::digest::Hashing::content();
        hashing.update(&bytes);
        let name = ObjectName::of_digest(&hashing.finish());
        let pictures = self.directory.join(PICTURES);
        made(&pictures).map_err(failed)?;
        file::written(&pictures.join(name.as_str()), &bytes)
            .map_err(|unwritten| failed(unwritten.source))?;
        self.set(preference, Picture(Some(name)))
    }

    /// Where the picture `name` is kept.
    #[must_use]
    pub fn picture(&self, name: &ObjectName) -> PathBuf {
        self.directory.join(PICTURES).join(name.as_str())
    }

    /// `definition`, where the project does not lock it.
    fn unlocked(&self, definition: &'static Definition) -> Result<&'static Definition, Error> {
        match (
            self.image
                .entry(definition.name)
                .and_then(|entry| entry.layer.as_ref()),
            self.image.holder(),
        ) {
            (Some(Layer::Locked(_)), Some(holder)) => Err(Error::Locked {
                setting: definition.name,
                holder: holder.clone(),
            }),
            _ => Ok(definition),
        }
    }

    /// The change of `definition` noted and written.
    fn changed_to(&mut self, definition: &'static Definition) -> Result<Change, Error> {
        self.kept.remove(definition.name);
        self.pending
            .insert(definition.name, self.person.get(definition.name).cloned());
        self.write()
    }

    /// The changes not yet written, written where the lock is free now.
    fn write(&mut self) -> Result<Change, Error> {
        let directory = self.directory_opened()?;
        match Locked::try_exclusive(directory) {
            Ok(locked) => self.write_taken(Taken {
                locked,
                directory: self.directory.clone(),
            }),
            Err(Untaken::Held(_)) => Ok(Change::Waiting),
            Err(Untaken::Failed(source)) => Err(self.unwritten(source)),
        }
    }

    /// The program's directory, made where it is not, opened to be
    /// locked.
    fn directory_opened(&mut self) -> Result<File, Error> {
        made(&self.directory)
            .and_then(|()| File::open(&self.directory))
            .map_err(|source| self.unwritten(source))
    }

    /// A wait for the lock, for the program to send to a thread where a
    /// change waits ([`Change::Waiting`]); the lock it takes is handed to
    /// [`Preferences::write_taken`].
    ///
    /// # Errors
    ///
    /// [`Error::Unwritten`] where the directory cannot be opened.
    pub fn lock_waiter(&mut self) -> Result<LockWaiter, Error> {
        let opened = self.directory_opened()?;
        Ok(LockWaiter {
            opened,
            directory: self.directory.clone(),
        })
    }

    /// The changes not yet written, written under `taken`: the file read
    /// again first where another wrote it since this process last did.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritten`] where the file could not be written -- the old
    /// file stays, the changes stay in force and are written with the
    /// next --, [`Error::TooLarge`] where they would pass the file's bound,
    /// [`Error::ForeignLock`] where `taken` locks another directory, and
    /// those of reading the file again. A setting another writer changed,
    /// read again here, is reported by the next [`Preferences::changed`].
    pub fn write_taken(&mut self, taken: Taken) -> Result<Change, Error> {
        if taken.directory != self.directory {
            return Err(Error::ForeignLock {
                directory: taken.directory,
            });
        }
        let path = self.path();
        if Identity::at(&path) != self.seen {
            self.reread(true)?;
        }
        let bytes = person_file::write(&self.person, &self.kept).map_err(Error::TooLarge)?;
        let written = file::written(&path, &bytes);
        drop(taken);
        match written {
            Ok(identity) => {
                self.seen = Some(identity);
                self.pending.clear();
                Ok(Change::Written)
            }
            Err(failed) => {
                // In place with its directory not synced: this process's own
                // file, written again with the next change to be sure of it.
                if failed.placed.is_some() {
                    self.seen = failed.placed;
                }
                Err(self.unwritten(failed.source))
            }
        }
    }

    /// A write's failure, said.
    fn unwritten(&mut self, source: io::Error) -> Error {
        let path = self.path();
        self.journal.say(
            Priority::Error,
            &PREFERENCES_NOT_WRITTEN,
            format_args!(
                "{}: the preferences could not be written: {}",
                self.identifier,
                atomos_error::said(&source)
            ),
        );
        Error::Unwritten { path, source }
    }

    /// The watch on the person's file, a source for the program's event
    /// loop: its every [`FileChange`] is handed to
    /// [`Preferences::changed`]. The program's directory is made where it
    /// is not.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritten`] where the directory cannot be made; and what
    /// the watch answered, as [`Error::Unread`].
    pub fn watch(&mut self) -> Result<FileWatch, Error> {
        made(&self.directory).map_err(|source| self.unwritten(source))?;
        watched(self.path())
    }

    /// What changed since the program last asked, after the watch told
    /// `change`: the settings whose value in force changed and where the
    /// file was set aside -- by another writer's file read again here, or
    /// read again before a write of this process's own; nothing of its own
    /// writes. The file is not read again where it is as this process last
    /// read or wrote it, or the watch ended.
    ///
    /// # Errors
    ///
    /// Those of reading the file again.
    pub fn changed(&mut self, change: &FileChange) -> Result<Changed, Error> {
        if !matches!(change, FileChange::Ended) && Identity::at(&self.path()) != self.seen {
            self.reread(false)?;
        }
        let names = std::mem::take(&mut self.unreported);
        let mut settings = Vec::new();
        for definition in self.person.definitions() {
            if names.contains(definition.name) {
                settings.push(definition.name);
                self.say_not_in_force(definition);
            }
        }
        Ok(Changed {
            settings,
            set_aside: self.set_aside.take(),
        })
    }
}

/// `identifier`, where it names a program's directory.
fn named(identifier: &str) -> Result<(), Error> {
    if identifier.is_empty()
        || identifier.starts_with('.')
        || !identifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(Error::Identifier(identifier.to_owned()));
    }
    Ok(())
}

/// The watch on the person's file at `path`, or what it answered.
fn watched(path: PathBuf) -> Result<FileWatch, Error> {
    FileWatch::file(&path).map_err(|error| Error::Unread {
        path,
        source: io::Error::other(error),
    })
}

/// The image's settings file at `path` read against `definitions`: no
/// entry where the image carries none.
fn image_read(path: &Path, definitions: &'static [Definition]) -> Result<Image, Error> {
    let bytes = match file::bounded(path, image_file::FILE_BOUND) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Image::none(definitions));
        }
        Err(source) => {
            return Err(Error::ImageUnread {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    image_file::read(&bytes, definitions).map_err(|source| Error::ImageRefused {
        path: path.to_path_buf(),
        source,
    })
}

/// The directory at `path` made, the person's alone (0700), with every
/// directory above it that is not there.
fn made(path: &Path) -> Result<(), io::Error> {
    std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700)
        .create(path)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;

    use atomos_event_loop::{EventLoop, FileChange};
    use atomos_gettext::Message;
    use atomos_journal::{Recorded, Sending};
    use atomos_preferences_model::image_file::{self, Entry, Holder, Image, Layer};
    use atomos_preferences_model::{
        Admission, Applies, Bound, Constant, DecidedBy, Definition, Evidence, Kind, Machine,
        Person, Picture, Preference, Product, Refused, Serves, Source, Travels, Unread, Value, Way,
        Word,
    };
    use atomos_syscall_process::locked::Locked;
    use atomos_syscall_process::replacement::{Step, injected};
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::{any, proptest};
    use proptest::{collection, option};

    use super::{Change, Changed, Error, FILE, Opened, Places, Preferences};

    /// A person's setting of `kind`, starting at `initial`.
    const fn person(name: &'static str, kind: Kind, initial: Constant) -> Definition {
        Definition {
            name,
            kind,
            summary: Message::new("A fixture's setting"),
            decided_by: DecidedBy::Person(Person {
                initial,
                source: Evidence::gnome("50"),
                travels: Travels::Yes,
                serves: Serves::Way(Way::Work),
                admitted_by: Admission::Record("0410"),
                private: false,
                executes: false,
                command_only: None,
                offer: None,
            }),
            applies: Applies::Live,
        }
    }

    /// The fixture program's settings.
    static DEFINITIONS: [Definition; 7] = [
        person("dark", Kind::Boolean, Constant::Boolean(false)),
        person(
            "accent",
            Kind::Choice {
                choices: &["blue", "teal"],
            },
            Constant::Choice("blue"),
        ),
        person(
            "greeting",
            Kind::Text { length: 64 },
            Constant::Text("hello"),
        ),
        person("background", Kind::Picture, Constant::NoPicture),
        Definition {
            name: "layout",
            kind: Kind::Text { length: 16 },
            summary: Message::new("The keyboard's layout"),
            decided_by: DecidedBy::Person(Person {
                initial: Constant::Text("us"),
                source: Evidence::gnome("50"),
                travels: Travels::Yes,
                serves: Serves::Way(Way::Work),
                admitted_by: Admission::Record("0410"),
                private: false,
                executes: false,
                command_only: None,
                offer: Some("layouts"),
            }),
            applies: Applies::Live,
        },
        Definition {
            name: "strict",
            kind: Kind::Boolean,
            summary: Message::new("Strict"),
            decided_by: DecidedBy::Product(Product {
                standard: Constant::Boolean(true),
                source: Evidence::cryptography("TLS 1.3 only"),
                reason: "Every peer has it.",
            }),
            applies: Applies::Live,
        },
        Definition {
            name: "zone",
            kind: Kind::Text { length: 64 },
            summary: Message::new("The machine's time zone"),
            decided_by: DecidedBy::Machine(Machine {
                bound: Bound::Tzdata,
                admitted_by: "D-20261228-0305-9",
            }),
            applies: Applies::Live,
        },
    ];

    /// The dark appearance.
    const DARK: Preference<bool> = Preference::new(&DEFINITIONS[0]);
    /// The accent.
    const ACCENT: Preference<Word> = Preference::new(&DEFINITIONS[1]);
    /// The greeting.
    const GREETING: Preference<String> = Preference::new(&DEFINITIONS[2]);
    /// The background.
    const BACKGROUND: Preference<Picture> = Preference::new(&DEFINITIONS[3]);
    /// The keyboard's layout, within the image's offer.
    const LAYOUT: Preference<String> = Preference::new(&DEFINITIONS[4]);
    /// The strict mode atomos fixes.
    const STRICT: atomos_preferences_model::Setting<bool> =
        atomos_preferences_model::Setting::new(&DEFINITIONS[5]);

    /// The fixture's identifier.
    const IDENTIFIER: &str = "de.ts13.atomos.Fixture";

    /// A person's home and an image, in a test's directory.
    struct World {
        /// The test's directory.
        directory: tempfile::TempDir,
        /// The places in it.
        places: Places,
    }

    impl World {
        /// A home with nothing set, and an image without a settings file.
        fn new() -> Self {
            let directory = tempfile::tempdir()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let places = Places::at(
                directory.path().join("config"),
                directory.path().join("image"),
            );
            Self { directory, places }
        }

        /// The person's file.
        fn file(&self) -> std::path::PathBuf {
            self.directory
                .path()
                .join("config")
                .join(IDENTIFIER)
                .join(FILE)
        }

        /// The image's settings file written of `entries`.
        fn imaged(&self, entries: &[(&str, Entry)]) {
            let holder =
                Holder::of(Some("Example Office"), &[]).unwrap_or_else(|| panic!("a holder"));
            let mut image = Image::new(holder, &DEFINITIONS);
            for (name, entry) in entries {
                image
                    .set(name, entry.clone())
                    .unwrap_or_else(|fault| panic!("{name}: {}", atomos_error::said(&fault)));
            }
            let bytes = image_file::write(&image)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let directory = self.directory.path().join("image");
            std::fs::create_dir_all(&directory)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            std::fs::write(directory.join(IDENTIFIER), bytes)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }

        /// The preferences opened, and the journal's entries as they are
        /// said.
        fn opened(&self) -> (Opened, mpsc::Receiver<Recorded>) {
            let (sender, said) = mpsc::channel();
            let opened = Preferences::open(
                IDENTIFIER,
                &DEFINITIONS,
                &self.places,
                Box::new(Sending(sender)),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (opened, said)
        }
    }

    /// The names of the messages said so far.
    fn said(journal: &mpsc::Receiver<Recorded>) -> Vec<(&'static str, String)> {
        journal
            .try_iter()
            .map(|entry| (entry.message.map_or("-", |message| message.id), entry.text))
            .collect()
    }

    /// A change is in force at once, written whole with mode 0600, and
    /// read again by the next opening; a reset brings the initial value
    /// back and leaves nothing in the file.
    ///
    /// Verifies: REQ-PREFERENCES-10, REQ-PREFERENCES-7. Technique: scenario. Oracle: specification.
    #[test]
    fn a_change_is_in_force_at_once_and_read_again_by_the_next_opening() {
        let world = World::new();
        let (opened, journal) = world.opened();
        let mut preferences = opened.preferences;
        assert_eq!(opened.set_aside, None);
        assert_eq!(
            preferences.get(DARK.setting()),
            Ok((false, Source::InitialValue))
        );
        assert!(!world.file().exists(), "opening writes nothing");
        assert_eq!(preferences.set(DARK, true).ok(), Some(Change::Written));
        assert_eq!(
            preferences.set(ACCENT, Word("teal".into())).ok(),
            Some(Change::Written)
        );
        let mode =
            std::fs::metadata(world.file()).map(|metadata| metadata.permissions().mode() & 0o777);
        assert_eq!(mode.ok(), Some(0o600));
        let again = world.opened().0.preferences;
        assert_eq!(again.get(DARK.setting()), Ok((true, Source::Person)));
        assert_eq!(
            again.get(ACCENT.setting()),
            Ok((Word("teal".into()), Source::Person))
        );
        assert_eq!(preferences.reset(DARK).ok(), Some(Change::Written));
        assert_eq!(
            preferences.get(DARK.setting()),
            Ok((false, Source::InitialValue))
        );
        assert_eq!(preferences.get(STRICT), Ok((true, Source::Standard)));
        assert_eq!(said(&journal), []);
        assert!(format!("{preferences:?}").contains(IDENTIFIER));
        assert_eq!(
            person("dark", Kind::Boolean, Constant::Boolean(false)),
            DEFINITIONS[0]
        );
    }

    /// Two writers of one file, a program and the person's command, each
    /// changing its own settings at once under the lock, lose nothing.
    ///
    /// Verifies: REQ-PREFERENCES-10, REQ-PREFERENCES-11. Technique: concurrency, two threads changing different settings a hundred times each. Oracle: the last value each wrote.
    #[test]
    fn two_writers_changing_different_settings_at_once_lose_nothing() {
        let world = World::new();
        let writer = |change: fn(&mut Preferences, u32) -> Result<Change, Error>| {
            let mut preferences = world.opened().0.preferences;
            move || {
                for round in 0..100 {
                    match change(&mut preferences, round) {
                        Ok(Change::Written) => {}
                        Ok(Change::Waiting) => {
                            let taken = preferences
                                .lock_waiter()
                                .and_then(|waiter| {
                                    waiter.wait().map_err(|source| Error::Unwritten {
                                        path: "-".into(),
                                        source,
                                    })
                                })
                                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                            preferences
                                .write_taken(taken)
                                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                        }
                        Err(error) => panic!("{}", atomos_error::said(&error)),
                    }
                }
            }
        };
        let program = writer(|preferences, round| preferences.set(DARK, round % 2 == 1));
        let command =
            writer(|preferences, round| preferences.set(GREETING, format!("round {round}")));
        std::thread::scope(|scope| {
            scope.spawn(program);
            scope.spawn(command);
        });
        let read = world.opened().0.preferences;
        assert_eq!(read.get(DARK.setting()), Ok((true, Source::Person)));
        assert_eq!(
            read.get(GREETING.setting()),
            Ok(("round 99".to_owned(), Source::Person))
        );
    }

    /// Opening reads without the lock, so a lock another holds never stops
    /// a program's first frame; a change then waits, is in force at once,
    /// and is written once the lock is taken off the first frame's path.
    ///
    /// Verifies: REQ-PREFERENCES-11. Technique: scenario, the lock held by the test. Oracle: specification.
    #[test]
    fn a_lock_another_holds_never_stops_an_opening_and_a_change_waits() {
        let world = World::new();
        let directory = world
            .file()
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf);
        std::fs::create_dir_all(&directory)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let held = std::fs::File::open(&directory)
            .and_then(Locked::exclusive)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut preferences = world.opened().0.preferences;
        assert_eq!(preferences.set(DARK, true).ok(), Some(Change::Waiting));
        assert_eq!(preferences.get(DARK.setting()), Ok((true, Source::Person)));
        assert!(!world.file().exists());
        let waiter = preferences
            .lock_waiter()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (sender, taken) = mpsc::channel();
        std::thread::spawn(move || sender.send(waiter.wait()));
        drop(held);
        let taken = taken
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(preferences.write_taken(taken).ok(), Some(Change::Written));
        assert_eq!(
            world.opened().0.preferences.get(DARK.setting()),
            Ok((true, Source::Person))
        );
    }

    /// A change by another writer is reported by the watch with the
    /// settings whose value changed, also where the program's own write
    /// read it first; the program's own write is not.
    ///
    /// Verifies: REQ-PREFERENCES-14. Technique: scenario on the event loop. Oracle: specification.
    #[test]
    fn another_s_change_is_reported_and_the_program_s_own_is_not() {
        let world = World::new();
        let mut watching = world.opened().0.preferences;
        let mut event_loop = EventLoop::<Vec<FileChange>>::new()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let watch = watching
            .watch()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        event_loop
            .handle()
            .insert_source(watch, |change, told: &mut Vec<FileChange>| {
                told.push(change);
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut told = Vec::new();
        let mut changed = |event_loop: &mut EventLoop<Vec<FileChange>>,
                           watching: &mut Preferences| {
            let deadline = std::time::Instant::now() + Timeout::Answer.duration();
            told.clear();
            while told.is_empty() && std::time::Instant::now() < deadline {
                event_loop
                    .dispatch(Some(Timeout::Answer.duration()), &mut told)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
            assert!(!told.is_empty(), "the watch told of the write");
            let mut names = Vec::new();
            for change in &told {
                names.extend(
                    watching
                        .changed(change)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                        .settings,
                );
            }
            names
        };
        let mut other = world.opened().0.preferences;
        assert_eq!(
            other.set(ACCENT, Word("teal".into())).ok(),
            Some(Change::Written)
        );
        assert_eq!(changed(&mut event_loop, &mut watching), ["accent"]);
        assert_eq!(
            watching.get(ACCENT.setting()),
            Ok((Word("teal".into()), Source::Person))
        );
        assert_eq!(watching.set(DARK, true).ok(), Some(Change::Written));
        assert_eq!(changed(&mut event_loop, &mut watching), Vec::<&str>::new());
        assert_eq!(
            other.set(ACCENT, Word("blue".into())).ok(),
            Some(Change::Written)
        );
        assert_eq!(watching.set(DARK, false).ok(), Some(Change::Written));
        assert_eq!(changed(&mut event_loop, &mut watching), ["accent"]);
        assert_eq!(
            watching.changed(&FileChange::Ended).ok(),
            Some(Changed::default())
        );
    }

    /// A file damaged after the opening is set aside where it is read
    /// again, and the program is told as at the opening; a file another
    /// holds the lock over is left to that writer.
    ///
    /// Verifies: REQ-PREFERENCES-12. Technique: scenario. Oracle: specification.
    #[test]
    fn a_file_damaged_after_the_opening_is_set_aside_and_reported() {
        let world = World::new();
        let (opened, journal) = world.opened();
        let mut preferences = opened.preferences;
        assert_eq!(preferences.set(DARK, true).ok(), Some(Change::Written));
        let file = world.file();
        let directory = file.parent().map_or_else(PathBuf::new, Path::to_path_buf);
        std::fs::write(&file, b"\xa1\x64da")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let change = FileChange::Changed(FILE.into());
        let held = std::fs::File::open(&directory)
            .and_then(Locked::exclusive)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let left = preferences
            .changed(&change)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(left.set_aside, None);
        assert_eq!(left.settings, ["dark"]);
        assert!(file.exists());
        drop(held);
        std::fs::write(&file, b"\xa1\x64dar")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let reported = preferences
            .changed(&change)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(reported.settings, Vec::<&str>::new());
        assert!(reported.set_aside.is_some_and(|aside| aside.exists()));
        assert!(!file.exists());
        let said = said(&journal);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, "preferences-set-aside");
    }

    /// A value the image does not offer is refused, nothing changed --
    /// every value where the image gives no offer --; one it offers is the
    /// person's.
    ///
    /// Verifies: REQ-PREFERENCES-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_value_the_image_does_not_offer_is_refused() {
        let world = World::new();
        let text = |text: &str| Value::Text(text.into());
        let mut offered_nothing = world.opened().0.preferences;
        assert!(matches!(
            offered_nothing.set(LAYOUT, "us".into()),
            Err(Error::NotOffered { setting: "layout" })
        ));
        assert!(!world.file().exists());
        world.imaged(&[(
            "layout",
            Entry {
                layer: Some(Layer::Preset(text("ch"))),
                offer: Some(vec![text("de"), text("ch")]),
            },
        )]);
        let mut preferences = world.opened().0.preferences;
        assert!(matches!(
            preferences.set(LAYOUT, "fr".into()),
            Err(Error::NotOffered { setting: "layout" })
        ));
        assert_eq!(
            preferences.get(LAYOUT.setting()),
            Ok(("ch".into(), Source::Preset))
        );
        assert!(!world.file().exists());
        assert_eq!(
            preferences.set(LAYOUT, "de".into()).ok(),
            Some(Change::Written)
        );
        assert_eq!(
            preferences.get(LAYOUT.setting()),
            Ok(("de".into(), Source::Person))
        );
    }

    /// A lock taken for another program's directory is refused, and the
    /// change waits for its own.
    ///
    /// Verifies: REQ-PREFERENCES-11. Technique: partition. Oracle: specification.
    #[test]
    fn a_lock_of_another_directory_is_refused() {
        let world = World::new();
        let mut preferences = world.opened().0.preferences;
        let other = World::new();
        let mut elsewhere = other.opened().0.preferences;
        let taken = elsewhere
            .lock_waiter()
            .and_then(|waiter| {
                waiter.wait().map_err(|source| Error::Unwritten {
                    path: PathBuf::new(),
                    source,
                })
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(
            preferences.write_taken(taken),
            Err(Error::ForeignLock { .. })
        ));
    }

    /// A file that is no file of preferences -- damaged, a link, a pipe --
    /// is set aside under a dated name, begun anew and said; the link's
    /// target is never read or written.
    ///
    /// Verifies: REQ-PREFERENCES-12. Technique: partition, fault injection. Oracle: specification.
    #[test]
    fn a_damaged_file_a_link_or_a_pipe_is_set_aside_and_said() {
        for planted in ["damaged", "link", "pipe", "directory"] {
            let world = World::new();
            let file = world.file();
            let directory = file.parent().map_or_else(PathBuf::new, Path::to_path_buf);
            std::fs::create_dir_all(&directory)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let target = world.directory.path().join("target");
            std::fs::write(&target, b"\xa1\x64dark\xf5")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            match planted {
                "damaged" => std::fs::write(&file, b"\xa1\x64da"),
                "link" => std::os::unix::fs::symlink(&target, &file),
                "directory" => std::fs::create_dir(&file),
                _ => atomos_syscall::fs::mknodat(
                    atomos_syscall::fs::CWD,
                    &file,
                    atomos_syscall::fs::FileType::Fifo,
                    atomos_syscall::fs::Mode::from_raw_mode(0o600),
                    0,
                )
                .map_err(std::io::Error::from),
            }
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let (opened, journal) = world.opened();
            let aside = opened
                .set_aside
                .unwrap_or_else(|| panic!("{planted} is set aside"));
            assert!(aside.file_name().is_some_and(|name| {
                name.to_string_lossy()
                    .starts_with("preferences.unreadable-")
            }));
            assert!(std::fs::symlink_metadata(&aside).is_ok(), "{planted}");
            assert!(!file.exists(), "{planted}");
            let mut preferences = opened.preferences;
            assert_eq!(
                preferences.get(DARK.setting()),
                Ok((false, Source::InitialValue)),
                "{planted}"
            );
            let said = said(&journal);
            assert_eq!(said.len(), 1, "{planted}");
            assert_eq!(said[0].0, "preferences-set-aside");
            assert_eq!(preferences.set(DARK, true).ok(), Some(Change::Written));
            assert_eq!(
                std::fs::read(&target).ok().as_deref(),
                Some(&b"\xa1\x64dark\xf5"[..])
            );
        }
    }

    /// What an older or a newer program wrote is used where it is
    /// understood, left out of use and said where it is not, and kept by
    /// the next write; the journal names the setting, never its value.
    ///
    /// Verifies: REQ-PREFERENCES-5, REQ-PREFERENCES-17. Technique: scenario, a file of another version. Oracle: specification.
    #[test]
    fn another_version_s_entries_are_kept_through_a_write_and_said_by_name() {
        let world = World::new();
        let file = world.file();
        std::fs::create_dir_all(file.parent().unwrap_or(Path::new(".")))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // {"accent": "the-secret-colour", "dark": true, "newer": 1}
        let written = b"\xa3\x66accent\x71the-secret-colour\x64dark\xf5\x65newer\x01";
        std::fs::write(&file, written)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (opened, journal) = world.opened();
        let mut preferences = opened.preferences;
        assert_eq!(preferences.get(DARK.setting()), Ok((true, Source::Person)));
        assert_eq!(
            preferences.get(ACCENT.setting()),
            Ok((Word("blue".into()), Source::InitialValue))
        );
        let said = said(&journal);
        assert_eq!(
            said.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            ["preference-not-understood"; 2]
        );
        assert!(
            said.iter()
                .all(|(_, text)| !text.contains("the-secret-colour")),
            "{said:?}"
        );
        assert!(said[0].1.contains("\"accent\""), "{said:?}");
        assert_eq!(
            preferences.set(GREETING, "hi".into()).ok(),
            Some(Change::Written)
        );
        let bytes = std::fs::read(&file).unwrap_or_default();
        let kept = atomos_preferences_model::person_file::read(&bytes, &DEFINITIONS)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(kept.kept.len(), 2);
        assert_eq!(kept.values.get("greeting"), Some(&Value::Text("hi".into())));
        assert_eq!(
            preferences.set(ACCENT, Word("teal".into())).ok(),
            Some(Change::Written)
        );
        let bytes = std::fs::read(&file).unwrap_or_default();
        let replaced = atomos_preferences_model::person_file::read(&bytes, &DEFINITIONS)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            replaced.kept.len(),
            1,
            "the value set anew replaces the one not understood"
        );
    }

    /// A locked setting is refused for change and is the project's value,
    /// whatever a file written round the library says; the person's value
    /// is kept and said not in force.
    ///
    /// Verifies: REQ-PREFERENCES-15, REQ-PREFERENCES-9. Technique: scenario, a file written round the library. Oracle: specification.
    #[test]
    fn a_locked_setting_is_refused_and_a_file_written_round_the_library_changes_nothing() {
        let world = World::new();
        world.imaged(&[
            (
                "dark",
                Entry {
                    layer: Some(Layer::Locked(Value::Boolean(true))),
                    offer: None,
                },
            ),
            (
                "accent",
                Entry {
                    layer: Some(Layer::Preset(Value::Choice("teal".into()))),
                    offer: None,
                },
            ),
        ]);
        let file = world.file();
        std::fs::create_dir_all(file.parent().unwrap_or(Path::new(".")))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(&file, b"\xa1\x64dark\xf4")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (opened, journal) = world.opened();
        let mut preferences = opened.preferences;
        let locked = Source::Locked(
            Holder::of(Some("Example Office"), &[]).unwrap_or_else(|| panic!("a holder")),
        );
        assert_eq!(preferences.get(DARK.setting()), Ok((true, locked.clone())));
        assert_eq!(
            said(&journal)
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>(),
            ["preference-not-in-force"]
        );
        assert!(matches!(
            preferences.set(DARK, false),
            Err(Error::Locked {
                setting: "dark",
                ..
            })
        ));
        assert!(matches!(preferences.reset(DARK), Err(Error::Locked { .. })));
        assert_eq!(
            preferences.get(ACCENT.setting()),
            Ok((Word("teal".into()), Source::Preset))
        );
        assert_eq!(
            preferences.set(GREETING, "hi".into()).ok(),
            Some(Change::Written)
        );
        let bytes = std::fs::read(&file).unwrap_or_default();
        let read = atomos_preferences_model::person_file::read(&bytes, &DEFINITIONS)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            read.values.get("dark"),
            Some(&Value::Boolean(false)),
            "kept, unread"
        );
        assert_eq!(
            read.values.get("accent"),
            None,
            "a preset is never written into the file"
        );
    }

    /// A picture chosen from a path is kept as an object named by its
    /// SHA-256 and reads back by that name, never the path.
    ///
    /// Verifies: REQ-PREFERENCES-16. Technique: scenario. Oracle: SHA-256 of the bytes (FIPS 180-4's "abc").
    #[test]
    fn a_picture_chosen_from_a_path_reads_back_by_its_object_s_name() {
        let world = World::new();
        let chosen = world.directory.path().join("holiday.png");
        std::fs::write(&chosen, b"abc")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut preferences = world.opened().0.preferences;
        assert_eq!(
            preferences.choose_picture(BACKGROUND, &chosen).ok(),
            Some(Change::Written)
        );
        let again = world.opened().0.preferences;
        let Ok((Picture(Some(name)), Source::Person)) = again.get(BACKGROUND.setting()) else {
            panic!("the picture is the person's");
        };
        assert_eq!(
            name.as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            std::fs::read(again.picture(&name)).ok().as_deref(),
            Some(&b"abc"[..])
        );
        let file = std::fs::read(world.file()).unwrap_or_default();
        assert!(!file.windows(7).any(|window| window == b"holiday"));
        assert!(matches!(
            preferences.choose_picture(BACKGROUND, &world.directory.path().join("none")),
            Err(Error::Picture { .. })
        ));
    }

    /// An image's settings file that is no image's, and an identifier
    /// that names no directory, are refused at the opening.
    ///
    /// Verifies: REQ-PREFERENCES-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_refused_image_file_and_a_wrong_identifier_stop_the_opening() {
        let world = World::new();
        let directory = world.directory.path().join("image");
        std::fs::create_dir_all(&directory)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(directory.join(IDENTIFIER), b"\x80")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let open = |identifier: &str| {
            Preferences::open(
                identifier,
                &DEFINITIONS,
                &world.places,
                Box::new(atomos_journal::Recording::default()),
            )
        };
        assert!(matches!(open(IDENTIFIER), Err(Error::ImageRefused { .. })));
        for wrong in ["", "..", ".hidden", "a/b", "a b"] {
            assert!(
                matches!(open(wrong), Err(Error::Identifier(_))),
                "{wrong:?}"
            );
        }
        std::fs::create_dir_all(directory.join("de.ts13.atomos.Directory"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(
            open("de.ts13.atomos.Directory"),
            Err(Error::ImageUnread { .. })
        ));
        let places = Places::of(&atomos_directories::Directories::of(|variable| {
            (variable.word() == "XDG_CONFIG_HOME").then(|| "/home/ada/.config".into())
        }));
        assert_eq!(
            places.ok(),
            Some(Places::at("/home/ada/.config", image_file::DIRECTORY))
        );
    }

    /// A program whose preferences could not be opened -- the image's
    /// settings file refused -- watches the person's file all the same,
    /// its directory made, and hears another writer's change, the
    /// preferences opening after with it; an identifier that names no
    /// directory, and a directory that cannot be made, are refused.
    ///
    /// Verifies: REQ-PREFERENCES-14. Technique: scenario on the event loop, a file where the directory goes. Oracle: specification.
    #[test]
    fn preferences_not_opened_are_watched_to_be_opened_again() {
        let world = World::new();
        let image = world.directory.path().join("image").join(IDENTIFIER);
        std::fs::create_dir_all(world.directory.path().join("image"))
            .and_then(|()| std::fs::write(&image, b"\x80"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refused = Preferences::open(
            IDENTIFIER,
            &DEFINITIONS,
            &world.places,
            Box::new(atomos_journal::Recording::default()),
        );
        assert!(
            matches!(refused, Err(Error::ImageRefused { .. })),
            "{refused:?}"
        );
        let watch = world
            .places
            .watch(IDENTIFIER)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            world.file().parent().is_some_and(Path::is_dir),
            "its directory made"
        );
        let mut event_loop = EventLoop::<Vec<FileChange>>::new()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        event_loop
            .handle()
            .insert_source(watch, |change, told: &mut Vec<FileChange>| {
                told.push(change);
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::remove_file(&image)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut other = world.opened().0.preferences;
        assert_eq!(other.set(DARK, true).ok(), Some(Change::Written));
        let deadline = std::time::Instant::now() + Timeout::Answer.duration();
        let mut told = Vec::new();
        while told.is_empty() && std::time::Instant::now() < deadline {
            event_loop
                .dispatch(Some(Timeout::Answer.duration()), &mut told)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        assert!(!told.is_empty(), "the watch told of the write");
        assert_eq!(
            world.opened().0.preferences.get(DARK.setting()),
            Ok((true, Source::Person))
        );
        for wrong in ["", "..", "a/b"] {
            let watched = world.places.watch(wrong);
            assert!(
                matches!(watched, Err(Error::Identifier(_))),
                "{wrong:?}: {watched:?}"
            );
        }
        // A file where the program's directory goes: nothing made there.
        std::fs::write(
            world
                .directory
                .path()
                .join("config")
                .join("de.ts13.atomos.File"),
            b"",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let unmade = world.places.watch("de.ts13.atomos.File");
        assert!(matches!(unmade, Err(Error::Unwritten { .. })), "{unmade:?}");
    }

    /// A write that fails leaves the old file, keeps the change in force,
    /// and is said; the next write puts it on the disk.
    ///
    /// Verifies: REQ-PREFERENCES-13. Technique: fault injection, a directory the writer may not write in. Oracle: specification.
    #[test]
    fn a_write_that_fails_leaves_the_old_file_and_keeps_the_change() {
        let world = World::new();
        let (opened, journal) = world.opened();
        let mut preferences = opened.preferences;
        assert_eq!(preferences.set(DARK, true).ok(), Some(Change::Written));
        let directory = world
            .file()
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf);
        let read_only = atomos_testkit::read_only::ReadOnly::of([directory.clone()])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refused = preferences.set(ACCENT, Word("teal".into()));
        assert!(
            matches!(refused, Err(Error::Unwritten { .. })),
            "{refused:?}"
        );
        assert_eq!(
            preferences.get(ACCENT.setting()),
            Ok((Word("teal".into()), Source::Person))
        );
        assert_eq!(
            said(&journal)
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>(),
            ["preferences-not-written"]
        );
        drop(read_only);
        assert_eq!(
            world
                .opened()
                .0
                .preferences
                .get(ACCENT.setting())
                .map(|got| got.1),
            Ok(Source::InitialValue)
        );
        assert_eq!(preferences.set(DARK, true).ok(), Some(Change::Written));
        assert_eq!(
            world
                .opened()
                .0
                .preferences
                .get(ACCENT.setting())
                .map(|got| got.1),
            Ok(Source::Person)
        );
    }

    /// A program's directory that cannot be made -- a file in its place --
    /// stops a write, a waiter and a watch, each said, the change staying
    /// in force; one that cannot be watched -- of mode 0 -- stops the watch
    /// with what the watch answered.
    ///
    /// Verifies: REQ-PREFERENCES-13, REQ-PREFERENCES-14. Technique: fault-injection, a file where the directory goes and a directory of mode 0. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_directory_that_cannot_be_made_or_watched_stops_the_write_and_the_watch() {
        let world = World::new();
        let (opened, journal) = world.opened();
        let mut preferences = opened.preferences;
        let directory = world
            .file()
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf);
        std::fs::create_dir_all(directory.parent().unwrap_or(Path::new(".")))
            .and_then(|()| std::fs::write(&directory, b""))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refused = preferences.set(DARK, true);
        assert!(
            matches!(refused, Err(Error::Unwritten { .. })),
            "{refused:?}"
        );
        assert_eq!(preferences.get(DARK.setting()), Ok((true, Source::Person)));
        let waiter = preferences.lock_waiter().err();
        assert!(
            matches!(waiter, Some(Error::Unwritten { .. })),
            "{waiter:?}"
        );
        let unmade = preferences.watch().err();
        assert!(
            matches!(unmade, Some(Error::Unwritten { .. })),
            "{unmade:?}"
        );
        assert_eq!(
            said(&journal)
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>(),
            ["preferences-not-written"; 3]
        );
        std::fs::remove_file(&directory)
            .and_then(|()| std::fs::create_dir(&directory))
            .and_then(|()| {
                std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o000))
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let unwatched = preferences.watch().err();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            matches!(unwatched, Some(Error::Unread { .. })),
            "{unwatched:?}"
        );
        assert_eq!(said(&journal), []);
    }

    /// A crash before any step of a write leaves the old file or the new
    /// one whole, never a damaged one; the change stays in force and the
    /// next write puts it on the disk.
    ///
    /// Verifies: REQ-PREFERENCES-10, REQ-PREFERENCES-13. Technique: fault-injection, a crash before each step of the replacement. Oracle: specification.
    #[test]
    fn a_crash_at_any_step_of_a_write_leaves_a_whole_file() {
        for step in Step::ALL {
            let world = World::new();
            let mut preferences = world.opened().0.preferences;
            assert_eq!(
                preferences.set(GREETING, "first".into()).ok(),
                Some(Change::Written)
            );
            let crash = injected::crash_before(step);
            let crashed = preferences.set(GREETING, "second".into());
            drop(crash);
            assert!(
                matches!(crashed, Err(Error::Unwritten { .. })),
                "{step:?}: {crashed:?}"
            );
            assert_eq!(
                preferences.get(GREETING.setting()),
                Ok(("second".into(), Source::Person)),
                "{step:?}"
            );
            let (opened, journal) = world.opened();
            assert_eq!(opened.set_aside, None, "{step:?}");
            let expected = if step > Step::Place {
                "second"
            } else {
                "first"
            };
            assert_eq!(
                opened.preferences.get(GREETING.setting()).map(|got| got.0),
                Ok(expected.into()),
                "{step:?}"
            );
            assert_eq!(said(&journal), [], "{step:?}");
            assert_eq!(preferences.set(DARK, true).ok(), Some(Change::Written));
            let again = world.opened().0.preferences;
            assert_eq!(
                again.get(GREETING.setting()).map(|got| got.0),
                Ok("second".into()),
                "{step:?}"
            );
            assert_eq!(again.get(DARK.setting()).map(|got| got.0), Ok(true));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Two writers changing settings in any order lose no change: the
        /// file read anew holds the last value each setting was given.
        ///
        /// Verifies: REQ-PREFERENCES-10, REQ-PREFERENCES-11. Technique: property over random sequences of changes by two writers. Oracle: the last change of each setting.
        #[test]
        fn two_writers_in_any_order_lose_no_change(
            changes in collection::vec(
                (any::<bool>(), any::<bool>(), option::of(0..3_usize)),
                1..12,
            ),
        ) {
            const GREETINGS: [&str; 3] = ["hi", "hey", "ho"];
            const ACCENTS: [&str; 3] = ["teal", "blue", "teal"];
            let world = World::new();
            let mut writers = [world.opened().0.preferences, world.opened().0.preferences];
            let mut greeting = None;
            let mut accent = None;
            for (second, greets, value) in changes {
                let writer = &mut writers[usize::from(second)];
                let change = match (greets, value) {
                    (true, Some(at)) => writer.set(GREETING, GREETINGS[at].into()),
                    (false, Some(at)) => writer.set(ACCENT, Word(ACCENTS[at].into())),
                    (true, None) => writer.reset(GREETING),
                    (false, None) => writer.reset(ACCENT),
                };
                assert_eq!(change.ok(), Some(Change::Written));
                if greets {
                    greeting = value.map(|at| GREETINGS[at]);
                } else {
                    accent = value.map(|at| ACCENTS[at]);
                }
            }
            let read = world.opened().0.preferences;
            assert_eq!(
                read.get(GREETING.setting()).map(|got| got.0),
                Ok(greeting.unwrap_or("hello").to_owned())
            );
            assert_eq!(
                read.get(ACCENT.setting()).map(|got| got.0),
                Ok(Word(accent.unwrap_or("blue").to_owned()))
            );
        }
    }

    /// What the image does not offer, read from a file written round the
    /// library, is kept and said not in force; an entry not understood is
    /// said once however often the file is read; a value outside its bounds
    /// is refused; a machine's setting is its selection where the bound
    /// holds it.
    ///
    /// Verifies: REQ-PREFERENCES-9, REQ-PREFERENCES-17, REQ-PREFERENCES-3, REQ-PREFERENCES-8. Technique: scenario. Oracle: specification.
    #[test]
    fn values_out_of_force_are_said_once_and_kept() {
        let world = World::new();
        let text = |text: &str| Value::Text(text.into());
        world.imaged(&[(
            "layout",
            Entry {
                layer: Some(Layer::Preset(text("ch"))),
                offer: Some(vec![text("de"), text("ch")]),
            },
        )]);
        let file = world.file();
        std::fs::create_dir_all(file.parent().unwrap_or(Path::new(".")))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // {"layout": "fr", "newer": 1}
        std::fs::write(&file, b"\xa2\x65newer\x01\x66layout\x62fr")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (opened, journal) = world.opened();
        let mut preferences = opened.preferences;
        let resolved = preferences
            .resolved(&DEFINITIONS[4], None)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            (resolved.value, resolved.unread),
            (text("ch"), Some(Unread::OutsideOffer))
        );
        let first = said(&journal);
        assert_eq!(
            first.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            ["preference-not-understood", "preference-not-in-force"],
            "{first:?}"
        );
        assert!(first[1].1.contains("the image does not offer it"));
        let mut other = world.opened().0.preferences;
        assert_eq!(other.set(DARK, true).ok(), Some(Change::Written));
        let changed = preferences
            .changed(&FileChange::Changed(FILE.into()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(changed.settings, ["dark"]);
        assert_eq!(said(&journal), []);
        assert!(matches!(
            preferences.set(GREETING, "x".repeat(65)),
            Err(Error::Refused {
                setting: "greeting",
                refused: Refused::Value(_),
            })
        ));
        let zone = &DEFINITIONS[6];
        let selected = preferences
            .resolved(zone, Some(&text("Europe/Berlin")))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            (selected.value, selected.source),
            (text("Europe/Berlin"), Source::Selection)
        );
    }

    /// A file another wrote damaged is set aside under the lock this
    /// process holds for its own write, and told with the next change.
    ///
    /// Verifies: REQ-PREFERENCES-12. Technique: scenario. Oracle: specification.
    #[test]
    fn a_file_damaged_before_a_write_is_set_aside_under_its_lock() {
        let world = World::new();
        let (opened, journal) = world.opened();
        let mut preferences = opened.preferences;
        assert_eq!(preferences.set(DARK, true).ok(), Some(Change::Written));
        let file = world.file();
        std::fs::write(&file, b"\x01")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            preferences.set(GREETING, "hi".into()).ok(),
            Some(Change::Written)
        );
        let said = said(&journal);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].1.contains("no map of preferences"), "{said:?}");
        let changed = preferences
            .changed(&FileChange::Changed(FILE.into()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(changed.set_aside.is_some_and(|aside| aside.exists()));
        assert_eq!(changed.settings, ["dark"]);
        let again = world.opened().0.preferences;
        assert_eq!(
            again.get(GREETING.setting()),
            Ok(("hi".into(), Source::Person))
        );
        assert_eq!(again.get(DARK.setting()), Ok((false, Source::InitialValue)));
    }

    /// A damaged file found at the opening while another holds the lock
    /// stays; the next write, under the lock, sets it aside and says so
    /// rather than writing over it unsaid.
    ///
    /// Verifies: REQ-PREFERENCES-12, REQ-PREFERENCES-11. Technique: scenario, the lock held by the test at the opening. Oracle: specification.
    #[test]
    fn a_damaged_file_left_at_the_opening_is_set_aside_by_the_next_write() {
        let world = World::new();
        let file = world.file();
        let directory = file.parent().map_or_else(PathBuf::new, Path::to_path_buf);
        std::fs::create_dir_all(&directory)
            .and_then(|()| std::fs::write(&file, b"\x01"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let held = std::fs::File::open(&directory)
            .and_then(Locked::exclusive)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (opened, journal) = world.opened();
        assert_eq!(opened.set_aside, None);
        assert_eq!(said(&journal), []);
        let mut preferences = opened.preferences;
        drop(held);
        assert_eq!(preferences.set(DARK, true).ok(), Some(Change::Written));
        let said = said(&journal);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, "preferences-set-aside", "{said:?}");
        let changed = preferences
            .changed(&FileChange::Changed(FILE.into()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let aside = changed
            .set_aside
            .unwrap_or_else(|| panic!("the damaged file set aside"));
        assert_eq!(std::fs::read(&aside).ok(), Some(b"\x01".to_vec()));
        assert_eq!(
            world.opened().0.preferences.get(DARK.setting()),
            Ok((true, Source::Person))
        );
    }

    /// A file that cannot be read, an image's settings file that cannot be
    /// read or passes its bound, a place no path can name and a file that
    /// cannot be set aside each stop the opening, saying which.
    ///
    /// Verifies: REQ-PREFERENCES-12, REQ-PREFERENCES-6. Technique: fault-injection. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn what_cannot_be_read_or_set_aside_stops_the_opening() {
        use std::os::unix::ffi::OsStrExt as _;

        let world = World::new();
        let file = world.file();
        let directory = file.parent().map_or_else(PathBuf::new, Path::to_path_buf);
        std::fs::create_dir_all(&directory)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(&file, b"\xa1\x64dark\xf5")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let open = |places: &Places| {
            Preferences::open(
                IDENTIFIER,
                &DEFINITIONS,
                places,
                Box::new(atomos_journal::Recording::default()),
            )
        };
        let unreadable = std::fs::Permissions::from_mode(0o000);
        std::fs::set_permissions(&file, unreadable.clone())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(open(&world.places), Err(Error::Unread { .. })));
        std::fs::remove_file(&file)
            .and_then(|()| std::fs::write(&file, b"\xa1\x64da"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let read_only = atomos_testkit::read_only::ReadOnly::of([directory.clone()])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(
            open(&world.places),
            Err(Error::NotSetAside { .. })
        ));
        drop(read_only);
        let image = world.directory.path().join("image");
        std::fs::create_dir_all(&image)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(image.join(IDENTIFIER), vec![0_u8; 1024 * 1024 + 1])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(
            open(&world.places),
            Err(Error::ImageUnread { .. })
        ));
        std::fs::set_permissions(image.join(IDENTIFIER), unreadable)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(
            open(&world.places),
            Err(Error::ImageUnread { .. })
        ));
        let nowhere = Places::at(
            std::ffi::OsStr::from_bytes(b"/no\0where"),
            world.directory.path().join("none"),
        );
        assert!(matches!(open(&nowhere), Err(Error::Unread { .. })));
    }

    /// Two files set aside within one second are given two names, and a
    /// socket and a file of CBOR that is no map are set aside as the others
    /// are.
    ///
    /// Verifies: REQ-PREFERENCES-12. Technique: partition. Oracle: specification.
    #[test]
    fn each_file_set_aside_keeps_a_name_of_its_own() {
        let world = World::new();
        let file = world.file();
        std::fs::create_dir_all(file.parent().unwrap_or(Path::new(".")))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut asides = Vec::new();
        for planted in ["number", "socket", "number", "number"] {
            let _listener = if planted == "socket" {
                Some(
                    std::os::unix::net::UnixListener::bind(&file)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                )
            } else {
                std::fs::write(&file, b"\x01")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                None
            };
            let aside = world
                .opened()
                .0
                .set_aside
                .unwrap_or_else(|| panic!("{planted} is set aside"));
            assert!(!asides.contains(&aside), "{aside:?}");
            asides.push(aside);
        }
        assert!(asides.iter().all(|aside| aside.exists()));
    }

    /// A picture the program's directory cannot keep is refused, and the
    /// setting keeps its value.
    ///
    /// Verifies: REQ-PREFERENCES-16. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_picture_that_cannot_be_kept_is_refused() {
        let world = World::new();
        let mut preferences = world.opened().0.preferences;
        let chosen = world.directory.path().join("chosen.png");
        std::fs::write(&chosen, b"abc")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            preferences.choose_picture(BACKGROUND, &chosen).ok(),
            Some(Change::Written)
        );
        let pictures = world
            .file()
            .parent()
            .map_or_else(PathBuf::new, |directory| directory.join(super::PICTURES));
        let read_only = atomos_testkit::read_only::ReadOnly::of([pictures])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(&chosen, b"abcd")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(
            preferences.choose_picture(BACKGROUND, &chosen),
            Err(Error::Picture { .. })
        ));
        drop(read_only);
        assert_eq!(
            preferences.get(BACKGROUND.setting()).map(|got| got.1),
            Ok(Source::Person)
        );
    }
}
