// SPDX-License-Identifier: GPL-3.0-or-later

//! Do Not Disturb, the person's setting of the desktop's
//! (`atomos_programs::settings::desktop`; decision 0340 point 2, roadmap
//! M22.617): one value, which the shell's toggle and the Settings'
//! Notifications page change alike, read and written through
//! atomos-preferences (decision 0398) -- never a field of the daemon's own
//! record, which keeps the notifications, the next number and so the
//! unread count alone.
//!
//! The daemon opens the desktop's preferences, as the person's and the
//! project's file hold them, and watches them: a change the Settings write
//! is heard by the watch's event, and [`Desktop::heard`] says whether it
//! changed Do Not Disturb; their directory removed or moved away, it is
//! made and watched again, and the file read as it is then. What the shell
//! asks is written with [`Desktop::choose`]; where another writer holds the
//! file's lock, the change is in force at once and waits for the lock on a
//! thread, whose end the daemon's loop hands back ([`Desktop::taken`]), so
//! that the daemon never waits on the bus's path. Where the project locks
//! the setting, the choice is refused and changes nothing. A fault --
//! a write, a reading or a watch that fails -- is said, and Do Not Disturb
//! stays as it is in force, read or written again with the next word.
//!
//! Preferences that cannot be opened -- the image's settings file, the
//! project's presets, refused or unreadable, or the person's file
//! unreadable -- never silence the notifications (the coordinator's ruling
//! of 2027-01-01 17:30): the daemon serves on with Do Not Disturb at its
//! initial value, off, and the shell's choices in force, says the fault
//! once, and opens the preferences again on the watch's next word, a fault
//! said again only where it is another; opened, a choice made meanwhile is
//! written.
//!
//! The desktop's preferences are kept under the desktop shell's
//! identifier, [`IDENTIFIER`], beside whose entry they are declared.

use atomos_event_loop::{FileChange, FileWatch, Received, Sender};
use atomos_journal::message::notifications::NOTIFICATIONS_PREFERENCES_FAULT;
use atomos_journal::{Journal, Priority};
use atomos_preferences::{Change, Error, Places, Preferences, Taken};
use atomos_programs::settings::desktop::{DO_NOT_DISTURB, DO_NOT_DISTURB_INITIAL, SETTINGS};

use crate::service::Chosen;

/// The directory the desktop's preferences are kept under: the desktop
/// shell's identifier.
pub const IDENTIFIER: &str = match atomos_programs::SHELL.identifier {
    Some(name) => name.word(),
    None => panic!("the desktop shell has an identifier"),
};

/// Why something of the desktop's preferences failed, of whatever part.
pub type Fault = Box<dyn std::error::Error + Send + Sync>;

/// The file's lock a change waited for, or why it was not taken: what a
/// waiting thread hands the daemon's loop.
pub type Waited = Result<Taken, Fault>;

/// A journal the library says its entries in, made for each opening.
pub type Journals = fn() -> Box<dyn Journal + Send>;

/// The desktop's preferences, as the daemon reads and writes them.
pub struct Desktop {
    /// The preferences, or what is in force while they are not opened.
    opening: Opening,
    /// Where they are kept.
    places: Places,
    /// Where the library says its entries, at each opening.
    journals: Journals,
    /// Where a fault is said.
    faults: Box<dyn Journal + Send>,
    /// Where a thread that waited for the file's lock hands it over.
    lock: Sender<Waited>,
    /// Whether a thread waits for it.
    waiting: bool,
    /// The fault of the opening said last, as said: none said yet where
    /// it is empty.
    fault: String,
}

/// The desktop's preferences, opened or not.
#[derive(Debug)]
enum Opening {
    /// Opened: boxed, the larger by far.
    Opened(Box<Preferences>),
    /// Not opened: Do Not Disturb as in force meanwhile -- the initial
    /// value, or the shell's choice since, which is then to be written.
    Unopened {
        /// Do Not Disturb in force.
        on: bool,
        /// Whether the shell chose it.
        chosen: bool,
    },
}

impl std::fmt::Debug for Desktop {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Desktop")
            .field("opening", &self.opening)
            .field("places", &self.places)
            .field("waiting", &self.waiting)
            .finish_non_exhaustive()
    }
}

impl Desktop {
    /// The desktop's preferences at `places`, opened: what the library
    /// says goes to a journal of `journals`, a fault of the daemon's to
    /// `faults`, and a lock waited for is handed to `lock`. Where they
    /// cannot be opened, that is said, and Do Not Disturb is at its initial
    /// value until they are.
    pub fn open(
        places: Places,
        journals: Journals,
        faults: Box<dyn Journal + Send>,
        lock: Sender<Waited>,
    ) -> Self {
        let mut desktop = Self {
            opening: Opening::Unopened {
                on: DO_NOT_DISTURB_INITIAL,
                chosen: false,
            },
            places,
            journals,
            faults,
            lock,
            waiting: false,
            fault: String::new(),
        };
        desktop.open_again(DO_NOT_DISTURB_INITIAL, false);
        desktop
    }

    /// Whether Do Not Disturb is on, as the person's setting resolves:
    /// locked, the person's, preset or initial; where the preferences are
    /// not opened, the initial value or the shell's choice since.
    #[must_use]
    pub fn do_not_disturb(&self) -> bool {
        match &self.opening {
            Opening::Opened(preferences) => preferences
                .get(DO_NOT_DISTURB.setting())
                .is_ok_and(|(on, _)| on),
            Opening::Unopened { on, .. } => *on,
        }
    }

    /// Do Not Disturb `on`, the person's choice through the shell: in
    /// force -- written, waiting for the lock on a thread, or not written
    /// and said, to be written with the next, or once the preferences are
    /// opened --, or refused where the project locks it. Either value is
    /// Do Not Disturb's, and no image bounds it by an offer, since its
    /// declaration offers none: no choice is refused for its value.
    pub fn choose(&mut self, on: bool) -> Chosen {
        let preferences = match &mut self.opening {
            Opening::Opened(preferences) => preferences,
            Opening::Unopened {
                on: held, chosen, ..
            } => {
                (*held, *chosen) = (on, true);
                return Chosen::InForce;
            }
        };
        match preferences.set(DO_NOT_DISTURB, on) {
            Ok(Change::Waiting) => {
                if !self.waiting {
                    let begun = preferences.lock_waiter().map_err(Fault::from);
                    self.wait_for_the_lock(begun);
                }
                Chosen::InForce
            }
            Err(Error::Locked { holder, .. }) => Chosen::Locked(holder.to_string()),
            written => {
                self.said(written);
                Chosen::InForce
            }
        }
    }

    /// The watch on the person's file made and handed to `insert`, which
    /// puts it into the daemon's loop; where either fails, that is said,
    /// and the daemon serves on.
    pub fn watch(
        &mut self,
        insert: impl FnOnce(FileWatch) -> Result<(), atomos_event_loop::Error>,
    ) {
        let made = match &mut self.opening {
            Opening::Opened(preferences) => preferences.watch(),
            Opening::Unopened { .. } => self.places.watch(IDENTIFIER),
        };
        let watched = made
            .map_err(Fault::from)
            .and_then(|watch| insert(watch).map_err(Fault::from));
        self.said(watched);
    }

    /// Whether `change`, which the watch told, changed Do Not Disturb.
    /// Where the watch ended -- the directory gone -- the directory is made
    /// and watched again, the new watch handed to `watch_again` to insert
    /// into the loop, and the file read as it is then. Where the
    /// preferences are not opened, they are opened again.
    pub fn heard(
        &mut self,
        change: FileChange,
        watch_again: impl FnOnce(FileWatch) -> Result<(), atomos_event_loop::Error>,
    ) -> bool {
        let change = if change == FileChange::Ended {
            self.watch(watch_again);
            FileChange::Lost
        } else {
            change
        };
        let preferences = match &mut self.opening {
            Opening::Opened(preferences) => preferences,
            Opening::Unopened { on, chosen } => {
                let (before, chosen) = (*on, *chosen);
                self.open_again(before, chosen);
                return self.do_not_disturb() != before;
            }
        };
        let changed = preferences.changed(&change);
        self.said(changed)
            .is_some_and(|changed| changed.settings.contains(&DO_NOT_DISTURB.definition().name))
    }

    /// What a thread that waited for the file's lock handed over: the
    /// changes that waited written under the lock, or why it was not
    /// taken said.
    pub fn taken(&mut self, received: Received<Waited>) {
        if let (Received::Value(waited), Opening::Opened(preferences)) =
            (received, &mut self.opening)
        {
            self.waiting = false;
            let written =
                waited.and_then(|taken| preferences.write_taken(taken).map_err(Fault::from));
            self.said(written);
        }
    }

    /// The preferences, not opened, with Do Not Disturb `on` in force --
    /// the shell's choice where it `chose` it --, opened: Do Not Disturb as
    /// they hold it, and the shell's choice written; where they cannot be,
    /// the fault said, unless it is the one said last.
    fn open_again(&mut self, on: bool, chose: bool) {
        match Preferences::open(IDENTIFIER, &SETTINGS, &self.places, (self.journals)()) {
            Ok(opened) => {
                self.opening = Opening::Opened(Box::new(opened.preferences));
                if chose {
                    let _in_force = self.choose(on);
                }
            }
            Err(error) => {
                let said = atomos_error::said(&error);
                if said != self.fault {
                    self.say_fault(&said);
                    self.fault = said;
                }
            }
        }
    }

    /// A wait for the file's lock, which a change waits for, begun -- or
    /// why it could not begin -- in `begun`, sent to a thread whose end is
    /// handed to the daemon's loop -- one at a time: the changes that wait
    /// are written together. Why the wait could not begin is handed over as
    /// its end.
    fn wait_for_the_lock(&mut self, begun: Result<atomos_preferences::LockWaiter, Fault>) {
        self.waiting = true;
        let lock = self.lock.clone();
        std::thread::spawn(move || {
            let ended = begun.and_then(|waiter| waiter.wait().map_err(Fault::from));
            // Refused only where the loop is gone: the daemon ends, and
            // what waited is in force until it does.
            let _gone = lock.send(ended);
        });
    }

    /// The value of `done`, or none and its fault said: Do Not Disturb
    /// stays as it is in force.
    fn said<T>(&mut self, done: Result<T, impl Into<Fault>>) -> Option<T> {
        done.map_err(|fault| {
            let fault: Fault = fault.into();
            self.say_fault(&atomos_error::said(&*fault));
        })
        .ok()
    }

    /// `fault` said as the one message of a fault of the preferences, at
    /// the one place it is said (C-WARNINGS-2), its caller's place kept.
    #[track_caller]
    fn say_fault(&mut self, fault: &str) {
        self.faults
            .say(Priority::Error, &NOTIFICATIONS_PREFERENCES_FAULT, fault);
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::time::Instant;

    use atomos_dbus::message::Message;
    use atomos_event_loop::{EventLoop, FileChange, Received};
    use atomos_journal::message::notifications::NOTIFICATIONS_PREFERENCES_FAULT;
    use atomos_journal::{Journal, Recorded, Recording, Sending};
    use atomos_preferences::{Change, Places, Preferences};
    use atomos_preferences_model::image_file::{self, Entry, Holder, Image, Layer};
    use atomos_preferences_model::{DecidedBy, Kind, Source, Value};
    use atomos_programs::settings::desktop::{
        DO_NOT_DISTURB, DO_NOT_DISTURB_INITIAL, NOTIFICATIONS_ON_SCREEN_LOCK, SETTINGS,
    };
    use atomos_syscall_process::locked::Locked;
    use atomos_testkit::timeout::Timeout;

    use super::{Desktop, Fault, IDENTIFIER, Waited};
    use crate::service::{self, Chosen};
    use crate::store::{Change as Told, Store};

    /// What the daemon's loop is handed: the watch's words, and the lock
    /// a change waited for.
    #[derive(Default)]
    struct Arrived {
        /// The watch's words.
        files: Vec<FileChange>,
        /// What a waiting thread handed over.
        taken: Vec<Received<Waited>>,
    }

    /// The daemon's part, as a test runs it: its view of the preferences,
    /// the faults it said, and its loop.
    struct Daemon {
        /// Its view of the desktop's preferences.
        desktop: Desktop,
        /// The faults it said, as it said them.
        faults: mpsc::Receiver<Recorded>,
        /// Its loop: the watch's words and the lock handed over.
        event_loop: EventLoop<Arrived>,
    }

    impl Daemon {
        /// The faults said so far: their messages' names.
        fn said(&self) -> Vec<&'static str> {
            self.faults
                .try_iter()
                .map(|fault| fault.message.map_or("-", |message| message.id))
                .collect()
        }

        /// Watches the preferences on the loop.
        fn watch(&mut self) {
            let handle = self.event_loop.handle();
            self.desktop.watch(|watch| {
                handle
                    .insert_source(watch, |change, arrived: &mut Arrived| {
                        arrived.files.push(change);
                    })
                    .map(drop)
            });
        }

        /// What the loop is handed within one answer's time, once
        /// something is.
        fn arrived(&mut self) -> Arrived {
            let deadline = Instant::now() + Timeout::Answer.duration();
            let mut arrived = Arrived::default();
            while arrived.files.is_empty() && arrived.taken.is_empty() && Instant::now() < deadline
            {
                self.event_loop
                    .dispatch(Some(Timeout::Answer.duration()), &mut arrived)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
            arrived
        }

        /// Whether the watch's words that arrive change Do Not Disturb,
        /// each heard as the daemon hears it, a watch made again inserted.
        fn heard(&mut self) -> bool {
            let mut changed = false;
            let handle = self.event_loop.handle();
            for change in self.arrived().files {
                changed |= self.desktop.heard(change, |watch| {
                    handle
                        .insert_source(watch, |change, arrived: &mut Arrived| {
                            arrived.files.push(change);
                        })
                        .map(drop)
                });
            }
            changed
        }
    }

    /// A journal the library's entries are kept in.
    fn recording() -> Box<dyn Journal + Send> {
        Box::new(Recording::default())
    }

    /// A home and an image of a test's own.
    struct Home {
        /// The test's directory.
        directory: tempfile::TempDir,
        /// The places in it.
        places: Places,
    }

    impl Home {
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

        /// The daemon's part: its view of the desktop's preferences, and
        /// its loop with the channel a waiting thread hands the lock to.
        fn daemon(&self) -> Daemon {
            let (lock, locks) = atomos_event_loop::channel(NonZeroUsize::MIN)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let (said, faults) = mpsc::channel();
            let desktop = Desktop::open(
                self.places.clone(),
                recording,
                Box::new(Sending(said)),
                lock,
            );
            let event_loop = EventLoop::<Arrived>::new()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            event_loop
                .handle()
                .insert_source(locks, |received, arrived: &mut Arrived| {
                    arrived.taken.push(received);
                })
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            Daemon {
                desktop,
                faults,
                event_loop,
            }
        }

        /// The Settings' view: another writer of the same preferences.
        fn settings(&self) -> Preferences {
            Preferences::open(
                IDENTIFIER,
                &SETTINGS,
                &self.places,
                Box::new(Recording::default()),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .preferences
        }

        /// Do Not Disturb as the Settings read it.
        fn kept(&self) -> Option<bool> {
            self.settings()
                .get(DO_NOT_DISTURB.setting())
                .map(|(on, _)| on)
                .ok()
        }

        /// The directory of the desktop's preferences.
        fn directory(&self) -> PathBuf {
            self.directory.path().join("config").join(IDENTIFIER)
        }

        /// The directory of the desktop's preferences, made.
        fn made(&self) -> PathBuf {
            let directory = self.directory();
            std::fs::create_dir_all(&directory)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            directory
        }

        /// The directory of the desktop's preferences a file, so that
        /// nothing is made, watched or written there.
        fn a_file_in_its_place(&self) {
            let directory = self.directory();
            std::fs::create_dir_all(self.directory.path().join("config"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            std::fs::write(&directory, b"")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }

        /// The image's settings file.
        fn image(&self) -> PathBuf {
            self.directory.path().join("image").join(IDENTIFIER)
        }

        /// The image's settings file no image's, so that it is refused.
        fn refused(&self) {
            std::fs::create_dir_all(self.directory.path().join("image"))
                .and_then(|()| std::fs::write(self.image(), b"\x80"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }

        /// The image's settings file, Do Not Disturb locked on by a
        /// project's holder.
        fn locked(&self) {
            let holder =
                Holder::of(Some("Example Office"), &[]).unwrap_or_else(|| panic!("a holder"));
            let mut image = Image::new(holder, &SETTINGS);
            image
                .set(
                    DO_NOT_DISTURB.definition().name,
                    Entry {
                        layer: Some(Layer::Locked(Value::Boolean(true))),
                        offer: None,
                    },
                )
                .unwrap_or_else(|fault| panic!("{}", atomos_error::said(&fault)));
            let bytes = image_file::write(&image)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let directory = self.directory.path().join("image");
            std::fs::create_dir_all(&directory)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            std::fs::write(Path::new(&directory).join(IDENTIFIER), bytes)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
    }

    /// The directory of the desktop's preferences, locked as another
    /// writer holds it.
    fn held(directory: &Path) -> Locked {
        std::fs::File::open(directory)
            .and_then(Locked::exclusive)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-PREFERENCES-21. Technique: scenario. Oracle: specification (decision 0340 point 2: one value, the person's).
    ///
    /// Do Not Disturb the Settings set is read by the daemon within one
    /// event of its watch, and the shell is told; a change of the daemon's
    /// own is not heard as another's.
    #[test]
    fn do_not_disturb_the_settings_set_is_read_within_one_watch_event() {
        let home = Home::new();
        let mut daemon = home.daemon();
        assert!(
            !daemon.desktop.do_not_disturb(),
            "the initial value, GNOME's"
        );
        daemon.watch();
        assert_eq!(
            home.settings().set(DO_NOT_DISTURB, true).ok(),
            Some(Change::Written)
        );
        assert!(daemon.heard(), "the Settings' write heard");
        assert!(daemon.desktop.do_not_disturb());
        let mut store = Store::default();
        let changes = store.set_do_not_disturb(daemon.desktop.do_not_disturb());
        assert_eq!(changes, [Told::State]);
        let messages: Vec<Message> = service::told(&store, changes, Some(":1.7"));
        assert_eq!(messages.len(), 1);
        assert_eq!(
            messages[0]
                .member()
                .map(|member| member.as_ref().to_owned()),
            Some("StateChanged".to_owned())
        );
        // The daemon's own choice: in force, written, and no change of
        // another's.
        assert_eq!(daemon.desktop.choose(false), Chosen::InForce);
        assert!(!daemon.desktop.do_not_disturb());
        assert!(!daemon.heard(), "its own write is no change of another's");
        assert_eq!(home.kept(), Some(false));
        assert_eq!(daemon.said(), Vec::<&str>::new());
    }

    /// Verifies: REQ-PREFERENCES-21. Technique: partition. Oracle: specification (decision 0410 point 3).
    ///
    /// Do Not Disturb the project locks is refused through the shell, the
    /// holder named, and stays as locked.
    #[test]
    fn do_not_disturb_the_project_locks_is_refused_naming_its_holder() {
        let home = Home::new();
        home.locked();
        let mut daemon = home.daemon();
        assert!(daemon.desktop.do_not_disturb());
        // Its view said, for a reader of a fault: no lock waited for.
        assert!(
            format!("{:?}", daemon.desktop).contains("waiting: false"),
            "{:?}",
            daemon.desktop
        );
        assert_eq!(
            daemon.desktop.choose(false),
            Chosen::Locked("Example Office".to_owned())
        );
        assert!(daemon.desktop.do_not_disturb());
    }

    /// Verifies: REQ-PREFERENCES-21. Technique: partition. Oracle: specification (decision 0410 point 3: a project's offer bounds only a setting its declaration offers).
    ///
    /// The shell's choice is refused for its value by nothing: Do Not
    /// Disturb is a boolean its declaration offers no list of, so that an
    /// image's offer of it is refused, and both values are taken.
    #[test]
    fn no_value_of_do_not_disturb_is_refused_but_by_a_lock() {
        let definition = DO_NOT_DISTURB.definition();
        assert_eq!(definition.kind, Kind::Boolean);
        let DecidedBy::Person(person) = definition.decided_by else {
            panic!("Do Not Disturb is the person's");
        };
        assert_eq!(person.offer, None);
        let holder = Holder::of(Some("Example Office"), &[]).unwrap_or_else(|| panic!("a holder"));
        let offered = Image::new(holder, &SETTINGS).set(
            definition.name,
            Entry {
                layer: None,
                offer: Some(vec![Value::Boolean(false)]),
            },
        );
        assert!(offered.is_err(), "an image's offer of it is refused");
        let home = Home::new();
        let mut daemon = home.daemon();
        for on in [true, false] {
            assert_eq!(daemon.desktop.choose(on), Chosen::InForce);
            assert_eq!(daemon.desktop.do_not_disturb(), on);
        }
    }

    /// Verifies: REQ-PREFERENCES-21. Technique: fault-injection. Oracle: specification (decision 0398: a change not written stays in force).
    ///
    /// The preferences' directory taken by a file: a choice is in force
    /// all the same and its write's fault said; the watch's end has the
    /// directory watched again, which fails and is said, and the file read
    /// as it is then; a wait that failed is said, and a channel closed is
    /// nothing.
    #[test]
    fn each_fault_is_said_and_do_not_disturb_stays_in_force() {
        let home = Home::new();
        let mut daemon = home.daemon();
        home.a_file_in_its_place();
        assert_eq!(daemon.desktop.choose(true), Chosen::InForce);
        assert!(daemon.desktop.do_not_disturb());
        assert_eq!(daemon.said(), ["notifications-preferences-fault"]);
        assert!(!daemon.desktop.heard(FileChange::Ended, |_| Ok(())));
        assert!(
            daemon
                .said()
                .starts_with(&[NOTIFICATIONS_PREFERENCES_FAULT.id])
        );
        assert!(daemon.desktop.do_not_disturb(), "in force all the same");
        daemon.desktop.taken(Received::Value(Err(Fault::from(
            "the kernel refused the lock",
        ))));
        assert_eq!(daemon.said(), ["notifications-preferences-fault"]);
        daemon.desktop.taken(Received::Closed);
        assert_eq!(daemon.said(), Vec::<&str>::new());
    }

    /// Verifies: REQ-PREFERENCES-21. Technique: fault-injection. Oracle: specification (the loop refusing a source is said, the file read all the same).
    ///
    /// The watch's end with the directory in place: watched again, and
    /// where the loop refuses the new watch, that is said; the file is read
    /// as it is then, a write of the Settings' meanwhile heard.
    #[test]
    fn a_watch_the_loop_refuses_again_is_said_and_the_file_read() {
        let home = Home::new();
        let mut daemon = home.daemon();
        assert_eq!(
            home.settings().set(DO_NOT_DISTURB, true).ok(),
            Some(Change::Written)
        );
        assert!(daemon.desktop.heard(FileChange::Ended, |_| {
            Err(atomos_event_loop::Error::Exhausted { what: "source" })
        }));
        assert!(daemon.desktop.do_not_disturb());
        assert_eq!(daemon.said(), ["notifications-preferences-fault"]);
    }

    /// Verifies: REQ-PREFERENCES-21. Technique: scenario. Oracle: specification (atomos-preferences: a change waits, never the opening).
    ///
    /// Choices made while another writer holds the lock are in force at
    /// once, one thread waiting for them all, and written together once the
    /// lock is handed over; the preferences' directory removed is made and
    /// watched again, and the next write heard.
    #[test]
    fn choices_that_wait_for_the_lock_are_in_force_and_written_after() {
        let home = Home::new();
        let held = held(&home.made());
        let mut daemon = home.daemon();
        assert_eq!(daemon.desktop.choose(true), Chosen::InForce);
        assert_eq!(daemon.desktop.choose(false), Chosen::InForce);
        assert_eq!(daemon.desktop.choose(true), Chosen::InForce);
        assert!(daemon.desktop.do_not_disturb());
        assert_eq!(home.kept(), Some(false), "not written while it is held");
        drop(held);
        let taken = daemon.arrived().taken;
        assert_eq!(taken.len(), 1, "one thread waited");
        for received in taken {
            daemon.desktop.taken(received);
        }
        assert_eq!(home.kept(), Some(true));
        assert_eq!(daemon.said(), Vec::<&str>::new());
        // Their directory removed: made and watched again, the file read
        // as it is then -- none, so the initial value -- and the next
        // write heard.
        daemon.watch();
        std::fs::remove_dir_all(home.directory())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut ended = false;
        while !ended {
            let handle = daemon.event_loop.handle();
            let arrived = daemon.arrived();
            assert!(!arrived.files.is_empty(), "the watch told its end");
            for change in arrived.files {
                ended |= change == FileChange::Ended;
                daemon.desktop.heard(change, |watch| {
                    handle
                        .insert_source(watch, |change, arrived: &mut Arrived| {
                            arrived.files.push(change);
                        })
                        .map(drop)
                });
            }
        }
        assert!(!daemon.desktop.do_not_disturb(), "the file went with it");
        assert!(home.directory().is_dir(), "made again");
        assert_eq!(
            home.settings().set(DO_NOT_DISTURB, true).ok(),
            Some(Change::Written)
        );
        assert!(daemon.heard(), "the write after heard");
        assert!(daemon.desktop.do_not_disturb());
        assert_eq!(daemon.said(), Vec::<&str>::new());
    }

    /// Verifies: REQ-PREFERENCES-21. Technique: fault-injection. Oracle: specification (the coordinator's ruling of 2027-01-01 17:30: a refused preset never silences the notifications, its fault said once per change).
    ///
    /// The image's settings file refused: the daemon serves with Do Not
    /// Disturb at its initial value -- off, the banners shown -- though the
    /// person's file holds it on, watches the file all the same, and says
    /// the fault once; heard again with the same fault, it says nothing,
    /// and another fault -- the file unreadable -- once. The file mended,
    /// the watch's next word opens the preferences: the person's value is
    /// in force, and the shell told.
    #[test]
    fn a_refused_preset_never_silences_the_notifications() {
        let home = Home::new();
        assert_eq!(
            home.settings().set(DO_NOT_DISTURB, true).ok(),
            Some(Change::Written)
        );
        home.refused();
        let mut daemon = home.daemon();
        assert_eq!(
            daemon.desktop.do_not_disturb(),
            DO_NOT_DISTURB_INITIAL,
            "the initial value"
        );
        assert_eq!(daemon.said(), [NOTIFICATIONS_PREFERENCES_FAULT.id]);
        assert!(
            format!("{:?}", daemon.desktop).contains("Unopened"),
            "{:?}",
            daemon.desktop
        );
        let mut store = Store::default();
        assert_eq!(
            store.set_do_not_disturb(daemon.desktop.do_not_disturb()),
            Vec::<Told>::new(),
            "the banners shown, as where nothing is decided"
        );
        daemon.watch();
        assert_eq!(daemon.said(), Vec::<&str>::new());
        let written = FileChange::ChangesDone("preferences".into());
        assert!(!daemon.desktop.heard(written.clone(), |_| Ok(())));
        assert_eq!(daemon.said(), Vec::<&str>::new(), "the same fault");
        std::fs::remove_file(home.image())
            .and_then(|()| std::fs::create_dir(home.image()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!daemon.desktop.heard(written.clone(), |_| Ok(())));
        assert_eq!(daemon.said(), [NOTIFICATIONS_PREFERENCES_FAULT.id]);
        assert!(!daemon.desktop.heard(written, |_| Ok(())));
        assert_eq!(daemon.said(), Vec::<&str>::new(), "the same fault");
        // The file mended, and the Settings write: the watch's word opens
        // the preferences.
        std::fs::remove_dir(home.image())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            home.settings()
                .set(NOTIFICATIONS_ON_SCREEN_LOCK, false)
                .ok(),
            Some(Change::Written)
        );
        assert!(daemon.heard(), "opened, and Do Not Disturb the person's");
        assert!(daemon.desktop.do_not_disturb());
        assert_eq!(
            store.set_do_not_disturb(daemon.desktop.do_not_disturb()),
            [Told::State]
        );
        assert_eq!(daemon.said(), Vec::<&str>::new());
    }

    /// Verifies: REQ-PREFERENCES-21. Technique: fault-injection. Oracle: specification (the coordinator's ruling of 2027-01-01 17:30; decision 0398: a change not written stays in force).
    ///
    /// The preferences not opened: the shell's choice is in force at once
    /// and says nothing more; once they are opened, it is written, the
    /// file holding it as the Settings read it.
    #[test]
    fn a_choice_while_the_preferences_are_not_opened_is_written_once_they_are() {
        let home = Home::new();
        home.refused();
        let mut daemon = home.daemon();
        assert_eq!(daemon.said(), [NOTIFICATIONS_PREFERENCES_FAULT.id]);
        assert_eq!(daemon.desktop.choose(true), Chosen::InForce);
        assert!(daemon.desktop.do_not_disturb());
        assert_eq!(
            daemon.said(),
            Vec::<&str>::new(),
            "said once, not per choice"
        );
        std::fs::remove_file(home.image())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            !daemon
                .desktop
                .heard(FileChange::ChangesDone("preferences".into()), |_| Ok(())),
            "on before and after"
        );
        assert_eq!(home.kept(), Some(true));
        assert_eq!(
            home.settings().get(DO_NOT_DISTURB.setting()),
            Ok((true, Source::Person))
        );
        assert_eq!(daemon.said(), Vec::<&str>::new());
    }

    /// Verifies: REQ-PREFERENCES-21. Technique: exhaustive. Oracle: specification (atomos-programs' table, the shell's identifier).
    ///
    /// The desktop's preferences are kept under the desktop shell's
    /// identifier.
    #[test]
    fn the_desktop_s_preferences_are_the_desktop_shell_s() {
        assert_eq!(IDENTIFIER, "de.ts13.atomos.DesktopShell");
        assert_eq!(IDENTIFIER, crate::service::SHELL.word());
    }
}
