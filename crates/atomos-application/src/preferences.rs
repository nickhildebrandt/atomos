// SPDX-License-Identifier: Apache-2.0

//! A program's preferences bound to its windows' controls (decision 0410;
//! the library's design, U19 and R66; the rulebook's R4.3 rule 3).
//!
//! **Opened once, before the first frame** ([`Program::open`]): the
//! person's file of the program and the image's settings file read by
//! atomos-preferences without the lock, the definitions those declared
//! beside the program's entry in atomos-programs, so that each key is
//! written once. Every window of the program shares the one [`Program`].
//!
//! **A setting is a signal** ([`Bound::bind`]): each window binds the
//! settings it shows, and a control is handed atomos-view's one
//! [`Binding`] of the setting's value -- writable, or, where the project
//! locks the setting, locked with its holder, "Set by" and the holder's
//! name, so that the binding's own fallible write refuses the person's
//! change and the control shows the value fixed. A preset is the
//! person's own until changed.
//!
//! **A change goes one way to the file.** The window's root view keeps
//! one effect a bound setting ([`Bound::keep`]), which reads its signal:
//! a control's write runs it, and it changes the setting through
//! atomos-preferences. What the library refuses -- a value outside the
//! setting's kind or its offer -- is written back into the signal, the
//! value kept, and told ([`Failure`]); a change another holds the
//! directory's lock against is written off the first frame's path, by a
//! work of the window's loop that waits for the lock.
//!
//! **And from the file, to the signals that changed** ([`Bound::follow`]):
//! the library's one watch of the file, the program's one, is a source of
//! one following window's loop, moved to another's as that window stops
//! following or its loop ends; each time it speaks, the file is read again
//! once where another wrote it, and every following window is told, its
//! loop woken:
//! each bound setting whose value in force differs from its signal is
//! written, so that only the bindings, scopes and effects that read that
//! signal run again, and a file set aside or unread is told by every
//! window.
//!
//! **A locked setting says its holder and what is kept of the person's
//! own** ([`Program::note`]): the note the lock mark opens, with the
//! setting's key and the person's dormant value, in force again once the
//! lock goes; a value of hers outside the offer likewise, with that
//! reason (decision 0410 point 3; the rulebook's row of a locked value).

use std::cell::RefCell;
use std::fmt;
use std::path::PathBuf;
use std::rc::Rc;

use atomos_event_loop::FileChange;
use atomos_journal::Journal;
use atomos_preferences::{Change, Error, FILE, Places, Preferences};
use atomos_preferences_model::image_file::Holder;
use atomos_preferences_model::{Definition, Dormant, Preference, Source, Typed, Unresolved};
use atomos_view::time::{Inbox, MainLoop, Updater, Work};
use atomos_view::{Binding, EffectContext, Lock, Signal, Signals, StateContext, WriteContext};

/// A program's preferences, opened once and shared by its windows.
#[derive(Clone)]
pub struct Program {
    preferences: Rc<RefCell<Preferences>>,
    /// The one watch of the person's file, and the windows it tells.
    following: Rc<RefCell<Following>>,
}

/// The program's one watch of the person's file and the windows that
/// follow it: the watch a source of one following window's loop, moved to
/// another's as that window stops following or its loop ends.
#[derive(Default)]
struct Following {
    /// The following windows, in the order they began to follow.
    windows: Vec<Follower>,
    /// The window whose loop the watch is a source of, where one is.
    host: Option<Host>,
    /// The next window's number.
    next: u64,
}

/// A window that follows the program's watch.
struct Follower {
    /// The window's number among those that follow.
    number: u64,
    /// Tells the window a word of the watch, its loop woken; false once
    /// its loop is gone.
    tell: Box<Tell>,
    /// Makes the program's watch a source of the window's loop, told as
    /// the window's number: what takes it out again.
    hosts: Rc<Hosts>,
}

/// How a following window is told a word of the watch.
type Tell = dyn Fn(&Word) -> bool;

/// A word of the watch as a following window is told it.
#[derive(Debug, Clone)]
struct Word {
    /// What the person is to be told of it, where anything.
    failure: Option<Failure>,
    /// Whether the watch was taken up again after it was lost or absent:
    /// a file watched no more, told before, is watched again.
    watched: bool,
}

/// How a window's loop is made the watch's: the program, the window's
/// number; what takes the watch out of the loop again.
type Hosts = dyn Fn(&Program, u64) -> Result<Box<dyn FnOnce()>, Unfollowed>;

/// The window whose loop the watch is a source of.
struct Host {
    /// The window's number.
    window: u64,
    /// What takes the watch out of its loop.
    remove: Box<dyn FnOnce()>,
}

/// Held by the watch's source in its host's loop: dropped with the source
/// -- the loop ended, or the watch taken out --, it moves the watch to
/// another following window's loop where its host was still that window.
struct Hosted {
    program: Program,
    window: u64,
}

impl Drop for Hosted {
    fn drop(&mut self) {
        let window = self.window;
        // The loop gone took the source with it: nothing to take out.
        let ended = self
            .program
            .following
            .borrow_mut()
            .host
            .take_if(|host| host.window == window)
            .is_some();
        if ended {
            self.program.rehome(window);
        }
    }
}

impl fmt::Debug for Program {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Program")
            .field("preferences", &self.preferences.borrow())
            .field("following", &self.following.borrow().windows.len())
            .field(
                "host",
                &self
                    .following
                    .borrow()
                    .host
                    .as_ref()
                    .map(|host| host.window),
            )
            .finish()
    }
}

/// The preferences opened, and what the program tells the person.
#[derive(Debug)]
pub struct Opened {
    /// The preferences.
    pub program: Program,
    /// Where the person's file was set aside, where it was no file of
    /// preferences: the program tells the person.
    pub set_aside: Option<PathBuf>,
}

/// What the mark beside a setting's control opens where the project locks
/// it or keeps her value out of force: who holds the lock, the setting's
/// key, and the person's own value kept, with why.
#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    /// Who holds the lock, said by the one phrase, "Set by" and the
    /// holder; none where the setting is not locked.
    pub holder: Option<Holder>,
    /// The setting's key.
    pub setting: &'static str,
    /// The person's own value, kept and in force again once the lock goes;
    /// none where the person set none.
    pub dormant: Option<Dormant>,
}

/// What became of a change of a window's preferences that was not made as
/// asked, for the window to tell the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The value is none of the setting's: the value in force is kept.
    Refused {
        /// The setting.
        setting: &'static str,
    },
    /// The image does not offer the value: the value in force is kept.
    NotOffered {
        /// The setting.
        setting: &'static str,
    },
    /// The project locks the setting: its value is kept.
    Locked {
        /// The setting.
        setting: &'static str,
        /// Who holds the lock.
        holder: Holder,
    },
    /// The change is in force and the file could not be written: it is
    /// written with the next change.
    Unwritten,
    /// The file could not be read again: what another wrote is not in
    /// force.
    Unread,
    /// The person's file was no file of preferences: set aside under this
    /// name, and begun anew.
    SetAside(PathBuf),
    /// No following window's loop can watch the person's file any more:
    /// what another writes is not shown until a window follows again.
    Unwatched,
}

impl Failure {
    /// What `error`, a change of `setting` refused or failed, is to the
    /// person; whether the value in force stays.
    fn of(setting: &'static str, error: &Error) -> (Self, bool) {
        match error {
            Error::Refused { .. } => (Self::Refused { setting }, true),
            Error::NotOffered { .. } => (Self::NotOffered { setting }, true),
            Error::Locked { holder, .. } => (
                Self::Locked {
                    setting,
                    holder: holder.clone(),
                },
                true,
            ),
            _ => (Self::Unwritten, false),
        }
    }
}

impl Program {
    /// The preferences of the program `identifier`, declared by
    /// `definitions` -- its entry's in atomos-programs --, at `places`,
    /// every entry said in `journal`: read without the lock, before the
    /// program's first frame.
    ///
    /// # Errors
    ///
    /// Those of [`Preferences::open`].
    pub fn open(
        identifier: &str,
        definitions: &'static [Definition],
        places: &Places,
        journal: Box<dyn Journal + Send>,
    ) -> Result<Opened, Error> {
        let opened = Preferences::open(identifier, definitions, places, journal)?;
        Ok(Opened {
            program: Self {
                preferences: Rc::new(RefCell::new(opened.preferences)),
                following: Rc::default(),
            },
            set_aside: opened.set_aside,
        })
    }

    /// The note of `definition` where the project locks it or the
    /// person's value is dormant -- under the lock, or outside the offer:
    /// its holder, its key and her dormant value; none where neither is
    /// so.
    #[must_use]
    pub fn note(&self, definition: &'static Definition) -> Option<Note> {
        let resolved = self.preferences.borrow().resolved(definition, None).ok()?;
        let holder = match resolved.source {
            Source::Locked(holder) => Some(holder),
            _ => None,
        };
        (holder.is_some() || resolved.dormant.is_some()).then_some(Note {
            holder,
            setting: definition.name,
            dormant: resolved.dormant,
        })
    }

    /// The program's one watch made a source of a following window's
    /// loop, the first that takes it, `skip` none of them: the last
    /// refusal where every one refused, none where no window follows.
    fn host(&self, skip: Option<u64>) -> Result<(), Unfollowed> {
        let candidates: Vec<(u64, Rc<Hosts>)> = self
            .following
            .borrow()
            .windows
            .iter()
            .filter(|follower| Some(follower.number) != skip)
            .map(|follower| (follower.number, Rc::clone(&follower.hosts)))
            .collect();
        let mut refused = Ok(());
        for (window, hosts) in candidates {
            match hosts(self, window) {
                Ok(remove) => {
                    self.following.borrow_mut().host = Some(Host { window, remove });
                    return Ok(());
                }
                Err(error) => refused = Err(error),
            }
        }
        refused
    }

    /// The watch moved off the window `left`, whose loop held it, to
    /// another following window's; where none takes it, every window told
    /// that the file is watched no more.
    fn rehome(&self, left: u64) {
        if self.host(Some(left)).is_ok() {
            self.caught_up();
        } else {
            self.tell(&Word {
                failure: Some(Failure::Unwatched),
                watched: false,
            });
        }
    }

    /// The file read again where another wrote it while no watch heard it
    /// -- before the watch moved, or while none watched --, and every
    /// following window told that it is watched again.
    fn caught_up(&self) {
        self.heard(&FileChange::Changed(FILE.into()), true);
    }

    /// Every following window told `told`; those whose loop is gone
    /// follow no more.
    fn tell(&self, told: &Word) {
        let gone: Vec<u64> = self
            .following
            .borrow()
            .windows
            .iter()
            .filter(|follower| !(follower.tell)(told))
            .map(|follower| follower.number)
            .collect();
        self.following
            .borrow_mut()
            .windows
            .retain(|follower| !gone.contains(&follower.number));
    }

    /// The file read again, once, after the watch told `change`, and every
    /// following window told: what became of it, and to show the values
    /// in force.
    fn heard(&self, change: &FileChange, watched: bool) {
        let failure = match self.preferences.borrow_mut().changed(change) {
            Ok(changed) => changed.set_aside.map(Failure::SetAside),
            Err(_) => Some(Failure::Unread),
        };
        self.tell(&Word { failure, watched });
    }

    /// The person's value of `preference` taken away, the preset or the
    /// initial value in force again: each window shows it at the watch's
    /// next word ([`Bound::refresh`] at once).
    ///
    /// # Errors
    ///
    /// Those of [`Preferences::reset`].
    pub fn reset<T: Typed>(&self, preference: Preference<T>) -> Result<Change, Error> {
        self.preferences.borrow_mut().reset(preference)
    }
}

/// One setting a window binds: its signal, and how the window keeps it.
trait Entry<S: 'static> {
    /// Writes the value in force into the signal, where it differs and no
    /// control's write waits in the signal for its effect.
    fn refresh(
        &self,
        context: &mut WriteContext<'_, S>,
        preferences: &Preferences,
    ) -> Result<(), atomos_view::Error>;

    /// Declares the effect that writes a change of the signal to the
    /// file.
    fn keep(self: Rc<Self>, view: &mut StateContext<'_, S, Bound<S>>, window: &Bound<S>);
}

/// A setting of type `T` bound.
struct Setting<T: 'static> {
    preference: Preference<T>,
    value: Signal<T>,
    /// The value the signal and the file last agreed on: a signal that
    /// holds another holds a control's write its effect has still to
    /// take, which no word of the watch overwrites.
    synced: RefCell<T>,
}

impl<S: 'static, T: Typed + Clone + PartialEq + 'static> Entry<S> for Setting<T> {
    fn refresh(
        &self,
        context: &mut WriteContext<'_, S>,
        preferences: &Preferences,
    ) -> Result<(), atomos_view::Error> {
        // A bound setting always resolves: its binding was made of it.
        let mut synced = self.synced.borrow_mut();
        if let Ok((now, _)) = preferences.get(self.preference.setting())
            && *context.read(self.value)? == *synced
            && now != *synced
        {
            (*context.write(self.value)?).clone_from(&now);
            *synced = now;
        }
        Ok(())
    }

    fn keep(self: Rc<Self>, view: &mut StateContext<'_, S, Bound<S>>, window: &Bound<S>) {
        let window = window.clone();
        view.effect(move |effect| window.written(effect, &self));
    }
}

/// What a window binds: its settings, the failure it tells, and its loop.
struct Window<S: 'static> {
    program: Program,
    entries: Vec<Rc<dyn Entry<S>>>,
    failure: Signal<Option<Failure>>,
    updater: Option<Updater<S>>,
    /// The wait for the directory's lock.
    waiting: Waiting,
}

/// Where a window's wait for the directory's lock is.
enum Waiting {
    /// None asked, or the last one ended.
    Idle,
    /// Asked of the window's loop, not yet begun.
    Asked,
    /// The work that waits, held while it runs.
    Begun(Work),
}

/// The preferences one window binds, with the state `S`: given to its root
/// view as its props, equal to another only where it is the same.
pub struct Bound<S: 'static> {
    window: Rc<RefCell<Window<S>>>,
}

impl<S: 'static> Clone for Bound<S> {
    fn clone(&self) -> Self {
        Self {
            window: Rc::clone(&self.window),
        }
    }
}

impl<S: 'static> PartialEq for Bound<S> {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.window, &other.window)
    }
}

impl<S: 'static> fmt::Debug for Bound<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let window = self.window.borrow();
        formatter
            .debug_struct("Bound")
            .field("settings", &window.entries.len())
            .field("failure", &window.failure)
            .field("followed", &window.updater.is_some())
            .finish_non_exhaustive()
    }
}

/// A window following the program's one watch of the person's file: told
/// no more as it is dropped, and the watch moved to another following
/// window's loop where its own held it.
pub struct Followed {
    program: Program,
    /// The window's number among those that follow.
    window: u64,
}

impl fmt::Debug for Followed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Followed")
            .field("window", &self.window)
            .field("windows", &self.program.following.borrow().windows.len())
            .finish_non_exhaustive()
    }
}

impl Drop for Followed {
    fn drop(&mut self) {
        let window = self.window;
        let host = {
            let mut following = self.program.following.borrow_mut();
            following
                .windows
                .retain(|follower| follower.number != window);
            following.host.take_if(|host| host.window == window)
        };
        if let Some(host) = host {
            // Its source dropped finds the watch no longer this window's.
            (host.remove)();
            self.program.rehome(window);
        }
    }
}

/// Why a window's file could not be followed.
#[derive(Debug, thiserror::Error)]
pub enum Unfollowed {
    /// The program's directory could not be made, or its file watched.
    #[error("the person's preferences cannot be watched")]
    Watch(#[source] Error),
    /// The window's loop did not take the watch in.
    #[error("the window's loop did not take the watch of the preferences in")]
    Loop(#[source] atomos_event_loop::Error),
}

impl<S: 'static> Bound<S> {
    /// A window's preferences of `program`, the signal of what it tells the
    /// person made among `signals`: nothing bound yet.
    #[must_use]
    pub fn new(program: &Program, signals: &mut Signals) -> Self {
        Self {
            window: Rc::new(RefCell::new(Window {
                program: program.clone(),
                entries: Vec::new(),
                failure: signals.add(None),
                updater: None,
                waiting: Waiting::Idle,
            })),
        }
    }

    /// The signal of the last change that was not made as asked.
    #[must_use]
    pub fn failure(&self) -> Signal<Option<Failure>> {
        self.window.borrow().failure
    }

    /// `preference` bound in the window, its value in force a signal made
    /// among `signals`: the binding a control is handed, locked with its
    /// holder where the project locks it.
    ///
    /// # Errors
    ///
    /// [`Unresolved`] where the setting has no value of `T`: a definition
    /// of another type.
    pub fn bind<T: Typed + Clone + PartialEq + 'static>(
        &self,
        signals: &mut Signals,
        preference: Preference<T>,
    ) -> Result<Binding<T>, Unresolved> {
        let mut window = self.window.borrow_mut();
        let (now, source) = window
            .program
            .preferences
            .borrow()
            .get(preference.setting())?;
        let value = signals.add(now.clone());
        window.entries.push(Rc::new(Setting {
            preference,
            value,
            synced: RefCell::new(now),
        }));
        Ok(match source {
            Source::Locked(holder) => Binding::locked_by(
                value,
                signals.add(Lock::Locked {
                    reason: Source::Locked(holder).to_string().into(),
                }),
            ),
            _ => Binding::new(value),
        })
    }

    /// Declares, in the window's root view, the effect of each setting
    /// bound: run after the flush that first shows the view, and again
    /// after each in which a control wrote the setting's signal.
    pub fn keep(view: &mut StateContext<'_, S, Self>) {
        let bound = view.props().clone();
        let entries = bound.window.borrow().entries.clone();
        for entry in entries {
            Entry::keep(entry, view, &bound);
        }
    }

    /// The window made one of those the program's one watch of the
    /// person's file tells, on `main_loop`, the window's: each word of the
    /// watch reads the file once, and runs [`Self::refresh`] and what the
    /// person is to be told of it as a handler of each following window's
    /// state, its loop woken for it. The watch is a source of one
    /// following window's loop, this one's where none holds it, and moves
    /// to another's as that window stops following or its loop ends.
    ///
    /// # Errors
    ///
    /// [`Unfollowed`] where the file cannot be watched or the loop takes
    /// the watch not in.
    pub fn follow(&self, main_loop: &MainLoop<S>) -> Result<Followed, Unfollowed> {
        let program = self.window.borrow().program.clone();
        let updater = main_loop.updater();
        self.window.borrow_mut().updater = Some(updater.clone());
        // Held until the window's `Followed` is dropped, which takes it out.
        let bound = self.clone();
        let tell = Box::new(move |word: &Word| {
            let (bound, word) = (bound.clone(), word.clone());
            updater.update(move |context| bound.told(context, word))
        });
        let handle = main_loop.loop_handle();
        let hosts: Rc<Hosts> = Rc::new(move |program: &Program, window: u64| {
            let file = program
                .preferences
                .borrow_mut()
                .watch()
                .map_err(Unfollowed::Watch)?;
            let hosted = Hosted {
                program: program.clone(),
                window,
            };
            let token = handle
                .insert_source(file, move |change: FileChange, _: &mut Inbox<S>| {
                    hosted.program.heard(&change, false);
                })
                .map_err(Unfollowed::Loop)?;
            let handle = handle.clone();
            let remove: Box<dyn FnOnce()> = Box::new(move || {
                // A source its loop took out first is gone already.
                let _ = handle.remove(token);
            });
            Ok(remove)
        });
        let (window, hosted) = {
            let mut following = program.following.borrow_mut();
            let window = following.next;
            following.next += 1;
            following.windows.push(Follower {
                number: window,
                tell,
                hosts,
            });
            (window, following.host.is_some())
        };
        let followed = Followed { program, window };
        if !hosted {
            // Dropped, the window follows no more.
            followed.program.host(None)?;
            followed.program.caught_up();
        }
        Ok(followed)
    }

    /// What became of a word of the watch told where anything -- a file
    /// watched no more, watched again, told so --, and every bound setting
    /// whose value in force changed written into its signal.
    fn told(&self, context: &mut WriteContext<'_, S>, word: Word) {
        let failure = self.window.borrow().failure;
        let shown = match word.failure {
            Some(told) => Some(Some(told)),
            // The file watched again: its being watched no more is over.
            None if word.watched
                && matches!(context.read(failure), Ok(Some(Failure::Unwatched))) =>
            {
                Some(None)
            }
            None => None,
        };
        if let Some(shown) = shown
            && let Ok(now) = context.write(failure)
        {
            *now = shown;
        }
        // A signal freed with the window is no signal to write.
        let _ = self.refresh(context);
    }

    /// Each bound setting's value in force written into its signal, where
    /// it differs: after a change the program made itself, a reset among
    /// them, which the watch tells no window.
    ///
    /// # Errors
    ///
    /// A refusal of a signal's write: one freed with its window.
    pub fn refresh(&self, context: &mut WriteContext<'_, S>) -> Result<(), atomos_view::Error> {
        let window = self.window.borrow();
        let preferences = window.program.preferences.borrow();
        for entry in &window.entries {
            entry.refresh(context, &preferences)?;
        }
        Ok(())
    }

    /// The effect of `setting`: the value a control wrote into its signal
    /// changed through atomos-preferences, written back where it is
    /// refused, the failure told.
    fn written<T: Typed + Clone + PartialEq + 'static>(
        &self,
        effect: &mut EffectContext<'_, S>,
        setting: &Setting<T>,
    ) -> Result<(), atomos_view::Error> {
        let wanted = effect.read(setting.value)?.clone();
        // No control wrote the signal since it and the file last agreed --
        // the effect's first run, or a value the window was told --:
        // nothing to write, whatever the file holds by now.
        if *setting.synced.borrow() == wanted {
            return Ok(());
        }
        let (program, failure) = {
            let window = self.window.borrow();
            (window.program.clone(), window.failure)
        };
        let answer = {
            let mut preferences = program.preferences.borrow_mut();
            // A person's setting always has a value, its initial one at
            // least: where the shown one is in force, nothing changed.
            let now = preferences
                .get(setting.preference.setting())
                .ok()
                .map(|(now, _)| now);
            if now.as_ref() == Some(&wanted) {
                *setting.synced.borrow_mut() = wanted;
                return Ok(());
            }
            preferences
                .set(setting.preference, wanted.clone())
                .map_err(|error| (now, error))
        };
        match answer {
            Ok(Change::Written) => {
                *setting.synced.borrow_mut() = wanted;
                Ok(())
            }
            Ok(Change::Waiting) => {
                *setting.synced.borrow_mut() = wanted;
                self.wait_for_the_lock();
                Ok(())
            }
            Err((now, error)) => {
                let (told, kept) = Failure::of(setting.preference.definition().name, &error);
                if let (true, Some(now)) = (kept, now) {
                    (*effect.write(setting.value)?).clone_from(&now);
                    *setting.synced.borrow_mut() = now;
                } else {
                    *setting.synced.borrow_mut() = wanted;
                }
                *effect.write(failure)? = Some(told);
                Ok(())
            }
        }
    }

    /// A work of the window's loop that waits for the directory's lock,
    /// then writes the changes that wait: one at a time, the running one
    /// writing every change that waits once it has the lock. Where the
    /// window's loop is not followed, they are written with the next
    /// change.
    fn wait_for_the_lock(&self) {
        let updater = {
            let mut window = self.window.borrow_mut();
            let waits = match &window.waiting {
                Waiting::Idle => false,
                Waiting::Asked => true,
                Waiting::Begun(work) => work.is_running(),
            };
            if waits {
                return;
            }
            let Some(updater) = window.updater.clone() else {
                return;
            };
            window.waiting = Waiting::Asked;
            updater
        };
        let bound = self.clone();
        updater.update(move |context| {
            let (program, failure) = {
                let window = bound.window.borrow();
                (window.program.clone(), window.failure)
            };
            let waiter = program
                .preferences
                .borrow_mut()
                .lock_waiter()
                .map_err(unwritten);
            let work = context.compute(
                move |_| waiter.and_then(|waiter| waiter.wait().map_err(unwritten)),
                move |context, taken| {
                    let written = taken.and_then(|taken| {
                        program
                            .preferences
                            .borrow_mut()
                            .write_taken(taken)
                            .map_err(unwritten)
                    });
                    if let Err(told) = written
                        && let Ok(shown) = context.write(failure)
                    {
                        *shown = Some(told);
                    }
                },
            );
            bound.window.borrow_mut().waiting = Waiting::Begun(work);
        });
    }
}

/// A write of the changes that wait, failed whatever the cause: they stay
/// in force, and are written with the next change.
fn unwritten<E>(_: E) -> Failure {
    Failure::Unwritten
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use atomos_preferences::Error;
    use atomos_preferences_model::Refused;
    use atomos_preferences_model::image_file::Holder;

    use super::Failure;

    /// Verifies: R4.3, REQ-PREFERENCES-9. Technique: decision table, every
    /// error of a change. Oracle: specification (a value refused,
    /// offered not or locked is kept; a write that failed is in force and
    /// written with the next).
    #[test]
    fn a_change_s_error_is_told_and_keeps_the_value_where_it_was_refused() {
        let holder = Holder::of(Some("Example Office"), &[]).unwrap_or_else(|| panic!("a holder"));
        let failed = || io::Error::from(io::ErrorKind::StorageFull);
        let path = PathBuf::from("preferences");
        let cases = [
            (
                Error::Refused {
                    setting: "volume",
                    refused: Refused::Unknown,
                },
                Failure::Refused { setting: "volume" },
                true,
            ),
            (
                Error::NotOffered { setting: "volume" },
                Failure::NotOffered { setting: "volume" },
                true,
            ),
            (
                Error::Locked {
                    setting: "volume",
                    holder: holder.clone(),
                },
                Failure::Locked {
                    setting: "volume",
                    holder,
                },
                true,
            ),
            (
                Error::Unwritten {
                    path: path.clone(),
                    source: failed(),
                },
                Failure::Unwritten,
                false,
            ),
            (
                Error::Picture {
                    path,
                    source: failed(),
                },
                Failure::Unwritten,
                false,
            ),
        ];
        for (error, told, kept) in cases {
            assert_eq!(
                Failure::of("volume", &error),
                (told, kept),
                "{}",
                atomos_error::said(&error)
            );
        }
    }
}
