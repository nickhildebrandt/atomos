// SPDX-License-Identifier: GPL-3.0-or-later

//! The client's side of `atomos_desktop_shell_v1`, the private protocol between the
//! compositor and the shell's components
//! (`crates/atomos-wayland-protocols/protocols/atomos-desktop-shell-v1.xml`): the
//! events of a group held as pending, and applied together at `done`, as
//! the protocol asks. What a component draws is derived from the applied [`Desktop`]
//! alone: the running applications, the focused one, the windows of a
//! workspace, the switcher's entries.
//!
//! gnome-shell kept this state in Mutter's objects (`js/ui/main.js`'s
//! `global.display`, `Shell.WindowTracker`, `Shell.AppSystem`); the
//! compositor of the atomos Desktop tells it over the protocol instead, and
//! this module is what the shell's processes keep of it.
//!
//! Everything a peer sends is bounded here again, whatever the compositor
//! promised: the windows told ([`WINDOWS`]), the bytes of an identifier and
//! of a title ([`APP_ID_BYTES`], [`TITLE_BYTES`]), the events of one group
//! ([`PENDING`]), the switcher's entries ([`WINDOWS`]) and the captions
//! wanted ([`WINDOWS`]). A group that
//! breaks a bound or the protocol's form is an [`Error`], and the
//! connection is ended by the program.

use std::collections::BTreeMap;

use crate::provided::cut;

/// The most windows held: the compositor's own bound (`TOLD_WINDOWS` of
/// `atomos-wayland`'s `shell` module). A window past it is not held.
pub const WINDOWS: usize = 4096;

/// The most bytes of an application's identifier held; a longer one is cut
/// at a character's boundary. The desktop entry specification asks for at
/// most 255 characters.
pub const APP_ID_BYTES: usize = 255;

/// The most bytes of a window's title held; a longer one is cut at a
/// character's boundary.
pub const TITLE_BYTES: usize = 1024;

/// The most events one group holds before its `done`: each window told
/// once, of as many as the closes of [`WINDOWS`] told and as many shown
/// after them, and one each of the six other kinds -- and no more.
pub const PENDING: usize = 2 * WINDOWS + 6;

atomos_error::error! {
    /// What ended a group.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// More events came before a `done` than [`PENDING`].
        #[error("more than {PENDING} events came in one group")]
        Flooded,
        /// The switcher's array was not whole 32-bit numbers.
        #[error("the switcher's entries are {bytes} bytes, not whole 32-bit numbers")]
        Entries {
            /// How many bytes it was.
            bytes: usize,
        },
        /// The switcher named more entries than [`WINDOWS`].
        #[error("the switcher named {count} entries, more than {WINDOWS}")]
        TooManyEntries {
            /// How many it named.
            count: usize,
        },
        /// The captions' array was not whole pairs of 32-bit numbers.
        #[error("the captions wanted are {bytes} bytes, not whole pairs of 32-bit numbers")]
        Captions {
            /// How many bytes it was.
            bytes: usize,
        },
        /// The captions named more windows than [`WINDOWS`].
        #[error("the captions named {count} windows, more than {WINDOWS}")]
        TooManyCaptions {
            /// How many it named.
            count: usize,
        },
        /// `overview` was none of 0, 1 and 2.
        #[error("the overview was said to be {shown}, none of 0, 1 and 2")]
        Overview {
            /// What it was said to be.
            shown: u32,
        },
        /// A window's `attention` was neither 0 nor 1.
        #[error("window {window}'s attention was said to be {attention}, neither 0 nor 1")]
        Attention {
            /// The window's number.
            window: u32,
            /// What it was said to be.
            attention: u32,
        },
    }
}

/// A rectangle of the output, in its logical coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Area {
    /// From the left.
    pub x: i32,
    /// From the top.
    pub y: i32,
    /// Its width.
    pub width: i32,
    /// Its height.
    pub height: i32,
}

impl Area {
    /// Whether it has a width and a height above nought: an area of none is
    /// no area.
    #[must_use]
    pub const fn is_some(&self) -> bool {
        self.width > 0 && self.height > 0
    }
}

/// One event of the protocol, as the client heard it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A window was mapped or changed.
    Window {
        /// Its number.
        window: u32,
        /// Its application's identifier, as the compositor tells it: the
        /// app whose unit its client's process ran in, never the ID the
        /// window set; empty for a window of no app.
        app_id: String,
        /// Its title, empty where it set none.
        title: String,
        /// Its workspace's index.
        workspace: u32,
        /// 1 where it wants the person's attention, 0 where not.
        attention: u32,
        /// The program a window of no app is of: a number the compositor
        /// gave the process that made it, never another's; 0 for a window
        /// of an app, and for one that stands alone.
        program: u32,
    },
    /// A window is gone.
    WindowClosed {
        /// Its number.
        window: u32,
    },
    /// The window with the keyboard's focus, 0 none.
    Focus {
        /// Its number, or 0.
        window: u32,
    },
    /// Whether the overview is shown: 1 shown, 2 shown with a window
    /// dragged in it, 0 left; and how far it is open.
    Overview {
        /// 2, 1 or 0.
        shown: u32,
        /// How far the overview is open, in 256ths of the way -- the
        /// wire's fixed-point number exactly: 0 the desktop, 256 the
        /// overview wholly open, between while it opens or leaves.
        progress: i32,
    },
    /// The workspaces: how many, the active one's index, and where the
    /// desktop is along them.
    Workspaces {
        /// How many there are.
        count: u32,
        /// The active one's index.
        active: u32,
        /// Where the desktop is along the workspaces, in 256ths of one --
        /// the wire's fixed-point number exactly: the active one's index at
        /// rest, between two while the desktop moves.
        position: i32,
    },
    /// The switcher's entries, 32-bit numbers in the host's byte order, and
    /// the chosen one's index; no entries: the switcher is not shown.
    Switcher {
        /// The entries' bytes.
        windows: Vec<u8>,
        /// The chosen entry's index.
        chosen: u32,
    },
    /// The window the close dialog is shown over, 0 none.
    CloseDialog {
        /// Its number, or 0.
        window: u32,
    },
    /// The windows whose captions the overview shows, each a pair of
    /// 32-bit numbers in the host's byte order -- its number and its
    /// slot's width in logical pixels --; none: the overview is closed.
    Captions {
        /// The pairs' bytes.
        windows: Vec<u8>,
    },
}

/// A window as the shell knows it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Window {
    /// Its application's identifier, as the compositor tells it: the app
    /// whose unit its client's process ran in, never the ID the window set;
    /// empty for a window of no app.
    pub app_id: String,
    /// Its title, empty where it set none.
    pub title: String,
    /// Its workspace's index.
    pub workspace: u32,
    /// Whether it wants the person's attention: the compositor showed it,
    /// or was asked to raise it, on no ground of the focus's, and the
    /// person has not turned to it since (the rulebook's R22.88).
    pub attention: bool,
    /// The program it is of, where it is of no app: the windows of one
    /// program stand together, one of program 0 alone.
    pub program: u32,
}

/// The windows of no app that stand together as one program: those of one
/// program number, or a window of none alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// Its program number, 0 for a window alone.
    pub program: u32,
    /// Its windows' numbers, from the first opened.
    pub windows: Vec<u32>,
}

/// What a `done` changed, part by part, so that a view redraws only what it
/// shows of the change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per part of the protocol's state, which a view asks one by one"
)]
pub struct Changes {
    /// A window was added, changed or closed.
    pub windows: bool,
    /// The workspaces' count or the active one changed.
    pub workspaces: bool,
    /// Where the desktop is along the workspaces changed.
    pub position: bool,
    /// The focus moved.
    pub focus: bool,
    /// The overview was opened or left, or a window's drag in it began or
    /// ended.
    pub overview: bool,
    /// How far the overview is open changed.
    pub progress: bool,
    /// The switcher's entries or its choice changed.
    pub switcher: bool,
    /// The window the close dialog is shown over changed.
    pub close_dialog: bool,
    /// The captions wanted, or a slot's width, changed.
    pub captions: bool,
}

impl Changes {
    /// Whether anything changed.
    #[must_use]
    pub const fn any(&self) -> bool {
        self.windows
            || self.workspaces
            || self.position
            || self.focus
            || self.overview
            || self.progress
            || self.switcher
            || self.close_dialog
            || self.captions
    }
}

/// The desktop as the last `done` left it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desktop {
    windows: BTreeMap<u32, Window>,
    workspaces: (u32, u32),
    position: i32,
    focus: u32,
    overview: bool,
    dragging: bool,
    progress: i32,
    switcher: Vec<u32>,
    chosen: u32,
    close_dialog: u32,
    captions: Vec<(u32, u32)>,
}

impl Default for Desktop {
    /// The desktop before the compositor said anything: one workspace, the
    /// active one, and nothing else, as the compositor starts.
    fn default() -> Self {
        Self {
            windows: BTreeMap::new(),
            workspaces: (1, 0),
            position: 0,
            focus: 0,
            overview: false,
            dragging: false,
            progress: 0,
            switcher: Vec::new(),
            chosen: 0,
            close_dialog: 0,
            captions: Vec::new(),
        }
    }
}

/// One entry of the window switcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The window's number.
    pub window: u32,
    /// Its application's identifier, as the compositor tells it, empty
    /// for a window of no app or one not known.
    pub app_id: String,
    /// Its title, empty where it set none or the window is not known.
    pub title: String,
}

impl Desktop {
    /// The windows, by their numbers.
    #[must_use]
    pub const fn windows(&self) -> &BTreeMap<u32, Window> {
        &self.windows
    }

    /// How many workspaces there are.
    #[must_use]
    pub const fn workspace_count(&self) -> u32 {
        self.workspaces.0
    }

    /// The active workspace's index.
    #[must_use]
    pub const fn active_workspace(&self) -> u32 {
        self.workspaces.1
    }

    /// Where the desktop is along the workspaces: the active one's index
    /// at rest, between two while it moves from one to the other.
    #[must_use]
    pub fn workspace_position(&self) -> f64 {
        f64::from(self.position) / 256.0
    }

    /// The window with the focus, where one has it and is known.
    #[must_use]
    pub fn focus(&self) -> Option<u32> {
        self.windows.contains_key(&self.focus).then_some(self.focus)
    }

    /// Whether the overview is shown.
    #[must_use]
    pub const fn overview(&self) -> bool {
        self.overview
    }

    /// How far the overview is open, from 0 the desktop to 1 the overview
    /// wholly open, between while it opens or leaves -- under the
    /// person's fingers or on the desktop's motion: how far the compositor
    /// draws the component, told for the component's own use. Held to
    /// that range, whatever was told.
    #[must_use]
    pub fn overview_progress(&self) -> f64 {
        (f64::from(self.progress) / 256.0).clamp(0.0, 1.0)
    }

    /// Whether a window is dragged in the overview: the workspace strip is
    /// shown however many workspaces there are, as gnome-shell shows its
    /// thumbnails while a window is dragged.
    #[must_use]
    pub const fn window_dragged(&self) -> bool {
        self.dragging
    }

    /// The running applications' identifiers, each once, in the order their
    /// first window still open was opened -- the windows' numbers count up --
    /// and without the windows that name no application.
    #[must_use]
    pub fn applications(&self) -> Vec<&str> {
        let mut seen: Vec<&str> = Vec::new();
        for window in self.windows.values() {
            if !window.app_id.is_empty() && !seen.contains(&window.app_id.as_str()) {
                seen.push(&window.app_id);
            }
        }
        seen
    }

    /// The windows of no app, as programs: those of one program number
    /// together, a window of none alone, in the order their first window
    /// still open was opened. A program is never an app, whatever its
    /// windows' titles say: the compositor told them of no app's unit.
    #[must_use]
    pub fn programs(&self) -> Vec<Program> {
        let mut programs: Vec<Program> = Vec::new();
        for (number, window) in &self.windows {
            if !window.app_id.is_empty() {
                continue;
            }
            match programs
                .iter_mut()
                .find(|known| window.program != 0 && known.program == window.program)
            {
                Some(known) => known.windows.push(*number),
                None => programs.push(Program {
                    program: window.program,
                    windows: vec![*number],
                }),
            }
        }
        programs
    }

    /// Whether a window of `app_id` is open.
    #[must_use]
    pub fn is_running(&self, app_id: &str) -> bool {
        !app_id.is_empty() && self.windows.values().any(|window| window.app_id == app_id)
    }

    /// Whether a window of `app_id` wants the person's attention.
    #[must_use]
    pub(crate) fn wants_attention(&self, app_id: &str) -> bool {
        !app_id.is_empty()
            && self
                .windows
                .values()
                .any(|window| window.app_id == app_id && window.attention)
    }

    /// The application of the window with the focus, where it names one.
    #[must_use]
    pub(crate) fn focused_application(&self) -> Option<&str> {
        self.focus()
            .and_then(|window| self.windows.get(&window))
            .map(|window| window.app_id.as_str())
            .filter(|app_id| !app_id.is_empty())
    }

    /// The switcher's entries, in the order shown: empty where it is not
    /// shown.
    #[must_use]
    pub fn switcher(&self) -> Vec<Entry> {
        self.switcher
            .iter()
            .map(|window| {
                let known = self.windows.get(window);
                Entry {
                    window: *window,
                    app_id: known.map_or_default(|known| known.app_id.clone()),
                    title: known.map_or_default(|known| known.title.clone()),
                }
            })
            .collect()
    }

    /// The windows whose captions the overview shows, in its order, each
    /// with its slot's full width in logical pixels: none while it is
    /// closed.
    #[must_use]
    pub fn captions(&self) -> &[(u32, u32)] {
        &self.captions
    }

    /// The index of the chosen entry, where the switcher is shown and the
    /// index names one of its entries.
    #[must_use]
    pub fn chosen(&self) -> Option<usize> {
        usize::try_from(self.chosen)
            .ok()
            .filter(|chosen| *chosen < self.switcher.len())
    }

    /// The window the close dialog is shown over, where one is and is
    /// known: its number and what it is.
    #[must_use]
    pub fn close_dialog(&self) -> Option<(u32, &Window)> {
        self.windows
            .get(&self.close_dialog)
            .map(|window| (self.close_dialog, window))
    }

    /// Applies one event.
    fn apply(&mut self, event: Event) {
        match event {
            Event::Window {
                window,
                app_id,
                title,
                workspace,
                attention,
                program,
            } => {
                if window != 0
                    && (self.windows.contains_key(&window) || self.windows.len() < WINDOWS)
                {
                    let told = Window {
                        app_id: cut(&app_id, APP_ID_BYTES),
                        title: cut(&title, TITLE_BYTES),
                        workspace,
                        attention: attention == 1,
                        program: if app_id.is_empty() { program } else { 0 },
                    };
                    self.windows.insert(window, told);
                }
            }
            Event::WindowClosed { window } => {
                self.windows.remove(&window);
            }
            Event::Focus { window } => self.focus = window,
            Event::Overview { shown, progress } => {
                self.overview = shown >= 1;
                self.dragging = shown == 2;
                self.progress = progress;
            }
            Event::Workspaces {
                count,
                active,
                position,
            } => {
                self.workspaces = (count, active);
                self.position = position;
            }
            Event::Switcher { windows, chosen } => {
                self.switcher = windows
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|bytes| u32::from_ne_bytes(*bytes))
                    .collect();
                self.chosen = chosen;
            }
            Event::CloseDialog { window } => self.close_dialog = window,
            Event::Captions { windows } => {
                self.captions = windows
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|pair| {
                        (
                            u32::from_ne_bytes([pair[0], pair[1], pair[2], pair[3]]),
                            u32::from_ne_bytes([pair[4], pair[5], pair[6], pair[7]]),
                        )
                    })
                    .collect();
            }
        }
    }

    /// What differs from `before`, part by part.
    fn changes_since(&self, before: &Self) -> Changes {
        Changes {
            windows: self.windows != before.windows,
            workspaces: self.workspaces != before.workspaces,
            position: self.position != before.position,
            focus: self.focus != before.focus,
            overview: self.overview != before.overview || self.dragging != before.dragging,
            progress: self.progress != before.progress,
            switcher: self.switcher != before.switcher || self.chosen != before.chosen,
            close_dialog: self.close_dialog != before.close_dialog,
            captions: self.captions != before.captions,
        }
    }
}

/// The client's state: the desktop as applied, and the events heard since
/// the last `done`.
#[derive(Debug, Clone, Default)]
pub struct Client {
    applied: Desktop,
    pending: Vec<Event>,
}

impl Client {
    /// A client that heard nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The desktop as the last `done` left it.
    #[must_use]
    pub const fn desktop(&self) -> &Desktop {
        &self.applied
    }

    /// How many events wait for their `done`.
    #[must_use]
    pub const fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Holds `event` until the group's `done`, its form checked.
    ///
    /// # Errors
    ///
    /// [`Error::Flooded`] past [`PENDING`] events in one group,
    /// [`Error::Entries`] and [`Error::TooManyEntries`] for a switcher's
    /// array that is no list of numbers within [`WINDOWS`],
    /// [`Error::Captions`] and [`Error::TooManyCaptions`] for a captions'
    /// array that is no list of pairs within [`WINDOWS`], and
    /// [`Error::Overview`] for an overview neither shown, shown with a
    /// window dragged, nor left, and
    /// [`Error::Attention`] for a window's attention neither 1 nor 0. The
    /// group is dropped whole: nothing of it is applied.
    pub fn receive(&mut self, event: Event) -> Result<(), Error> {
        let checked = match &event {
            _ if self.pending.len() >= PENDING => Err(Error::Flooded),
            Event::Switcher { windows, .. } if windows.len() % 4 != 0 => Err(Error::Entries {
                bytes: windows.len(),
            }),
            Event::Switcher { windows, .. } if windows.len() / 4 > WINDOWS => {
                Err(Error::TooManyEntries {
                    count: windows.len() / 4,
                })
            }
            Event::Captions { windows } if windows.len() % 8 != 0 => Err(Error::Captions {
                bytes: windows.len(),
            }),
            Event::Captions { windows } if windows.len() / 8 > WINDOWS => {
                Err(Error::TooManyCaptions {
                    count: windows.len() / 8,
                })
            }
            Event::Overview { shown, .. } if *shown > 2 => Err(Error::Overview { shown: *shown }),
            Event::Window {
                window, attention, ..
            } if *attention > 1 => Err(Error::Attention {
                window: *window,
                attention: *attention,
            }),
            _ => Ok(()),
        };
        match checked {
            Ok(()) => {
                self.pending.push(event);
                Ok(())
            }
            Err(error) => {
                self.pending.clear();
                Err(error)
            }
        }
    }

    /// Applies the group heard since the last `done`, in the order heard;
    /// what it changed.
    pub fn done(&mut self) -> Changes {
        let before = self.applied.clone();
        for event in std::mem::take(&mut self.pending) {
            self.applied.apply(event);
        }
        self.applied.changes_since(&before)
    }
}

#[cfg(test)]
mod tests {
    use super::{APP_ID_BYTES, Area, Changes, Client, Desktop, Entry, Error, Event, PENDING};
    use super::{TITLE_BYTES, WINDOWS};

    fn window(window: u32, app_id: &str, title: &str, workspace: u32) -> Event {
        Event::Window {
            window,
            app_id: app_id.to_owned(),
            title: title.to_owned(),
            workspace,
            attention: 0,
            program: 0,
        }
    }

    fn entries(windows: &[u32]) -> Vec<u8> {
        windows
            .iter()
            .flat_map(|window| window.to_ne_bytes())
            .collect()
    }

    fn area(x: i32, y: i32, width: i32, height: i32) -> Area {
        Area {
            x,
            y,
            width,
            height,
        }
    }

    /// A client that heard `events` and their `done`.
    fn heard(events: Vec<Event>) -> (Client, Changes) {
        let mut client = Client::new();
        for event in events {
            client
                .receive(event)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let changes = client.done();
        (client, changes)
    }

    #[test]
    fn nothing_is_applied_before_done() {
        let mut client = Client::new();
        assert_eq!(client.desktop(), &Desktop::default());
        assert_eq!(client.receive(window(1, "a", "A", 0)), Ok(()));
        assert_eq!(client.receive(Event::Focus { window: 1 }), Ok(()));
        assert_eq!(client.pending(), 2);
        assert!(client.desktop().windows().is_empty());
        assert_eq!(client.desktop().focus(), None);
        let changes = client.done();
        assert!(changes.windows && changes.focus && changes.any());
        assert_eq!(client.pending(), 0);
        assert_eq!(client.desktop().focus(), Some(1));
        assert_eq!(client.desktop().focused_application(), Some("a"));
        // A group that changes nothing says so.
        assert_eq!(client.receive(Event::Focus { window: 1 }), Ok(()));
        assert!(!client.done().any());
    }

    #[test]
    fn the_whole_state_at_once() {
        let (client, changes) = heard(vec![
            window(7, "de.ts13.atomos.Clocks", "Clocks", 0),
            window(9, "", "", 1),
            Event::Workspaces {
                count: 3,
                active: 1,
                position: 256,
            },
            Event::Focus { window: 7 },
            Event::Overview {
                shown: 1,
                progress: 256,
            },
            Event::Switcher {
                windows: entries(&[9, 7]),
                chosen: 1,
            },
            Event::CloseDialog { window: 7 },
        ]);
        assert_eq!(
            changes,
            Changes {
                windows: true,
                workspaces: true,
                position: true,
                focus: true,
                overview: true,
                progress: true,
                switcher: true,
                close_dialog: true,
                captions: false,
            }
        );
        let desktop = client.desktop();
        assert_eq!(desktop.workspace_count(), 3);
        assert_eq!(desktop.active_workspace(), 1);
        assert!(desktop.overview());
        assert_eq!(
            desktop
                .windows()
                .iter()
                .map(|(number, window)| (*number, window.workspace))
                .collect::<Vec<_>>(),
            vec![(7, 0), (9, 1)]
        );
        assert_eq!(desktop.applications(), vec!["de.ts13.atomos.Clocks"]);
        assert_eq!(
            desktop.switcher(),
            vec![
                Entry {
                    window: 9,
                    app_id: String::new(),
                    title: String::new(),
                },
                Entry {
                    window: 7,
                    app_id: "de.ts13.atomos.Clocks".to_owned(),
                    title: "Clocks".to_owned(),
                },
            ]
        );
        assert_eq!(desktop.chosen(), Some(1));
    }

    #[test]
    fn the_close_dialog_names_a_known_window_and_none_otherwise() {
        // Partition of the told number: a window known, 0, a window not
        // known; each a change where it differs from the last.
        let (mut client, changes) = heard(vec![
            window(4, "de.ts13.atomos.TextEditor", "Notes", 0),
            Event::CloseDialog { window: 4 },
        ]);
        assert!(changes.close_dialog);
        let (number, shown) = client.desktop().close_dialog().expect("a dialog");
        assert_eq!(
            (number, shown.app_id.as_str(), shown.title.as_str()),
            (4, "de.ts13.atomos.TextEditor", "Notes")
        );
        for (told, expected) in [(4, None), (0, Some(true)), (9, Some(true))] {
            client
                .receive(Event::CloseDialog { window: told })
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let changes = client.done();
            assert_eq!(changes.close_dialog, expected.is_some(), "{told}");
            assert_eq!(
                client.desktop().close_dialog().map(|(number, _)| number),
                (told == 4).then_some(4),
                "{told}"
            );
        }
        // A dialog over a window that closed names none.
        let (mut client, _) = heard(vec![
            window(4, "a", "", 0),
            Event::CloseDialog { window: 4 },
        ]);
        client
            .receive(Event::WindowClosed { window: 4 })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let _ = client.done();
        assert_eq!(client.desktop().close_dialog(), None);
    }

    #[test]
    fn a_window_wanting_attention_marks_its_application_until_it_does_no_longer() {
        let mut client = Client::new();
        let wanting = |window: u32, attention: u32| Event::Window {
            window,
            app_id: "a".to_owned(),
            title: String::new(),
            workspace: 0,
            attention,
            program: 0,
        };
        assert_eq!(client.receive(wanting(1, 1)), Ok(()));
        assert_eq!(client.receive(self::window(2, "b", "", 0)), Ok(()));
        let _ = client.done();
        assert!(client.desktop().windows()[&1].attention);
        assert!(client.desktop().wants_attention("a"));
        assert!(!client.desktop().wants_attention("b"));
        assert!(!client.desktop().wants_attention(""));
        // Focused, it is told it wants it no longer.
        assert_eq!(client.receive(wanting(1, 0)), Ok(()));
        assert!(client.done().windows);
        assert!(!client.desktop().wants_attention("a"));
    }

    #[test]
    fn running_applications_are_each_named_once_in_the_order_they_opened() {
        let (client, _) = heard(vec![
            window(3, "b", "", 0),
            window(1, "a", "", 0),
            window(2, "b", "", 0),
            window(4, "", "", 0),
        ]);
        let desktop = client.desktop();
        assert_eq!(desktop.applications(), vec!["a", "b"]);
        assert!(desktop.is_running("a"));
        assert!(!desktop.is_running("c"));
        // A window without an application runs none.
        assert!(!desktop.is_running(""));
    }

    #[test]
    fn the_focus_names_an_application_only_through_a_known_window() {
        let (mut client, _) = heard(vec![window(1, "", "", 0), Event::Focus { window: 1 }]);
        assert_eq!(client.desktop().focus(), Some(1));
        assert_eq!(client.desktop().focused_application(), None);
        client
            .receive(Event::WindowClosed { window: 1 })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let changes = client.done();
        assert!(changes.windows && !changes.focus);
        assert_eq!(client.desktop().focus(), None);
    }

    #[test]
    fn a_window_closed_goes_and_an_unknown_one_changes_nothing() {
        let (mut client, _) = heard(vec![window(1, "a", "", 0)]);
        client
            .receive(Event::WindowClosed { window: 1 })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(client.done().windows);
        assert!(client.desktop().windows().is_empty());
        client
            .receive(Event::WindowClosed { window: 42 })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!client.done().any());
    }

    #[test]
    fn an_area_of_no_size_or_a_negative_one_is_none() {
        assert!(area(1, 2, 3, 4).is_some());
        assert!(!area(1, 2, 3, 0).is_some());
        assert!(!area(1, 2, 0, 4).is_some());
        assert!(!area(0, 0, -1, 4).is_some());
    }

    #[test]
    fn identifiers_and_titles_are_cut_and_window_zero_is_no_window() {
        let long = format!("{}{}", "x".repeat(TITLE_BYTES), "\u{e9}");
        let (client, changes) = heard(vec![window(0, "a", "", 0), window(1, &long, &long, 0)]);
        assert!(changes.windows);
        let windows = client.desktop().windows();
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[&1].app_id.len(), APP_ID_BYTES);
        assert_eq!(windows[&1].title.len(), TITLE_BYTES);
    }

    #[test]
    fn windows_past_the_bound_are_not_held_but_known_ones_change() {
        let mut client = Client::new();
        for number in 1..=u32::try_from(WINDOWS).unwrap_or(u32::MAX) {
            client
                .receive(window(number, "a", "", 0))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        assert!(client.done().windows);
        client
            .receive(window(u32::MAX, "a", "", 0))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!client.done().windows);
        assert_eq!(client.desktop().windows().len(), WINDOWS);
        client
            .receive(window(1, "b", "", 0))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(client.done().windows);
    }

    #[test]
    fn a_group_that_breaks_the_protocol_is_dropped_whole() {
        let mut client = Client::new();
        assert_eq!(client.receive(Event::Focus { window: 3 }), Ok(()));
        assert_eq!(
            client.receive(Event::Switcher {
                windows: vec![1, 2, 3],
                chosen: 0,
            }),
            Err(Error::Entries { bytes: 3 })
        );
        assert_eq!(client.pending(), 0);
        assert_eq!(
            client.receive(Event::Switcher {
                windows: vec![0; 4 * (WINDOWS + 1)],
                chosen: 0,
            }),
            Err(Error::TooManyEntries { count: WINDOWS + 1 })
        );
        assert_eq!(
            client.receive(Event::Captions {
                windows: vec![0; 12],
            }),
            Err(Error::Captions { bytes: 12 })
        );
        assert_eq!(
            client.receive(Event::Captions {
                windows: vec![0; 8 * (WINDOWS + 1)],
            }),
            Err(Error::TooManyCaptions { count: WINDOWS + 1 })
        );
        assert_eq!(
            client.receive(Event::Overview {
                shown: 3,
                progress: 256,
            }),
            Err(Error::Overview { shown: 3 })
        );
        assert_eq!(
            client.receive(Event::Window {
                window: 7,
                app_id: "a".to_owned(),
                title: String::new(),
                workspace: 0,
                attention: 2,
                program: 0,
            }),
            Err(Error::Attention {
                window: 7,
                attention: 2
            })
        );
        assert_eq!(
            Error::Attention {
                window: 7,
                attention: 2
            }
            .to_string(),
            "window 7's attention was said to be 2, neither 0 nor 1"
        );
        for _ in 0..PENDING {
            assert_eq!(client.receive(Event::Focus { window: 1 }), Ok(()));
        }
        assert_eq!(
            client.receive(Event::Focus { window: 1 }),
            Err(Error::Flooded)
        );
        assert_eq!(client.pending(), 0);
        assert!(!client.done().any());
        assert_eq!(
            Error::Flooded.to_string(),
            format!("more than {PENDING} events came in one group")
        );
    }

    #[test]
    fn the_switcher_s_choice_is_an_index_of_its_entries() {
        let (mut client, _) = heard(vec![Event::Switcher {
            windows: entries(&[4]),
            chosen: 3,
        }]);
        assert_eq!(client.desktop().chosen(), None);
        client
            .receive(Event::Switcher {
                windows: Vec::new(),
                chosen: 0,
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(client.done().switcher);
        assert_eq!(client.desktop().switcher(), Vec::<Entry>::new());
        assert_eq!(client.desktop().chosen(), None);
    }

    #[test]
    fn the_captions_wanted_are_each_window_s_number_and_slot_width_in_order() {
        let pairs: Vec<u8> = [(9_u32, 120_u32), (4, 80)]
            .iter()
            .flat_map(|(window, width)| [window.to_ne_bytes(), width.to_ne_bytes()].concat())
            .collect();
        let (mut client, changes) = heard(vec![Event::Captions { windows: pairs }]);
        assert!(changes.captions && changes.any());
        assert_eq!(client.desktop().captions(), [(9, 120), (4, 80)]);
        client
            .receive(Event::Captions {
                windows: Vec::new(),
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let changes = client.done();
        assert!(changes.captions && !changes.switcher);
        assert_eq!(client.desktop().captions(), []);
    }

    #[test]
    fn the_overview_is_left_and_the_workspaces_change() {
        let (mut client, _) = heard(vec![Event::Overview {
            shown: 1,
            progress: 256,
        }]);
        for event in [
            Event::Overview {
                shown: 0,
                progress: 0,
            },
            Event::Workspaces {
                count: 2,
                active: 1,
                position: 128,
            },
        ] {
            client
                .receive(event)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let changes = client.done();
        assert!(changes.overview && changes.workspaces && changes.position);
        assert!(!client.desktop().overview());
        assert!((client.desktop().workspace_position() - 0.5).abs() < f64::EPSILON);
        // The desktop moving on, and nothing else: the position alone.
        client
            .receive(Event::Workspaces {
                count: 2,
                active: 1,
                position: 256,
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let changes = client.done();
        assert!(changes.position && !changes.workspaces);
        assert!((client.desktop().workspace_position() - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn how_far_the_overview_is_open_is_its_own_change_held_from_nought_to_one() {
        let (mut client, changes) = heard(vec![Event::Overview {
            shown: 1,
            progress: 128,
        }]);
        assert!(changes.overview && changes.progress);
        assert!((client.desktop().overview_progress() - 0.5).abs() < f64::EPSILON);
        for (progress, held) in [(-64, 0.0), (320, 1.0), (256, 1.0)] {
            client
                .receive(Event::Overview { shown: 1, progress })
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let changes = client.done();
            assert!(changes.progress && !changes.overview, "{progress}");
            assert!((client.desktop().overview_progress() - held).abs() < f64::EPSILON);
        }
    }

    #[test]
    fn a_window_dragged_in_the_overview_is_told_as_the_overview_s_change() {
        let (mut client, _) = heard(vec![Event::Overview {
            shown: 1,
            progress: 256,
        }]);
        assert!(client.desktop().overview() && !client.desktop().window_dragged());
        for (shown, dragged) in [(2, true), (1, false)] {
            client
                .receive(Event::Overview {
                    shown,
                    progress: 256,
                })
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let changes = client.done();
            assert!(changes.overview && !changes.workspaces);
            assert!(client.desktop().overview());
            assert_eq!(client.desktop().window_dragged(), dragged);
        }
    }
}
