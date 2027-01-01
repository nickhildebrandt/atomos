// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What one component of the shell has been told, what it has still to be
//! told, and the pieces it is told in.
//!
//! A component is told the state, never a history of it. Each thing that
//! changes -- a window, the workspaces, the focus, the overview, the
//! switcher, the close dialog, the captions wanted -- is marked stale in
//! every component's outbox, and once a component's connection has room,
//! the next piece tells it the newest state of what is stale, in one order:
//! the windows by number, then the six values. What a component has not
//! read yet is never queued, so a component that reads slowly, or is told
//! nothing for hours -- every component while the session is locked --,
//! costs the compositor what the state holds and no more, however much
//! changed: a window whose title changed a thousand times while it waited
//! is told once, as it is then, and a window shown and gone again while it
//! waited, which it never knew, leaves nothing to tell ([`Outbox::closed`]),
//! so that the windows stale are only the state's and those it knows.
//! Mosh's State Synchronization Protocol (Winstein and Balakrishnan, USENIX
//! ATC 2012) keeps a terminal's screen so over a slow network: the newest
//! state, sent as the reader can take it, never the frames between.
//!
//! One pass over the stale -- windows, values -- may take several pieces,
//! each [`super::PIECE_BYTES`] at the most. A component bound is told the
//! whole state in one such pass, closed by one `done` at its end, as the
//! protocol promises; what changed meanwhile of what the pass has told
//! already is told in the groups after it, so that the pass ends however
//! fast the desktop changes. Bound since, each piece is a group of its
//! own, closed by `done`. Within a group each window and value is told
//! once.
//!
//! A component is never told of a window the state holds before that
//! window: the focus, the switcher's entries or the captions wanted that
//! name a window not told to it yet wait, stale, until that window is told, which the next pass
//! does first. A window the state does not hold -- one past the
//! bounds, `super::Untold` -- is named as the compositor names it: the
//! components' model takes the number of a window it does not know for
//! none (`atomos-shell-model`'s `Desktop::focus`).

use std::collections::{BTreeMap, BTreeSet};

use atomos_wayland_protocols::desktop_shell::server::atomos_desktop_shell_v1::Event;

use super::{Switching, Window, captions_event, switcher_event, window_event};

/// The state the components are to know.
#[derive(Debug)]
pub(super) struct State {
    /// The windows told, by number.
    pub(super) windows: BTreeMap<u32, Window>,
    /// How many workspaces there are, and the active one's index.
    pub(super) workspaces: (u32, u32),
    /// Where the desktop is along the workspaces, in 256ths of one.
    pub(super) position: i32,
    /// The window with the focus, 0 none.
    pub(super) focus: u32,
    /// Whether the overview is shown.
    pub(super) overview: bool,
    /// Whether a window is dragged in the overview.
    pub(super) dragging: bool,
    /// How far the overview is open, in 256ths: 0 the desktop, 256 the
    /// overview wholly open.
    pub(super) progress: i32,
    /// The switcher's entries and choice.
    pub(super) switching: Switching,
    /// The window the close dialog is shown over, 0 none.
    pub(super) close_dialog: u32,
    /// The windows whose captions the overview shows, each with its
    /// slot's width.
    pub(super) captions: Vec<(u32, u32)>,
}

impl State {
    /// No windows, one workspace, the active one, and nothing shown.
    pub(super) fn new() -> Self {
        Self {
            windows: BTreeMap::new(),
            workspaces: (1, 0),
            position: 0,
            focus: 0,
            overview: false,
            dragging: false,
            progress: 0,
            switching: Switching::default(),
            close_dialog: 0,
            captions: Vec::new(),
        }
    }
}

/// One thing of the state that changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Changed {
    /// The window of this number: shown or changed; its going is
    /// [`Outbox::closed`].
    Window(u32),
    /// The workspaces.
    Workspaces,
    /// The focus.
    Focus,
    /// Whether the overview is shown.
    Overview,
    /// The switcher.
    Switcher,
    /// The window the close dialog is shown over.
    CloseDialog,
    /// The captions wanted.
    Captions,
}

/// What one component knows, what it has still to be told, and where its
/// next piece begins.
#[derive(Debug)]
pub(super) struct Outbox {
    /// The windows it was told of and not told closed.
    windows: BTreeSet<u32>,
    /// What changed since it was told.
    stale: Stale,
    /// Where in the pass the next piece begins.
    cursor: Cursor,
    /// Whether a group was begun and not yet closed by `done`.
    open: bool,
    /// Whether it is in its first pass: told the whole state, which one
    /// `done` closes at the pass's end.
    whole: bool,
}

/// What changed since a component was told: the windows by number, and of
/// the six values, in the order told -- the workspaces, the focus, the
/// overview, the switcher, the close dialog, the captions wanted -- each
/// that did.
#[derive(Debug, Default)]
struct Stale {
    windows: BTreeSet<u32>,
    values: [bool; 6],
}

impl Stale {
    /// Whether nothing is stale.
    fn is_empty(&self) -> bool {
        self.windows.is_empty() && !self.values.contains(&true)
    }
}

/// Where in a pass the next piece begins: at its start; at the first stale
/// window of a number from `from` to `to`, the last stale when the pass
/// began; or at the value of the index held among the six.
/// A pass goes forward only, so that nothing it told is told again in it,
/// and ends: a window shown while it goes is numbered past every other
/// (`to`), and waits for the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cursor {
    Start,
    Windows { from: u32, to: u32 },
    Values(usize),
}

/// The events of a piece, and the bytes they take on the wire.
#[derive(Debug, Default)]
struct Piece {
    events: Vec<Event>,
    bytes: usize,
    budget: usize,
}

impl Piece {
    /// Whether `event` is taken: the first always, any other where the
    /// piece stays within its budget.
    fn fits(&self, event: &Event) -> bool {
        self.events.is_empty() || self.bytes + wire_bytes(event) <= self.budget
    }

    fn push(&mut self, event: Event) {
        self.bytes += wire_bytes(&event);
        self.events.push(event);
    }
}

impl Outbox {
    /// The outbox of a component just bound: everything of `state` is
    /// stale, and its first pass tells it whole.
    pub(super) fn whole(state: &State) -> Self {
        Self {
            windows: BTreeSet::new(),
            stale: Stale {
                windows: state.windows.keys().copied().collect(),
                values: [true; 6],
            },
            cursor: Cursor::Start,
            open: true,
            whole: true,
        }
    }

    /// `changed` is stale: told in a piece to come, as it is then.
    pub(super) fn stale(&mut self, changed: Changed) {
        let stale = &mut self.stale;
        match changed {
            Changed::Window(window) => {
                stale.windows.insert(window);
            }
            Changed::Workspaces => stale.values[0] = true,
            Changed::Focus => stale.values[1] = true,
            Changed::Overview => stale.values[2] = true,
            Changed::Switcher => stale.values[3] = true,
            Changed::CloseDialog => stale.values[4] = true,
            Changed::Captions => stale.values[5] = true,
        }
    }

    /// The window numbered `window` is gone from the state: stale where
    /// the component knows it, to be told closed; where it never knew it,
    /// nothing is left to tell of it, and it is stale no more.
    pub(super) fn closed(&mut self, window: u32) {
        if self.windows.contains(&window) {
            self.stale.windows.insert(window);
        } else {
            self.stale.windows.remove(&window);
        }
    }

    /// Whether the component has something still to be told: a change, or
    /// the `done` of a group begun.
    pub(super) fn is_waiting(&self) -> bool {
        self.open || !self.stale.is_empty()
    }

    /// The next piece of what is stale, as `state` holds it now: at most
    /// `budget` bytes of events -- one at least --, and the `done` that
    /// closes its group where the piece closes one.
    pub(super) fn piece(&mut self, state: &State, budget: usize) -> Vec<Event> {
        let mut piece = Piece {
            budget,
            ..Piece::default()
        };
        let ended = self.fill(state, &mut piece);
        let open = self.open || !piece.events.is_empty();
        // A group closes at the end of a pass, and, once the component knew
        // the whole state, at the end of a piece too.
        let closes = open && (ended || !self.whole);
        if closes {
            piece.events.push(Event::Done);
            self.whole &= !ended;
        }
        self.open = open && !closes;
        piece.events
    }

    /// Fills `piece` from the cursor on; whether the pass ended, rather
    /// than the piece.
    fn fill(&mut self, state: &State, piece: &mut Piece) -> bool {
        loop {
            match self.cursor {
                Cursor::Start => match self.stale.windows.last() {
                    Some(last) => self.cursor = Cursor::Windows { from: 0, to: *last },
                    None => self.cursor = Cursor::Values(0),
                },
                Cursor::Windows { from, to } => {
                    // Each window told leaves the stale ones, and none is
                    // marked stale while a piece is filled: the windows
                    // come in their order, each once, `to` the last.
                    while let Some(window) =
                        first(&self.stale.windows, from).filter(|window| *window <= to)
                    {
                        if !self.tell_window(state, piece, window, to) {
                            return false;
                        }
                    }
                    self.cursor = Cursor::Values(0);
                }
                Cursor::Values(from) => {
                    if !self.tell_values(state, piece, from) {
                        return false;
                    }
                    self.cursor = Cursor::Start;
                    return true;
                }
            }
        }
    }

    /// Tells `window`, stale, as `state` holds it: shown, or closed where
    /// the component knew it; nothing where it never knew it. False where
    /// the piece is full, the window left stale and the cursor on it, the
    /// pass to end at `to` still.
    fn tell_window(&mut self, state: &State, piece: &mut Piece, window: u32, to: u32) -> bool {
        let event = match state.windows.get(&window) {
            Some(shown) => Some(window_event(window, shown)),
            None => self
                .windows
                .contains(&window)
                .then_some(Event::WindowClosed { window }),
        };
        if let Some(event) = event {
            if !piece.fits(&event) {
                self.cursor = Cursor::Windows { from: window, to };
                return false;
            }
            piece.push(event);
            if state.windows.contains_key(&window) {
                self.windows.insert(window);
            } else {
                self.windows.remove(&window);
            }
        }
        self.stale.windows.remove(&window);
        true
    }

    /// Tells the values that are stale, from the one of index `from` on:
    /// the workspaces, the focus, the overview, the switcher, the close
    /// dialog and the captions wanted, in that order; the focus, the
    /// switcher, the close dialog and the captions wait while they name a
    /// window not told the component yet. False where the piece is full,
    /// the cursor on the value it ends before.
    fn tell_values(&mut self, state: &State, piece: &mut Piece, from: usize) -> bool {
        let unknown =
            |window: &u32| state.windows.contains_key(window) && !self.windows.contains(window);
        let focus_waits = unknown(&state.focus);
        let switcher_waits = state.switching.windows.iter().any(unknown);
        let close_dialog_waits = unknown(&state.close_dialog);
        let captions_waits = state.captions.iter().any(|(window, _)| unknown(window));
        let values = [
            (false, workspaces_event(state)),
            (
                focus_waits,
                Event::Focus {
                    window: state.focus,
                },
            ),
            (false, overview_event(state)),
            (switcher_waits, switcher_event(&state.switching)),
            (
                close_dialog_waits,
                Event::CloseDialog {
                    window: state.close_dialog,
                },
            ),
            (captions_waits, captions_event(&state.captions)),
        ];
        let told = values.into_iter().zip(self.stale.values.iter_mut());
        for (index, ((waits, event), stale)) in told.enumerate().skip(from) {
            if !*stale || waits {
                continue;
            }
            if !piece.fits(&event) {
                self.cursor = Cursor::Values(index);
                return false;
            }
            *stale = false;
            piece.push(event);
        }
        true
    }
}

/// The overview as `state` holds it, as told: 0 left, 1 shown, 2 shown
/// with a window dragged in it; and how far it is open, as the wire's
/// fixed-point number carries it, in 256ths.
fn overview_event(state: &State) -> Event {
    Event::Overview {
        shown: match (state.overview, state.dragging) {
            (false, _) => 0,
            (true, false) => 1,
            (true, true) => 2,
        },
        progress: f64::from(state.progress) / 256.0,
    }
}

/// The workspaces as `state` holds them, as told: the position as the
/// wire's fixed-point number carries it, in 256ths.
fn workspaces_event(state: &State) -> Event {
    let (count, active) = state.workspaces;
    Event::Workspaces {
        count,
        active,
        position: f64::from(state.position) / 256.0,
    }
}

/// The first number in `set` at least `from`.
fn first(set: &BTreeSet<u32>, from: u32) -> Option<u32> {
    set.range(from..).next().copied()
}

/// The bytes `event` takes on the wire (the Wayland protocol's wire
/// format): a header of eight, and each argument's -- a number four, a
/// string its length word and its bytes with the closing nought, an array
/// its length word and its bytes, each padded to four.
pub(super) fn wire_bytes(event: &Event) -> usize {
    const HEADER: usize = 8;
    const WORD: usize = 4;
    let padded = |bytes: usize| bytes.div_ceil(WORD) * WORD;
    let string = |text: &str| WORD + padded(text.len() + 1);
    HEADER
        + match event {
            Event::Window { app_id, title, .. } => {
                4 * WORD + string(app_id.as_str()) + string(title.as_str())
            }
            Event::WindowClosed { .. } | Event::Focus { .. } | Event::CloseDialog { .. } => WORD,
            Event::Overview { .. } => 2 * WORD,
            Event::Workspaces { .. } => 3 * WORD,
            Event::Switcher { windows, .. } => WORD + padded(windows.len()) + WORD,
            Event::Captions { windows } => WORD + padded(windows.len()),
            Event::Done => 0,
        }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_wayland_protocols::WireString;
    use atomos_wayland_protocols::desktop_shell::server::atomos_desktop_shell_v1::Event;

    use super::{Changed, Outbox, State, wire_bytes};
    use crate::shell::{Switching, Window};

    /// An event as a line, the protocol's words: comparable, and readable
    /// where a test fails.
    fn line(event: &Event) -> String {
        match event {
            Event::Window {
                window,
                app_id,
                title,
                workspace,
                attention,
                program,
            } => {
                let wanting = if *attention == 1 { " attention" } else { "" };
                let of = if *program == 0 {
                    String::new()
                } else {
                    format!(" program {program}")
                };
                format!("window {window} {app_id:?} {title:?} {workspace}{wanting}{of}")
            }
            Event::WindowClosed { window } => format!("closed {window}"),
            Event::Focus { window } => format!("focus {window}"),
            Event::Overview { shown, progress } => format!("overview {shown} {progress}"),
            Event::Workspaces {
                count,
                active,
                position,
            } => format!("workspaces {count} {active} {position}"),
            Event::Switcher { windows, chosen } => format!("switcher {windows:?} {chosen}"),
            Event::CloseDialog { window } => format!("close dialog {window}"),
            Event::Captions { windows } => format!("captions {windows:?}"),
            Event::Done => "done".to_owned(),
        }
    }

    fn lines(events: &[Event]) -> Vec<String> {
        events.iter().map(line).collect()
    }

    fn titled(title: &str) -> Window {
        Window {
            app_id: WireString::literal("org.example.App"),
            title: WireString::new(title).expect("no NUL"),
            workspace: 0,
            attention: false,
            program: 0,
        }
    }

    #[test]
    fn an_event_takes_the_bytes_the_wire_format_gives_it() {
        // The wire format (wayland.freedesktop.org, "Wire Format"): a header
        // of two words; a uint one; a string its length word, its bytes and
        // a nought, padded to a word; an array its length word and its bytes,
        // padded.
        let window = Event::Window {
            window: 1,
            app_id: WireString::literal("ab"),
            title: WireString::literal("abcd"),
            workspace: 0,
            attention: 1,
            program: 7,
        };
        assert_eq!(wire_bytes(&window), 8 + 4 + (4 + 4) + (4 + 8) + 4 + 4 + 4);
        let empty = Event::Window {
            window: 1,
            app_id: WireString::literal(""),
            title: WireString::literal(""),
            workspace: 0,
            attention: 0,
            program: 0,
        };
        assert_eq!(wire_bytes(&empty), 8 + 4 + (4 + 4) + (4 + 4) + 4 + 4 + 4);
        assert_eq!(wire_bytes(&Event::WindowClosed { window: 3 }), 12);
        assert_eq!(wire_bytes(&Event::Focus { window: 3 }), 12);
        assert_eq!(
            wire_bytes(&Event::Overview {
                shown: 1,
                progress: 1.0
            }),
            16
        );
        assert_eq!(wire_bytes(&Event::CloseDialog { window: 3 }), 12);
        assert_eq!(
            wire_bytes(&Event::Workspaces {
                count: 2,
                active: 1,
                position: 0.5,
            }),
            20
        );
        assert_eq!(
            wire_bytes(&Event::Switcher {
                windows: vec![0; 8],
                chosen: 0
            }),
            8 + 4 + 8 + 4
        );
        assert_eq!(
            wire_bytes(&Event::Switcher {
                windows: vec![0; 6],
                chosen: 0
            }),
            8 + 4 + 8 + 4
        );
        assert_eq!(
            wire_bytes(&Event::Captions {
                windows: vec![0; 16]
            }),
            8 + 4 + 16
        );
        assert_eq!(wire_bytes(&Event::Done), 8);
    }

    #[test]
    fn the_whole_state_is_told_in_pieces_of_the_budget_and_closed_by_one_done() {
        // State transitions of a first pass cut by a budget of two windows'
        // events: windows, then the values; one done, at the end.
        let mut state = State::new();
        for window in 1..=5 {
            state.windows.insert(window, titled("x"));
        }
        state.focus = 5;
        let mut outbox = Outbox::whole(&state);
        let window_bytes = wire_bytes(&super::window_event(1, &titled("x")));
        let budget = 2 * window_bytes;
        let first = lines(&outbox.piece(&state, budget));
        assert_eq!(first.len(), 2, "{first:?}");
        assert!(first[0].starts_with("window 1 "));
        assert!(outbox.is_waiting());
        let second = lines(&outbox.piece(&state, budget));
        assert!(second[1].starts_with("window 4 "), "{second:?}");
        // A window told already changes: told after the pass's done; one
        // not told yet changes: told in the pass as it is now.
        state.windows.insert(1, titled("changed"));
        outbox.stale(Changed::Window(1));
        // Shown wanting the person's attention, it is told so.
        state.windows.insert(
            5,
            Window {
                attention: true,
                ..titled("five")
            },
        );
        outbox.stale(Changed::Window(5));
        let third = lines(&outbox.piece(&state, budget));
        assert_eq!(
            third,
            [
                "window 5 \"org.example.App\" \"five\" 0 attention",
                "workspaces 1 0 0",
                "focus 5",
                "overview 0 0",
            ]
        );
        let fourth = lines(&outbox.piece(&state, budget));
        assert_eq!(
            fourth,
            ["switcher [] 0", "close dialog 0", "captions []", "done"]
        );
        let after = lines(&outbox.piece(&state, budget));
        assert_eq!(
            after,
            ["window 1 \"org.example.App\" \"changed\" 0", "done"]
        );
        assert!(!outbox.is_waiting());
        assert_eq!(outbox.piece(&state, budget).len(), 0);
    }

    #[test]
    fn once_told_each_piece_closes_a_group() {
        // Boundary of a piece's end: once the whole state was told, a group
        // closes with each piece.
        let mut state = State::new();
        let mut outbox = Outbox::whole(&state);
        let _whole = outbox.piece(&state, usize::MAX);
        for window in 1..=4 {
            state.windows.insert(window, titled("x"));
            outbox.stale(Changed::Window(window));
        }
        let budget = 2 * wire_bytes(&super::window_event(1, &titled("x")));
        assert_eq!(
            outbox.piece(&state, budget).len(),
            3,
            "two windows and done"
        );
        assert_eq!(
            outbox.piece(&state, budget).len(),
            3,
            "two windows and done"
        );
        assert!(!outbox.is_waiting());
    }

    #[test]
    fn a_reference_to_a_window_not_told_waits_for_it() {
        // A window whose number comes before where the pass stands -- a
        // number given again after u32::MAX -- shown while the pass goes on,
        // with the focus, the switcher's entry, the close dialog and the
        // captions naming it: none told before it.
        let mut state = State::new();
        state.windows.insert(10, titled("ten"));
        state.windows.insert(20, titled("twenty"));
        let mut outbox = Outbox::whole(&state);
        let budget = wire_bytes(&super::window_event(10, &titled("ten")));
        let _ten = outbox.piece(&state, budget);
        state.windows.insert(5, titled("five"));
        outbox.stale(Changed::Window(5));
        state.focus = 5;
        outbox.stale(Changed::Focus);
        state.switching = Switching {
            windows: vec![5, 20],
            chosen: 0,
        };
        outbox.stale(Changed::Switcher);
        state.close_dialog = 5;
        outbox.stale(Changed::CloseDialog);
        state.captions = vec![(20, 90), (5, 80)];
        outbox.stale(Changed::Captions);
        let rest = lines(&outbox.piece(&state, usize::MAX));
        assert_eq!(
            rest,
            [
                "window 20 \"org.example.App\" \"twenty\" 0",
                "workspaces 1 0 0",
                "overview 0 0",
                "done",
            ]
        );
        let next = lines(&outbox.piece(&state, usize::MAX));
        assert_eq!(
            next,
            [
                "window 5 \"org.example.App\" \"five\" 0",
                "focus 5",
                "switcher [5, 0, 0, 0, 20, 0, 0, 0] 0",
                "close dialog 5",
                "captions [20, 0, 0, 0, 90, 0, 0, 0, 5, 0, 0, 0, 80, 0, 0, 0]",
                "done",
            ]
        );
    }

    #[test]
    fn a_window_closed_behind_the_pass_is_told_closed_in_the_next() {
        // State transitions of a window against the pass: closed behind
        // it, its close told in the next pass; and the values cut by the
        // piece's end, the rest told next.
        let mut state = State::new();
        for window in 1..=3 {
            state.windows.insert(window, titled("x"));
        }
        let mut outbox = Outbox::whole(&state);
        let _whole = outbox.piece(&state, usize::MAX);
        // A pass cut after window 2, then window 1 closed behind it.
        for window in 2..=3 {
            state.windows.insert(window, titled("y"));
            outbox.stale(Changed::Window(window));
        }
        let window_bytes = wire_bytes(&super::window_event(2, &titled("y")));
        assert_eq!(
            outbox.piece(&state, window_bytes).len(),
            2,
            "window 2 and done"
        );
        state.windows.remove(&1);
        outbox.closed(1);
        assert_eq!(
            lines(&outbox.piece(&state, usize::MAX)),
            ["window 3 \"org.example.App\" \"y\" 0", "done"]
        );
        // The next pass: the close; window 4 shown; the focus told, the
        // overview cut off by the piece's end.
        state.windows.insert(4, titled("x"));
        outbox.stale(Changed::Window(4));
        state.focus = 4;
        outbox.stale(Changed::Focus);
        state.overview = true;
        state.progress = 128;
        outbox.stale(Changed::Overview);
        let budget = wire_bytes(&Event::WindowClosed { window: 1 })
            + wire_bytes(&super::window_event(4, &titled("x")))
            + wire_bytes(&Event::Focus { window: 4 });
        assert_eq!(
            lines(&outbox.piece(&state, budget)),
            [
                "closed 1",
                "window 4 \"org.example.App\" \"x\" 0",
                "focus 4",
                "done"
            ]
        );
        assert_eq!(
            lines(&outbox.piece(&state, budget)),
            ["overview 1 0.5", "done"]
        );
        assert!(!outbox.is_waiting());
    }

    /// Verifies: R22.36. Technique: state-transition. Oracle: specification.
    ///
    /// A component that reads nothing -- every component behind the lock
    /// -- while a window is shown and gone again unread, a thousand times,
    /// then a window it knows gone: what is stale is the window it knows
    /// alone, and all it is told is that window's close.
    #[test]
    fn a_component_that_reads_nothing_holds_no_window_it_never_knew() {
        let mut state = State::new();
        state.windows.insert(1, titled("known"));
        let mut outbox = Outbox::whole(&state);
        let _whole = outbox.piece(&state, usize::MAX);
        for window in 2..=1001 {
            state.windows.insert(window, titled("unread"));
            outbox.stale(Changed::Window(window));
            state.windows.remove(&window);
            outbox.closed(window);
        }
        assert!(!outbox.is_waiting());
        state.windows.remove(&1);
        outbox.closed(1);
        assert_eq!(outbox.stale.windows, BTreeSet::from([1]));
        assert_eq!(
            lines(&outbox.piece(&state, usize::MAX)),
            ["closed 1", "done"]
        );
        assert!(!outbox.is_waiting());
    }

    #[test]
    fn a_pass_ends_however_fast_windows_come() {
        // Liveness of the first pass: one window told a piece, and after
        // each piece a new window shown, numbered past every other, as the
        // compositor numbers them. The pass tells the windows there were
        // when it began and ends; the new ones come in the passes after.
        let mut state = State::new();
        for window in 1..=5 {
            state.windows.insert(window, titled("x"));
        }
        let mut outbox = Outbox::whole(&state);
        let budget = wire_bytes(&super::window_event(1, &titled("x")));
        let mut told = Vec::new();
        let mut next = 6;
        while !told.contains(&"done".to_owned()) {
            assert!(next < 20, "the pass never ended: {told:?}");
            told.extend(lines(&outbox.piece(&state, budget)));
            state.windows.insert(next, titled("x"));
            outbox.stale(Changed::Window(next));
            next += 1;
        }
        let windows: Vec<&String> = told
            .iter()
            .filter(|line| line.starts_with("window "))
            .collect();
        assert_eq!(windows.len(), 5, "{told:?}");
        assert!(windows.iter().all(|line| !line.starts_with("window 6 ")));
        // The rest, told once the desktop is still.
        let mut rest = Vec::new();
        while outbox.is_waiting() {
            rest.extend(lines(&outbox.piece(&state, budget)));
        }
        let shown: BTreeSet<&str> = rest
            .iter()
            .filter_map(|line| line.strip_prefix("window "))
            .filter_map(|line| line.split(' ').next())
            .collect();
        let expected: Vec<String> = (6..next).map(|window| window.to_string()).collect();
        assert_eq!(shown, expected.iter().map(String::as_str).collect());
    }

    mod properties {
        //! Model-based: an outbox driven through every interleaving of
        //! changes and pieces of any budget, against a component that
        //! applies each group at its `done`.

        use proptest::prelude::*;

        use super::super::{Changed, Outbox, State, wire_bytes};
        use super::{BTreeMap, BTreeSet, Event, line, titled};
        use crate::shell::Switching;

        /// One step: a change of the state, or a piece told.
        #[derive(Debug, Clone)]
        enum Step {
            Shown(u32, usize),
            Closed(u32),
            Focus(u32),
            Overview(bool, bool, i32),
            Workspaces(u32, u32, i32),
            Switcher(Vec<u32>),
            /// The close dialog shown over the window of this number, 0
            /// none.
            CloseDialog(u32),
            Captions(Vec<u32>),
            Piece(usize),
        }

        fn step() -> impl Strategy<Value = Step> {
            let window = 1..=12_u32;
            prop_oneof![
                3 => (window.clone(), 0..4_usize).prop_map(|(window, title)| Step::Shown(window, title)),
                1 => window.clone().prop_map(Step::Closed),
                1 => (0..=12_u32).prop_map(Step::Focus),
                1 => (any::<bool>(), any::<bool>(), 0..=256_i32)
                    .prop_map(|(shown, dragging, progress)| Step::Overview(shown, dragging, progress)),
                1 => (1..4_u32, 0..3_u32, 0..768_i32)
                    .prop_map(|(count, active, position)| Step::Workspaces(count, active, position)),
                1 => prop::collection::vec(window.clone(), 0..4).prop_map(Step::Switcher),
                1 => (0..=12_u32).prop_map(Step::CloseDialog),
                1 => prop::collection::vec(window, 0..4).prop_map(Step::Captions),
                4 => (1..400_usize).prop_map(Step::Piece),
            ]
        }

        /// What the component knows: what it applied at each `done`.
        #[derive(Debug, PartialEq, Eq, Default)]
        struct View {
            windows: BTreeMap<u32, String>,
            values: BTreeMap<&'static str, String>,
        }

        /// The component: its view, the group it holds, and how many
        /// groups it applied.
        #[derive(Debug, Default)]
        struct Component {
            view: View,
            group: Vec<Event>,
            groups: usize,
        }

        impl Component {
            /// Takes `piece`: each event naming a window known, and at
            /// each `done` the group applied whole, each window and value
            /// in it once.
            fn take(&mut self, piece: Vec<Event>, state: &State) -> Result<(), TestCaseError> {
                for event in piece {
                    if !matches!(event, Event::Done) {
                        // A window named by the focus or the switcher is
                        // one the component knows, as it is told
                        // it -- or one the state does not tell of then.
                        let named: Vec<u32> = match &event {
                            Event::Focus { window } | Event::CloseDialog { window }
                                if *window != 0 =>
                            {
                                vec![*window]
                            }
                            Event::Switcher { windows, .. } => windows
                                .as_chunks::<4>()
                                .0
                                .iter()
                                .map(|bytes| u32::from_ne_bytes(*bytes))
                                .collect(),
                            Event::Captions { windows } => windows
                                .as_chunks::<8>()
                                .0
                                .iter()
                                .map(|bytes| {
                                    u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
                                })
                                .collect(),
                            _ => Vec::new(),
                        };
                        for window in named {
                            let known = self.view.windows.contains_key(&window)
                                || self.group.iter().any(|told| {
                                    matches!(told, Event::Window { window: shown, .. } if *shown == window)
                                });
                            prop_assert!(
                                known || !state.windows.contains_key(&window),
                                "{} names window {} before it is told",
                                line(&event),
                                window
                            );
                        }
                        self.group.push(event);
                        continue;
                    }
                    let mut keys = BTreeSet::new();
                    for event in std::mem::take(&mut self.group) {
                        let told = line(&event);
                        let key = match &event {
                            Event::Window { window, .. } | Event::WindowClosed { window } => {
                                format!("window {window}")
                            }
                            _ => told.split(' ').next().unwrap_or_default().to_owned(),
                        };
                        prop_assert!(keys.insert(key), "twice in one group: {}", told);
                        self.apply(&event, told);
                    }
                    self.groups += 1;
                }
                Ok(())
            }

            fn apply(&mut self, event: &Event, told: String) {
                let view = &mut self.view;
                match event {
                    Event::Window { window, .. } => {
                        view.windows.insert(*window, told);
                    }
                    Event::WindowClosed { window } => {
                        view.windows.remove(window);
                    }
                    Event::Workspaces { .. } => {
                        view.values.insert("workspaces", told);
                    }
                    Event::Focus { window } => {
                        view.values.insert("focus", window.to_string());
                    }
                    Event::Overview { .. } => {
                        view.values.insert("overview", told);
                    }
                    Event::Switcher { .. } => {
                        view.values.insert("switcher", told);
                    }
                    Event::CloseDialog { window } => {
                        view.values.insert("close", window.to_string());
                    }
                    Event::Captions { .. } => {
                        view.values.insert("captions", told);
                    }
                    Event::Done => {}
                }
            }
        }

        /// The view a component that knows `state` holds.
        fn known(state: &State) -> View {
            View {
                windows: state
                    .windows
                    .iter()
                    .map(|(window, shown)| {
                        (
                            *window,
                            line(&super::super::super::window_event(*window, shown)),
                        )
                    })
                    .collect(),
                values: BTreeMap::from([
                    ("workspaces", line(&super::super::workspaces_event(state))),
                    ("focus", state.focus.to_string()),
                    ("overview", line(&super::super::overview_event(state))),
                    (
                        "switcher",
                        line(&super::super::super::switcher_event(&state.switching)),
                    ),
                    ("close", state.close_dialog.to_string()),
                    (
                        "captions",
                        line(&super::super::super::captions_event(&state.captions)),
                    ),
                ]),
            }
        }

        /// `step` applied to `state` and marked in `outbox`; a piece
        /// handed to `component`, held to its budget.
        fn run(
            step: Step,
            state: &mut State,
            outbox: &mut Outbox,
            component: &mut Component,
        ) -> Result<(), TestCaseError> {
            match step {
                Step::Shown(window, title) => {
                    state
                        .windows
                        .insert(window, titled(&"t".repeat(title * 40)));
                    outbox.stale(Changed::Window(window));
                }
                Step::Closed(window) => {
                    if state.windows.remove(&window).is_some() {
                        outbox.closed(window);
                    }
                }
                Step::Focus(window) => {
                    state.focus = window;
                    outbox.stale(Changed::Focus);
                }
                Step::Overview(shown, dragging, progress) => {
                    state.overview = shown;
                    state.dragging = dragging;
                    state.progress = progress;
                    outbox.stale(Changed::Overview);
                }
                Step::Workspaces(count, active, position) => {
                    state.workspaces = (count, active);
                    state.position = position;
                    outbox.stale(Changed::Workspaces);
                }
                Step::Switcher(windows) => {
                    state.switching = Switching { windows, chosen: 0 };
                    outbox.stale(Changed::Switcher);
                }
                Step::CloseDialog(window) => {
                    state.close_dialog = window;
                    outbox.stale(Changed::CloseDialog);
                }
                Step::Captions(windows) => {
                    state.captions = windows
                        .into_iter()
                        .map(|window| (window, 40 + window))
                        .collect();
                    outbox.stale(Changed::Captions);
                }
                Step::Piece(budget) => {
                    let piece = outbox.piece(state, budget);
                    let sent: Vec<&Event> = piece
                        .iter()
                        .filter(|event| !matches!(event, Event::Done))
                        .collect();
                    let bytes: usize = sent.iter().map(|event| wire_bytes(event)).sum();
                    prop_assert!(
                        sent.len() <= 1 || bytes <= budget,
                        "{} bytes past {}",
                        bytes,
                        budget
                    );
                    component.take(piece, state)?;
                }
            }
            // Nothing lost: every window of the state is known or stale.
            for window in state.windows.keys() {
                prop_assert!(
                    outbox.windows.contains(window) || outbox.stale.windows.contains(window)
                );
            }
            // Bounded: every window stale is the state's, or one the
            // component knows, to be told closed.
            for window in &outbox.stale.windows {
                prop_assert!(state.windows.contains_key(window) || outbox.windows.contains(window));
            }
            Ok(())
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn a_component_comes_to_know_the_state_whatever_changed_and_however_little_it_took(
                initial in prop::collection::vec((1..=12_u32, 0..4_usize), 0..12),
                steps in prop::collection::vec(step(), 0..80),
            ) {
                let mut state = State::new();
                for (window, title) in initial {
                    state.windows.insert(window, titled(&"t".repeat(title * 40)));
                }
                let mut outbox = Outbox::whole(&state);
                let mut component = Component::default();
                for step in steps {
                    run(step, &mut state, &mut outbox, &mut component)?;
                }
                // Told on with the smallest budget, one event a piece, the
                // component comes to know the state in a bounded number of
                // pieces: two passes over what there is.
                let bound = 2 * (2 * state.windows.len() + 12 + 2 * 12 + 6) + 5;
                let mut pieces = 0;
                while outbox.is_waiting() {
                    prop_assert!(pieces < bound, "not told everything in {} pieces", bound);
                    run(Step::Piece(1), &mut state, &mut outbox, &mut component)?;
                    pieces += 1;
                }
                prop_assert!(component.group.is_empty(), "a group left open");
                prop_assert!(component.groups >= 1, "the whole state closed by a done");
                prop_assert_eq!(&component.view, &known(&state));
            }
        }
    }
}
