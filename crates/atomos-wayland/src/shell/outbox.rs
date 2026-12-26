// SPDX-License-Identifier: Apache-2.0

//! What one component of the shell has been told, what it has still to be
//! told, and the pieces it is told in.
//!
//! A component is told the state, never a history of it. Each thing that
//! changes -- a window, a window's slot, the workspaces, the focus, the
//! overview, the switcher, the close dialog -- is marked stale in every
//! component's outbox, and once a component's connection has room, the next
//! piece tells it the newest state of what is stale, in one order: the
//! windows by number, then their slots by number, then the five values.
//! What a component has not read yet is never queued, so a component that
//! reads slowly costs the compositor what the state holds and no more,
//! however much changed: a window whose title changed a thousand times
//! while it waited is told once, as it is then. Mosh's State
//! Synchronization Protocol (Winstein and Balakrishnan, USENIX ATC 2012)
//! keeps a terminal's screen so over a slow network: the newest state, sent
//! as the reader can take it, never the frames between.
//!
//! One pass over the stale -- windows, slots, values -- may take several
//! pieces, each [`super::PIECE_BYTES`] at the most. A component bound is
//! told the whole state in one such pass, closed by one `done` at its end,
//! as the protocol promises; what changed meanwhile of what the pass has
//! told already is told in the groups after it, so that the pass ends
//! however fast the desktop changes. Bound since, each piece is a group
//! of its own, closed by `done` -- but where it ends among the overview's
//! slots, which are one layout, applied whole: that group goes on into the
//! next piece. The slots a pass tells are the layout the state held when
//! the pass came to them, kept until the last is told, so that a group
//! carries one layout and never the halves of two: a layout laid out anew
//! while they are told is the next group's. Within a group each window,
//! slot and value is told once.
//!
//! A component is never told of a window the state holds before that
//! window: a slot, the focus or the switcher's entries that name a window
//! not told to it yet wait, stale, until that window is told, which the
//! next pass does first. A window the state does not hold -- one past the
//! bounds, `super::Untold` -- is named as the compositor names it: the
//! components' model takes the number of a window it does not know for
//! none (`atomos-shell-model`'s `Desktop::focus`).

use std::collections::{BTreeMap, BTreeSet};

use atomos_wayland_protocols::atomos_shell::server::atomos_shell_v1::Event;

use super::{Area, Switching, Window, slot_event, switcher_event, window_event};

/// The state the components are to know.
#[derive(Debug)]
pub(super) struct State {
    /// The windows told, by number.
    pub(super) windows: BTreeMap<u32, Window>,
    /// Where the overview shows each told window, by its number.
    pub(super) slots: BTreeMap<u32, Area>,
    /// How many workspaces there are, and the active one's index.
    pub(super) workspaces: (u32, u32),
    /// The window with the focus, 0 none.
    pub(super) focus: u32,
    /// Whether the overview is shown.
    pub(super) overview: bool,
    /// The switcher's entries and choice.
    pub(super) switching: Switching,
    /// The window the close dialog is shown over, 0 none.
    pub(super) close_dialog: u32,
}

impl State {
    /// No windows, one workspace, the active one, and nothing shown.
    pub(super) fn new() -> Self {
        Self {
            windows: BTreeMap::new(),
            slots: BTreeMap::new(),
            workspaces: (1, 0),
            focus: 0,
            overview: false,
            switching: Switching::default(),
            close_dialog: 0,
        }
    }
}

/// One thing of the state that changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Changed {
    /// The window of this number: shown, changed or gone.
    Window(u32),
    /// The slot of the window of this number.
    Slot(u32),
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
}

/// What one component knows, what it has still to be told, and where its
/// next piece begins.
#[derive(Debug)]
pub(super) struct Outbox {
    /// The windows it was told of and not told closed.
    windows: BTreeSet<u32>,
    /// The windows it was told a slot of and not told it lost.
    slots: BTreeSet<u32>,
    /// What changed since it was told.
    stale: Stale,
    /// The slots the pass tells, by their windows' numbers, as the state
    /// held them when the pass came to the slots: an area, or none for a
    /// slot the window lost. Empty outside the pass's slots.
    layout: BTreeMap<u32, Option<Area>>,
    /// Where in the pass the next piece begins.
    cursor: Cursor,
    /// Whether a group was begun and not yet closed by `done`.
    open: bool,
    /// Whether it is in its first pass: told the whole state, which one
    /// `done` closes at the pass's end.
    whole: bool,
}

/// What changed since a component was told: the windows and slots by
/// number, and of the five values, in the order told -- the workspaces,
/// the focus, the overview, the switcher, the close dialog -- each that
/// did.
#[derive(Debug, Default)]
struct Stale {
    windows: BTreeSet<u32>,
    slots: BTreeSet<u32>,
    values: [bool; 5],
}

impl Stale {
    /// Whether nothing is stale.
    fn is_empty(&self) -> bool {
        self.windows.is_empty() && self.slots.is_empty() && !self.values.contains(&true)
    }
}

/// Where in a pass the next piece begins: at its start; at the first stale
/// window of a number from `from` to `to`, the last stale when the pass
/// began; at the first slot of the layout the pass tells
/// ([`Outbox::layout`]); or at the value of the index held among the five.
/// A pass goes forward only, so that nothing it told is told again in it,
/// and ends: a window shown while it goes is numbered past every other
/// (`to`), and waits for the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cursor {
    Start,
    Windows { from: u32, to: u32 },
    Slots,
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
            slots: BTreeSet::new(),
            stale: Stale {
                windows: state.windows.keys().copied().collect(),
                slots: state.slots.keys().copied().collect(),
                values: [true; 5],
            },
            layout: BTreeMap::new(),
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
            Changed::Slot(window) => {
                stale.slots.insert(window);
            }
            Changed::Workspaces => stale.values[0] = true,
            Changed::Focus => stale.values[1] = true,
            Changed::Overview => stale.values[2] = true,
            Changed::Switcher => stale.values[3] = true,
            Changed::CloseDialog => stale.values[4] = true,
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
        // the whole state, at the end of a piece too -- but among the slots,
        // which are one layout.
        let closes = open && (ended || !(self.whole || self.cursor == Cursor::Slots));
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
                    None => self.lay_out(state),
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
                    self.lay_out(state);
                }
                Cursor::Slots => {
                    while let Some((&window, &area)) = self.layout.first_key_value() {
                        let event = slot_event(window, area.unwrap_or_default());
                        if !piece.fits(&event) {
                            return false;
                        }
                        piece.push(event);
                        self.layout.remove(&window);
                        if area.is_some() {
                            self.slots.insert(window);
                        } else {
                            self.slots.remove(&window);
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
                // A window told closed takes its slot with it.
                self.windows.remove(&window);
                self.slots.remove(&window);
            }
        }
        self.stale.windows.remove(&window);
        true
    }

    /// The pass comes to the slots: the layout it tells taken from `state`
    /// now ([`Self::layout`]), each stale slot as it is there where its
    /// window is known to the component -- its area, or none where it lost
    /// the one the component knew -- and no longer stale. A slot of a
    /// window gone and never told is dropped; one of a window not told
    /// yet, shown or closed, waits for it, stale.
    fn lay_out(&mut self, state: &State) {
        let windows: Vec<u32> = self.stale.slots.iter().copied().collect();
        for window in windows {
            let known = self.windows.contains(&window);
            if state.windows.contains_key(&window) != known {
                continue;
            }
            self.stale.slots.remove(&window);
            let area = state.slots.get(&window).copied();
            if known && (area.is_some() || self.slots.contains(&window)) {
                self.layout.insert(window, area);
            }
        }
        self.cursor = Cursor::Slots;
    }

    /// Tells the values that are stale, from the one of index `from` on:
    /// the workspaces, the focus, the overview, the switcher and the close
    /// dialog, in that order; the focus, the switcher and the close dialog
    /// wait while they name a window not told the component yet. False
    /// where the piece is full, the cursor on the value it ends before.
    fn tell_values(&mut self, state: &State, piece: &mut Piece, from: usize) -> bool {
        let unknown =
            |window: &u32| state.windows.contains_key(window) && !self.windows.contains(window);
        let focus_waits = unknown(&state.focus);
        let switcher_waits = state.switching.windows.iter().any(unknown);
        let close_dialog_waits = unknown(&state.close_dialog);
        let (count, active) = state.workspaces;
        let values = [
            (false, Event::Workspaces { count, active }),
            (
                focus_waits,
                Event::Focus {
                    window: state.focus,
                },
            ),
            (
                false,
                Event::Overview {
                    shown: u32::from(state.overview),
                },
            ),
            (switcher_waits, switcher_event(&state.switching)),
            (
                close_dialog_waits,
                Event::CloseDialog {
                    window: state.close_dialog,
                },
            ),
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
                2 * WORD + string(app_id.as_str()) + string(title.as_str())
            }
            Event::WindowClosed { .. }
            | Event::Focus { .. }
            | Event::Overview { .. }
            | Event::CloseDialog { .. } => WORD,
            Event::Workspaces { .. } => 2 * WORD,
            Event::Slot { .. } => 5 * WORD,
            Event::Switcher { windows, .. } => WORD + padded(windows.len()) + WORD,
            Event::Done => 0,
        }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_wayland_protocols::WireString;
    use atomos_wayland_protocols::atomos_shell::server::atomos_shell_v1::Event;

    use super::{Changed, Outbox, State, wire_bytes};
    use crate::shell::{Area, Switching, Window};

    /// An event as a line, the protocol's words: comparable, and readable
    /// where a test fails.
    fn line(event: &Event) -> String {
        match event {
            Event::Window {
                window,
                app_id,
                title,
                workspace,
            } => format!("window {window} {app_id:?} {title:?} {workspace}"),
            Event::WindowClosed { window } => format!("closed {window}"),
            Event::Focus { window } => format!("focus {window}"),
            Event::Overview { shown } => format!("overview {shown}"),
            Event::Workspaces { count, active } => format!("workspaces {count} {active}"),
            Event::Slot {
                window,
                x,
                y,
                width,
                height,
            } => format!("slot {window} {x},{y} {width}x{height}"),
            Event::Switcher { windows, chosen } => format!("switcher {windows:?} {chosen}"),
            Event::CloseDialog { window } => format!("close dialog {window}"),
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
        }
    }

    const AREA: Area = Area {
        x: 1,
        y: 2,
        width: 30,
        height: 40,
    };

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
        };
        assert_eq!(wire_bytes(&window), 8 + 4 + (4 + 4) + (4 + 8) + 4);
        let empty = Event::Window {
            window: 1,
            app_id: WireString::literal(""),
            title: WireString::literal(""),
            workspace: 0,
        };
        assert_eq!(wire_bytes(&empty), 8 + 4 + (4 + 4) + (4 + 4) + 4);
        assert_eq!(wire_bytes(&Event::WindowClosed { window: 3 }), 12);
        assert_eq!(wire_bytes(&Event::Focus { window: 3 }), 12);
        assert_eq!(wire_bytes(&Event::Overview { shown: 1 }), 12);
        assert_eq!(wire_bytes(&Event::CloseDialog { window: 3 }), 12);
        assert_eq!(
            wire_bytes(&Event::Workspaces {
                count: 2,
                active: 1
            }),
            16
        );
        assert_eq!(
            wire_bytes(&Event::Slot {
                window: 1,
                x: 0,
                y: 0,
                width: 1,
                height: 1
            }),
            28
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
        assert_eq!(wire_bytes(&Event::Done), 8);
    }

    #[test]
    fn the_whole_state_is_told_in_pieces_of_the_budget_and_closed_by_one_done() {
        // State transitions of a first pass cut by a budget of two windows'
        // events: windows, then a slot, then the values; one done, at the end.
        let mut state = State::new();
        for window in 1..=5 {
            state.windows.insert(window, titled("x"));
        }
        state.slots.insert(2, AREA);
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
        state.windows.insert(5, titled("five"));
        outbox.stale(Changed::Window(5));
        let third = lines(&outbox.piece(&state, budget));
        assert_eq!(
            third,
            [
                "window 5 \"org.example.App\" \"five\" 0",
                "slot 2 1,2 30x40",
            ]
        );
        let fourth = lines(&outbox.piece(&state, budget));
        assert_eq!(
            fourth,
            [
                "workspaces 1 0",
                "focus 5",
                "overview 0",
                "switcher [] 0",
                "close dialog 0",
                "done"
            ]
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
    fn once_told_each_piece_closes_a_group_but_among_the_slots() {
        // Boundary of a piece's end: in the windows, a group closes there;
        // among the slots, the layout's group goes on into the next piece.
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
        for window in 1..=4 {
            state.slots.insert(window, AREA);
            outbox.stale(Changed::Slot(window));
        }
        let slot = wire_bytes(&super::slot_event(1, AREA));
        let first = lines(&outbox.piece(&state, 3 * slot));
        assert_eq!(first.len(), 3);
        assert!(first.iter().all(|line| line.starts_with("slot ")));
        let rest = lines(&outbox.piece(&state, 3 * slot));
        assert_eq!(rest, ["slot 4 1,2 30x40", "done"]);
    }

    #[test]
    fn a_layout_cut_by_a_piece_s_end_is_told_whole_as_it_was_and_the_new_one_after() {
        // State transition of the overview's layout against a piece's end:
        // a layout of four slots cut after the third, and every slot laid
        // out anew before the next piece. The group closes with the fourth
        // slot of the layout it began with, so that the component applies
        // one layout and never two halves of two; the new layout is the
        // next group. Oracle: the layouts the state held.
        let mut state = State::new();
        for window in 1..=4 {
            state.windows.insert(window, titled("x"));
        }
        let mut outbox = Outbox::whole(&state);
        let _whole = outbox.piece(&state, usize::MAX);
        let laid_out = |state: &mut State, outbox: &mut Outbox, x: i32| {
            for window in 1..=4 {
                state.slots.insert(window, Area { x, ..AREA });
                outbox.stale(Changed::Slot(window));
            }
        };
        laid_out(&mut state, &mut outbox, 1);
        let slot = wire_bytes(&super::slot_event(1, AREA));
        assert_eq!(
            lines(&outbox.piece(&state, 3 * slot)),
            ["slot 1 1,2 30x40", "slot 2 1,2 30x40", "slot 3 1,2 30x40"]
        );
        laid_out(&mut state, &mut outbox, 9);
        assert_eq!(
            lines(&outbox.piece(&state, 3 * slot)),
            ["slot 4 1,2 30x40", "done"]
        );
        assert_eq!(
            lines(&outbox.piece(&state, usize::MAX)),
            [
                "slot 1 9,2 30x40",
                "slot 2 9,2 30x40",
                "slot 3 9,2 30x40",
                "slot 4 9,2 30x40",
                "done"
            ]
        );
        assert!(!outbox.is_waiting());
    }

    #[test]
    fn a_reference_to_a_window_not_told_waits_for_it() {
        // A window whose number comes before where the pass stands -- a
        // number given again after u32::MAX -- shown while the pass goes on,
        // with its slot, the focus, the switcher's entry and the close dialog
        // naming it: none of them told before it.
        let mut state = State::new();
        state.windows.insert(10, titled("ten"));
        state.windows.insert(20, titled("twenty"));
        let mut outbox = Outbox::whole(&state);
        let budget = wire_bytes(&super::window_event(10, &titled("ten")));
        let _ten = outbox.piece(&state, budget);
        state.windows.insert(5, titled("five"));
        outbox.stale(Changed::Window(5));
        state.slots.insert(5, AREA);
        outbox.stale(Changed::Slot(5));
        state.focus = 5;
        outbox.stale(Changed::Focus);
        state.switching = Switching {
            windows: vec![5, 20],
            chosen: 0,
        };
        outbox.stale(Changed::Switcher);
        state.close_dialog = 5;
        outbox.stale(Changed::CloseDialog);
        let rest = lines(&outbox.piece(&state, usize::MAX));
        assert_eq!(
            rest,
            [
                "window 20 \"org.example.App\" \"twenty\" 0",
                "workspaces 1 0",
                "overview 0",
                "done",
            ]
        );
        let next = lines(&outbox.piece(&state, usize::MAX));
        assert_eq!(
            next,
            [
                "window 5 \"org.example.App\" \"five\" 0",
                "slot 5 1,2 30x40",
                "focus 5",
                "switcher [5, 0, 0, 0, 20, 0, 0, 0] 0",
                "close dialog 5",
                "done",
            ]
        );
    }

    #[test]
    fn a_slot_waits_for_its_window_and_goes_with_its_close() {
        // State transitions of a slot against its window's: the window
        // closed behind the pass, its slot waiting for the close; the close
        // told, the slot gone with it unsaid; a slot set and taken away
        // before it was told, never said; and the values cut by the piece's
        // end, the rest told next.
        let mut state = State::new();
        for window in 1..=3 {
            state.windows.insert(window, titled("x"));
            state.slots.insert(window, AREA);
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
        state.slots.remove(&1);
        outbox.stale(Changed::Window(1));
        outbox.stale(Changed::Slot(1));
        assert_eq!(
            lines(&outbox.piece(&state, usize::MAX)),
            ["window 3 \"org.example.App\" \"y\" 0", "done"]
        );
        // The next pass: the close, which takes the slot; window 4 shown,
        // its slot set and taken away before it was told; the focus told,
        // the overview cut off by the piece's end.
        state.windows.insert(4, titled("x"));
        outbox.stale(Changed::Window(4));
        outbox.stale(Changed::Slot(4));
        state.focus = 4;
        outbox.stale(Changed::Focus);
        state.overview = true;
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
        assert_eq!(lines(&outbox.piece(&state, budget)), ["overview 1", "done"]);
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
        use super::{AREA, BTreeMap, BTreeSet, Event, line, titled};
        use crate::shell::{Area, Switching};

        /// One step: a change of the state, or a piece told.
        #[derive(Debug, Clone)]
        enum Step {
            Shown(u32, usize),
            Closed(u32),
            Slot(u32, bool),
            Focus(u32),
            Overview(bool),
            Workspaces(u32, u32),
            Switcher(Vec<u32>),
            /// The close dialog shown over the window of this number, 0
            /// none.
            CloseDialog(u32),
            /// The overview laid out anew: every window's slot moved to
            /// the column of this generation.
            Layout(i32),
            Piece(usize),
        }

        fn step() -> impl Strategy<Value = Step> {
            let window = 1..=12_u32;
            prop_oneof![
                3 => (window.clone(), 0..4_usize).prop_map(|(window, title)| Step::Shown(window, title)),
                1 => window.clone().prop_map(Step::Closed),
                1 => (window.clone(), any::<bool>()).prop_map(|(window, slotted)| Step::Slot(window, slotted)),
                1 => (0..=12_u32).prop_map(Step::Focus),
                1 => any::<bool>().prop_map(Step::Overview),
                1 => (1..4_u32, 0..3_u32).prop_map(|(count, active)| Step::Workspaces(count, active)),
                1 => prop::collection::vec(window, 0..4).prop_map(Step::Switcher),
                1 => (0..=12_u32).prop_map(Step::CloseDialog),
                1 => (2..64_i32).prop_map(Step::Layout),
                4 => (1..400_usize).prop_map(Step::Piece),
            ]
        }

        /// What the component knows: what it applied at each `done`.
        #[derive(Debug, PartialEq, Eq, Default)]
        struct View {
            windows: BTreeMap<u32, String>,
            slots: BTreeMap<u32, String>,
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
            /// each `done` the group applied whole, each window, slot and
            /// value in it once, its slots those of one layout the state
            /// held (`layouts`, every one since the start), and every slot
            /// one of a window known.
            fn take(
                &mut self,
                piece: Vec<Event>,
                state: &State,
                layouts: &[BTreeMap<u32, Area>],
            ) -> Result<(), TestCaseError> {
                for event in piece {
                    if !matches!(event, Event::Done) {
                        // A window named by the focus, a slot or the
                        // switcher is one the component knows, as it is told
                        // it -- or one the state does not tell of then.
                        let named: Vec<u32> = match &event {
                            Event::Focus { window } | Event::CloseDialog { window }
                                if *window != 0 =>
                            {
                                vec![*window]
                            }
                            Event::Slot { window, .. } => vec![*window],
                            Event::Switcher { windows, .. } => windows
                                .as_chunks::<4>()
                                .0
                                .iter()
                                .map(|bytes| u32::from_ne_bytes(*bytes))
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
                    let laid_out: BTreeMap<u32, Option<Area>> = self
                        .group
                        .iter()
                        .filter_map(|event| match event {
                            Event::Slot {
                                window,
                                x,
                                y,
                                width,
                                height,
                            } => Some((
                                *window,
                                (*width != 0 && *height != 0).then_some(Area {
                                    x: *x,
                                    y: *y,
                                    width: *width,
                                    height: *height,
                                }),
                            )),
                            _ => None,
                        })
                        .collect();
                    prop_assert!(
                        layouts.iter().any(|layout| laid_out
                            .iter()
                            .all(|(window, area)| layout.get(window) == area.as_ref())),
                        "the slots of one group are of no one layout: {:?}",
                        laid_out
                    );
                    let mut keys = BTreeSet::new();
                    for event in std::mem::take(&mut self.group) {
                        let told = line(&event);
                        let key = match &event {
                            Event::Window { window, .. } | Event::WindowClosed { window } => {
                                format!("window {window}")
                            }
                            Event::Slot { window, .. } => format!("slot {window}"),
                            _ => told.split(' ').next().unwrap_or_default().to_owned(),
                        };
                        prop_assert!(keys.insert(key), "twice in one group: {}", told);
                        self.apply(&event, told);
                    }
                    for window in self.view.slots.keys() {
                        prop_assert!(
                            self.view.windows.contains_key(window),
                            "a slot of {} unknown",
                            window
                        );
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
                        view.slots.remove(window);
                    }
                    Event::Slot {
                        window,
                        width,
                        height,
                        ..
                    } if *width == 0 || *height == 0 => {
                        view.slots.remove(window);
                    }
                    Event::Slot { window, .. } => {
                        view.slots.insert(*window, told);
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
                    Event::Done => {}
                }
            }
        }

        /// The view a component that knows `state` holds.
        fn known(state: &State) -> View {
            let (count, active) = state.workspaces;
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
                slots: state
                    .slots
                    .iter()
                    .map(|(window, area)| {
                        (
                            *window,
                            line(&super::super::super::slot_event(*window, *area)),
                        )
                    })
                    .collect(),
                values: BTreeMap::from([
                    ("workspaces", line(&Event::Workspaces { count, active })),
                    ("focus", state.focus.to_string()),
                    (
                        "overview",
                        line(&Event::Overview {
                            shown: u32::from(state.overview),
                        }),
                    ),
                    (
                        "switcher",
                        line(&super::super::super::switcher_event(&state.switching)),
                    ),
                    ("close", state.close_dialog.to_string()),
                ]),
            }
        }

        /// `step` applied to `state` and marked in `outbox`, the layout
        /// it leaves kept in `layouts` where it is new; a piece handed to
        /// `component`, held to its budget.
        fn run(
            step: Step,
            state: &mut State,
            outbox: &mut Outbox,
            component: &mut Component,
            layouts: &mut Vec<BTreeMap<u32, Area>>,
        ) -> Result<(), TestCaseError> {
            match step {
                Step::Shown(window, title) => {
                    state
                        .windows
                        .insert(window, titled(&"t".repeat(title * 40)));
                    outbox.stale(Changed::Window(window));
                }
                Step::Closed(window) => {
                    if state.slots.remove(&window).is_some() {
                        outbox.stale(Changed::Slot(window));
                    }
                    if state.windows.remove(&window).is_some() {
                        outbox.stale(Changed::Window(window));
                    }
                }
                Step::Slot(window, slotted) => {
                    if state.windows.contains_key(&window) {
                        if slotted {
                            state.slots.insert(window, AREA);
                        } else {
                            state.slots.remove(&window);
                        }
                        outbox.stale(Changed::Slot(window));
                    }
                }
                Step::Focus(window) => {
                    state.focus = window;
                    outbox.stale(Changed::Focus);
                }
                Step::Overview(shown) => {
                    state.overview = shown;
                    outbox.stale(Changed::Overview);
                }
                Step::Workspaces(count, active) => {
                    state.workspaces = (count, active);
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
                Step::Layout(column) => {
                    let windows: Vec<u32> = state.windows.keys().copied().collect();
                    for window in windows {
                        state.slots.insert(window, Area { x: column, ..AREA });
                        outbox.stale(Changed::Slot(window));
                    }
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
                    component.take(piece, state, layouts)?;
                }
            }
            if layouts.last() != Some(&state.slots) {
                layouts.push(state.slots.clone());
            }
            // Nothing lost: every window of the state is known or stale.
            for window in state.windows.keys() {
                prop_assert!(
                    outbox.windows.contains(window) || outbox.stale.windows.contains(window)
                );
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
                let mut layouts = vec![state.slots.clone()];
                for step in steps {
                    run(step, &mut state, &mut outbox, &mut component, &mut layouts)?;
                }
                // Told on with the smallest budget, one event a piece, the
                // component comes to know the state in a bounded number of
                // pieces: two passes over what there is, the five values
                // among it.
                let bound = 2 * (2 * state.windows.len() + 12 + 2 * 12 + 5) + 4;
                let mut pieces = 0;
                while outbox.is_waiting() {
                    prop_assert!(pieces < bound, "not told everything in {} pieces", bound);
                    run(Step::Piece(1), &mut state, &mut outbox, &mut component, &mut layouts)?;
                    pieces += 1;
                }
                prop_assert!(component.group.is_empty(), "a group left open");
                prop_assert!(component.groups >= 1, "the whole state closed by a done");
                prop_assert_eq!(&component.view, &known(&state));
            }
        }
    }
}
