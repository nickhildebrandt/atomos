// SPDX-License-Identifier: GPL-3.0-or-later

//! The overview's component, held ready: the overview and its elements --
//! the search, the dock, the workspaces' strip -- come in one frame, the
//! first press of Super after a start as every later one (the owner,
//! 2026-12-29 11:10, on the test laptop: the first press showed them only
//! two to three seconds after the overview).
//!
//! In GNOME the overview is the shell itself: its actors are made as the
//! shell starts, and the frame that opens it lays them out and paints them.
//! Here they are a process of its own, which draws in its own time: a
//! window it showed only as the overview opened made its graphics -- its
//! context, its shaders, its icons, its first layout -- then, at the
//! first opening (on the test laptop the search and the dock came two to
//! three seconds after the overview, the owner saw), and mapped its window
//! again a configure's round trip after every later one. So it is held
//! ready:
//!
//! - **Drawn unseen.** The component shows its window as it starts and
//!   keeps it shown; the compositor hides it while the overview is left
//!   (`Desktop::placed_windows`), where it takes no input and never the
//!   keyboard. Its frame callbacks are answered at each frame of the
//!   primary output, though nobody sees it
//!   ([`Desktop::held_ready`]): the one departure from R22.29's "frame
//!   callbacks only to visible surfaces", for the one surface whose next
//!   showing leaves it no time to draw -- what changes while it is hidden,
//!   an app installed, a scale, the dock's running apps, is drawn before
//!   it is shown. A toolkit that draws only what changed asks for nothing
//!   at rest, and no frame runs while the outputs are dark (R22.30). Its
//!   menus go as the overview is left, so that none keeps the keyboard.
//! - **After the session's first picture.** Its first configure is held
//!   while the handover frame still covers the content, and sent once the
//!   content is revealed (the coordinator's ruling of 2026-12-29 on
//!   finding 2 of the block's review): what it draws as it starts never
//!   takes the processor from the top bar's first frame, which the reveal
//!   waits for. An opening asked meanwhile sends it at once, and awaits
//!   the picture.
//! - **Awaited.** An opening whose component has shown no picture yet --
//!   asked in the moment between the session's first frame and the
//!   component's, or after the component was started again -- waits for
//!   it: the passage starts with the frame that shows its first picture,
//!   as the session awaits its bar (`bar`), so that no frame shows the
//!   overview without it. At most [`OVERVIEW_AWAITED_US`]: past it, the
//!   overview opens without the component and says so
//!   (`compositor-overview-late`). A component that is not connected at
//!   all is not awaited, as there is nothing to wait for. What is typed
//!   meanwhile is the component's: held in order, keys and modifiers, and
//!   handed to it once it has the keyboard, so that every letter typed
//!   after Super reaches its search, those before its first frame too (the
//!   coordinator, 2026-12-29: of "filesgrid" typed at once only "d"
//!   arrived); a press is no one's, as nothing of the overview is seen
//!   yet.
//! - **Held for the component alone.** What is held was typed for the
//!   component, and reaches nothing else: the search's words, a Return
//!   among them, never answer a question that showed meanwhile, and what
//!   is typed into the question is never held. One rule, decided in one
//!   place, asked wherever the keyboard's target is decided
//!   ([`Desktop::typed_follows_the_keyboard`]): the keyboard another's --
//!   a question's, the lock screen's, a popup's, nobody's while the
//!   session is away or the compositor holds it, the windows' once the
//!   overview is left --, or the wait over without the component, or the
//!   room for what is held full, what was held is dropped, wiped, and
//!   nothing more is held in that wait; it is handed on only as the
//!   component takes the keyboard. A choice, said: what was typed for a
//!   target that lost the keyboard is never handed on, so that letters
//!   typed for the search after a question came and went are not either.
//!   No key is left held: a key pressed while held is told to no client,
//!   its release neither; one let go while held goes up where it went
//!   down; one a client was told of before the wait stays that client's,
//!   released to it where the keyboard stays with it; every move of the
//!   keyboard in the wait, at its end and the first after it goes afresh,
//!   so that no surface is told of a key pressed before it took the
//!   keyboard -- save once what was held is handed on: those keys are then
//!   the component's, typed to it, and the keyboard's next move is any
//!   move, a key still down named to whoever takes it as Wayland names it;
//!   and the modifiers the keyboard ended at are told anew to whoever
//!   takes it. Nothing held is said or printed, not even how much
//!   -- only whether anything was.
//! - **Said.** While the compositor's debug detail is on, the component's
//!   first picture drawn unseen is said ([`OVERVIEW_HELD_READY`]) -- the
//!   time from its connection to it is its start's cost --, and each
//!   opening says whether its component's picture was ready or how long it
//!   was awaited ([`OVERVIEW_OPENED`]): debug lines of no catalogue's
//!   message, their texts constants and their facts fields
//!   ([`OverviewSaid`], decision 0352), what the claims of the first
//!   overview after each start judge.

use std::fmt;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_journal::entry::FieldName;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::compositor::COMPOSITOR_OVERVIEW_LATE;
use atomos_secret::Zeroize;
use atomos_wayland::access;
use atomos_wayland::compositor::surface_tree;
use atomos_wayland::seat::Modifiers;
use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::Modifier;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{ObjectId, Resource as _};
use xkbcommon::xkb;

use super::handover::REVEAL_DEADLINE_US;
use super::overview::ANIMATION_US;
use super::shell::ShellSurface;
use super::{Changed, Desktop};
use crate::input::keyboard::Resolution;
use crate::input::milliseconds;

/// How long an opening of the overview awaits its component's first
/// picture before it opens without it: the handover frame's wait for
/// content ([`REVEAL_DEADLINE_US`]), within which a part of the shell that
/// starts at all shows its first picture, as the bar's (`bar`).
pub const OVERVIEW_AWAITED_US: i64 = REVEAL_DEADLINE_US;

/// What the compositor says at debug as the overview's component draws
/// its first picture unseen, held ready: the text a reader of the
/// diagnostic record finds it by (`MESSAGE=`, decision 0352).
pub const OVERVIEW_HELD_READY: &str =
    "the overview's component is held ready: its first picture drawn unseen";

/// What it says at debug of each opening of the overview, how it found
/// its component in its fields ([`OVERVIEW_COMPONENT`],
/// [`OVERVIEW_AWAITED`], [`OVERVIEW_TYPED`]).
pub const OVERVIEW_OPENED: &str = "the overview opened";

/// The field of an opening ([`OVERVIEW_OPENED`]) that says how it found
/// its component: `ready`, `awaited` or `unconnected` ([`Found::word`]).
pub const OVERVIEW_COMPONENT: FieldName = FieldName::new("ATOMOS_OVERVIEW_COMPONENT");

/// The field of an awaited opening that says how long it awaited its
/// component's first picture, in microseconds.
pub const OVERVIEW_AWAITED: FieldName = FieldName::new("ATOMOS_OVERVIEW_AWAITED_USEC");

/// The field of an awaited opening that says whether anything typed
/// meanwhile was held for the component -- never how much, which could
/// tell a password's length.
pub const OVERVIEW_TYPED: FieldName = FieldName::new("ATOMOS_OVERVIEW_TYPED_HELD");

/// What the compositor says at debug of the overview's component held
/// ready (decision 0352): kept until the session takes it
/// ([`Desktop::take_overview_said`]) and says it through
/// `atomos_journal::debug_to`, at the session's detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverviewSaid {
    /// Its first picture drawn unseen while the overview is left
    /// ([`OVERVIEW_HELD_READY`]).
    HeldReady,
    /// The overview opened, its component found as it says ([`OVERVIEW_OPENED`]).
    Opened(Found),
}

/// How an opening of the overview found its component, as it is said at
/// debug ([`OverviewSaid::Opened`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// Its picture was there as the overview was asked for.
    Ready,
    /// Its first picture was awaited for so many microseconds, and
    /// whether anything typed meanwhile was held for it.
    Awaited {
        /// How long, in microseconds.
        waited_us: u64,
        /// Whether key events or modifier changes were held for it.
        typed: bool,
    },
    /// No component was connected to wait for.
    Unconnected,
}

impl Found {
    /// The word its [`OVERVIEW_COMPONENT`] field says.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Awaited { .. } => "awaited",
            Self::Unconnected => "unconnected",
        }
    }
}

impl OverviewSaid {
    /// Its text: a constant, which a reader finds it by.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::HeldReady => OVERVIEW_HELD_READY,
            Self::Opened(_) => OVERVIEW_OPENED,
        }
    }

    /// Its fields, each technical: how an opening found its component,
    /// and how long an awaited one waited and whether it held anything.
    #[must_use]
    pub fn fields(self) -> Vec<Field> {
        match self {
            Self::HeldReady => Vec::new(),
            Self::Opened(found) => {
                let mut fields = vec![Field::new(OVERVIEW_COMPONENT, &Technical(found.word()))];
                if let Found::Awaited { waited_us, typed } = found {
                    fields.push(Field::new(
                        OVERVIEW_AWAITED,
                        &Duration::from_micros(waited_us),
                    ));
                    fields.push(Field::new(OVERVIEW_TYPED, &typed));
                }
                fields
            }
        }
    }
}

/// An opening of the overview that awaits its component's first picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Awaited {
    /// When it was asked for, in microseconds of `CLOCK_MONOTONIC`.
    asked_us: i64,
    /// When it opens without the component.
    until_us: i64,
}

/// The most key events and modifier changes held for the overview's
/// component while an opening awaits it: far more than the
/// [`OVERVIEW_AWAITED_US`] a wait lasts at most hold of a person's typing;
/// at it -- a client of the keyboard's own, typing on no one's behalf --
/// what was held is dropped as at a change of the keyboard's target, and
/// nothing more is held.
const TYPED_HELD: usize = 512;

/// What was typed while an opening awaited its component: no `Debug`, no
/// copy, wiped where it is held ([`Held`]).
pub(super) enum Typed {
    /// A key pressed or released at its time, and what it meant as it
    /// was typed: read from the keyboard's state then, which the keys
    /// after it change.
    Key {
        /// Its time, in microseconds of `CLOCK_MONOTONIC`.
        time_us: i64,
        /// Its code.
        code: u32,
        /// Pressed, or released.
        pressed: bool,
        /// What it meant: its keysyms, modifiers and text.
        resolution: Resolution,
    },
    /// The modifiers changed to these.
    Modifiers(Modifiers),
}

impl Zeroize for Typed {
    fn zeroize(&mut self) {
        match self {
            Self::Key {
                time_us,
                code,
                pressed,
                resolution,
            } => {
                time_us.zeroize();
                code.zeroize();
                pressed.zeroize();
                resolution.text.zeroize();
                resolution.hex_digit = None;
                resolution.keysym = xkb::Keysym::from(xkb::keysyms::KEY_NoSymbol);
                resolution.latin_keysym = xkb::Keysym::from(xkb::keysyms::KEY_NoSymbol);
                resolution.modifiers = Modifier::empty();
                resolution.consumed = Modifier::empty();
            }
            Self::Modifiers(modifiers) => {
                modifiers.depressed.zeroize();
                modifiers.latched.zeroize();
                modifiers.locked.zeroize();
                modifiers.group.zeroize();
            }
        }
    }
}

/// What was typed for the overview's component while an opening awaited
/// it, in order -- a password meant for a question among it, where one
/// showed meanwhile: in a room made once for [`TYPED_HELD`] events, so
/// that it is never moved and leaves no copy behind, wiped whole as it
/// goes (`atomos_secret`'s [`Zeroize`], decision 0156), and never printed.
pub(super) struct Held(Vec<Typed>);

impl Held {
    /// Nothing held yet, its room made.
    fn new() -> Self {
        Self(Vec::with_capacity(TYPED_HELD))
    }

    /// Whether it holds as many as it has room for: [`TYPED_HELD`].
    fn is_full(&self) -> bool {
        self.0.len() >= TYPED_HELD
    }

    /// The modifiers the keyboard ended at as it was held, where they
    /// changed.
    fn last_modifiers(&self) -> Option<Modifiers> {
        self.0.iter().rev().find_map(|typed| match *typed {
            Typed::Modifiers(modifiers) => Some(modifiers),
            Typed::Key { .. } => None,
        })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Held {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Held(withheld)")
    }
}

/// What becomes of what is typed as an opening of the overview awaits its
/// component (the module's "Held for the component alone").
#[derive(Debug, Default)]
pub(super) enum Typing {
    /// No opening awaits its component, nor did one as the keyboard last
    /// changed its target: keys go where the keyboard is.
    #[default]
    Free,
    /// An opening awaits its component, and the keyboard has been the
    /// overview's since it was asked for: what is typed is held for the
    /// component.
    Held(Held),
    /// The keyboard was another's while the opening awaited its component,
    /// or the wait ended without it: nothing is held, and the keyboard goes
    /// afresh at each change of its target until the first change after
    /// the wait.
    Withheld,
}

impl Typing {
    /// What is held, taken, nothing held from now on in this wait.
    fn withhold(&mut self) -> Option<Held> {
        match std::mem::replace(self, Self::Withheld) {
            Self::Held(held) => Some(held),
            other @ (Self::Free | Self::Withheld) => {
                *self = other;
                None
            }
        }
    }

    /// What is held, taken to be handed on, the keyboard free from now on.
    fn hand_on(&mut self) -> Option<Held> {
        match std::mem::take(self) {
            Self::Held(held) => Some(held),
            other @ (Self::Free | Self::Withheld) => {
                *self = other;
                None
            }
        }
    }

    /// What is held, where something is.
    const fn held(&mut self) -> Option<&mut Held> {
        match self {
            Self::Held(held) => Some(held),
            Self::Free | Self::Withheld => None,
        }
    }

    /// Whether anything is held.
    fn holds_any(&self) -> bool {
        matches!(self, Self::Held(held) if !held.0.is_empty())
    }
}

/// How an opening of the overview found its component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Opening {
    /// Its picture was there as the overview was asked for.
    Ready,
    /// Its first picture was awaited for so many microseconds, and
    /// whether anything typed meanwhile is held for it -- never how much,
    /// which could tell a password's length.
    Awaited(i64, bool),
    /// None came within [`OVERVIEW_AWAITED_US`]: it opened without it.
    Late,
    /// No component was connected to wait for.
    Unconnected,
}

impl Desktop {
    /// Starts the overview's passage towards `shown` -- open, or the
    /// desktop -- from where the last frame showed it, unless an opening
    /// is to await its component's first picture ([`Awaited`]), asked at
    /// `asked_us`: then it starts once the picture shows
    /// ([`Desktop::overview_component_shown`]) or the wait ends
    /// ([`Desktop::advance_awaited`]), what is typed meanwhile held for
    /// it. Leaving ends any wait; what was held goes as the keyboard goes
    /// back to the windows ([`Desktop::typed_follows_the_keyboard`]).
    pub(super) fn go_to_overview(&mut self, shown: bool, asked_us: i64) {
        if !shown {
            self.management.overview.awaited = None;
            // Its menus go with it: hidden, it keeps its window.
            if let Some(overview) = self.overview_surface() {
                self.dismiss_popups_over(&overview);
            }
            self.start_passage(false);
            return;
        }
        if self.overview_surface().is_some() {
            self.opened(Opening::Ready);
        } else if self.overview_component_connected() {
            // Its first configure, where it was held, goes now: the
            // person waits for its picture.
            self.configure_held();
            self.management.overview.awaited = Some(Awaited {
                asked_us,
                until_us: asked_us.saturating_add(OVERVIEW_AWAITED_US),
            });
            self.management.overview.typing = Typing::Held(Held::new());
        } else {
            self.opened(Opening::Unconnected);
        }
    }

    /// The overview's component showed its window: an opening that awaited
    /// it starts now, in the frame that shows the window.
    pub(super) fn overview_component_shown(&mut self) {
        if let Some(awaited) = self.management.overview.awaited.take() {
            let waited = self.dispatched_us.saturating_sub(awaited.asked_us);
            let typed = self.management.overview.typing.holds_any();
            self.opened(Opening::Awaited(waited.max(0), typed));
            // The areas it told as it first laid out are the slots'.
            self.lay_out_overview();
        } else if !self.management.overview.shown && self.is_attributing() {
            self.management.overview.said.push(OverviewSaid::HeldReady);
        }
    }

    /// What is to be said at debug of the overview's component since the
    /// last call, taken ([`OverviewSaid`]).
    pub fn take_overview_said(&mut self) -> Vec<OverviewSaid> {
        std::mem::take(&mut self.management.overview.said)
    }

    /// Whether an opening awaits its component's first picture: the
    /// overview is shown and nothing of it yet, and what a person does --
    /// a key, a press -- is no one's until it is, never the overview's
    /// windows', which nobody sees.
    #[must_use]
    pub(super) const fn awaits_overview_component(&self) -> bool {
        self.management.overview.awaited.is_some()
    }

    /// When the opening that awaits its component's first picture opens
    /// without it.
    #[must_use]
    pub(super) fn awaited_deadline(&self) -> Option<i64> {
        self.management
            .overview
            .awaited
            .map(|awaited| awaited.until_us)
    }

    /// Opens the overview without its component where its wait ended by
    /// `now_us` -- what was typed for it meanwhile goes nowhere, as the one
    /// rule judges the keyboard again ([`Desktop::typed_follows_the_keyboard`])
    /// --; and sends the component's first configure where it was held and
    /// the content is revealed by now.
    pub(super) fn advance_awaited(&mut self, now_us: i64) {
        if self
            .management
            .overview
            .awaited
            .take_if(|awaited| awaited.until_us <= now_us)
            .is_some()
        {
            self.focus_keyboard();
            self.opened(Opening::Late);
        }
        self.configure_held_once_revealed();
    }

    /// Whether what is typed is held for the component an opening awaits
    /// now: asked before a key's meaning is copied into the hold
    /// ([`Desktop::hold_typed`]).
    pub(super) fn holds_typed(&mut self) -> bool {
        self.management.overview.typing.held().is_some()
    }

    /// Holds `typed` for the component an opening awaits, in order, where
    /// the one rule holds what is typed for it
    /// ([`Desktop::typed_follows_the_keyboard`]): whether it was held. A
    /// change of the modifiers that changes nothing is not, and is no one's.
    /// The event that fills the room for [`TYPED_HELD`] has the rule judge
    /// the keyboard again, which drops what was held.
    pub(super) fn hold_typed(&mut self, typed: Typed) -> bool {
        let now = self.modifiers;
        let Some(held) = self.management.overview.typing.held() else {
            return false;
        };
        let last = held.last_modifiers().unwrap_or(now);
        if matches!(typed, Typed::Modifiers(modifiers) if modifiers == last) {
            return true;
        }
        held.0.push(typed);
        let full = held.is_full();
        // An assertion of the one rule, not a second rule: the keyboard is
        // the overview's while anything is held, never a question's or the
        // lock screen's, for their showing moves the keyboard, and the rule
        // drops what was held as it moves.
        debug_assert!(
            !self.is_prompting() && !self.lock.is_engaged(),
            "keys held for the overview's component while a question shows or the session is \
             locked"
        );
        if full {
            self.focus_keyboard();
        }
        true
    }

    /// Hands `held`, what was typed while the opening awaited the
    /// component, on to it in the order it was typed, as the one rule
    /// decided once the component has the keyboard
    /// ([`Desktop::typed_follows_the_keyboard`]).
    pub(super) fn hand_on_typed(&mut self, held: &Held) {
        // An assertion of the one rule, not a second rule.
        debug_assert!(
            self.overview_surface().is_some()
                && self.seat.keyboard_focus() == self.overview_surface(),
            "what was held for the overview's component handed on where it has no keyboard"
        );
        // Handed on now: a key the input method takes waits for its answer
        // from the hand-on -- the later of the last input and the clients'
        // requests read now --, never from when it was typed, which a hold
        // of up to `OVERVIEW_AWAITED_US` lies before; the time the client
        // is told stays the key's own.
        let typed_us = self.input_us;
        self.input_us = self.dispatched_us.max(typed_us);
        for typed in &held.0 {
            match typed {
                Typed::Key {
                    time_us,
                    code,
                    pressed,
                    resolution,
                } => self.key(*time_us, *code, *pressed, resolution),
                Typed::Modifiers(modifiers) => self.modifiers_changed(*modifiers),
            }
        }
        self.input_us = typed_us;
    }

    /// The one rule of what is typed while an opening awaits the overview's
    /// component, and the one place it is decided, asked wherever the
    /// keyboard's target is ([`Desktop::focus_keyboard`]) -- `overview`
    /// saying whether the keyboard is the overview's now, `target` where it
    /// goes --; every other step that touches what is held asks it. What
    /// is held is the component's alone, bound to the keyboard being the
    /// overview's:
    ///
    /// - The keyboard the overview's and the component showing at
    ///   `target`, what was held is handed on to it, the keyboard given to
    ///   it first (the second of what is answered).
    /// - The keyboard the overview's, the opening still awaiting and room
    ///   left, it is held on.
    /// - Else -- the keyboard a question's, the lock screen's, a popup's,
    ///   nobody's while the session is away or the compositor holds it,
    ///   the windows' once the overview is left; the wait over without the
    ///   component; the room for [`TYPED_HELD`] full -- it is dropped
    ///   ([`Desktop::drop_typed`]), and nothing more is held in that wait. A
    ///   choice, said: what was typed for a target that lost the keyboard
    ///   is never handed on, not even what is typed for the search once a
    ///   question came and went.
    ///
    /// Whether the keyboard goes to `target` afresh
    /// ([`atomos_wayland::seat::SeatState::set_keyboard_focus_afresh`]),
    /// the first of what is answered: at each move of it while an opening
    /// awaits or holds, and at the move that ends the wait or comes first
    /// after it, so that no surface is told of a key pressed before it held
    /// the keyboard; once what was held is handed on, those keys are the
    /// component's, and the moves after it are as any other.
    pub(super) fn typed_follows_the_keyboard(
        &mut self,
        overview: bool,
        target: Option<&WlSurface>,
    ) -> (bool, Option<Held>) {
        let moves = self.seat.keyboard_focus().as_ref() != target;
        let ready = &mut self.management.overview;
        let afresh = !matches!(ready.typing, Typing::Free);
        if overview
            && target.is_some()
            && let Some(held) = ready.typing.hand_on()
        {
            return (afresh, Some(held));
        }
        let holds_on = overview
            && ready.awaited.is_some()
            && ready.typing.held().is_some_and(|held| !held.is_full());
        if !holds_on && let Some(held) = ready.typing.withhold() {
            self.drop_typed(&held);
        }
        let ready = &mut self.management.overview;
        if moves && ready.awaited.is_none() && matches!(ready.typing, Typing::Withheld) {
            ready.typing = Typing::Free;
        }
        (afresh, None)
    }

    /// Drops `held`, what was held for the component, as the one rule
    /// decided ([`Desktop::typed_follows_the_keyboard`]): no client is
    /// told of it, and it is wiped as it goes. A key pressed while held,
    /// told to nobody, is withheld -- its release told to nobody either
    /// --; a key let go while held goes up for nobody where it was held
    /// back, and where a client was told it went down -- before the wait
    /// -- for that client, the input method included, so that it is left
    /// held nowhere; keys told to a client and not let go are left as they
    /// are, theirs to release. The modifiers it ended at are the
    /// keyboard's, told anew to whoever takes the keyboard next.
    fn drop_typed(&mut self, held: &Held) {
        for typed in &held.0 {
            match typed {
                Typed::Key {
                    code,
                    pressed: true,
                    ..
                } => self.seat.withhold_key(*code, true),
                Typed::Key {
                    time_us,
                    code,
                    pressed: false,
                    resolution,
                } => {
                    if !self.key_to_input_method(*time_us, *code, false, resolution) {
                        if self.seat.is_held(*code) {
                            self.type_to_client(milliseconds(*time_us), *code, false, resolution);
                        } else {
                            self.seat.withhold_key(*code, false);
                        }
                    }
                }
                Typed::Modifiers(_) => {}
            }
        }
        if let Some(modifiers) = held.last_modifiers() {
            self.modifiers_changed(modifiers);
        }
    }

    /// Whether the first configure of the window at `index` is held: the
    /// overview's component's, while the content is not revealed yet and
    /// no opening awaits it (the module's "After the session's first
    /// picture").
    pub(super) fn holds_first_configure(&self, index: usize) -> bool {
        self.management.overview.awaited.is_none()
            && !self.content_revealed()
            && Self::role_of(&self.windows[index].toplevel).and_then(ShellSurface::of)
                == Some(ShellSurface::Overview)
    }

    /// Sends the first configure that was held, where its window is still
    /// there and unconfigured.
    fn configure_held(&mut self) {
        let Some(id) = self.management.overview.held_configure.take() else {
            return;
        };
        if let Some(index) = self.index_of(&id)
            && !self.windows[index].toplevel.is_configure_sent()
        {
            self.configure_first(index);
        }
    }

    /// Sends the first configure that was held where the content is
    /// revealed by now.
    pub(super) fn configure_held_once_revealed(&mut self) {
        if self.content_revealed() {
            self.configure_held();
        }
    }

    /// The overview opens, its component found as `opening` says: its
    /// passage starts, and the opening is said -- at debug while the debug
    /// detail is on ([`OverviewSaid::Opened`], decision 0352), as a
    /// warning where it opens without the component.
    fn opened(&mut self, opening: Opening) {
        self.start_passage(true);
        let found = match opening {
            Opening::Late => {
                self.said.push((
                    Priority::Warning,
                    &COMPOSITOR_OVERVIEW_LATE,
                    format!(
                        "the overview's component showed no picture within {} ms: the overview \
                         opens without its search and dock",
                        OVERVIEW_AWAITED_US / 1000
                    ),
                ));
                return;
            }
            _ if !self.is_attributing() => return,
            Opening::Ready => Found::Ready,
            Opening::Awaited(waited_us, typed) => Found::Awaited {
                waited_us: u64::try_from(waited_us).unwrap_or(0),
                typed,
            },
            Opening::Unconnected => Found::Unconnected,
        };
        self.management
            .overview
            .said
            .push(OverviewSaid::Opened(found));
    }

    /// The passage starts towards `shown` with the next frame drawn, from
    /// where the last one showed it.
    fn start_passage(&mut self, shown: bool) {
        let passage_us = self.animated(ANIMATION_US);
        let at_us = self.management.frame_us;
        self.management
            .overview
            .passage
            .go(if shown { 1.0 } else { 0.0 }, at_us, passage_us);
        self.changed = Changed::Places;
    }

    /// Whether a client of the overview's role is connected, whose window
    /// is awaited.
    fn overview_component_connected(&self) -> bool {
        self.xdg.bound_clients().any(|client| {
            access::role_of(&client).and_then(ShellSurface::of) == Some(ShellSurface::Overview)
        })
    }

    /// The surfaces held ready though nobody sees them: the overview's
    /// component's window and its subsurfaces while the overview is left,
    /// whose frame callbacks are answered at each frame of the primary
    /// output (the module's "Drawn unseen"). None while the overview shows
    /// -- it is seen then, or not, as any surface.
    pub(super) fn held_ready(&self) -> Vec<ObjectId> {
        if self.management.overview.shown {
            return Vec::new();
        }
        self.overview_surface().map_or_default(|surface| {
            surface_tree(&surface)
                .into_iter()
                .map(|(surface, _)| surface.id())
                .collect()
        })
    }
}
