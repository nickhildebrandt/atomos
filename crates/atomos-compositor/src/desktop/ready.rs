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
//!   picture is read as it comes, in the frame its commit asks for
//!   (`Desktop::upload`), so that the overview's first frame has it to
//!   judge a press by: its texture is held from its first picture on, a
//!   standing cost of the picture's size -- 7.9 MiB at 1920 x 1080, 31.6
//!   MiB at 3840 x 2160, for a shared-memory buffer, which is copied; none
//!   beyond the buffer for a DMA-BUF, sampled where it lies (M22.751, which
//!   measured the time to the revealed screen equal before and after). Its
//!   menus go as the overview is left, so that none keeps the keyboard.
//! - **After the session's first picture.** Its first configure is held
//!   while the handover frame still covers the content, and sent once the
//!   content is revealed (the coordinator's ruling of 2026-12-29 on
//!   finding 2 of the block's review): what it draws as it starts never
//!   takes the processor from the top bar's first frame, which the reveal
//!   waits for. An opening asked meanwhile sends it at once, and awaits
//!   the picture.
//! - **Awaited.** An opening that finds no picture of its component --
//!   asked in the moment between the session's first frame and the
//!   component's, or after the component ended, until the next one's first
//!   picture -- waits for it, however far the component has come: not
//!   started yet, started and not connected, connected and nothing bound,
//!   its window made and not drawn. Whether a picture is there is the one
//!   thing asked, never how much of its start the component has done: an
//!   opening that took a component connected a moment ago for none held
//!   nothing of what was typed, which reached no one (ESC-107). The
//!   passage starts with the frame that shows the first picture, as the
//!   session awaits its bar (`bar`), so that no frame shows the overview
//!   without it. At most [`OVERVIEW_AWAITED_US`]: past it, the overview
//!   opens without the component and says so (`compositor-overview-late`).
//!   None is awaited only where none is to come: in a compositor that is
//!   no desktop's session and to which none ever connected
//!   ([`Desktop::await_overview_component`]), and after a whole wait in
//!   which none bound its windows' interface -- its unit given up or
//!   stopped --: that costs a person one wait, not one a press. The next
//!   to connect is awaited again.
//! - **Held until it is read.** From Super until a frame has read the
//!   component's picture -- the one that shows its first picture where the
//!   opening awaited it, or, where its picture came but no frame read it
//!   yet, the passage's first -- what the person gives is the component's,
//!   held in one order -- keys, modifiers and the pointer's buttons, each
//!   press with the point it was made at -- and handed on in that order in
//!   the frame that read it ([`Desktop::hand_on_once_read`]), so that every
//!   letter typed after Super reaches its search, those before its first
//!   frame too (the coordinator, 2026-12-29: of "filesgrid" typed at once
//!   only "d" arrived), and a click on the dock right after Super opens its
//!   app (the brief firstoverviewclick: a guest's click half a second after
//!   Super opened nothing; the owner: a click lost there "darf auf gar
//!   keinen Fall sein"). Before that frame the component's surface has no
//!   picture to pick by, and a press there fell through to the overview's
//!   own, which leaves it. A press is handed to the component's surface
//!   under its point, judged by the component's place at rest, never by a
//!   place a moving picture only passes; one whose point holds none of its
//!   surfaces reaches no one -- never the window behind, which the person
//!   did not mean, nor the overview's own press, which would leave it. Each
//!   is handed once, as its press went to no one as it was made; a press
//!   goes with its release, held or still to come, and a release is held
//!   only where its press is, so that a button pressed before Super is let
//!   go where it was pressed. Held [`OVERVIEW_AWAITED_US`] at most: past
//!   it, what is held is dropped, never handed on to whoever has the
//!   keyboard then; and a press made while the overview shows a picture
//!   not read yet and nothing more is held reaches no one.
//! - **Held for the component alone.** What is held was typed for the
//!   component, and reaches nothing else: the search's words, a Return
//!   among them, never answer a question that showed meanwhile, and what
//!   is typed into the question is never held. One rule, decided in one
//!   place, asked wherever the keyboard's target is decided
//!   ([`Desktop::typed_follows_the_keyboard`]): the keyboard another's --
//!   a question's, the lock screen's, nobody's while the session is away
//!   or the compositor holds it, the windows' once the overview is left;
//!   never an application's menu, which the opening dismissed (`popup`)
//!   --, or the wait over without the component, or the
//!   room for what is held full, what was held is dropped, wiped, and
//!   nothing more is held in that wait -- the same where the component's
//!   window goes before a frame read its picture --; it is handed on only
//!   where the component has the keyboard and a frame has read its
//!   picture. A choice, said: what was typed for a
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
//!   -- only whether anything was, where it went ([`OVERVIEW_HANDED_ON`]),
//!   and why it was dropped (`compositor-overview-held`).
//! - **Said.** While the compositor's debug detail is on, the component's
//!   first picture drawn unseen is said ([`OVERVIEW_HELD_READY`]) -- the
//!   time from its connection to it is its start's cost --, and each
//!   opening says whether its component's picture was ready or how long it
//!   was awaited ([`OVERVIEW_OPENED`]), and what was held is said as it
//!   is handed on ([`OVERVIEW_HANDED_ON`]) -- whether keys went to the
//!   component, to the input method's grab, presses to its surface or
//!   where it had none --, never how much: debug lines of no catalogue's
//!   message, their texts constants and their facts fields
//!   ([`OverviewSaid`], decision 0352), what the claims of the first
//!   overview after each start judge. What was held and dropped is said
//!   as a notice or a warning, and why (`compositor-overview-held`).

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
use super::overview::{ANIMATION_US, Drawer};
use super::shell::ShellSurface;
use super::{Changed, Desktop};
use crate::input::keyboard::Resolution;
use crate::input::milliseconds;
use crate::time::callback_time;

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

/// The field of an awaited opening that says whether anything typed or
/// pressed meanwhile was held for the component -- never how much, which
/// could tell a password's length.
pub const OVERVIEW_TYPED: FieldName = FieldName::new("ATOMOS_OVERVIEW_TYPED_HELD");

/// What it says at debug as what was given for the overview's component,
/// before a frame read its picture, is handed on to it: where it went in
/// its fields ([`OVERVIEW_KEYS_TO_COMPONENT`],
/// [`OVERVIEW_PRESSES_TO_SURFACE`], [`OVERVIEW_PRESSES_UNREACHED`]), never
/// what nor how much.
pub const OVERVIEW_HANDED_ON: &str = "what was given as the overview opened, before a frame read \
                                      its component's picture, is handed on";

/// The field of a hand-on ([`OVERVIEW_HANDED_ON`]) that says whether keys
/// or modifiers went to the component.
pub const OVERVIEW_KEYS_TO_COMPONENT: FieldName =
    FieldName::new("ATOMOS_OVERVIEW_KEYS_TO_COMPONENT");

/// The field of a hand-on that says whether presses went to the
/// component's surface under their points.
pub const OVERVIEW_PRESSES_TO_SURFACE: FieldName =
    FieldName::new("ATOMOS_OVERVIEW_PRESSES_TO_SURFACE");

/// The field of a hand-on that says whether presses were made where the
/// component had no surface, which reached no one.
pub const OVERVIEW_PRESSES_UNREACHED: FieldName =
    FieldName::new("ATOMOS_OVERVIEW_PRESSES_UNREACHED");

/// What the compositor says at debug of the overview's component held
/// ready, of each opening and of what was held for it handed on (decision
/// 0352): kept until the session takes it
/// ([`Desktop::take_overview_said`]) and says it through
/// `atomos_journal::debug_to`, at the session's detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverviewSaid {
    /// Its first picture drawn unseen while the overview is left
    /// ([`OVERVIEW_HELD_READY`]).
    HeldReady,
    /// The overview opened, its component found as it says ([`OVERVIEW_OPENED`]).
    Opened(Found),
    /// What was given for it before a frame read its picture was handed
    /// on, where as it says ([`OVERVIEW_HANDED_ON`]).
    HandedOn(Handed),
}

/// How an opening of the overview found its component, as it is said at
/// debug ([`OverviewSaid::Opened`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// Its picture was there as the overview was asked for.
    Ready,
    /// Its first picture was awaited for so many microseconds, and
    /// whether anything typed or pressed meanwhile was held for it.
    Awaited {
        /// How long, in microseconds.
        waited_us: u64,
        /// Whether key events, modifier changes or presses were held for
        /// it.
        typed: bool,
    },
    /// No component is to draw it: none was waited for.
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
            Self::HandedOn(_) => OVERVIEW_HANDED_ON,
        }
    }

    /// Its fields, each technical: how an opening found its component,
    /// and how long an awaited one waited and whether it held anything;
    /// where what was held went as it was handed on.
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
            Self::HandedOn(handed) => vec![
                Field::new(OVERVIEW_KEYS_TO_COMPONENT, &handed.to_component),
                Field::new(OVERVIEW_PRESSES_TO_SURFACE, &handed.presses),
                Field::new(OVERVIEW_PRESSES_UNREACHED, &handed.unreached),
            ],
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

/// The most key events, modifier changes and presses held for the
/// overview's component until a frame reads its picture: far more than the
/// [`OVERVIEW_AWAITED_US`] a wait lasts at most hold of a person's typing;
/// at it -- a client of the keyboard's own, typing on no one's behalf --
/// what was held is dropped as at a change of the keyboard's target, and
/// nothing more is held.
const TYPED_HELD: usize = 512;

/// What was given for the overview's component until a frame read its
/// picture: no `Debug`, no copy, wiped where it is held ([`Held`]).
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
    /// A button of the pointer pressed or let go at its time, in
    /// milliseconds, the pointer at a point of the logical space.
    Button {
        /// Its time.
        time: u32,
        /// Its code.
        button: u32,
        /// Pressed, or let go.
        pressed: bool,
        /// Where the pointer was.
        at: (f64, f64),
    },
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
            Self::Button {
                time,
                button,
                pressed,
                at,
            } => {
                time.zeroize();
                button.zeroize();
                pressed.zeroize();
                at.0.zeroize();
                at.1.zeroize();
            }
        }
    }
}

/// What was given for the overview's component until a frame read its
/// picture, in order -- a password meant for a question among it, where one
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

    /// Whether it holds a press of `button` not let go yet.
    fn holds_press_of(&self, button: u32) -> bool {
        self.0
            .iter()
            .rev()
            .find_map(|typed| match *typed {
                Typed::Button {
                    button: held,
                    pressed,
                    ..
                } if held == button => Some(pressed),
                Typed::Key { .. } | Typed::Modifiers(_) | Typed::Button { .. } => None,
            })
            .unwrap_or(false)
    }

    /// The modifiers the keyboard ended at as it was held, where they
    /// changed.
    fn last_modifiers(&self) -> Option<Modifiers> {
        self.0.iter().rev().find_map(|typed| match *typed {
            Typed::Modifiers(modifiers) => Some(modifiers),
            Typed::Key { .. } | Typed::Button { .. } => None,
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

/// What becomes of what is given as the overview opens, until a frame
/// reads its component's picture (the module's "Held until it is read" and
/// "Held for the component alone").
#[derive(Debug, Default)]
pub(super) enum Typing {
    /// Nothing is held for the component, nor was as the keyboard last
    /// changed its target: keys go where the keyboard is, presses where the
    /// pointer is.
    #[default]
    Free,
    /// The overview opened, its component's picture not read by a frame
    /// yet -- awaited, or come and not read -- and the keyboard has been
    /// the overview's since: what is given is held for the component.
    Held(Held),
    /// What was held was dropped -- the keyboard another's, the wait's
    /// bound passed, the component's window gone, the room full --: nothing
    /// is held, and the keyboard goes afresh at each change of its target
    /// until the first change after the wait.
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
    /// No component is to draw it: none was waited for.
    Unconnected,
}

/// Why what was held for the overview's component was dropped, never
/// handed on (the module's "Held for the component alone"), as the one
/// rule is asked to judge the keyboard again
/// ([`Desktop::typed_follows_the_keyboard`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Dropped {
    /// The keyboard went to another first: a question, the lock screen,
    /// nobody while the session is away or the compositor holds it, the
    /// windows once the overview is left.
    #[default]
    Elsewhere,
    /// No frame read the component's picture within
    /// [`OVERVIEW_AWAITED_US`] of the opening.
    Bound,
    /// The component's window went before a frame read its picture.
    Gone,
    /// More than [`TYPED_HELD`] were given.
    Full,
}

impl Dropped {
    /// Why, as the journal says it.
    const fn why(self) -> &'static str {
        match self {
            Self::Elsewhere => {
                "the keyboard went to another first: a question, the lock screen, the \
                 windows as the overview was left, or nobody while the session was away"
            }
            Self::Bound => "no frame read its component's picture in time",
            Self::Gone => "its component's window went",
            Self::Full => "more was given than is held",
        }
    }
}

/// Where what was held for the overview's component went as it was handed
/// on, as it is said at debug ([`OverviewSaid::HandedOn`]): whether
/// anything went each way, never how much, which could tell a password's
/// length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Handed {
    /// Keys or modifiers went to the component
    /// ([`OVERVIEW_KEYS_TO_COMPONENT`]).
    pub to_component: bool,
    /// Presses went to the component's surface at their points
    /// ([`OVERVIEW_PRESSES_TO_SURFACE`]).
    pub presses: bool,
    /// Presses were made where none of its surfaces was: they reached no
    /// one ([`OVERVIEW_PRESSES_UNREACHED`]).
    pub unreached: bool,
}

impl Desktop {
    /// Starts the overview's passage towards `shown` -- open, or the
    /// desktop -- from where the last frame showed it, unless an opening
    /// is to await its component's first picture ([`Awaited`]), asked at
    /// `asked_us`: then it starts once the picture shows
    /// ([`Desktop::overview_component_shown`]) or the wait ends
    /// ([`Desktop::advance_awaited`]), what is typed meanwhile held for
    /// it. Its picture there but not read by a frame yet, the overview
    /// opens, and what is given is held for it until the passage's first
    /// frame reads it ([`Desktop::hand_on_once_read`]). Leaving ends any
    /// wait; what was held goes as the keyboard goes back to the windows
    /// ([`Desktop::typed_follows_the_keyboard`]).
    pub(super) fn go_to_overview(&mut self, shown: bool, asked_us: i64) {
        if !shown {
            self.management.overview.awaited = None;
            self.management.overview.hold_until = None;
            // Its menus go with it: hidden, it keeps its window.
            if let Some(overview) = self.overview_surface() {
                self.dismiss_popups_over(&overview);
            }
            self.start_passage(false);
            return;
        }
        if let Some(overview) = self.overview_surface() {
            // Its picture came, and is read as it comes; where no frame
            // read it yet, the passage's first does.
            if self.drawn(&overview).is_none() {
                self.hold_from(asked_us);
            }
            self.opened(Opening::Ready);
        } else if self.management.overview.drawer == Drawer::Coming
            || self.overview_component_bound()
        {
            // Its first configure, where it was held, goes now: the
            // person waits for its picture.
            self.configure_held();
            self.management.overview.awaited = Some(Awaited {
                asked_us,
                until_us: asked_us.saturating_add(OVERVIEW_AWAITED_US),
            });
            self.hold_from(asked_us);
        } else {
            self.opened(Opening::Unconnected);
        }
    }

    /// A component of the shell's draws the overview's search and dock from
    /// here on, running or still to be started: an opening that finds no
    /// picture of it awaits one, until one awaited the whole bound in vain.
    /// Said as a desktop's session starts, by each connection of the
    /// overview's role, and as its window shows.
    pub fn await_overview_component(&mut self) {
        self.management.overview.drawer = Drawer::Coming;
    }

    /// Whether a client of the overview's role bound its windows'
    /// interface: its picture may still come, however late.
    fn overview_component_bound(&self) -> bool {
        self.xdg.bound_clients().any(|client| {
            access::role_of(&client).and_then(ShellSurface::of) == Some(ShellSurface::Overview)
        })
    }

    /// What is given from `asked_us` on is held for the opening's
    /// component until a frame reads its picture, [`OVERVIEW_AWAITED_US`]
    /// at most.
    fn hold_from(&mut self, asked_us: i64) {
        let overview = &mut self.management.overview;
        overview.typing = Typing::Held(Held::new());
        overview.hold_until = Some(asked_us.saturating_add(OVERVIEW_AWAITED_US));
    }

    /// The overview's component showed its window: an opening that awaited
    /// it starts now, in the frame that shows the window -- and reads its
    /// picture, where what was held for it is handed on
    /// ([`Desktop::hand_on_once_read`]).
    pub(super) fn overview_component_shown(&mut self) {
        self.await_overview_component();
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
    /// without it, or what is held for an opening is dropped though its
    /// component's picture came, no frame having read it.
    #[must_use]
    pub(super) fn awaited_deadline(&self) -> Option<i64> {
        let overview = &self.management.overview;
        let awaited = overview.awaited.map(|awaited| awaited.until_us);
        match (awaited, overview.hold_until) {
            (Some(awaited), Some(until)) => Some(awaited.min(until)),
            (awaited, until) => awaited.or(until),
        }
    }

    /// Opens the overview without its component where its wait ended by
    /// `now_us`, and drops what was held for an opening whose component's
    /// picture no frame read by then ([`Dropped::Bound`]) -- never handed
    /// on to whoever has the keyboard then, as the one rule judges the
    /// keyboard again ([`Desktop::typed_follows_the_keyboard`]) --; and
    /// sends the component's first configure where it was held and the
    /// content is revealed by now.
    pub(super) fn advance_awaited(&mut self, now_us: i64) {
        let bound = self
            .management
            .overview
            .hold_until
            .is_some_and(|until| until <= now_us);
        if self
            .management
            .overview
            .awaited
            .take_if(|awaited| awaited.until_us <= now_us)
            .is_some()
        {
            self.judge_typed_again(Dropped::Bound);
            if !self.overview_component_bound() {
                self.management.overview.drawer = Drawer::NoneComing;
            }
            self.opened(Opening::Late);
        } else if bound {
            self.judge_typed_again(Dropped::Bound);
        }
        self.configure_held_once_revealed();
    }

    /// Has the one rule judge the keyboard again
    /// ([`Desktop::typed_follows_the_keyboard`]), `why` the cause where it
    /// drops what was held: the bound passed, the component's window gone,
    /// the room full.
    fn judge_typed_again(&mut self, why: Dropped) {
        let overview = &mut self.management.overview;
        overview.hold_until = None;
        overview.dropping = why;
        self.focus_keyboard();
        self.management.overview.dropping = Dropped::Elsewhere;
    }

    /// Hands on what is held for the opening where a frame has read its
    /// component's picture by now: the frame that shows the overview with
    /// it, whose picture a press is judged by -- what is under the pointer
    /// is what the component drew there (the brief firstoverviewclick: a
    /// press made on what the person sees goes to what they see) --, as the
    /// one rule decides ([`Desktop::typed_follows_the_keyboard`]).
    pub(super) fn hand_on_once_read(&mut self) {
        if !matches!(self.management.overview.typing, Typing::Held(_))
            || self.awaits_overview_component()
        {
            return;
        }
        if self.overview_unread() == Some(false) {
            self.focus_keyboard();
        }
    }

    /// Whether the overview's component's picture is unread by any frame:
    /// none where it has no window.
    pub(super) fn overview_unread(&self) -> Option<bool> {
        self.overview_surface()
            .map(|overview| self.drawn(&overview).is_none())
    }

    /// The overview's component's window went: what was held for it is
    /// dropped where no frame read its picture yet ([`Dropped::Gone`]);
    /// an opening that awaits it goes on awaiting another, to its bound.
    pub(super) fn overview_component_gone(&mut self) {
        if matches!(self.management.overview.typing, Typing::Held(_))
            && !self.awaits_overview_component()
            && self.overview_surface().is_none()
        {
            self.judge_typed_again(Dropped::Gone);
        }
    }

    /// Whether what is given is held for the overview's component now:
    /// asked before a key's meaning is copied into the hold
    /// ([`Desktop::hold_typed`]).
    pub(super) fn holds_typed(&mut self) -> bool {
        self.management.overview.typing.held().is_some()
    }

    /// Holds `typed` for the overview's component, in order, where the one
    /// rule holds what is given for it
    /// ([`Desktop::typed_follows_the_keyboard`]): whether it was held. A
    /// change of the modifiers that changes nothing is not, and is no one's;
    /// a button let go is held only where its press is, and goes where it
    /// was pressed else. The event that fills the room for [`TYPED_HELD`]
    /// has the rule judge the keyboard again, which drops what was held, the
    /// event with it ([`Dropped::Full`]).
    pub(super) fn hold_typed(&mut self, typed: Typed) -> bool {
        let now = self.modifiers;
        let Some(held) = self.management.overview.typing.held() else {
            return false;
        };
        let last = held.last_modifiers().unwrap_or(now);
        match typed {
            Typed::Modifiers(modifiers) if modifiers == last => return true,
            Typed::Button {
                button,
                pressed: false,
                ..
            } if !held.holds_press_of(button) => return false,
            Typed::Key { .. } | Typed::Modifiers(_) | Typed::Button { .. } => {}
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
            self.judge_typed_again(Dropped::Full);
        }
        true
    }

    /// Hands `held`, what was given for the component until a frame read
    /// its picture, on to it in the order it was given, as the one rule
    /// decided once the component has the keyboard and a frame read its
    /// picture ([`Desktop::typed_follows_the_keyboard`]): each key composed
    /// to the component; each press to the component's surface under its point,
    /// with its release, or to none (the module's "Held until it is
    /// read"); and says where they went, never how many.
    pub(super) fn hand_on_typed(&mut self, held: &Held) {
        // An assertion of the one rule, not a second rule.
        debug_assert!(
            self.overview_surface().is_some()
                && self.seat.keyboard_focus() == self.overview_surface(),
            "what was held for the overview's component handed on where it has no keyboard"
        );
        let mut handed = Handed::default();
        // The buttons whose presses were handed on, while they are held;
        // and those whose last press reached no one, while it is held.
        let mut down: Vec<u32> = Vec::new();
        let mut unreached: Vec<u32> = Vec::new();
        for typed in &held.0 {
            match typed {
                Typed::Key {
                    time_us,
                    code,
                    pressed,
                    resolution,
                } => {
                    self.type_to_client(milliseconds(*time_us), *code, *pressed, resolution);
                    handed.to_component = true;
                }
                Typed::Modifiers(modifiers) => {
                    self.modifiers_changed(*modifiers);
                    handed.to_component = true;
                }
                Typed::Button {
                    time,
                    button,
                    pressed: true,
                    at,
                } => {
                    unreached.retain(|held| held != button);
                    if self.press_on_overview_component(*time, *button, *at) {
                        down.push(*button);
                        handed.presses = true;
                    } else {
                        unreached.push(*button);
                        handed.unreached = true;
                    }
                }
                Typed::Button {
                    time,
                    button,
                    pressed: false,
                    ..
                } => {
                    unreached.retain(|held| held != button);
                    if let Some(index) = down.iter().position(|held| held == button) {
                        down.swap_remove(index);
                        self.button_to_focus(*time, *button, false);
                    }
                }
            }
        }
        // A press that reached no one and is still held keeps its release
        // from everyone, though a press of the same button handed on
        // before it let it go of being swallowed.
        for button in unreached {
            if self.pointer.buttons.contains(&button) && !self.pointer.swallowed.contains(&button) {
                self.pointer.swallowed.push(button);
            }
        }
        // Let go of meanwhile, the grab of a press handed on ends.
        self.released_all(callback_time(self.dispatched_us));
        if self.is_attributing() && !held.0.is_empty() {
            self.management
                .overview
                .said
                .push(OverviewSaid::HandedOn(handed));
        }
    }

    /// The one rule of what is typed while an opening awaits the overview's
    /// component, and the one place it is decided, asked wherever the
    /// keyboard's target is ([`Desktop::focus_keyboard`]) -- `overview`
    /// saying whether the keyboard is the overview's now, `target` where it
    /// goes --; every other step that touches what is held asks it. What
    /// is held is the component's alone, bound to the keyboard being the
    /// overview's:
    ///
    /// - The keyboard the overview's, the component showing at `target`
    ///   and a frame having read its picture, what was held is handed on to
    ///   it, the keyboard given to it first (the second of what is
    ///   answered).
    /// - The keyboard the overview's, room left, and the opening still
    ///   awaiting the component, or its picture come and not read within
    ///   the bound, it is held on.
    /// - Else -- the keyboard a question's, the lock screen's, nobody's
    ///   while the session is away or the compositor holds it,
    ///   the windows' once the overview is left; the wait over without the
    ///   component, or its picture unread; its window gone; the room for
    ///   [`TYPED_HELD`] full -- it is dropped ([`Desktop::drop_typed`],
    ///   said with the cause it is judged again for), and nothing more is
    ///   held in that wait. A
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
        let read = target.is_some_and(|target| self.drawn(target).is_some());
        let ready = &mut self.management.overview;
        let afresh = !matches!(ready.typing, Typing::Free);
        if overview
            && read
            && let Some(held) = ready.typing.hand_on()
        {
            ready.hold_until = None;
            return (afresh, Some(held));
        }
        let holds_on = overview
            && (ready.awaited.is_some() || (ready.hold_until.is_some() && target.is_some()))
            && ready.typing.held().is_some_and(|held| !held.is_full());
        if !holds_on && let Some(held) = ready.typing.withhold() {
            ready.hold_until = None;
            let why = ready.dropping;
            self.drop_typed(&held, why);
        }
        let ready = &mut self.management.overview;
        if moves && ready.awaited.is_none() && matches!(ready.typing, Typing::Withheld) {
            ready.typing = Typing::Free;
        }
        (afresh, None)
    }

    /// Drops `held`, what was held for the component, as the one rule
    /// decided ([`Desktop::typed_follows_the_keyboard`]) for the cause
    /// `why`, which is said where anything was held, never how much: no
    /// client is told of it, and it is wiped as it goes. A press held
    /// reaches no one, its release neither, held or to come
    /// (`Pointer::swallowed`). A key pressed while held,
    /// told to nobody, is withheld -- its release told to nobody either
    /// --; a key let go while held goes up for nobody where it was held
    /// back, and where a client was told it went down -- before the wait
    /// -- for that client, so that it is left
    /// held nowhere; keys told to a client and not let go are left as they
    /// are, theirs to release. The modifiers it ended at are the
    /// keyboard's, told anew to whoever takes the keyboard next.
    fn drop_typed(&mut self, held: &Held, why: Dropped) {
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
                    // A release that reaches a client is handed on, and
                    // counted ([`Desktop::keys_handed`]).
                    let handed = if self.seat.is_held(*code) {
                        self.type_to_client(milliseconds(*time_us), *code, false, resolution)
                    } else {
                        self.seat.withhold_key(*code, false);
                        false
                    };
                    self.count_handed(handed);
                }
                Typed::Modifiers(_) | Typed::Button { .. } => {}
            }
        }
        if let Some(modifiers) = held.last_modifiers() {
            self.modifiers_changed(modifiers);
        }
        if !held.0.is_empty() {
            let priority = match why {
                Dropped::Elsewhere => Priority::Notice,
                Dropped::Bound | Dropped::Gone | Dropped::Full => Priority::Warning,
            };
            self.said.push(crate::journal::overview_held(
                priority,
                format!(
                    "what was given as the overview opened was dropped, never handed on: {}",
                    why.why()
                ),
            ));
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
        // Held by a swipe's fingers, the passage is where they put it, and
        // goes on where they let it go (`super::slide`).
        if self.fingers_hold(super::swipe::Axis::Along) {
            self.changed = Changed::Places;
            return;
        }
        let passage_us = self.animated(ANIMATION_US);
        let at_us = self.management.frame_us;
        self.management
            .overview
            .passage
            .go(if shown { 1.0 } else { 0.0 }, at_us, passage_us);
        self.changed = Changed::Places;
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
