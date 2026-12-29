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
//! - **Said.** While the compositor's debug detail is on, the component's
//!   first picture drawn unseen is said (`compositor-overview-ready`) --
//!   the time from its connection to it is its start's cost --, and each
//!   opening says whether its component's picture was ready or how long it
//!   was awaited (`compositor-overview-opened`): what the claims of the
//!   first overview after each start judge.

use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_OVERVIEW_LATE, COMPOSITOR_OVERVIEW_OPENED, COMPOSITOR_OVERVIEW_READY,
};
use atomos_wayland::access;
use atomos_wayland::compositor::surface_tree;
use atomos_wayland::seat::Modifiers;
use wayland_server::Resource as _;
use wayland_server::backend::ObjectId;

use super::handover::REVEAL_DEADLINE_US;
use super::overview::ANIMATION_US;
use super::shell::ShellSurface;
use super::{Changed, Desktop};

/// How long an opening of the overview awaits its component's first
/// picture before it opens without it: the handover frame's wait for
/// content ([`REVEAL_DEADLINE_US`]), within which a part of the shell that
/// starts at all shows its first picture, as the bar's (`bar`).
pub const OVERVIEW_AWAITED_US: i64 = REVEAL_DEADLINE_US;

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
/// past it a client of the keyboard's own, typing on no one's behalf, is
/// held no further.
const TYPED_HELD: usize = 512;

/// What was typed while an opening awaited its component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Typed {
    /// A key pressed or released at its time, in milliseconds.
    Key {
        /// Its time.
        time: u32,
        /// Its code.
        code: u32,
        /// Pressed, or released.
        pressed: bool,
    },
    /// The modifiers changed to these.
    Modifiers(Modifiers),
}

/// How an opening of the overview found its component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Opening {
    /// Its picture was there as the overview was asked for.
    Ready,
    /// Its first picture was awaited for so many microseconds, and so
    /// many key events and modifier changes typed meanwhile are handed on
    /// to it.
    Awaited(i64, usize),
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
    /// ([`Desktop::advance_awaited`]). Leaving ends any wait.
    pub(super) fn go_to_overview(&mut self, shown: bool, asked_us: i64) {
        if !shown {
            self.management.overview.awaited = None;
            self.drop_typed();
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
        } else {
            self.opened(Opening::Unconnected);
        }
    }

    /// The overview's component showed its window: an opening that awaited
    /// it starts now, in the frame that shows the window.
    pub(super) fn overview_component_shown(&mut self) {
        if let Some(awaited) = self.management.overview.awaited.take() {
            let waited = self.dispatched_us.saturating_sub(awaited.asked_us);
            let typed = self.management.overview.typed.len();
            self.opened(Opening::Awaited(waited.max(0), typed));
            // The areas it told as it first laid out are the slots'.
            self.lay_out_overview();
        } else if !self.management.overview.shown && self.is_attributing() {
            self.said.push((
                Priority::Debug,
                &COMPOSITOR_OVERVIEW_READY,
                "the overview's component is held ready: its first picture drawn unseen".to_owned(),
            ));
        }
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
    /// `now_us` -- what was typed for it meanwhile goes nowhere --; and
    /// sends the component's first configure where it was held and the
    /// content is revealed by now.
    pub(super) fn advance_awaited(&mut self, now_us: i64) {
        if self
            .management
            .overview
            .awaited
            .take_if(|awaited| awaited.until_us <= now_us)
            .is_some()
        {
            self.drop_typed();
            self.opened(Opening::Late);
        }
        self.configure_held_once_revealed();
    }

    /// Holds `typed` for the component an opening awaits, in order, where
    /// one does: whether it was held. A change of the modifiers that
    /// changes nothing is not.
    pub(super) fn hold_typed(&mut self, typed: Typed) -> bool {
        if !self.awaits_overview_component() {
            return false;
        }
        let held = &mut self.management.overview.typed;
        let last = held.iter().rev().find_map(|typed| match typed {
            Typed::Modifiers(modifiers) => Some(*modifiers),
            Typed::Key { .. } => None,
        });
        let unchanged = matches!(typed, Typed::Modifiers(modifiers)
            if modifiers == last.unwrap_or(self.modifiers));
        if !unchanged && held.len() < TYPED_HELD {
            held.push(typed);
        }
        true
    }

    /// Hands what was typed while the opening awaited the component on to
    /// it, which has the keyboard now, in the order it was typed.
    pub(super) fn hand_on_typed(&mut self) {
        for typed in std::mem::take(&mut self.management.overview.typed) {
            match typed {
                Typed::Key {
                    time,
                    code,
                    pressed,
                } => self.key(time, code, pressed),
                Typed::Modifiers(modifiers) => self.modifiers_changed(modifiers),
            }
        }
    }

    /// Forgets what was typed for a component that will not show: the
    /// modifiers it ended at kept, so that whoever has the keyboard next
    /// is told them.
    fn drop_typed(&mut self) {
        let last = std::mem::take(&mut self.management.overview.typed)
            .into_iter()
            .rev()
            .find_map(|typed| match typed {
                Typed::Modifiers(modifiers) => Some(modifiers),
                Typed::Key { .. } => None,
            });
        if let Some(modifiers) = last {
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
    /// passage starts, and the opening is said -- at debug priority while
    /// the debug detail is on, as a warning where it opens without the
    /// component.
    fn opened(&mut self, opening: Opening) {
        self.start_passage(true);
        let said = match opening {
            Opening::Late => Some((
                Priority::Warning,
                &COMPOSITOR_OVERVIEW_LATE,
                format!(
                    "the overview's component showed no picture within {} ms: the overview \
                     opens without its search and dock",
                    OVERVIEW_AWAITED_US / 1000
                ),
            )),
            _ if !self.is_attributing() => None,
            Opening::Ready => Some((
                Priority::Debug,
                &COMPOSITOR_OVERVIEW_OPENED,
                "the overview opened with its component's picture ready".to_owned(),
            )),
            Opening::Awaited(waited_us, typed) => Some((
                Priority::Debug,
                &COMPOSITOR_OVERVIEW_OPENED,
                format!(
                    "the overview opened after its component's first picture was awaited \
                     {waited_us} us, {typed} key event(s) typed meanwhile handed on to it"
                ),
            )),
            Opening::Unconnected => Some((
                Priority::Debug,
                &COMPOSITOR_OVERVIEW_OPENED,
                "the overview opened with no component connected".to_owned(),
            )),
        };
        if let Some(said) = said {
            self.said.push(said);
        }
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
