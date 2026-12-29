// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/altTab.js`, `js/ui/switcherPopup.js`; ported to Rust without the
//! list, which the shell's switcher component draws, faded on the desktop's one motion.
//!
//! The window switch as the compositor keeps it: what the input's switcher
//! chooses ([`crate::input::switcher`]), when its list shows and how it
//! fades -- gnome-shell's `SwitcherPopup` (`switcherPopup.js`) -- with
//! the list itself the shell's switcher component's to draw. The
//! compositor keeps the one model -- the keys, the order, the choice, a
//! window gone, the delay and the fade -- and the component is told the
//! entries and the choice, and decides nothing (decision 0232, the
//! coordinator's switcher decision of 2026-12-22). Without a component --
//! none installed, ended, or still starting -- Alt+Tab switches all the
//! same, with no list: the compositor draws none of its own.
//!
//! The list shows 150 ms after the switch starts (`POPUP_DELAY_TIMEOUT`),
//! so that a quick Alt+Tab switches with nothing flashing on the screen,
//! or at once when a key moves the choice before then (`_showImmediately`):
//! the component is told the entries only then. An application of several
//! windows chosen for 500 ms has its windows shown below without choosing
//! one (`THUMBNAIL_POPUP_TIME`). Once the choice is made the component's
//! surface fades out as the desktop fades a thing: over its one duration,
//! 200 ms, on its fade's curve (`atomos_motion`, decision 0257), where
//! gnome-shell's `POPUP_FADE_OUT_TIME` is 100 ms; the component is told
//! the switch is over once the fade is, so that what fades is its list as
//! it was. The windows' pixels never leave the compositor: the component
//! is told only the windows' numbers, and draws icons and names.

use atomos_motion::Curve;
use atomos_wayland_server::ObjectId;

use super::shell::ShellSurface;
use super::transition::{FrameTime, Transition};
use super::{Changed, Desktop};
use crate::input::switcher::{Click, Switcher};

/// How long after a switch starts its list shows, in microseconds
/// (`POPUP_DELAY_TIMEOUT`, 150 ms).
pub const POPUP_DELAY_US: i64 = 150_000;

/// How long the switcher's component takes to fade out once the choice is
/// made, in microseconds: the desktop's one duration, on its fade's curve
/// (`atomos_motion`, decision 0257), where gnome-shell's
/// `POPUP_FADE_OUT_TIME` is 100 ms.
pub const POPUP_FADE_US: i64 = atomos_motion::MICROSECONDS;

/// How long an application of several windows is chosen before its
/// windows show below it, in microseconds (`THUMBNAIL_POPUP_TIME`, 500 ms).
pub(super) const THUMBNAILS_US: i64 = 500_000;

/// The switcher's choice as it is shown: the applications, each its
/// windows most recently used first, the index of the one chosen, and that
/// of the window chosen of it where its windows are shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitcherView {
    /// The applications, each its windows by their surfaces.
    pub applications: Vec<Vec<ObjectId>>,
    /// The index of the application chosen.
    pub application: usize,
    /// The index of the window chosen of it, where one is: the arrows go
    /// among its windows.
    pub window: Option<usize>,
    /// Where its windows show below, the index of the one the list marks:
    /// the window chosen, else its most recently used, the one letting go
    /// of the modifier raises (the owner, 2026-12-23 07:42).
    pub marked: Option<usize>,
}

/// The switch: the switcher's choice, when its list shows, and how far the
/// component showing it has faded.
#[derive(Debug)]
pub(super) struct Popup {
    /// The choice, among the windows by their surfaces.
    switcher: Switcher<ObjectId>,
    /// When it shows, in microseconds of `CLOCK_MONOTONIC`.
    reveal_us: i64,
    /// Whether it shows.
    pub(super) revealed: bool,
    /// Whether the choice is made: it fades out.
    pub(super) ended: bool,
    /// When the chosen application's windows show by themselves, in
    /// microseconds of `CLOCK_MONOTONIC`, where they will.
    thumbnails_us: Option<i64>,
    /// Whether they show, with none of them chosen.
    thumbnails: bool,
    /// How opaque it is.
    opacity: Transition,
}

impl Popup {
    /// The view of its choice.
    fn view(&self) -> SwitcherView {
        let (applications, application, window) = self.switcher.view();
        SwitcherView {
            applications: applications.to_vec(),
            application,
            window,
            marked: (window.is_some() || self.thumbnails).then(|| self.switcher.marked()),
        }
    }

    /// The chosen application's windows to show by themselves
    /// [`THUMBNAILS_US`] after `now_us`, where it has several and none is
    /// chosen; hidden till then.
    fn time_thumbnails(&mut self, now_us: i64) {
        let (applications, application, window) = self.switcher.view();
        self.thumbnails = false;
        self.thumbnails_us = (window.is_none() && applications[application].len() > 1)
            .then(|| now_us.saturating_add(THUMBNAILS_US));
    }
}

impl Desktop {
    /// A switch starts with `switcher`'s choice at `now_us`: its list shows
    /// [`POPUP_DELAY_US`] later. The keyboard is the compositor's while it
    /// chooses ([`Desktop::hold_keyboard`]).
    pub fn start_switcher(&mut self, switcher: Switcher<ObjectId>, now_us: i64) {
        let mut popup = Popup {
            switcher,
            reveal_us: now_us.saturating_add(POPUP_DELAY_US),
            revealed: false,
            ended: false,
            thumbnails_us: None,
            thumbnails: false,
            opacity: Transition::resting(1.0, Curve::Fade),
        };
        popup.time_thumbnails(now_us);
        // One still fading is over: its component is told so at once, and
        // no longer drawn.
        if self
            .management
            .switcher
            .replace(popup)
            .is_some_and(|replaced| replaced.revealed)
        {
            self.tell_switcher();
            self.changed = Changed::Places;
        }
    }

    /// Changes the choice by `change` at `now_us`, while the switcher
    /// chooses: what the component is told follows, the windows shown by
    /// themselves go, and another application chosen times its own.
    /// Whether the choice changed. Nothing of the compositor's own is
    /// drawn anew: the list is the component's.
    pub fn change_switcher(
        &mut self,
        now_us: i64,
        change: impl FnOnce(&mut Switcher<ObjectId>),
    ) -> bool {
        let Some(popup) = self
            .management
            .switcher
            .as_mut()
            .filter(|popup| !popup.ended)
        else {
            return false;
        };
        let before = popup.switcher.clone();
        change(&mut popup.switcher);
        if popup.switcher == before {
            return false;
        }
        let other = popup.switcher.view().1 != before.view().1;
        if other {
            popup.time_thumbnails(now_us);
        } else {
            // Up, back from the windows: they go, and stay gone
            // (`forceAppFocus`).
            popup.thumbnails = false;
            popup.thumbnails_us = None;
        }
        if popup.revealed {
            self.tell_switcher();
        }
        true
    }

    /// Shows the list now, where it waits to show: a key moved the choice
    /// before its delay ran out (`_showImmediately`).
    pub fn show_switcher_now(&mut self) {
        if let Some(popup) = &mut self.management.switcher
            && !popup.revealed
        {
            popup.revealed = true;
            self.tell_switcher();
            // Its component is due to show the list: asked whether it
            // answers.
            self.want_part_answer(ShellSurface::Switcher);
            self.changed = Changed::Places;
        }
    }

    /// Ends the switch: a list a component shows fades out, the component
    /// told once it has, at the frame the fade ends; with no component
    /// showing it, or the session not in front, where no frame comes to
    /// fade it, the switch is over at once; a list not shown yet never
    /// shows. Answers the window chosen, where a switch went on.
    pub fn end_switcher(&mut self) -> Option<ObjectId> {
        let fade_us = self.animated(POPUP_FADE_US);
        let shown = self.is_part_shown(ShellSurface::Switcher) && !self.away;
        let popup = self
            .management
            .switcher
            .as_mut()
            .filter(|popup| !popup.ended)?;
        let chosen = popup.switcher.chosen().clone();
        if popup.revealed && shown {
            popup.ended = true;
            popup.opacity.go(0.0, self.management.frame_us, fade_us);
            self.changed = Changed::Places;
        } else {
            let told = popup.revealed;
            self.management.switcher = None;
            if told {
                self.tell_switcher();
            }
        }
        Some(chosen)
    }

    /// The choice made: the switch ends, its window is activated and the
    /// overview left, and the keyboard goes back to the client it was held
    /// from; a switch that ended on its own, with the last of its windows
    /// gone, has nothing to activate.
    pub fn commit_switcher(&mut self) {
        if let Some(window) = self.end_switcher() {
            self.focus(&window, super::Ground::Input);
            self.set_overview(false);
        }
        self.hold_keyboard(false);
    }

    /// A click on the switcher's list, on the entry of the application
    /// holding `window`: of one window, it is raised and the switch ends;
    /// of several, its windows show at once with its most recently used
    /// marked, and nothing is raised (the owner, 2026-12-23 07:42). Only
    /// while the list shows: a click that travelled while the switch ended,
    /// or names a window gone, does nothing.
    pub fn click_switcher_application(&mut self, window: &ObjectId) {
        if !self.is_switcher_choosing() {
            return;
        }
        let mut clicked = None;
        let _changed = self.change_switcher(self.dispatched_us, |switcher| {
            clicked = switcher.click_application(window);
        });
        if matches!(clicked, Some(Click::Raise(_))) {
            self.commit_switcher();
        }
    }

    /// A click on `window` in the list of the chosen application's windows:
    /// it is raised and the switch ends. Only while that list shows: a
    /// window of another application, or one gone, does nothing.
    pub fn click_switcher_window(&mut self, window: &ObjectId) {
        let listed = self.is_switcher_choosing()
            && self.switcher().is_some_and(|view| view.marked.is_some());
        if !listed {
            return;
        }
        let mut raised = None;
        let _changed = self.change_switcher(self.dispatched_us, |switcher| {
            raised = switcher.click_window(window);
        });
        if raised.is_some() {
            self.commit_switcher();
        }
    }

    /// Whether the switcher chooses with its list shown: what a click on
    /// the list is for.
    fn is_switcher_choosing(&self) -> bool {
        self.management
            .switcher
            .as_ref()
            .is_some_and(|popup| popup.revealed && !popup.ended)
    }

    /// Whether a window of the shell's `part` is shown.
    fn is_part_shown(&self, part: ShellSurface) -> bool {
        self.windows
            .iter()
            .any(|window| window.part == Some(part) && window.location.is_some())
    }

    /// The windows gone or hidden are left out of the switch, the choice
    /// kept where it can be -- on the application now in the place of one
    /// gone whole, as gnome-shell's `_itemRemovedHandler` moves it; with
    /// none left, the switch ends.
    pub(super) fn keep_switchable(&mut self) {
        let shown: Vec<ObjectId> = self
            .recent_windows()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let Some(popup) = self
            .management
            .switcher
            .as_ref()
            .filter(|popup| !popup.ended)
        else {
            return;
        };
        if let Some(kept) = popup.switcher.kept(|id| shown.contains(id)) {
            let _changed = self.change_switcher(self.dispatched_us, |switcher| *switcher = kept);
        } else {
            // Nothing left to choose: the list fades out as one ended
            // does, gnome-shell's `fadeAndDestroy`, the windows gone from
            // it, and the keyboard is given back at once, not at the next
            // key.
            let _ended = self.end_switcher();
            self.hold_keyboard(false);
        }
    }

    /// The switcher's choice, while it chooses.
    #[must_use]
    pub fn switcher(&self) -> Option<SwitcherView> {
        self.management
            .switcher
            .as_ref()
            .filter(|popup| !popup.ended)
            .map(Popup::view)
    }

    /// Whether the switcher's list is due -- shown by its component, where
    /// one is -- or still fades out.
    #[must_use]
    pub fn is_switcher_shown(&self) -> bool {
        self.management
            .switcher
            .as_ref()
            .is_some_and(|popup| popup.revealed)
    }

    /// When the switcher next has something to do, in microseconds: its
    /// popup to show, or its windows.
    pub(super) fn switcher_deadline(&self) -> Option<i64> {
        let popup = self
            .management
            .switcher
            .as_ref()
            .filter(|popup| !popup.ended)?;
        let reveal = (!popup.revealed).then_some(popup.reveal_us);
        reveal.into_iter().chain(popup.thumbnails_us).min()
    }

    /// Does what is due at `now_us` of the switcher's: its list shows, and
    /// the shell is told of it; the chosen application's windows show.
    pub(super) fn advance_switcher(&mut self, now_us: i64) {
        if self
            .management
            .switcher
            .as_ref()
            .is_some_and(|popup| popup.reveal_us <= now_us)
        {
            self.show_switcher_now();
        }
        if let Some(popup) = &mut self.management.switcher
            && popup.thumbnails_us.is_some_and(|at| at <= now_us)
        {
            popup.thumbnails_us = None;
            popup.thumbnails = true;
        }
    }

    /// Whether the switcher's component fades at the frame being drawn.
    pub(super) fn switcher_fading(&self) -> bool {
        self.management
            .switcher
            .as_ref()
            .is_some_and(|popup| popup.opacity.is_moving(self.management.frame_us))
    }

    /// Starts the fade at `frame`, and forgets a switch faded out: the
    /// component is told it is over.
    pub(super) fn start_switcher_fade(&mut self, frame: FrameTime) {
        if let Some(popup) = &mut self.management.switcher {
            popup.opacity.start(frame);
            if popup.ended && !popup.opacity.is_moving(frame.at_us) {
                self.management.switcher = None;
                self.tell_switcher();
            }
        }
    }

    /// A switch fading out, over at once: the session left the front, and
    /// no frame comes to fade it.
    pub(super) fn finish_switcher_fade(&mut self) {
        if self
            .management
            .switcher
            .as_ref()
            .is_some_and(|popup| popup.ended)
        {
            self.management.switcher = None;
            self.tell_switcher();
            self.changed = Changed::Places;
        }
    }

    /// How opaque the switcher's component is drawn: not at all until its
    /// list is due and once the switch is over -- the delay and the end of
    /// the fade act on its surface, whatever it keeps mapped -- and as far
    /// as the switch has faded out in between.
    pub(super) fn switcher_opacity(&self) -> f64 {
        self.management
            .switcher
            .as_ref()
            .filter(|popup| popup.revealed)
            .map_or(0.0, |popup| popup.opacity.value(self.management.frame_us))
    }

    /// Records for the shell what its switcher shows.
    fn tell_switcher(&mut self) {
        let change = self.told_switcher();
        self.record(change);
    }

    /// The windows of the switcher's applications as the shell is told
    /// them -- each application's most recently used, and the index chosen
    /// -- from when the list shows until it has faded out.
    pub(super) fn switcher_entries(&self) -> (Vec<ObjectId>, usize) {
        self.management
            .switcher
            .as_ref()
            .filter(|popup| popup.revealed)
            .map_or_else(
                || (Vec::new(), 0),
                |popup| {
                    let (applications, application, _) = popup.switcher.view();
                    (
                        applications
                            .iter()
                            .filter_map(|windows| windows.first().cloned())
                            .collect(),
                        application,
                    )
                },
            )
    }
}
