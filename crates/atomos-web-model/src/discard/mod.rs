// SPDX-License-Identifier: Apache-2.0

//! When a tab in the background is frozen, and when it is discarded: a
//! policy without a setting (CONTRIBUTING §11b; strand F §5, "tab freezing
//! and discarding").
//!
//! **Freezing** stops a page's tasks while its memory stays: a tab not
//! seen for [`FREEZE_AFTER`] is frozen, as Chromium's tab freezing of
//! background tabs does (`TabFreezing`), so that a page nobody looks at
//! spends no processor time and no power. Selecting it thaws it at once.
//!
//! **Discarding** lets a page's memory go while its entries and page
//! states stay, to be loaded again when it is selected: only under memory
//! pressure, as the kernel's pressure stall information or the engine's
//! memory pressure says it. Under [`Pressure::Moderate`] the tab seen
//! longest ago is discarded, one at each signal; under
//! [`Pressure::Critical`], every tab that may be. Pinned tabs go last, as
//! a person keeps them at hand.
//!
//! **Never frozen nor discarded**: the tab seen in its window; one that
//! plays sound, records or shares the camera, the microphone or the
//! screen; one in picture-in-picture; one with what a person typed into a
//! form and has not sent -- what Chromium's discarding protects
//! (`TabLifecycleUnit::CanDiscard`). The engine says which of these holds
//! for a tab ([`Activity`]).

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::time::Duration;

use crate::moment::Moment;
use crate::session::{Life, Session, TabId};

/// How long a tab may go unseen before it is frozen: five minutes.
pub const FREEZE_AFTER: Duration = Duration::from_mins(5);

/// What the engine says a tab is doing that keeps it from being frozen or
/// discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one fact the engine reports of a tab, independent of the others"
)]
pub struct Activity {
    /// It plays sound.
    pub audible: bool,
    /// It records or shares the camera, the microphone or the screen.
    pub capturing: bool,
    /// It shows a video in picture-in-picture.
    pub picture_in_picture: bool,
    /// It holds what a person typed into a form and has not sent.
    pub unsent_form: bool,
}

impl Activity {
    /// Whether anything of it protects the tab.
    #[must_use]
    pub const fn protects(self) -> bool {
        self.audible || self.capturing || self.picture_in_picture || self.unsent_form
    }
}

/// The memory pressure the system is under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pressure {
    /// None.
    None,
    /// Some: one tab goes.
    Moderate,
    /// Much: every tab that may.
    Critical,
}

/// What the policy decides for a tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// Freeze it.
    Freeze,
    /// Discard it.
    Discard,
}

/// What is to become of the session's tabs at `now`, under `pressure`,
/// with what the engine says each is doing: each tab to freeze or
/// discard, in the order to do so. A tab not named stays as it is.
#[must_use]
pub fn decide<S: BuildHasher>(
    session: &Session,
    activities: &HashMap<TabId, Activity, S>,
    pressure: Pressure,
    now: Moment,
) -> Vec<(TabId, Action)> {
    let mut eligible: Vec<(bool, Moment, TabId, Life)> = session
        .tabs()
        .filter(|(tab, visible)| {
            !visible
                && matches!(tab.life(), Life::Loaded | Life::Frozen)
                && !activities
                    .get(&tab.id())
                    .is_some_and(|activity| activity.protects())
        })
        .map(|(tab, _)| (tab.pinned(), tab.seen(), tab.id(), tab.life()))
        .collect();
    eligible.sort_by_key(|&(pinned, seen, id, _)| (pinned, seen, id));
    let discards = match pressure {
        Pressure::None => 0,
        Pressure::Moderate => 1,
        Pressure::Critical => eligible.len(),
    };
    let mut actions: Vec<(TabId, Action)> = eligible
        .iter()
        .take(discards)
        .map(|&(_, _, id, _)| (id, Action::Discard))
        .collect();
    actions.extend(
        eligible
            .iter()
            .skip(discards)
            .filter(|&&(_, seen, _, life)| life == Life::Loaded && now.since(seen) >= FREEZE_AFTER)
            .map(|&(_, _, id, _)| (id, Action::Freeze)),
    );
    actions
}

#[cfg(test)]
mod tests;
