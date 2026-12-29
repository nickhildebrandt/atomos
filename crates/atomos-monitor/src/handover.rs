// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What each monitor goes through where the screen passes from one session
//! to the next -- the greeter to a person, one person to another at the
//! lock (decision 0294, its point 5 as the owner's D-20261224-1344 amends
//! it).
//!
//! Each person has their own layout of a set, its modes among it, so two
//! persons may differ in a mode, and a switch between them would cost a
//! dark screen where a mode is set. It costs one only where it must: a
//! mode is set for a monitor whose mode really differs, or that one session
//! shows and the other does not; a monitor whose mode is the same keeps it
//! and stays lit, its next frame drawn at the other session's scale,
//! rotation and place where those differ. A scale costs no mode set
//! (decision 0294's examination measured it so on i915), nor does a place
//! in the logical space, which is the compositor's alone; a rotation is
//! the compositor's to draw into its frame, as it draws the scale, or a
//! plane's `rotation` property, neither a mode set -- a design of this
//! module's, not yet measured on a device (the compositor draws no
//! rotation yet). [`handed`] answers it for each monitor.

use crate::configuration::{Configuration, Output};

/// What a monitor goes through at the hand-over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Change {
    /// The same mode, scale, rotation and place: nothing is set.
    Kept,
    /// The same mode, another scale, rotation or place: the next frame is
    /// drawn so, and no mode is set.
    Redrawn,
    /// Another mode: it is set.
    ModeSet,
    /// Shown by the next session alone: it is turned on in its mode.
    Lit,
    /// Shown by the last session alone: it is turned off.
    Darkened,
}

impl Change {
    /// Whether a mode is set for it: a commit that may blank it.
    #[must_use]
    pub const fn sets_a_mode(self) -> bool {
        matches!(self, Self::ModeSet | Self::Lit | Self::Darkened)
    }
}

/// A monitor at the hand-over: its place in the set, and what it goes
/// through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Handed {
    /// The monitor, by its place in the set.
    pub monitor: usize,
    /// What it goes through.
    pub change: Change,
}

/// What each monitor of a set goes through where `from`, shown now, is
/// followed by `to`, both of the same set: every monitor either shows, in
/// the order of their places in the set.
#[must_use]
pub fn handed(from: &Configuration, to: &Configuration) -> Vec<Handed> {
    let find = |configuration: &Configuration, monitor: usize| {
        configuration
            .outputs()
            .iter()
            .find(|output| output.monitor == monitor)
            .copied()
    };
    let mut monitors: Vec<usize> = from
        .outputs()
        .iter()
        .chain(to.outputs())
        .map(|output| output.monitor)
        .collect();
    monitors.sort_unstable();
    monitors.dedup();
    monitors
        .into_iter()
        .map(|monitor| {
            // Every monitor here is shown by one of the two at least.
            let change = match (find(from, monitor), find(to, monitor)) {
                (Some(was), Some(will)) => between(&was, &will),
                (Some(_), None) => Change::Darkened,
                (None, _) => Change::Lit,
            };
            Handed { monitor, change }
        })
        .collect()
}

/// What a monitor shown as `was` and then as `will` goes through.
fn between(was: &Output, will: &Output) -> Change {
    if was.mode != will.mode {
        Change::ModeSet
    } else if was == will {
        Change::Kept
    } else {
        Change::Redrawn
    }
}
