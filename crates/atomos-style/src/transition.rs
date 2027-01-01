// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The look's transitions: the two kinds of the desktop's one motion
//! (decision 0257) as tokens a component names, resolved in the window's
//! appearance to their timing -- `atomos-motion`'s one duration and its
//! curve of the kind, or no time at all where the person asked for
//! reduced motion (the rulebook's R20.10). No duration or curve is
//! written here: they are `atomos-motion`'s alone (§5d rule 49).

use atomos_motion::Curve;

/// A transition, by the kind of its change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transition {
    /// What fades: a crossfade, a fade in or out, a flash.
    Fade,
    /// What moves to another place: a step's slide, a view paged.
    Move,
}

/// A transition's timing: how long it takes and the curve it runs along.
/// It has no public constructor: a timing comes from a [`Transition`]
/// resolved in an appearance ([`crate::Resolver::transition`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    milliseconds: u32,
    curve: Curve,
}

impl Timing {
    /// The timing of `milliseconds` along `curve`.
    pub(crate) const fn new(milliseconds: u32, curve: Curve) -> Self {
        Self {
            milliseconds,
            curve,
        }
    }

    /// How long it takes, in milliseconds: none under reduced motion,
    /// where the transition lies at its end at once.
    #[must_use]
    pub const fn milliseconds(self) -> u32 {
        self.milliseconds
    }

    /// The curve it runs along.
    #[must_use]
    pub const fn curve(self) -> Curve {
        self.curve
    }
}

#[cfg(test)]
mod tests {
    use atomos_motion::Curve;

    use super::Transition;
    use crate::{Appearance, Aspect, Resolver};

    /// Verifies: R20.10. Technique: partition. Oracle: specification (the
    /// one duration along each kind's curve; none under reduced motion,
    /// read as motion).
    #[test]
    fn a_transition_takes_the_one_duration_and_none_under_reduced_motion() {
        let mut moving = Resolver::new(Appearance::DEFAULT);
        let fade = moving.transition(Transition::Fade);
        assert_eq!(
            (fade.milliseconds(), fade.curve()),
            (atomos_motion::MILLISECONDS, Curve::Fade)
        );
        assert_eq!(moving.transition(Transition::Move).curve(), Curve::Move);
        assert!(moving.read().contains(Aspect::Motion));
        assert!(!moving.read().contains(Aspect::Scheme));
        let mut still = Resolver::new(Appearance {
            reduced_motion: true,
            ..Appearance::DEFAULT
        });
        let slide = still.transition(Transition::Move);
        assert_eq!((slide.milliseconds(), slide.curve()), (0, Curve::Move));
    }
}
