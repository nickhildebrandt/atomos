// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What waits for every monitor's first frame (roadmap M0.203, amended
//! 2026-12-25): the session's target is begun once each monitor on has
//! presented the first frame after the mode set.

use super::{Screen, Session};

/// What waits for the first frame each monitor presents: the monitors, by
/// serial, that have presented none yet, and what is done once none is
/// left.
pub(super) struct FirstShown {
    waiting: Vec<u64>,
    then: Box<dyn FnOnce()>,
}

impl std::fmt::Debug for FirstShown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirstShown")
            .field("waiting", &self.waiting)
            .finish_non_exhaustive()
    }
}

impl<S: Screen> Session<S> {
    /// Does `then` once every monitor on now has presented a frame -- the
    /// first after the mode set, which ends the black a mode set may leave
    /// on the screen --, or at once where none will: no monitor is on, or
    /// the session is away from the front. A monitor gone before it
    /// presented one is waited for no longer, and one that joins later
    /// delays nothing. Each event that ends the wait is one the screen
    /// says, a flip, a monitor gone or the front left; no timer.
    ///
    /// The session's target is begun so (roadmap M0.203, amended
    /// 2026-12-25): its apps, started together, took the processors from
    /// the compositor's first frame after the mode set, and the screen
    /// stayed black for as long, 650 ms on a loaded machine of two.
    pub fn once_shown(&mut self, then: impl FnOnce() + 'static) {
        let waiting = if self.in_front {
            self.heads.iter().map(|head| head.serial).collect()
        } else {
            Vec::new()
        };
        self.first_shown = Some(FirstShown {
            waiting,
            then: Box::new(then),
        });
        self.wait_for_first_frames(|_| true);
    }

    /// Waits no longer for the monitors `still` does not keep; where no
    /// monitor is left to wait for, what waited is done.
    pub(super) fn wait_for_first_frames(&mut self, still: impl Fn(u64) -> bool) {
        if let Some(first) = self.first_shown.take_if(|first| {
            first.waiting.retain(|serial| still(*serial));
            first.waiting.is_empty()
        }) {
            (first.then)();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FirstShown;

    #[test]
    fn what_waits_for_the_first_frames_is_told_by_the_monitors_it_waits_for() {
        let first = FirstShown {
            waiting: vec![1, 2],
            then: Box::new(|| ()),
        };
        assert_eq!(format!("{first:?}"), "FirstShown { waiting: [1, 2], .. }");
    }
}
