// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/wayland/meta-wayland.c`; read in behaviour, the updates released by the
//! primary output's frames alone.
//!
//! How the clients' content updates are paced: fifo-v1's barriers and
//! commit-timing-v1's target times, held in each surface's queue by
//! `atomos_wayland::compositor` and released here, by the frames of the
//! primary output -- the one that paces the clients' frame callbacks and
//! presentation feedback (the porting record's D-41) -- as Mutter releases
//! them by its stage view's (`meta-wayland.c`, `on_before_update` and
//! `on_after_update`).
//!
//! **A frame latches.** Before a frame of the primary output takes what it
//! draws, every update whose target time is not after the frame's predicted
//! presentation applies ([`Desktop::release_for_frame`]); once the frame has
//! taken it -- its callbacks and feedback answered or held for it -- every
//! fifo barrier is cleared, as fifo-v1 clears it "immediately after the
//! following latching deadline", and what waited for one applies, to be
//! shown by the next frame ([`Desktop::latched`]). A frame that drew
//! nothing new latches as one that drew: a barrier stands no longer than a
//! refresh, whatever else is on the screen. A surface seen whose barrier
//! was set asks for that frame ([`Desktop::wants_latch`]), so that a client
//! whose update changed no pixel is never held.
//!
//! **A surface not shown waits for no barrier.** A surface the last frame
//! found unseen -- covered, minimised, on another workspace, or every
//! monitor dark -- is not "being updated by the compositor", and fifo-v1
//! lets its wait be ignored; its updates still wait for their target
//! times, which is what paces a Vulkan client Mesa's WSI drives in FIFO
//! mode while it is hidden. Mutter does the same (`has_dependencies`
//! skips a surface actor that is "effectively obscured").
//!
//! **Whose pace a hidden client keeps.** Its own: Mesa aims each present a
//! refresh after the last and jumps as many refreshes further as its last
//! frame shown came late, a lateness only `presented` renews. Every update
//! of a surface no frame places -- on another workspace, minimised, or
//! under the lock -- is told `discarded`, so a client hidden after a late
//! frame presents slower than the refresh, each update applied at its
//! time: accepted as the product's pace for such a window, the compositor
//! bound to apply each update at its time (coveredpace, measured
//! 2026-12-31; the coordinator's word of 2027-01-01; the desktop machine's
//! acceptance test of the cube holds both). A surface wholly covered on
//! the workspace shown is placed, and its feedback is told `presented` at
//! the frame's flip, near its target, though no pixel of it is seen: such
//! a client keeps one present a refresh. Whether it is to be told
//! `discarded` -- as Mutter paints no obscured surface
//! (`meta_surface_actor_wayland_is_view_primary`), whose feedback is then
//! discarded when the next commit replaces it --, so that the client keeps
//! Mesa's pace too, is an open question (coveredpace's report, question
//! 1).
//!
//! **A time with no frame.** Where no frame comes -- every monitor dark, or
//! the session away from the front -- an update whose target time has come
//! applies when it has ([`Desktop::pacing_deadline`]): no frame is drawn for
//! it, and none needs to be.
//!
//! **A buffer not ready.** An update whose buffer's writers are not done
//! waits for their fences in its queue, shown or not
//! (`atomos_wayland::compositor`'s readiness): each fence is kept for the
//! session's loop to watch once ([`Desktop::take_fences`]), and as one
//! turns readable -- or a buffer is destroyed -- what waits is released at
//! that time ([`Desktop::release_due`]): the surface showed its last
//! picture meanwhile, and no other surface waited.

use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_BUFFER_UNREADY;
use atomos_wayland::compositor::{self, Pace, Unready};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::Resource as _;

use super::Desktop;

/// A time in microseconds of `CLOCK_MONOTONIC` as the protocols' clock
/// names it: nought for one before the clock's start, which no frame is.
fn monotonic(time_us: i64) -> Duration {
    Duration::from_micros(u64::try_from(time_us).unwrap_or_default())
}

/// A protocol's time in microseconds of `CLOCK_MONOTONIC`, rounded up, so
/// that a frame presented at it is never before it; the latest one for
/// one past what microseconds hold.
fn microseconds(time: Duration) -> i64 {
    let rounded = time.as_micros() + u128::from(time.subsec_nanos() % 1000 != 0);
    i64::try_from(rounded).unwrap_or(i64::MAX)
}

impl Desktop {
    /// How `surface`'s content updates are judged as they are committed:
    /// at the time the clients' requests were read, and shown where the
    /// last frame of the primary output found any of it seen.
    pub(super) fn pace_of(&self, surface: &WlSurface) -> Pace {
        Pace {
            now: monotonic(self.dispatched_us),
            shown: self.is_exposed(&surface.id()),
        }
    }

    /// `surface` is paced: kept until its updates and its barrier are
    /// done with, and a frame of the primary output asked for where its
    /// barrier stands and it is seen -- one not seen waits for no barrier,
    /// and a frame drawn for it would show nobody anything.
    pub(super) fn keep_paced(&mut self, surface: &WlSurface) {
        if compositor::waiting(surface).barrier && self.is_exposed(&surface.id()) {
            self.pacing.latch_wanted = true;
        }
        // Its update was judged at the time the requests were read: a
        // target after it is one to wake for, whatever a frame's release
        // judged since.
        self.pacing.released_us = self.pacing.released_us.min(self.dispatched_us);
        if !self.pacing.surfaces.contains(surface) {
            self.pacing.surfaces.push(surface.clone());
        }
    }

    /// Applies what of every paced surface may apply for a frame presented
    /// at `presented_us`, before the primary output's frame for it takes
    /// what it draws: whether any update applied.
    pub fn release_for_frame(&mut self, presented_us: i64) -> bool {
        self.release_paced(presented_us)
    }

    /// The primary output's frame took what it draws, at `now_us`: every
    /// fifo barrier is cleared, and what waited for one applies, for the
    /// next frame to show -- whether any update applied, which that frame
    /// is then to be asked for.
    pub fn latched(&mut self, now_us: i64) -> bool {
        self.pacing.latch_wanted = false;
        for surface in &self.pacing.surfaces {
            let _stood = compositor::clear_barrier(surface);
        }
        self.release_paced(now_us)
    }

    /// Applies what of every paced surface may apply at `now_us`, where no
    /// frame is drawn for it: a time come, or a surface no longer shown,
    /// whose barrier is waited for no more: whether any update applied.
    pub fn release_due(&mut self, now_us: i64) -> bool {
        self.release_paced(now_us)
    }

    /// Whether a surface's barrier stands that no frame has latched yet:
    /// the primary output is to draw one, though nothing else changed.
    #[must_use]
    pub const fn wants_latch(&self) -> bool {
        self.pacing.latch_wanted
    }

    /// The earliest target time of an update at the front of a paced
    /// surface's queue that no release has reached yet, in microseconds:
    /// the time from which a frame may show it, which the primary output's
    /// clock is asked for and the session wakes at. An update whose time a
    /// release reached and that still waits waits for a barrier or for an
    /// ancestor's update, which a frame or a commit releases.
    #[must_use]
    pub fn pacing_deadline(&self) -> Option<i64> {
        self.pacing
            .surfaces
            .iter()
            .filter_map(|surface| compositor::waiting(surface).target)
            .map(microseconds)
            .filter(|&target_us| target_us > self.pacing.released_us)
            .min()
    }

    /// `fence`, which a client's commit waits for, kept for the session's
    /// loop to watch ([`Desktop::take_fences`]).
    pub(super) fn keep_fence(&mut self, fence: OwnedFd) {
        self.pacing.fences.push(fence);
    }

    /// The fences the clients' commits wait for since the last call, each
    /// to be watched once: as one turns readable, what waits is released
    /// ([`Desktop::release_due`]).
    pub fn take_fences(&mut self) -> Vec<OwnedFd> {
        std::mem::take(&mut self.pacing.fences)
    }

    /// A commit applied without its buffer's writers waited for, as
    /// `unready` says -- told once of each client
    /// (`atomos_wayland::compositor`'s readiness) --: said.
    pub(super) fn say_unready(&mut self, unready: Unready) {
        let why = match unready {
            Unready::Unexported(errno) => format!(
                "the kernel would not say when its drawing ends: {}",
                atomos_error::said(&errno)
            ),
            Unready::Failed(errno) => format!(
                "the GPU's drawing of it failed: {}",
                atomos_error::said(&errno)
            ),
        };
        self.said.push((
            Priority::Warning,
            &COMPOSITOR_BUFFER_UNREADY,
            format!("a client's buffer was shown without its drawing waited for, as {why}"),
        ));
    }

    /// How many surfaces are paced: content updates waiting, or a barrier
    /// standing.
    #[must_use]
    pub fn paced_surfaces(&self) -> usize {
        self.pacing.surfaces.len()
    }

    /// Releases every paced surface for `reference_us`, and keeps those
    /// that still have updates waiting or a barrier standing: whether any
    /// update applied.
    fn release_paced(&mut self, reference_us: i64) -> bool {
        self.pacing.released_us = self.pacing.released_us.max(reference_us);
        let reference = monotonic(reference_us);
        let mut applied = false;
        // Surfaces told paced while these are released join the list as
        // they are told ([`Desktop::keep_paced`]).
        for surface in self.pacing.surfaces.clone() {
            let before = compositor::waiting(&surface).updates;
            let waiting = compositor::release(&surface, reference, self);
            applied |= waiting.updates < before;
        }
        self.pacing.surfaces.retain(|surface| {
            let waiting = compositor::waiting(surface);
            surface.is_alive() && (waiting.updates > 0 || waiting.barrier)
        });
        applied
    }
}

/// The surfaces paced, and whether a barrier waits for a frame to latch it.
#[derive(Debug, Default)]
pub(super) struct Pacing {
    /// Each surface with updates waiting or a barrier standing, in the
    /// order it was first paced.
    surfaces: Vec<WlSurface>,
    /// Whether a barrier was set since the primary output's last frame.
    latch_wanted: bool,
    /// The latest time a release judged the updates for, in microseconds.
    released_us: i64,
    /// The fences the clients' commits wait for, not yet watched.
    fences: Vec<OwnedFd>,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{microseconds, monotonic};

    /// Verifies: R22.62. Technique: boundary. Oracle: specification.
    #[test]
    fn a_protocol_time_rounds_up_to_the_microsecond_and_a_frame_time_is_never_negative() {
        assert_eq!(microseconds(Duration::new(2, 0)), 2_000_000);
        assert_eq!(microseconds(Duration::new(2, 1)), 2_000_001);
        assert_eq!(microseconds(Duration::new(2, 999)), 2_000_001);
        assert_eq!(microseconds(Duration::new(2, 1000)), 2_000_001);
        assert_eq!(microseconds(Duration::new(2, 1001)), 2_000_002);
        assert_eq!(microseconds(Duration::MAX), i64::MAX);
        assert_eq!(monotonic(-5), Duration::ZERO);
        assert_eq!(monotonic(1_500_000), Duration::new(1, 500_000_000));
    }
}
