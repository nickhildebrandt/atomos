// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! commit-timing-v1: a time before which a content update is not shown
//! (`wp_commit_timing_manager_v1`, staging since wayland-protocols 1.38).
//!
//! A client names, before a commit, the time its content is meant to be
//! presented at -- "as closely as possible to, but not before" it -- on
//! the presentation clock, `CLOCK_MONOTONIC` here
//! ([`crate::presentation::CLOCK_MONOTONIC`]). The time rides the next
//! commit's content update, which waits in the surface's queue until a
//! frame presented at or after it can show it
//! ([`crate::compositor::release`]); updates still apply in the order
//! they were committed, timed or not. Mesa's Wayland WSI names one with
//! each Vulkan present in FIFO mode, a refresh after the last presentation
//! it was told of, so that a client the compositor does not show -- whose
//! fifo barrier is not waited for -- is still paced at the display's rate.
//!
//! A surface has at most one `wp_commit_timer_v1` (`commit_timer_exists`);
//! a second time before a commit is `timestamp_exists`, nanoseconds past a
//! second `invalid_timestamp`, and a request on a timer whose surface was
//! destroyed `surface_destroyed`. Destroying the timer changes nothing
//! already requested.

use std::time::Duration;

use atomos_wayland_protocols::commit_timing::server::wp_commit_timer_v1::{self, WpCommitTimerV1};
use atomos_wayland_protocols::commit_timing::server::wp_commit_timing_manager_v1::{
    self, WpCommitTimingManagerV1,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::{is_alive, with_inner};

/// The version of `wp_commit_timing_manager_v1` served: 1, the only one.
pub const COMMIT_TIMING_VERSION: u32 = 1;

/// Nanoseconds in a second: `tv_nsec` is below it.
const NANOSECONDS: u32 = 1_000_000_000;

/// The `wp_commit_timing_manager_v1` global.
#[derive(Debug)]
pub struct CommitTimingState {
    global: GlobalId,
}

impl CommitTimingState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WpCommitTimingManagerV1, ()> + 'static,
    {
        Self {
            global: display
                .create_global::<D, WpCommitTimingManagerV1, ()>(COMMIT_TIMING_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What a `wp_commit_timer_v1` carries: the surface it times.
#[derive(Debug)]
pub struct TimerData {
    surface: WlSurface,
}

/// The time `set_timestamp` names, of its seconds' two halves and its
/// nanoseconds; `None` for nanoseconds of a second or more, which the
/// protocol refuses as `invalid_timestamp`.
#[must_use]
pub fn timestamp(seconds_high: u32, seconds_low: u32, nanoseconds: u32) -> Option<Duration> {
    (nanoseconds < NANOSECONDS).then(|| {
        Duration::new(
            (u64::from(seconds_high) << 32) | u64::from(seconds_low),
            nanoseconds,
        )
    })
}

impl<D> GlobalDispatch<WpCommitTimingManagerV1, (), D> for CommitTimingState
where
    D: GlobalDispatch<WpCommitTimingManagerV1, ()>
        + Dispatch<WpCommitTimingManagerV1, ()>
        + Make<WpCommitTimingManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WpCommitTimingManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<WpCommitTimingManagerV1, (), D> for CommitTimingState
where
    D: Dispatch<WpCommitTimingManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &WpCommitTimingManagerV1,
        request: wp_commit_timing_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Destroy: the timers it made live on.
            wp_commit_timing_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<WpCommitTimingManagerV1, (), D> for CommitTimingState
where
    D: Dispatch<WpCommitTimerV1, TimerData> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        manager: &WpCommitTimingManagerV1,
        making: wp_commit_timing_manager_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wp_commit_timing_manager_v1::Making::GetTimer { id, surface } = making;
        let exists = with_inner(&surface, |inner| inner.queue.objects.timer).unwrap_or(false);
        if exists {
            return data_init.refuse_on(
                id,
                &manager.id(),
                wp_commit_timing_manager_v1::Error::CommitTimerExists,
                "the surface has a commit timer already",
            );
        }
        let (_, taken) = data_init.init(
            id,
            TimerData {
                surface: surface.clone(),
            },
        );
        with_inner(&surface, |inner| inner.queue.objects.timer = true);
        taken
    }
}

impl<D> Dispatch<WpCommitTimerV1, TimerData, D> for CommitTimingState
where
    D: Dispatch<WpCommitTimerV1, TimerData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        timer: &WpCommitTimerV1,
        request: wp_commit_timer_v1::Request,
        data: &TimerData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let wp_commit_timer_v1::Request::SetTimestamp {
            tv_sec_hi,
            tv_sec_lo,
            tv_nsec,
        } = request
        else {
            // Destroy: what was requested stays requested.
            return;
        };
        if !is_alive(&data.surface) {
            timer.post_error(
                wp_commit_timer_v1::Error::SurfaceDestroyed,
                "the commit timer's surface was destroyed",
            );
            return;
        }
        let Some(target) = timestamp(tv_sec_hi, tv_sec_lo, tv_nsec) else {
            timer.post_error(
                wp_commit_timer_v1::Error::InvalidTimestamp,
                "the nanoseconds of a timestamp are a second or more",
            );
            return;
        };
        let exists = with_inner(&data.surface, |inner| {
            let exists = inner.queue.pending.target.is_some();
            if !exists {
                inner.queue.pending.target = Some(target);
            }
            exists
        })
        .unwrap_or(false);
        if exists {
            timer.post_error(
                wp_commit_timer_v1::Error::TimestampExists,
                "the next commit has a timestamp already",
            );
        }
    }

    fn destroyed(_state: &mut D, _client: ClientId, _timer: &WpCommitTimerV1, data: &TimerData) {
        // The surface may be given another.
        with_inner(&data.surface, |inner| inner.queue.objects.timer = false);
    }
}

/// Delegates commit-timing-v1's interfaces to [`CommitTimingState`] for
/// the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_commit_timing {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::commit_timing::server::wp_commit_timing_manager_v1::WpCommitTimingManagerV1: ()] => $crate::commit_timing::CommitTimingState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::commit_timing::server::wp_commit_timing_manager_v1::WpCommitTimingManagerV1: ()] => $crate::commit_timing::CommitTimingState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::commit_timing::server::wp_commit_timing_manager_v1::WpCommitTimingManagerV1: ()] => $crate::commit_timing::CommitTimingState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::commit_timing::server::wp_commit_timer_v1::WpCommitTimerV1: $crate::commit_timing::TimerData] => $crate::commit_timing::CommitTimingState);
    };
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::timestamp;

    /// Verifies: R22.62. Technique: boundary. Oracle: specification.
    #[test]
    fn a_timestamp_joins_its_seconds_halves_and_refuses_a_whole_second_of_nanoseconds() {
        assert_eq!(
            timestamp(0, 7, 999_999_999),
            Some(Duration::new(7, 999_999_999))
        );
        assert_eq!(timestamp(1, 2, 0), Some(Duration::new((1 << 32) | 2, 0)));
        assert_eq!(
            timestamp(u32::MAX, u32::MAX, 0),
            Some(Duration::new(u64::MAX, 0))
        );
        assert_eq!(timestamp(0, 7, 1_000_000_000), None);
        assert_eq!(timestamp(0, 0, u32::MAX), None);
    }
}
