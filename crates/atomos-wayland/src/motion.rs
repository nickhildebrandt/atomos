// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! motion: the desktop's motions run on an app's layers by the compositor
//! (`atomos_motion_v1`, atomos's own; the user interface library's design,
//! decision 0393).
//!
//! An app names a subsurface, one of the desktop's motions by its number
//! (`atomos_motion::Motion`, decision 0257's table), the presentation time
//! it starts at and, for a move, the offset it starts from; the compositor
//! runs it from the surface's next commit and the app sleeps. What the
//! compositor reads is these numbers alone, each held to its table and
//! bounds by [`read`] -- the protocol's errors `invalid_motion`,
//! `invalid_offset`, `invalid_time` -- and the request names a surface
//! that is a subsurface (`not_subsurface`) and has no motion object
//! (`motion_exists`). A client holds at most [`crate::quota::MOTIONS`]
//! motion objects (`too_many_motions`), and of them at most
//! [`crate::quota::REPEATING_MOTIONS`] of repeating motions
//! (`too_many_repeating`), each counted for the client however many times
//! it bound the global.
//!
//! The run is double-buffered state of the surface
//! ([`crate::compositor::SurfaceState::motion`]), the latest of the
//! commits it waited for, which the compositor takes as it takes a buffer.
//! The motion lives as long as its object: destroying the object stops the
//! motion at once ([`MotionHandler::motion_stopped`]), so that the motions
//! a compositor runs are never more than the objects a client holds, and
//! the bounds hold for what runs. A run whose object was
//! destroyed before its commit applied runs nothing ([`Running::object`]
//! is no longer alive).

use std::collections::BTreeMap;

use atomos_motion::Motion;
use atomos_wayland_protocols::atomos_motion::server::atomos_motion_manager_v1::{
    self, AtomosMotionManagerV1,
};
use atomos_wayland_protocols::atomos_motion::server::atomos_motion_v1::{self, AtomosMotionV1};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::ClientId;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};

use crate::compositor::{Role, role, with_inner};
use crate::geometry::{Logical, Point};
use crate::quota;

/// The version of `atomos_motion_manager_v1` served: 1.
pub const MOTION_VERSION: u32 = 1;

/// The largest offset a move starts from, across or down, in logical
/// pixels: twice the width of an 8K monitor at scale 2, a view paged
/// across any window there is, and far from overflowing any sum of places.
pub const OFFSET_BOUND: i32 = 8192;

/// A microsecond's nanoseconds.
const NANOSECONDS: u64 = 1000;

/// A second's microseconds.
const MICROSECONDS: u64 = 1_000_000;

/// When a motion starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// At the presentation of the first frame that shows its layer after
    /// the commit that applied it.
    FirstFrame,
    /// At this time of the presentation clock, in microseconds; the
    /// nanoseconds below a microsecond are dropped, the compositor's clock
    /// counting microseconds.
    At(i64),
}

/// A run as its numbers ask it: one of the table's motions, its start, and
/// the offset a move starts from -- none for every other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// The motion.
    pub motion: Motion,
    /// When it starts.
    pub start: Start,
    /// The offset a move starts from, in the surface's logical pixels.
    pub offset: Point<Logical>,
}

atomos_error::error! {
    /// Why a run's numbers were refused, as the protocol names it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// No motion of the table has the number (`invalid_motion`).
        #[error("the motion's number is none of the table's")]
        Motion,
        /// An offset of a motion that moves nothing, none of a move, or one
        /// past [`OFFSET_BOUND`] (`invalid_offset`).
        #[error("the offset is not the motion's: none but a move's, within 8192 logical pixels")]
        Offset,
        /// Nanoseconds of a second or more, or a time past the clock's
        /// microseconds in 64 bits (`invalid_time`).
        #[error("the start is no time of the clock")]
        Time,
    }
}

impl From<Refusal> for atomos_motion_manager_v1::Error {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Motion => Self::InvalidMotion,
            Refusal::Offset => Self::InvalidOffset,
            Refusal::Time => Self::InvalidTime,
        }
    }
}

/// The motion numbered `number` in the protocol's table, in its order
/// ([`Motion::ALL`]).
fn motion_of(number: u32) -> Option<Motion> {
    Motion::ALL.get(usize::try_from(number).ok()?).copied()
}

/// A run's numbers read: the motion's `number`, the start's seconds in
/// their halves and its nanoseconds, all three nought for the first frame,
/// and the offset `x`, `y` a move starts from.
///
/// # Errors
///
/// The [`Refusal`] the protocol names, the motion checked first, then the
/// offset, then the time.
pub fn read(
    number: u32,
    (seconds_high, seconds_low, nanoseconds): (u32, u32, u32),
    (x, y): (i32, i32),
) -> Result<Request, Refusal> {
    let motion = motion_of(number).ok_or(Refusal::Motion)?;
    let moves = motion.property() == atomos_motion::Property::Offset;
    let within = |value: i32| (-OFFSET_BOUND..=OFFSET_BOUND).contains(&value);
    let offset_fits = if moves {
        (x, y) != (0, 0) && within(x) && within(y)
    } else {
        (x, y) == (0, 0)
    };
    if !offset_fits {
        return Err(Refusal::Offset);
    }
    if u64::from(nanoseconds) >= MICROSECONDS * NANOSECONDS {
        return Err(Refusal::Time);
    }
    let start = if (seconds_high, seconds_low, nanoseconds) == (0, 0, 0) {
        Start::FirstFrame
    } else {
        let seconds = (u64::from(seconds_high) << 32) | u64::from(seconds_low);
        let microseconds = seconds
            .checked_mul(MICROSECONDS)
            .and_then(|whole| whole.checked_add(u64::from(nanoseconds) / NANOSECONDS))
            .and_then(|whole| i64::try_from(whole).ok())
            .ok_or(Refusal::Time)?;
        Start::At(microseconds)
    };
    Ok(Request {
        motion,
        start,
        offset: Point::new(x, y),
    })
}

/// A time of the presentation clock, `at_us` microseconds, as the protocol
/// carries it: the seconds' high and low halves and the nanoseconds; a
/// time before the clock's start is its start.
#[must_use]
pub fn split(at_us: i64) -> (u32, u32, u32) {
    let microseconds = u64::try_from(at_us).unwrap_or(0);
    let seconds = microseconds / MICROSECONDS;
    let nanoseconds = (microseconds % MICROSECONDS) * NANOSECONDS;
    (
        u32::try_from(seconds >> 32).unwrap_or(u32::MAX),
        u32::try_from(seconds & u64::from(u32::MAX)).unwrap_or(u32::MAX),
        u32::try_from(nanoseconds).unwrap_or(u32::MAX),
    )
}

/// A motion run, as a commit hands it to the compositor: its object, which
/// the compositor tells when it ends, and what its numbers ask.
#[derive(Debug, Clone, PartialEq)]
pub struct Running {
    /// The motion's object; once destroyed, the motion runs no more.
    pub object: AtomosMotionV1,
    /// What it runs.
    pub request: Request,
}

/// `object` told its motion ended at `at_us` of the presentation clock.
pub fn done(object: &AtomosMotionV1, at_us: i64) {
    let (high, low, nanoseconds) = split(at_us);
    object.done(high, low, nanoseconds);
}

/// The compositor's part in the protocol.
pub trait MotionHandler {
    /// The protocol's state.
    fn motion_state(&mut self) -> &mut MotionState;

    /// The motion object of `surface` was destroyed: its motion, where one
    /// runs, stops at once, the layer drawn as it was committed.
    fn motion_stopped(&mut self, surface: &WlSurface);
}

/// The motions and the repeating motions each client holds, beside the
/// `atomos_motion_manager_v1` global its making made: a global lives until
/// it is removed, which this one never is.
#[derive(Debug)]
pub struct MotionState {
    motions: BTreeMap<ClientId, usize>,
    repeating: BTreeMap<ClientId, usize>,
}

impl MotionState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<AtomosMotionManagerV1, ()> + 'static,
    {
        let _global = display.create_global::<D, AtomosMotionManagerV1, ()>(MOTION_VERSION, ());
        Self {
            motions: BTreeMap::new(),
            repeating: BTreeMap::new(),
        }
    }
}

/// `client`'s count in `held` one less, its entry gone at nought.
fn released(held: &mut BTreeMap<ClientId, usize>, client: ClientId) {
    let count = held.get(&client).copied().unwrap_or(0).saturating_sub(1);
    if count == 0 {
        held.remove(&client);
    } else {
        held.insert(client, count);
    }
}

/// What an `atomos_motion_v1` carries: its surface, and whether its motion
/// repeats.
#[derive(Debug)]
pub struct MotionData {
    surface: WlSurface,
    repeating: bool,
}

impl<D> GlobalDispatch<AtomosMotionManagerV1, (), D> for MotionState
where
    D: GlobalDispatch<AtomosMotionManagerV1, ()>
        + Dispatch<AtomosMotionManagerV1, ()>
        + Make<AtomosMotionManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<AtomosMotionManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<AtomosMotionManagerV1, (), D> for MotionState
where
    D: Dispatch<AtomosMotionManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &AtomosMotionManagerV1,
        request: atomos_motion_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Destroy: the motions it ran run on.
            atomos_motion_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<AtomosMotionManagerV1, (), D> for MotionState
where
    D: Dispatch<AtomosMotionV1, MotionData> + MotionHandler + 'static,
{
    fn make(
        state: &mut D,
        client: &Client,
        manager: &AtomosMotionManagerV1,
        making: atomos_motion_manager_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let atomos_motion_manager_v1::Making::Run {
            id,
            surface,
            motion,
            tv_sec_hi,
            tv_sec_lo,
            tv_nsec,
            x,
            y,
        } = making;
        if role(&surface) != Some(Role::Subsurface) {
            return data_init.refuse_on(
                id,
                &manager.id(),
                atomos_motion_manager_v1::Error::NotSubsurface,
                "the surface is no subsurface",
            );
        }
        if with_inner(&surface, |inner| inner.motion.is_some()).unwrap_or(false) {
            return data_init.refuse_on(
                id,
                &manager.id(),
                atomos_motion_manager_v1::Error::MotionExists,
                "the surface has a motion object already",
            );
        }
        // The number as the client sent it, a motion of the table or none.
        let number = u32::from(motion);
        let request = match read(number, (tv_sec_hi, tv_sec_lo, tv_nsec), (x, y)) {
            Ok(request) => request,
            Err(refusal) => {
                return data_init.refuse_on(
                    id,
                    &manager.id(),
                    atomos_motion_manager_v1::Error::from(refusal),
                    refusal.to_string(),
                );
            }
        };
        if state
            .motion_state()
            .motions
            .get(&client.id())
            .is_some_and(|held| *held >= quota::MOTIONS)
        {
            return data_init.refuse_on(
                id,
                &manager.id(),
                atomos_motion_manager_v1::Error::TooManyMotions,
                format!("the client holds {} motions already", quota::MOTIONS),
            );
        }
        let repeating = request.motion.ends_us().is_none();
        if repeating {
            let held = state
                .motion_state()
                .repeating
                .entry(client.id())
                .or_default();
            if *held >= quota::REPEATING_MOTIONS {
                return data_init.refuse_on(
                    id,
                    &manager.id(),
                    atomos_motion_manager_v1::Error::TooManyRepeating,
                    format!(
                        "the client holds {} repeating motions already",
                        quota::REPEATING_MOTIONS
                    ),
                );
            }
            *held += 1;
        }
        *state.motion_state().motions.entry(client.id()).or_default() += 1;
        let (object, taken) = data_init.init(
            id,
            MotionData {
                surface: surface.clone(),
                repeating,
            },
        );
        with_inner(&surface, |inner| {
            inner.motion = Some(object.clone());
            inner.pending.motion = Some(Running { object, request });
        });
        taken
    }
}

impl<D> Dispatch<AtomosMotionV1, MotionData, D> for MotionState
where
    D: Dispatch<AtomosMotionV1, MotionData> + MotionHandler + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _motion: &AtomosMotionV1,
        _request: atomos_motion_v1::Request,
        _data: &MotionData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Destroy, the one request: the motion stops as the object goes.
    }

    fn destroyed(state: &mut D, client: ClientId, _motion: &AtomosMotionV1, data: &MotionData) {
        let held = state.motion_state();
        if data.repeating {
            released(&mut held.repeating, client.clone());
        }
        released(&mut held.motions, client);
        // The surface's motion is this one for as long as it lives: a run
        // of another is refused until this one goes.
        with_inner(&data.surface, |inner| inner.motion = None);
        state.motion_stopped(&data.surface);
    }
}

/// Delegates the motion protocol's interfaces to [`MotionState`] for the
/// compositor's state type `$state`, which implements [`MotionHandler`].
#[macro_export]
macro_rules! delegate_motion {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::atomos_motion::server::atomos_motion_manager_v1::AtomosMotionManagerV1: ()] => $crate::motion::MotionState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::atomos_motion::server::atomos_motion_manager_v1::AtomosMotionManagerV1: ()] => $crate::motion::MotionState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::atomos_motion::server::atomos_motion_manager_v1::AtomosMotionManagerV1: ()] => $crate::motion::MotionState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::atomos_motion::server::atomos_motion_v1::AtomosMotionV1: $crate::motion::MotionData] => $crate::motion::MotionState);
    };
}

#[cfg(test)]
mod tests {
    use atomos_motion::Motion;
    use atomos_wayland_protocols::atomos_motion::server::atomos_motion_manager_v1;
    use proptest::prelude::*;

    use super::{OFFSET_BOUND, Refusal, Request, Start, read, split};
    use crate::geometry::Point;

    /// The first frame's start: all three numbers nought.
    const FIRST: (u32, u32, u32) = (0, 0, 0);

    #[test]
    fn each_motion_of_the_table_is_read_by_its_number() {
        for (number, motion) in (0..).zip(Motion::ALL) {
            let offset = if motion == Motion::Move {
                (0, 12)
            } else {
                (0, 0)
            };
            assert_eq!(
                read(number, FIRST, offset),
                Ok(Request {
                    motion,
                    start: Start::FirstFrame,
                    offset: Point::new(offset.0, offset.1),
                })
            );
        }
        assert_eq!(read(5, FIRST, (0, 0)), Err(Refusal::Motion));
        assert_eq!(read(u32::MAX, FIRST, (0, 0)), Err(Refusal::Motion));
    }

    #[test]
    fn a_move_alone_has_an_offset_and_it_lies_within_the_bound() {
        let at = |number, x, y| read(number, FIRST, (x, y));
        assert_eq!(at(2, 0, 0), Err(Refusal::Offset), "a move from nowhere");
        assert!(at(2, -OFFSET_BOUND, OFFSET_BOUND).is_ok());
        assert_eq!(at(2, OFFSET_BOUND + 1, 0), Err(Refusal::Offset));
        assert_eq!(at(2, 0, i32::MIN), Err(Refusal::Offset));
        assert_eq!(at(0, 1, 0), Err(Refusal::Offset), "a fade moves nothing");
        assert_eq!(at(4, 0, -1), Err(Refusal::Offset), "a caret moves nothing");
        // The motion is judged before its offset, the offset before its
        // time.
        assert_eq!(read(9, (0, 0, u32::MAX), (5, 5)), Err(Refusal::Motion));
        assert_eq!(read(0, (0, 0, u32::MAX), (5, 5)), Err(Refusal::Offset));
    }

    #[test]
    fn a_start_is_a_time_of_the_clock_in_microseconds() {
        let start = |time| read(0, time, (0, 0)).map(|request| request.start);
        assert_eq!(start((0, 7, 1_500)), Ok(Start::At(7_000_001)));
        assert_eq!(start((0, 0, 999_999_999)), Ok(Start::At(999_999)));
        assert_eq!(start((0, 0, 1_000_000_000)), Err(Refusal::Time));
        assert_eq!(start((1, 0, 0)), Ok(Start::At(4_294_967_296_000_000)));
        // Past what 64 bits of microseconds count.
        assert_eq!(start((u32::MAX, u32::MAX, 0)), Err(Refusal::Time));
        // The last second whose microseconds fit, and the first that does
        // not: 9,223,372,036,854 s.
        let last = 9_223_372_036_854_u64;
        let parts = |seconds: u64| {
            (
                u32::try_from(seconds >> 32).expect("high"),
                u32::try_from(seconds & u64::from(u32::MAX)).expect("low"),
            )
        };
        let (high, low) = parts(last);
        assert_eq!(start((high, low, 775_807_000)), Ok(Start::At(i64::MAX)));
        assert_eq!(start((high, low, 775_808_000)), Err(Refusal::Time));
        let (high, low) = parts(last + 1);
        assert_eq!(start((high, low, 0)), Err(Refusal::Time));
        assert_eq!(split(7_000_001), (0, 7, 1_000));
        assert_eq!(split(-5), (0, 0, 0));
    }

    #[test]
    fn each_refusal_is_the_protocols_error() {
        assert_eq!(
            atomos_motion_manager_v1::Error::from(Refusal::Motion),
            atomos_motion_manager_v1::Error::InvalidMotion
        );
        assert_eq!(
            atomos_motion_manager_v1::Error::from(Refusal::Offset),
            atomos_motion_manager_v1::Error::InvalidOffset
        );
        assert_eq!(
            atomos_motion_manager_v1::Error::from(Refusal::Time),
            atomos_motion_manager_v1::Error::InvalidTime
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_run_is_read_exactly_when_each_of_its_numbers_is_within_its_bound(
            number in any::<u32>(),
            time in any::<(u32, u32, u32)>(),
            offset in any::<(i32, i32)>(),
        ) {
            let motion = usize::try_from(number).ok().and_then(|index| Motion::ALL.get(index)).copied();
            let within = |value: i32| value.unsigned_abs() <= OFFSET_BOUND.unsigned_abs();
            let offset_fits = match motion {
                Some(Motion::Move) => offset != (0, 0) && within(offset.0) && within(offset.1),
                _ => offset == (0, 0),
            };
            let microseconds = ((u128::from(time.0) << 32) | u128::from(time.1)) * 1_000_000
                + u128::from(time.2) / 1000;
            let time_fits = time.2 < 1_000_000_000 && microseconds <= u128::from(i64::MAX.unsigned_abs());
            let read = read(number, time, offset);
            match (motion, offset_fits, time_fits) {
                (None, _, _) => prop_assert_eq!(read, Err(Refusal::Motion)),
                (Some(_), false, _) => prop_assert_eq!(read, Err(Refusal::Offset)),
                (Some(_), true, false) => prop_assert_eq!(read, Err(Refusal::Time)),
                (Some(motion), true, true) => {
                    let request = read.map_err(|refusal| TestCaseError::fail(atomos_error::said(&refusal)))?;
                    prop_assert_eq!(request.motion, motion);
                    let expected = if time == (0, 0, 0) {
                        Start::FirstFrame
                    } else {
                        Start::At(i64::try_from(microseconds).map_err(|_| TestCaseError::fail("fits"))?)
                    };
                    prop_assert_eq!(request.start, expected);
                    // What is read is said back the same, to the
                    // microsecond.
                    if let Start::At(at) = request.start {
                        let (high, low, nanoseconds) = split(at);
                        prop_assert_eq!((high, low, nanoseconds / 1000), (time.0, time.1, time.2 / 1000));
                    }
                }
            }
        }
    }
}
