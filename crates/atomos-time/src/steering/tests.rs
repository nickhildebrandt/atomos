// SPDX-License-Identifier: Apache-2.0

//! The steerer's tests: its bounds held by a model of the kernel, over any
//! sequence of requests, and a steerer crashed about its grants.

use std::sync::{Arc, Mutex};

use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

use super::{
    Bounds, Change, Granted, Kernel, Leap, MOST_FREQUENCY, Malformed, Mark, Moment, NANOSECONDS,
    Refusal, Reply, Request, SMALLEST_RAISE, Steerer,
};
use crate::vouched::{Anchor, INDEX};

/// The kernel as a model: a wall clock in nanoseconds, the boot's
/// time in nanoseconds, and what was last set -- and a way to make it
/// refuse.
#[derive(Debug, Default)]
pub(super) struct Model {
    pub(super) wall: i64,
    pub(super) boot: i64,
    pub(super) unbooted: Option<i32>,
    frequency: f64,
    errors: (i64, i64),
    pub(super) leap: Option<Leap>,
    released: bool,
    refuse: Option<i32>,
    refuse_reading: Option<i32>,
    unreadable_after_change: bool,
    pub(super) unsaid: Option<i32>,
    /// A mark to read as each change is made, and what it held then.
    pub(super) watched: Option<Outside>,
    pub(super) seen: Vec<Granted>,
}

/// What a mark outside the steerer holds -- as its file does -- and
/// how many more grants it keeps, where it keeps no more than some.
#[derive(Debug, Default)]
struct Held {
    granted: Granted,
    keeps: Option<u32>,
}

/// A mark outside the steerer: what one steerer kept, the next one
/// started over it reads.
#[derive(Debug, Clone, Default)]
pub(super) struct Outside(Arc<Mutex<Held>>);

impl Outside {
    /// A mark holding `granted` and the count it `keeps`, as a steerer
    /// that took a grant leaves it for the next one started over it.
    pub(super) fn holding(granted: Granted, keeps: Option<u32>) -> Self {
        Self(Arc::new(Mutex::new(Held { granted, keeps })))
    }
}

impl Mark for Outside {
    fn granted(&self) -> Granted {
        self.0.lock().expect("held").granted
    }

    fn keep(&mut self, granted: Granted) -> Result<(), std::io::Error> {
        let mut held = self.0.lock().expect("held");
        match held.keeps {
            Some(0) => return Err(std::io::Error::other("a mark that keeps no more")),
            Some(left) => held.keeps = Some(left - 1),
            None => {}
        }
        held.granted = granted;
        Ok(())
    }
}

impl Kernel for Model {
    fn now(&mut self) -> Result<Moment, i32> {
        if let Some(errno) = self.refuse_reading {
            return Err(errno);
        }
        Ok(Moment {
            seconds: self.wall.div_euclid(NANOSECONDS),
            nanoseconds: u32::try_from(self.wall.rem_euclid(NANOSECONDS)).expect("below a second"),
        })
    }

    fn marked_synchronised(&mut self) -> Result<bool, i32> {
        if let Some(errno) = self.unsaid {
            return Err(errno);
        }
        Ok(matches!(
            self.leap,
            Some(Leap::None | Leap::Insert | Leap::Delete)
        ))
    }

    fn boottime(&mut self) -> Result<i64, i32> {
        self.unbooted.map_or(Ok(self.boot), Err)
    }

    fn change(&mut self, change: Change) -> Result<(), i32> {
        if let Some(watched) = &self.watched {
            self.seen.push(watched.granted());
        }
        if let Some(errno) = self.refuse {
            return Err(errno);
        }
        if self.unreadable_after_change {
            self.refuse_reading = Some(5);
        }
        match change {
            Change::Frequency(fraction) => self.frequency = fraction,
            // The kernel refuses a moment it cannot hold (EINVAL).
            // And, as the kernel's `ntp_clear` does on `ADJ_SETOFFSET`,
            // marks the clock unsynchronised.
            Change::Step(nanoseconds) => {
                self.wall = self.wall.checked_add(nanoseconds).ok_or(22)?;
                self.leap = Some(Leap::Unsynchronised);
            }
            Change::Errors { estimated, maximum } => self.errors = (estimated, maximum),
            Change::Status(leap) => self.leap = Some(leap),
            Change::Release => self.released = true,
        }
        Ok(())
    }
}

/// An epoch of 2026-12-01, its horizon 1827 days on, 2031-12-02 (2028
/// a leap year), and
/// a model whose clock reads 2026-12-20.
pub(super) const EPOCH: i64 = 1_796_083_200;
const HORIZON: i64 = 1_953_936_000;
/// 2026-12-20, the day the model's clock reads.
pub(super) const TODAY: i64 = 1_797_724_800;

/// The image's bounds from [`EPOCH`], its horizon checked to be
/// `HORIZON`; `held`'s tests build their steerers on them too.
pub(super) fn bounds() -> Bounds {
    let bounds = Bounds::of_the_image(EPOCH);
    assert_eq!(bounds.horizon, HORIZON);
    bounds
}

/// A steerer over a [`Model`] whose clock reads [`TODAY`], within
/// [`bounds`]; `held`'s tests start from it too.
pub(super) fn steerer() -> Steerer<Model> {
    Steerer::new(
        Model {
            wall: TODAY * NANOSECONDS,
            ..Model::default()
        },
        bounds(),
    )
}

/// Verifies: REQ-TIME-160. Technique: partition. Oracle: relation.
#[test]
fn every_request_reads_back_from_its_bytes() {
    for request in [
        Request::Frequency(-1.25e-5),
        Request::Frequency(0.0),
        Request::Step(-3 * NANOSECONDS),
        Request::Errors {
            estimated: 12_000,
            maximum: 900_000,
        },
        Request::Leap(Leap::None),
        Request::Leap(Leap::Insert),
        Request::Leap(Leap::Delete),
        Request::Leap(Leap::Unsynchronised),
        Request::Release,
        Request::Raise {
            to: Moment {
                seconds: TODAY,
                nanoseconds: 999_999_999,
            },
        },
        Request::Floor,
        Request::Vouch,
    ] {
        assert_eq!(Request::read(&request.written()), Ok(request));
    }
    for reply in [
        Reply::Applied(Moment {
            seconds: TODAY,
            nanoseconds: 999_999_999,
        }),
        Reply::Refused(Refusal::BeforeTheFloor),
        Reply::Refused(Refusal::TooSmall),
        Reply::Refused(Refusal::TooFast),
        Reply::Refused(Refusal::Negative),
        Reply::Refused(Refusal::Malformed),
        Reply::Refused(Refusal::Kernel(1)),
        Reply::Refused(Refusal::NotTheLastDay),
        Reply::Refused(Refusal::PastTheHorizon),
        Reply::Refused(Refusal::AlreadySet),
        Reply::Refused(Refusal::NotBehind),
        Reply::Refused(Refusal::AlreadyRaised),
        Reply::Refused(Refusal::NotSet),
        Reply::Refused(Refusal::NotDue),
        Reply::Refused(Refusal::Unanchored),
        Reply::Refused(Refusal::Unkept),
        Reply::Refused(Refusal::Unheld),
        Reply::Refused(Refusal::BeyondTheCap),
        Reply::Refused(Refusal::Unrecorded),
    ] {
        assert_eq!(Reply::read(&reply.written()), Ok(reply));
    }
}

/// Verifies: REQ-TIME-160. Technique: syntax, boundary. Oracle: specification.
#[test]
fn bytes_that_are_no_message_are_refused_by_what_is_wrong() {
    // A message of 24 bytes at three lengths, for each way: a byte
    // short, whole (read, here a request and a reply of their own kind),
    // a byte over.
    assert_eq!(Request::read(&[0; 23]), Err(Malformed::Length(23)));
    assert_eq!(
        Request::read(&Request::Release.written()),
        Ok(Request::Release)
    );
    assert_eq!(Request::read(&[0; 25]), Err(Malformed::Length(25)));
    assert_eq!(Reply::read(&[0; 23]), Err(Malformed::Length(23)));
    let applied = Reply::Applied(Moment {
        seconds: 1,
        nanoseconds: 0,
    });
    assert_eq!(Reply::read(&applied.written()), Ok(applied));
    assert_eq!(Reply::read(&[0; 25]), Err(Malformed::Length(25)));
    let mut wrong = Request::Release.written();
    wrong[0] = 9;
    assert_eq!(Request::read(&wrong), Err(Malformed::Kind(9)));
    wrong[0] = 0;
    assert_eq!(Request::read(&wrong), Err(Malformed::Kind(0)));
    let mut padded = Request::Release.written();
    padded[3] = 1;
    assert_eq!(Request::read(&padded), Err(Malformed::Padding));
    // A second number where the kind has none, for each kind with one.
    for request in [
        Request::Frequency(1e-6),
        Request::Step(NANOSECONDS),
        Request::Leap(Leap::None),
        Request::Release,
        Request::Floor,
        Request::Vouch,
    ] {
        let mut bytes = request.written();
        bytes[23] = 1;
        assert_eq!(
            Request::read(&bytes),
            Err(Malformed::Padding),
            "{request:?}"
        );
    }
    // And a first number where the kind has none.
    for request in [Request::Release, Request::Floor, Request::Vouch] {
        let mut bytes = request.written();
        bytes[15] = 1;
        assert_eq!(
            Request::read(&bytes),
            Err(Malformed::Padding),
            "{request:?}"
        );
    }
    let mut leap = Request::Leap(Leap::None).written();
    leap[15] = 4;
    assert_eq!(Request::read(&leap), Err(Malformed::Padding));
    leap[14] = 1;
    assert_eq!(Request::read(&leap), Err(Malformed::Padding));
    // A reply's nanoseconds past a second, a code none is, an errno
    // where the refusal has none, and one beyond an i32.
    let mut late = Reply::Applied(Moment {
        seconds: 1,
        nanoseconds: 0,
    })
    .written();
    late[16..24].copy_from_slice(&NANOSECONDS.to_be_bytes());
    assert_eq!(Reply::read(&late), Err(Malformed::Padding));
    let mut unknown = Reply::Refused(Refusal::TooFast).written();
    unknown[0] = 19;
    assert_eq!(Reply::read(&unknown), Err(Malformed::Kind(19)));
    // A raise's nanoseconds a second or more, or below nought.
    let mut raise = Request::Raise {
        to: Moment {
            seconds: TODAY,
            nanoseconds: 0,
        },
    }
    .written();
    raise[16..24].copy_from_slice(&NANOSECONDS.to_be_bytes());
    assert_eq!(Request::read(&raise), Err(Malformed::Padding));
    raise[16..24].copy_from_slice(&(-1_i64).to_be_bytes());
    assert_eq!(Request::read(&raise), Err(Malformed::Padding));
    let mut errno = Reply::Refused(Refusal::TooFast).written();
    errno[15] = 1;
    assert_eq!(Reply::read(&errno), Err(Malformed::Padding));
    let mut wide = Reply::Refused(Refusal::Kernel(1)).written();
    wide[8] = 1;
    assert_eq!(Reply::read(&wide), Err(Malformed::Padding));
    let mut second = Reply::Refused(Refusal::Kernel(1)).written();
    second[23] = 1;
    assert_eq!(Reply::read(&second), Err(Malformed::Padding));
}

/// Verifies: REQ-TIME-27. Technique: boundary. Oracle: specification.
#[test]
fn a_step_to_before_the_image_s_date_is_refused() {
    let mut steerer = steerer();
    let back = (EPOCH - TODAY - 1) * NANOSECONDS;
    assert_eq!(
        steerer.answer(Request::Step(back)),
        Reply::Refused(Refusal::BeforeTheFloor)
    );
    assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS);
    // To the date itself is allowed.
    let to = (EPOCH - TODAY) * NANOSECONDS;
    assert_eq!(
        steerer.answer(Request::Step(to)),
        Reply::Applied(Moment {
            seconds: EPOCH,
            nanoseconds: 0
        })
    );
}

/// Verifies: REQ-TIME-28, REQ-TIME-73. Technique: boundary. Oracle: specification.
#[test]
fn the_first_step_is_taken_whole_however_small() {
    // Decision 0207, amended 2026-12-24: the step that sets the clock
    // takes the whole offset, a nanosecond's as well as a year's, so
    // that the clock first marked synchronised is right.
    for nanoseconds in [1, -1, NANOSECONDS - 1, -(NANOSECONDS - 1)] {
        let mut steerer = steerer();
        assert_eq!(
            steerer.answer(Request::Step(nanoseconds)),
            Reply::Applied(Moment::of_nanoseconds_since_1970(
                TODAY * NANOSECONDS + nanoseconds
            ))
        );
        assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS + nanoseconds);
        assert_eq!(
            steerer.answer(Request::Step(nanoseconds)),
            Reply::Refused(Refusal::AlreadySet)
        );
    }
}

/// Verifies: REQ-TIME-28. Technique: state-transition. Oracle: specification.
#[test]
fn a_clock_is_stepped_once_a_boot_and_slewed_after() {
    // The first step since the boot sets the clock -- a dead battery's
    // year, made -- and every step after it is refused, however small
    // or large, however long after: a clock set is slewed alone.
    let mut steerer = steerer();
    let year = 365 * 86_400 * NANOSECONDS;
    assert!(matches!(
        steerer.answer(Request::Step(year)),
        Reply::Applied(_)
    ));
    let wall = steerer.kernel().wall;
    for step in [2 * NANOSECONDS, -2 * NANOSECONDS, -year, NANOSECONDS] {
        assert_eq!(
            steerer.answer(Request::Step(step)),
            Reply::Refused(Refusal::AlreadySet)
        );
    }
    assert_eq!(steerer.kernel().wall, wall);
    // Marked unsynchronised by the synchroniser, it is still set: the
    // mark says how good the time is, not whether it may jump.
    assert!(matches!(
        steerer.answer(Request::Leap(Leap::Unsynchronised)),
        Reply::Applied(_)
    ));
    assert_eq!(
        steerer.answer(Request::Step(-year)),
        Reply::Refused(Refusal::AlreadySet)
    );
    // The frequency still steers it: a slew is all that is left.
    assert!(matches!(
        steerer.answer(Request::Frequency(MOST_FREQUENCY)),
        Reply::Applied(_)
    ));
    assert!(
        Refusal::AlreadySet
            .to_string()
            .contains("slewed and never stepped"),
        "{}",
        Refusal::AlreadySet
    );
    // A step refused by the dates sets nothing: the next within them
    // is the one that sets the clock.
    let mut refused = self::steerer();
    assert_eq!(
        refused.answer(Request::Step((EPOCH - TODAY - 1) * NANOSECONDS)),
        Reply::Refused(Refusal::BeforeTheFloor)
    );
    assert!(matches!(
        refused.answer(Request::Step(2 * NANOSECONDS)),
        Reply::Applied(_)
    ));
}

/// Verifies: REQ-TIME-29, REQ-TIME-187. Technique: boundary, partition. Oracle: specification.
#[test]
fn a_frequency_beyond_the_kernel_s_bound_is_refused() {
    let mut steerer = steerer();
    for fraction in [MOST_FREQUENCY * 1.01, -1.0, f64::NAN, f64::INFINITY] {
        assert_eq!(
            steerer.answer(Request::Frequency(fraction)),
            Reply::Refused(Refusal::TooFast)
        );
    }
    assert!(matches!(
        steerer.answer(Request::Frequency(-MOST_FREQUENCY)),
        Reply::Applied(_)
    ));
    assert!((steerer.kernel().frequency + MOST_FREQUENCY).abs() < f64::EPSILON);
}

/// Verifies: REQ-TIME-29, REQ-TIME-189. Technique: partition. Oracle: specification.
#[test]
fn errors_states_and_the_release_reach_the_kernel() {
    let mut steerer = steerer();
    assert_eq!(
        steerer.answer(Request::Errors {
            estimated: -1,
            maximum: 5
        }),
        Reply::Refused(Refusal::Negative)
    );
    assert_eq!(
        steerer.answer(Request::Errors {
            estimated: 5,
            maximum: -1
        }),
        Reply::Refused(Refusal::Negative)
    );
    assert!(matches!(
        steerer.answer(Request::Errors {
            estimated: 12_345,
            maximum: 2_000_000
        }),
        Reply::Applied(_)
    ));
    // In microseconds, as the kernel keeps them.
    assert_eq!(steerer.kernel().errors, (12, 2_000));
    assert!(matches!(
        steerer.answer(Request::Leap(Leap::None)),
        Reply::Applied(_)
    ));
    assert_eq!(steerer.kernel().leap, Some(Leap::None));
    assert!(matches!(
        steerer.answer(Request::Release),
        Reply::Applied(_)
    ));
    assert!(steerer.kernel().released);
}

/// Verifies: REQ-TIME-161. Technique: fault-injection. Oracle: specification.
#[test]
fn what_the_kernel_refuses_is_answered_with_its_number() {
    let mut steerer = steerer();
    steerer.kernel.refuse = Some(1);
    assert_eq!(
        steerer.answer(Request::Release),
        Reply::Refused(Refusal::Kernel(1))
    );
    steerer.kernel.refuse = None;
    steerer.kernel.refuse_reading = Some(22);
    assert_eq!(
        steerer.answer(Request::Step(2 * NANOSECONDS)),
        Reply::Refused(Refusal::Kernel(22))
    );
    assert_eq!(
        steerer.answer(Request::Release),
        Reply::Refused(Refusal::Kernel(22))
    );
    assert!(Refusal::Kernel(22).to_string().contains("errno 22"));
}

/// Any request, the malformed among them.
fn request() -> impl Strategy<Value = Request> {
    prop_oneof![
        proptest::num::f64::ANY.prop_map(Request::Frequency),
        (-1_000_i64..1_000).prop_map(|seconds| Request::Step(seconds * NANOSECONDS / 3)),
        // Up to an hour either way, and up to a dozen years either
        // way: past the horizon forward, before the epoch back.
        (-3_000_i64..3_000).prop_map(|seconds| Request::Step(seconds * NANOSECONDS)),
        (-400_000_000_i64..400_000_000).prop_map(|seconds| Request::Step(seconds * NANOSECONDS)),
        proptest::num::i64::ANY.prop_map(Request::Step),
        (proptest::num::i64::ANY, proptest::num::i64::ANY)
            .prop_map(|(estimated, maximum)| Request::Errors { estimated, maximum }),
        Just(Request::Leap(Leap::Unsynchronised)),
        Just(Request::Leap(Leap::None)),
        Just(Request::Release),
        Just(Request::Floor),
        Just(Request::Vouch),
        // Raises up to an hour either way of the clock, and up to a
        // dozen years: behind it, ahead, before the epoch and past the
        // horizon.
        (-3_000_i64..3_000, 0_u32..1_000_000_000).prop_map(|(seconds, nanoseconds)| {
            Request::Raise {
                to: Moment {
                    seconds: TODAY + seconds,
                    nanoseconds,
                },
            }
        }),
        (-400_000_000_i64..400_000_000).prop_map(|seconds| Request::Raise {
            to: Moment {
                seconds: TODAY + seconds,
                nanoseconds: 0,
            },
        }),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-TIME-27, REQ-TIME-28, REQ-TIME-29, REQ-TIME-72, REQ-TIME-185, REQ-TIME-235. Technique: property, state-transition. Oracle: invariant.
    #[test]
    fn no_sequence_of_requests_moves_the_clock_outside_its_bounds(
        marked in proptest::bool::ANY,
        requests in proptest::collection::vec(request(), 0..40),
    ) {
        let mut steerer = steerer();
        // A steerer started over a clock the kernel marks synchronised
        // finds it set before its first request.
        steerer.kernel.leap = marked.then_some(Leap::None);
        let mut set = marked;
        let mut steps = 0;
        let mut raises = 0;
        for request in requests {
            let before = steerer.kernel().wall;
            let reply = steerer.answer(request);
            let after = steerer.kernel().wall;
            prop_assert!(steerer.kernel().frequency.abs() <= MOST_FREQUENCY);
            prop_assert!(steerer.kernel().errors.0 >= 0 && steerer.kernel().errors.1 >= 0);
            if after != before {
                prop_assert!(matches!(reply, Reply::Applied(_)));
                // Backward and forward: never before the image's date,
                // never past its horizon.
                prop_assert!(after >= EPOCH * NANOSECONDS);
                prop_assert!(after <= HORIZON * NANOSECONDS);
                // And only while the clock is not set: a raise once a
                // boot, forward by a second at least, to the time asked,
                // leaving the clock unset; a step once a boot, setting
                // it.
                prop_assert!(!set);
                if let Request::Raise { to } = request {
                    prop_assert!(after - before >= SMALLEST_RAISE);
                    prop_assert_eq!(after, to.nanoseconds_since_1970());
                    raises += 1;
                } else {
                    steps += 1;
                    set = true;
                }
            } else if matches!(request, Request::Leap(Leap::None))
                && matches!(reply, Reply::Applied(_))
            {
                set = true;
            }
            prop_assert!(steps <= 1);
            prop_assert!(raises <= 1);
        }
    }

    /// Verifies: REQ-TIME-28, REQ-TIME-32. Technique: property,
    /// fault-injection -- the steerer ends, as a crash ends it, after
    /// any request, and one is started again over the same kernel and
    /// mark. Oracle: invariant: one step and one raise a boot at most,
    /// and none once the clock is set, however often it crashed.
    #[test]
    fn no_crash_of_the_steerer_is_a_way_to_a_second_grant(
        marked in proptest::bool::ANY,
        requests in proptest::collection::vec((request(), proptest::bool::ANY), 0..40),
    ) {
        let mut steerer = steerer();
        steerer.kernel.leap = marked.then_some(Leap::None);
        let mut set = marked;
        let mut steps = 0;
        let mut raises = 0;
        for (request, crashed) in requests {
            let before = steerer.kernel().wall;
            let reply = steerer.answer(request);
            let after = steerer.kernel().wall;
            if after != before {
                prop_assert!(!set);
                if matches!(request, Request::Raise { .. }) {
                    raises += 1;
                } else {
                    steps += 1;
                    set = true;
                }
            } else if matches!(request, Request::Leap(Leap::None))
                && matches!(reply, Reply::Applied(_))
            {
                set = true;
            }
            prop_assert!(steps <= 1);
            prop_assert!(raises <= 1);
            if crashed {
                let Steerer { kernel, mark, .. } = steerer;
                steerer = Steerer::new(kernel, bounds()).marking(mark);
            }
        }
    }

    /// Verifies: REQ-TIME-32. Technique: property. Oracle: relation --
    /// a mark is read as what it was written from, and no other text
    /// is read as one.
    #[test]
    fn a_mark_reads_back_as_written_and_nothing_else_reads_as_one(
        set in proptest::bool::ANY,
        raised in proptest::option::of(proptest::num::i64::ANY),
        text in "(set (yes|no|maybe)\n)?(raised (none|[+-]?[0-9]{1,20}|0[0-9])\n?)?\n?",
    ) {
        let granted = Granted { set, raised };
        prop_assert_eq!(Granted::read(&granted.written()), Some(granted));
        if let Some(read) = Granted::read(&text) {
            prop_assert_eq!(read.written(), text);
        }
    }

    /// Verifies: REQ-TIME-160. Technique: property. Oracle: relation.
    #[test]
    fn any_request_reads_back_from_the_bytes_it_is_written_as(request in request()) {
        // A frequency's NaN reads back as some NaN, not the same bits.
        if !matches!(request, Request::Frequency(fraction) if fraction.is_nan()) {
            prop_assert_eq!(Request::read(&request.written()), Ok(request));
        }
    }

    /// Verifies: REQ-TIME-160. Technique: property. Oracle: invariant.
    #[test]
    fn any_bytes_read_as_a_request_or_refused_without_a_panic(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..30),
    ) {
        if let Ok(request) = Request::read(&bytes) {
            let written = request.written();
            // A frequency's NaN reads back as some NaN, not the same bits.
            if !matches!(request, Request::Frequency(fraction) if fraction.is_nan()) {
                prop_assert_eq!(Request::read(&written), Ok(request));
            }
        }
        if let Ok(reply) = Reply::read(&bytes) {
            prop_assert_eq!(Reply::read(&reply.written()), Ok(reply));
        }
    }
}

/// Verifies: REQ-TIME-245. Technique: partition. Oracle: specification.
#[test]
fn every_request_is_said_in_words() {
    let said = |request: Request| request.to_string();
    assert_eq!(
        said(Request::Frequency(-2.5e-6)),
        "a frequency correction of -2.500 ppm"
    );
    assert_eq!(said(Request::Step(-5)), "a step of -5 ns");
    assert_eq!(
        said(Request::Errors {
            estimated: 1,
            maximum: 2
        }),
        "an error of 1 ns estimated, 2 ns at most"
    );
    assert_eq!(
        said(Request::Leap(Leap::None)),
        "synchronised, no leap second ahead"
    );
    assert_eq!(
        said(Request::Leap(Leap::Insert)),
        "synchronised, a leap second ahead"
    );
    assert_eq!(
        said(Request::Leap(Leap::Delete)),
        "synchronised, a second deleted ahead"
    );
    assert_eq!(said(Request::Leap(Leap::Unsynchronised)), "unsynchronised");
    assert_eq!(said(Request::Release), "the kernel's own discipline off");
    assert_eq!(
        said(Request::Raise {
            to: Moment {
                seconds: TODAY,
                nanoseconds: 500_000_000,
            },
        }),
        "a raise to 2026-12-20T00:00:00.5Z"
    );
    assert_eq!(said(Request::Floor), "the clock's floor");
    assert_eq!(
        said(Request::Vouch),
        "the time kept as the latest vouched for"
    );
    // RFC 3339 writes the years 1 to 9999 (section 5.6); jiff the years
    // -9999 to 9999. Past them, seconds since 1970.
    assert_eq!(
        Moment {
            seconds: i64::MAX,
            nanoseconds: 0,
        }
        .to_string(),
        format!("{} s since 1970", i64::MAX)
    );
}

/// Verifies: REQ-TIME-72. Technique: state-transition. Oracle: specification.
#[test]
fn a_raise_moves_the_clock_forward_to_the_time_saved_once_and_sets_nothing() {
    // The clock behind the time saved by an hour: raised to it, by the
    // hour, the kernel's clock left unsynchronised -- and the boot's one
    // step still to come.
    let mut steerer = steerer();
    let saved = Moment {
        seconds: TODAY + 3_600,
        nanoseconds: 250,
    };
    assert_eq!(
        steerer.answer(Request::Raise { to: saved }),
        Reply::Applied(saved)
    );
    assert_eq!(steerer.kernel().wall, saved.nanoseconds_since_1970());
    assert_eq!(steerer.raised(), Some(3_600 * NANOSECONDS + 250));
    assert_eq!(steerer.kernel().leap, Some(Leap::Unsynchronised));
    // Once a boot: a second raise is refused, however far behind.
    assert_eq!(
        steerer.answer(Request::Raise {
            to: Moment {
                seconds: TODAY + 7_200,
                nanoseconds: 0,
            },
        }),
        Reply::Refused(Refusal::AlreadyRaised)
    );
    assert_eq!(steerer.kernel().wall, saved.nanoseconds_since_1970());
    assert!(Refusal::AlreadyRaised.to_string().contains("once"));
    // Not the boot's step: one after it is made, back as well as
    // forward, and sets the clock.
    assert_eq!(
        steerer.answer(Request::Step(-1_800 * NANOSECONDS)),
        Reply::Applied(Moment {
            seconds: TODAY + 1_800,
            nanoseconds: 250,
        })
    );
    assert_eq!(
        steerer.answer(Request::Step(2 * NANOSECONDS)),
        Reply::Refused(Refusal::AlreadySet)
    );
    assert_eq!(steerer.raised(), Some(3_600 * NANOSECONDS + 250));
}

/// Verifies: REQ-TIME-72, REQ-TIME-185. Technique: boundary, decision-table. Oracle: specification.
#[test]
fn a_raise_is_refused_backward_too_small_outside_the_dates_or_once_set() {
    let raise = |seconds| Request::Raise {
        to: Moment {
            seconds,
            nanoseconds: 0,
        },
    };
    // The clock ahead of the time saved, or at it: never moved back.
    let mut ahead = steerer();
    for seconds in [TODAY - 3_600, TODAY] {
        assert_eq!(
            ahead.answer(raise(seconds)),
            Reply::Refused(Refusal::NotBehind)
        );
    }
    assert!(Refusal::NotBehind.to_string().contains("forward alone"));
    // Behind by less than a second: left to the first step.
    assert_eq!(
        ahead.answer(Request::Raise {
            to: Moment {
                seconds: TODAY,
                nanoseconds: 999_999_999,
            },
        }),
        Reply::Refused(Refusal::TooSmall)
    );
    // Past the horizon, or before the image's date with the clock
    // further back still.
    assert_eq!(
        ahead.answer(raise(HORIZON + 1)),
        Reply::Refused(Refusal::PastTheHorizon)
    );
    let mut early = Steerer::new(Model::default(), bounds());
    assert_eq!(
        early.answer(raise(EPOCH - 1)),
        Reply::Refused(Refusal::BeforeTheFloor)
    );
    // None of them counts as the boot's raise, nor moved the clock.
    assert_eq!(ahead.raised(), None);
    assert_eq!(ahead.kernel().wall, TODAY * NANOSECONDS);
    assert!(matches!(ahead.answer(raise(HORIZON)), Reply::Applied(_)));
    // To the image's date itself, from 1970: made.
    assert!(matches!(early.answer(raise(EPOCH)), Reply::Applied(_)));
    // A clock set -- stepped, marked synchronised, or found marked so
    // by a steerer started again -- is never raised.
    let mut stepped = steerer();
    assert!(matches!(
        stepped.answer(Request::Step(2 * NANOSECONDS)),
        Reply::Applied(_)
    ));
    let mut marked = steerer();
    assert!(matches!(
        marked.answer(Request::Leap(Leap::None)),
        Reply::Applied(_)
    ));
    let mut found = steerer();
    found.kernel.leap = Some(Leap::None);
    for steerer in [&mut stepped, &mut marked, &mut found] {
        assert_eq!(
            steerer.answer(raise(TODAY + 3_600)),
            Reply::Refused(Refusal::AlreadySet)
        );
        assert_eq!(steerer.raised(), None);
    }
    // A raise the kernel refuses is none.
    let mut refused = steerer();
    refused.kernel.refuse = Some(1);
    assert_eq!(
        refused.answer(raise(TODAY + 3_600)),
        Reply::Refused(Refusal::Kernel(1))
    );
    assert_eq!(refused.raised(), None);
}

/// Verifies: REQ-TIME-27. Technique: boundary. Oracle: specification.
#[test]
fn the_image_s_dates_hold_a_moment_at_either_end_and_nothing_beyond() {
    let bounds = bounds();
    let at = |seconds, nanoseconds| Moment {
        seconds,
        nanoseconds,
    };
    assert_eq!(bounds.hold(at(EPOCH, 0)), Ok(()));
    assert_eq!(bounds.hold(at(HORIZON, 0)), Ok(()));
    // The value inside either end, a nanosecond from it.
    assert_eq!(bounds.hold(at(EPOCH, 1)), Ok(()));
    assert_eq!(bounds.hold(at(HORIZON - 1, 999_999_999)), Ok(()));
    assert_eq!(
        bounds.hold(at(EPOCH - 1, 999_999_999)),
        Err(Refusal::BeforeTheFloor)
    );
    assert_eq!(bounds.hold(at(HORIZON, 1)), Err(Refusal::PastTheHorizon));
}

/// Verifies: REQ-TIME-29. Technique: boundary. Oracle: specification.
#[test]
fn a_frequency_is_made_up_to_the_kernel_s_bound_exactly_and_refused_past_it() {
    // Each sign's bound of 500 parts per million: the double below it
    // and the bound itself made, the double above it refused.
    let below = f64::from_bits(MOST_FREQUENCY.to_bits() - 1);
    let above = f64::from_bits(MOST_FREQUENCY.to_bits() + 1);
    for sign in [1.0, -1.0] {
        for fraction in [below, MOST_FREQUENCY] {
            let mut steerer = steerer();
            assert!(
                matches!(
                    steerer.answer(Request::Frequency(sign * fraction)),
                    Reply::Applied(_)
                ),
                "{}",
                sign * fraction
            );
            assert_eq!(
                steerer.kernel().frequency.to_bits(),
                (sign * fraction).to_bits()
            );
        }
        let mut steerer = steerer();
        assert_eq!(
            steerer.answer(Request::Frequency(sign * above)),
            Reply::Refused(Refusal::TooFast)
        );
        assert!(steerer.kernel().frequency.abs() < f64::EPSILON);
    }
}

/// Verifies: REQ-TIME-29. Technique: boundary. Oracle: specification.
#[test]
fn a_leap_second_is_told_from_the_last_day_s_first_second_to_its_last() {
    // Moments of UTC worked out by hand, as seconds since 1970: the
    // second before a month's last day, its first and its last second,
    // and the first of the month after; and February of a leap year,
    // 2028, whose last day is the 29th.
    for (moment, told) in [
        (1_798_675_199, false), // 2026-12-30 23:59:59
        (1_798_675_200, true),  // 2026-12-31 00:00:00
        (1_798_761_599, true),  // 2026-12-31 23:59:59
        (1_798_761_600, false), // 2027-01-01 00:00:00
        (1_835_352_000, false), // 2028-02-28 12:00:00
        (1_835_395_200, true),  // 2028-02-29 00:00:00
    ] {
        for leap in [Leap::Insert, Leap::Delete] {
            let mut steerer = steerer();
            steerer.kernel.wall = moment * NANOSECONDS;
            let reply = steerer.answer(Request::Leap(leap));
            if told {
                assert!(matches!(reply, Reply::Applied(_)), "{moment}: {reply:?}");
                assert_eq!(steerer.kernel().leap, Some(leap));
            } else {
                assert_eq!(reply, Reply::Refused(Refusal::NotTheLastDay), "{moment}");
                assert_eq!(steerer.kernel().leap, None);
            }
        }
    }
}

/// Verifies: REQ-TIME-72, REQ-TIME-185. Technique: boundary. Oracle: specification.
#[test]
fn a_raise_of_a_second_is_made_and_one_a_nanosecond_short_of_it_is_not() {
    // The clock behind the time saved by a nanosecond less than a
    // second, by a second exactly, and by a nanosecond more.
    let to =
        |nanoseconds: i64| Moment::of_nanoseconds_since_1970(TODAY * NANOSECONDS + nanoseconds);
    let mut short = steerer();
    assert_eq!(
        short.answer(Request::Raise {
            to: to(SMALLEST_RAISE - 1)
        }),
        Reply::Refused(Refusal::TooSmall)
    );
    assert_eq!(short.raised(), None);
    for by in [SMALLEST_RAISE, SMALLEST_RAISE + 1] {
        let mut steerer = steerer();
        assert_eq!(
            steerer.answer(Request::Raise { to: to(by) }),
            Reply::Applied(to(by))
        );
        assert_eq!(steerer.raised(), Some(by));
        assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS + by);
    }
}

/// Verifies: REQ-TIME-27. Technique: decision-table. Oracle: specification.
///
/// Conditions of a move of a clock not set yet since the boot: B, it
/// lands before the image's date; H, it lands after the image's horizon;
/// K, the move is a step or the boot's raise (a step of the kernel's to
/// the time saved); S, the clock stands before the date (a dead
/// battery's 1970), within the dates, or past the horizon as it is
/// asked. Outcomes: made, landing where asked; refused `BeforeTheFloor`
/// or `PastTheHorizon`, the clock unmoved.
///
/// | row | K     | S      | B | H | outcome        |
/// |   1 | step  | within | F | F | made           |
/// |   2 | step  | within | T | F | `BeforeTheFloor` |
/// |   3 | step  | within | F | T | `PastTheHorizon` |
/// |   4 | step  | before | F | F | made           |
/// |   5 | step  | before | T | F | `BeforeTheFloor` |
/// |   6 | step  | past   | F | F | made           |
/// |   7 | step  | past   | F | T | `PastTheHorizon` |
/// |   8 | raise | before | F | F | made           |
/// |   9 | raise | before | T | F | `BeforeTheFloor` |
/// |  10 | raise | within | F | F | made           |
/// |  11 | raise | within | F | T | `PastTheHorizon` |
///
/// MC/DC: B decides alone by rows 1 and 2, 4 and 5 (a step forward from
/// 1970 that falls short of the date), 8 and 9; H by rows 1 and 3, 6 and
/// 7 (a step back from past the horizon that falls short of it), 10 and
/// 11. B and H are never both true: the date lies before the horizon.
/// S and K decide nothing alone -- rows 1, 4, 6, 8 and 10 are all made,
/// rows 2, 5 and 9 all refused alike, a step forward (5) as a step back
/// (2) -- as the row asks: where the move lands decides, not where the
/// clock stood nor which way it moved.
#[test]
fn a_move_of_the_clock_is_made_or_refused_by_where_it_lands_alone() {
    #[derive(Debug, Clone, Copy)]
    enum Kind {
        Step,
        Raise,
    }
    let before = 0;
    let within = TODAY;
    let past = HORIZON + 86_400;
    for (row, kind, from, to, refused) in [
        (1, Kind::Step, within, TODAY + 3_600, None),
        (
            2,
            Kind::Step,
            within,
            EPOCH - 1,
            Some(Refusal::BeforeTheFloor),
        ),
        (
            3,
            Kind::Step,
            within,
            HORIZON + 1,
            Some(Refusal::PastTheHorizon),
        ),
        (4, Kind::Step, before, TODAY, None),
        (
            5,
            Kind::Step,
            before,
            EPOCH - 1,
            Some(Refusal::BeforeTheFloor),
        ),
        (6, Kind::Step, past, TODAY, None),
        (
            7,
            Kind::Step,
            past,
            HORIZON + 1,
            Some(Refusal::PastTheHorizon),
        ),
        (8, Kind::Raise, before, TODAY, None),
        (
            9,
            Kind::Raise,
            before,
            EPOCH - 1,
            Some(Refusal::BeforeTheFloor),
        ),
        (10, Kind::Raise, within, TODAY + 3_600, None),
        (
            11,
            Kind::Raise,
            within,
            HORIZON + 1,
            Some(Refusal::PastTheHorizon),
        ),
    ] {
        let mut steerer = Steerer::new(
            Model {
                wall: from * NANOSECONDS,
                ..Model::default()
            },
            bounds(),
        );
        let request = match kind {
            Kind::Step => Request::Step((to - from) * NANOSECONDS),
            Kind::Raise => Request::Raise {
                to: Moment {
                    seconds: to,
                    nanoseconds: 0,
                },
            },
        };
        let reply = steerer.answer(request);
        match refused {
            None => {
                assert_eq!(
                    reply,
                    Reply::Applied(Moment {
                        seconds: to,
                        nanoseconds: 0
                    }),
                    "row {row}: {kind:?}"
                );
                assert_eq!(steerer.kernel().wall, to * NANOSECONDS, "row {row}");
            }
            Some(refusal) => {
                assert_eq!(reply, Reply::Refused(refusal), "row {row}: {kind:?}");
                assert_eq!(steerer.kernel().wall, from * NANOSECONDS, "row {row}");
            }
        }
    }
}

/// Any number that is no finite one: either infinity, and NaN of either
/// sign and any payload -- the patterns of an `f64` whose exponent's
/// bits are all set, its fraction's nought (an infinity) or any other
/// (a NaN, its lowest bit set here so that it is never nought).
fn no_finite_number() -> impl Strategy<Value = f64> {
    prop_oneof![
        Just(f64::INFINITY),
        Just(f64::NEG_INFINITY),
        proptest::num::u64::ANY.prop_map(|bits| f64::from_bits(bits | 0x7FF0_0000_0000_0001)),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-TIME-187. Technique: property. Oracle: specification, invariant.
    ///
    /// Property: a frequency correction that is no finite number -- a
    /// NaN of either sign and any payload, or either infinity -- is
    /// refused, whether it is the first request or follows a correction
    /// made (any finite one within the kernel's bound), and the kernel
    /// keeps the correction it had; read off the socket's bytes it is
    /// the same number, bit for bit, and refused alike.
    #[test]
    fn a_frequency_that_is_no_finite_number_never_reaches_the_kernel(
        fraction in no_finite_number(),
        made in atomos_testkit::floats::within(-MOST_FREQUENCY..=MOST_FREQUENCY),
    ) {
        prop_assert!(!fraction.is_finite());
        let mut first = steerer();
        prop_assert_eq!(
            first.answer(Request::Frequency(fraction)),
            Reply::Refused(Refusal::TooFast)
        );
        prop_assert_eq!(first.kernel().frequency.to_bits(), 0.0_f64.to_bits());
        let mut after = steerer();
        prop_assert!(matches!(
            after.answer(Request::Frequency(made)),
            Reply::Applied(_)
        ));
        let read = Request::read(&Request::Frequency(fraction).written());
        prop_assert!(
            matches!(read, Ok(Request::Frequency(bits)) if bits.to_bits() == fraction.to_bits()),
            "{read:?}"
        );
        let reply = read.map(|request| after.answer(request));
        prop_assert_eq!(reply, Ok(Reply::Refused(Refusal::TooFast)));
        prop_assert_eq!(after.kernel().frequency.to_bits(), made.to_bits());
    }
}

/// Verifies: REQ-TIME-29. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_leap_second_is_told_the_kernel_on_a_month_s_last_day_alone() {
    // TODAY is 2026-12-20: neither second may be told the kernel.
    let mut today = steerer();
    for leap in [Leap::Insert, Leap::Delete] {
        assert_eq!(
            today.answer(Request::Leap(leap)),
            Reply::Refused(Refusal::NotTheLastDay)
        );
    }
    assert_eq!(today.kernel().leap, None);
    assert!(Refusal::NotTheLastDay.to_string().contains("last"));
    // No leap, or none known, is told on any day.
    for leap in [Leap::None, Leap::Unsynchronised] {
        assert!(matches!(
            today.answer(Request::Leap(leap)),
            Reply::Applied(_)
        ));
        assert_eq!(today.kernel().leap, Some(leap));
    }
    // 2026-12-31 at noon: both are.
    let mut last_day = steerer();
    last_day.kernel.wall = (TODAY + 11 * 86_400 + 43_200) * NANOSECONDS;
    for leap in [Leap::Insert, Leap::Delete] {
        assert!(matches!(
            last_day.answer(Request::Leap(leap)),
            Reply::Applied(_)
        ));
        assert_eq!(last_day.kernel().leap, Some(leap));
    }
    // A clock it cannot read tells no leap second at all.
    last_day.kernel.refuse_reading = Some(5);
    assert_eq!(
        last_day.answer(Request::Leap(Leap::Insert)),
        Reply::Refused(Refusal::Kernel(5))
    );
}

/// Verifies: REQ-TIME-246. Technique: fault-injection. Oracle: specification.
#[test]
fn a_change_made_is_answered_as_made_though_the_clock_cannot_be_read_after_it() {
    let mut steerer = steerer();
    steerer.kernel.unreadable_after_change = true;
    assert_eq!(
        steerer.answer(Request::Step(-2 * NANOSECONDS)),
        Reply::Applied(Moment {
            seconds: TODAY - 2,
            nanoseconds: 0
        })
    );
    assert_eq!(steerer.kernel().wall, (TODAY - 2) * NANOSECONDS);
    // And a moment between seconds comes back whole.
    assert_eq!(
        Moment::of_nanoseconds_since_1970(-1),
        Moment {
            seconds: -1,
            nanoseconds: 999_999_999
        }
    );
}

/// Verifies: REQ-TIME-163. Technique: boundary. Oracle: specification.
#[test]
fn the_most_error_is_rounded_up_to_the_kernel_s_microseconds() {
    let mut steerer = steerer();
    assert!(matches!(
        steerer.answer(Request::Errors {
            estimated: 1,
            maximum: 1
        }),
        Reply::Applied(_)
    ));
    assert_eq!(steerer.kernel().errors, (0, 1));
}

/// Verifies: REQ-TIME-27. Technique: boundary. Oracle: specification.
#[test]
fn a_step_lands_no_later_than_the_image_s_horizon() {
    let mut steerer = steerer();
    let to_the_horizon = (HORIZON - TODAY) * NANOSECONDS;
    assert_eq!(
        steerer.answer(Request::Step(to_the_horizon + NANOSECONDS)),
        Reply::Refused(Refusal::PastTheHorizon)
    );
    assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS);
    assert!(Refusal::PastTheHorizon.to_string().contains("horizon"));
    // To the horizon itself, as the first step since the boot: made.
    assert!(matches!(
        steerer.answer(Request::Step(to_the_horizon)),
        Reply::Applied(_)
    ));
    assert_eq!(steerer.kernel().wall, HORIZON * NANOSECONDS);
}

/// Verifies: REQ-TIME-28. Technique: state-transition, fault-injection. Oracle: specification.
#[test]
fn a_clock_marked_synchronised_without_a_step_is_already_set() {
    // A machine whose clock was right at boot is slewed, never stepped,
    // and marked synchronised: from then on it is never stepped, as
    // after a step.
    let year = 365 * 86_400 * NANOSECONDS;
    for leap in [Leap::None, Leap::Insert, Leap::Delete] {
        let mut slewed = steerer();
        // A month's last day, so that a leap second is told.
        slewed.kernel.wall = 1_798_675_200 * NANOSECONDS;
        assert!(matches!(
            slewed.answer(Request::Leap(leap)),
            Reply::Applied(_)
        ));
        assert_eq!(
            slewed.answer(Request::Step(year)),
            Reply::Refused(Refusal::AlreadySet),
            "{leap:?}"
        );
    }
    // Unsynchronised is no mark that sets it.
    let mut unset = steerer();
    assert!(matches!(
        unset.answer(Request::Leap(Leap::Unsynchronised)),
        Reply::Applied(_)
    ));
    assert!(matches!(
        unset.answer(Request::Step(year)),
        Reply::Applied(_)
    ));
    // A mark the kernel refuses sets nothing.
    let mut refused = steerer();
    refused.kernel.refuse = Some(1);
    assert_eq!(
        refused.answer(Request::Leap(Leap::None)),
        Reply::Refused(Refusal::Kernel(1))
    );
    refused.kernel.refuse = None;
    assert!(matches!(
        refused.answer(Request::Step(year)),
        Reply::Applied(_)
    ));
}

/// Verifies: REQ-TIME-186, REQ-TIME-235. Technique: state-transition, fault-injection. Oracle: specification.
#[test]
fn a_steerer_started_again_reads_the_kernel_s_mark_before_its_first_request() {
    let year = 365 * 86_400 * NANOSECONDS;
    // A steerer started again over a clock the kernel holds marked
    // synchronised finds it set -- even where the first request it is
    // asked, as `synchronise` asks at its start, marks the clock
    // unsynchronised.
    let marked = || Model {
        wall: TODAY * NANOSECONDS,
        leap: Some(Leap::None),
        ..Model::default()
    };
    let mut again = Steerer::new(marked(), bounds());
    assert!(matches!(
        again.answer(Request::Leap(Leap::Unsynchronised)),
        Reply::Applied(_)
    ));
    assert_eq!(
        again.answer(Request::Step(year)),
        Reply::Refused(Refusal::AlreadySet)
    );
    // One started over a clock marked unsynchronised -- as the kernel
    // marks it on every step -- does not.
    let mut unmarked = Steerer::new(
        Model {
            wall: TODAY * NANOSECONDS,
            leap: Some(Leap::Unsynchronised),
            ..Model::default()
        },
        bounds(),
    );
    assert!(matches!(
        unmarked.answer(Request::Step(year)),
        Reply::Applied(_)
    ));
    assert_eq!(unmarked.kernel().leap, Some(Leap::Unsynchronised));
    // Where the kernel will not say whether it marks the clock, nothing
    // is made until it does.
    let mut unsaid = Steerer::new(
        Model {
            wall: TODAY * NANOSECONDS,
            unsaid: Some(1),
            ..Model::default()
        },
        bounds(),
    );
    for request in [Request::Step(year), Request::Leap(Leap::None)] {
        assert_eq!(unsaid.answer(request), Reply::Refused(Refusal::Kernel(1)));
    }
    unsaid.kernel.unsaid = None;
    assert_eq!(
        unsaid.answer(Request::Leap(Leap::None)),
        Reply::Applied(Moment {
            seconds: TODAY,
            nanoseconds: 0
        })
    );
}

/// Verifies: REQ-TIME-27, REQ-TIME-137. Technique: scenario. Oracle: specification.
#[test]
fn a_dead_battery_s_clock_is_stepped_from_1970_to_the_present_at_once() {
    // The clock at 1970, the image 400 days old: the first step since
    // the boot lands today, after the image's date and before its
    // horizon, however far it goes.
    let image = TODAY - 400 * 86_400;
    let mut steerer = Steerer::new(Model::default(), Bounds::of_the_image(image));
    assert_eq!(
        steerer.answer(Request::Step(TODAY * NANOSECONDS)),
        Reply::Applied(Moment {
            seconds: TODAY,
            nanoseconds: 0
        })
    );
    // And an image older than its support cannot be brought to today.
    let mut unsupported = Steerer::new(
        Model::default(),
        Bounds::of_the_image(TODAY - super::IMAGE_LIFETIME - 1),
    );
    assert_eq!(
        unsupported.answer(Request::Step(TODAY * NANOSECONDS)),
        Reply::Refused(Refusal::PastTheHorizon)
    );
}

/// A record of the time the machine vouches for, as a model: what was
/// written into it, every write it was asked for, and whether it
/// refuses them -- shared with the test, which reads it after the
/// steerer took it.
#[derive(Debug, Clone, Default)]
pub(super) struct Kept(pub(super) std::sync::Arc<std::sync::Mutex<Writes>>);

/// What [`Kept`] holds: the counts written, the writes asked for, and
/// whether it refuses them; `held`'s tests read it after the steerer.
#[derive(Debug, Default)]
pub(super) struct Writes {
    pub(super) written: Vec<u64>,
    pub(super) asked: usize,
    refuse: bool,
}

impl Anchor for Kept {
    fn read(&mut self) -> Result<Option<u64>, atomos_tpm::Error> {
        Ok(self.0.lock().expect("the record").written.last().copied())
    }

    fn write(&mut self, count: u64) -> Result<(), atomos_tpm::Error> {
        let mut writes = self.0.lock().expect("the record");
        writes.asked += 1;
        if writes.refuse {
            return Err(atomos_tpm::Error::Tpm(
                atomos_cryptography::tpm::Error::Refused {
                    command: "TPM2_NV_Write",
                    answer: "TPM_RC_NV_RATE".to_owned(),
                },
            ));
        }
        writes.written.push(count);
        Ok(())
    }
}

/// A day: the least time between two times kept, for `held`'s tests.
pub(super) const DAY: i64 = crate::vouched::KEPT_EVERY;
/// An hour: how long a steerer holds a time before it keeps it, for
/// `held`'s tests.
pub(super) const HOUR: i64 = crate::vouched::HELD;

/// [`steerer`]'s, keeping the time in `kept`, which holds `held`.
pub(super) fn keeping(kept: &Kept, held: Option<i64>) -> Steerer<Model> {
    kept.0.lock().expect("the record").written = held.map(i64::cast_unsigned).into_iter().collect();
    let mut anchor = kept.clone();
    let judged = crate::vouched::judged(anchor.read(), bounds());
    steerer().keeping(Box::new(anchor), &judged)
}

/// Verifies: REQ-TIME-269. Technique: boundary, decision-table -- a
/// time vouched for a day before today, none, and one before the
/// image's date. Oracle: specification (decision 0207, *The floor the
/// machine vouches for*).
#[test]
fn no_step_or_raise_lands_before_the_time_the_machine_vouches_for() {
    // Kept a day before today, a year after the image's date: a server
    // whose certificate ended between the two -- a key retired after
    // the image was built -- cannot wind the clock back past it.
    let vouched = TODAY - DAY;
    let kept = Kept::default();
    let mut steerer = keeping(&kept, Some(vouched));
    assert_eq!(steerer.floor(), (vouched, true));
    assert_eq!(
        steerer.answer(Request::Floor),
        Reply::Applied(Moment::whole(vouched))
    );
    let back = (vouched - TODAY - 1) * NANOSECONDS;
    assert_eq!(
        steerer.answer(Request::Step(back)),
        Reply::Refused(Refusal::BeforeTheFloor)
    );
    assert_eq!(
        steerer.answer(Request::Raise {
            to: Moment::whole(vouched - 1)
        }),
        Reply::Refused(Refusal::BeforeTheFloor)
    );
    assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS);
    // To the time itself is allowed.
    assert_eq!(
        steerer.answer(Request::Step((vouched - TODAY) * NANOSECONDS)),
        Reply::Applied(Moment::whole(vouched))
    );
    // The breaker: nothing vouched for, the image's date alone bounds
    // it, and the same step lands.
    let mut unkept = keeping(&Kept::default(), None);
    assert_eq!(unkept.floor(), (EPOCH, false));
    assert_eq!(
        unkept.answer(Request::Floor),
        Reply::Applied(Moment::whole(EPOCH))
    );
    assert_eq!(
        unkept.answer(Request::Step(back)),
        Reply::Applied(Moment::whole(vouched - 1))
    );
    // A time vouched for before the image's date raises nothing.
    assert_eq!(bounds().vouched(Some(EPOCH - 1)), bounds());
    assert_eq!(bounds().vouched(None), bounds());
    assert_eq!(
        keeping(&Kept::default(), Some(EPOCH - 1)).floor(),
        (EPOCH, false)
    );
}

/// Verifies: REQ-TIME-267. Technique: state-transition. Oracle:
/// specification: the time is kept only once the clock is set and the
/// kernel marks it synchronised, the steerer's hold passed, the
/// clock's own reading, and again a day after the last at the
/// earliest.
#[test]
fn the_time_is_kept_once_the_clock_is_set_and_marked_and_a_day_after_the_last() {
    let kept = Kept::default();
    let mut steerer = keeping(&kept, None);
    // Not set yet.
    assert_eq!(
        steerer.answer(Request::Vouch),
        Reply::Refused(Refusal::NotSet)
    );
    // Stepped, so set; but a step marks the clock unsynchronised until
    // the quorum's word marks it synchronised.
    assert!(matches!(
        steerer.answer(Request::Step(5 * NANOSECONDS)),
        Reply::Applied(_)
    ));
    assert_eq!(
        steerer.answer(Request::Vouch),
        Reply::Refused(Refusal::NotSet)
    );
    assert!(matches!(
        steerer.answer(Request::Leap(Leap::None)),
        Reply::Applied(_)
    ));
    // Marked, but the steerer's own hold has not passed: an hour of the
    // boot's time since the step, a second short of it.
    steerer.kernel.boot += (HOUR - 1) * NANOSECONDS;
    assert_eq!(
        steerer.answer(Request::Vouch),
        Reply::Refused(Refusal::Unheld)
    );
    steerer.kernel.boot += NANOSECONDS;
    assert_eq!(
        steerer.answer(Request::Vouch),
        Reply::Applied(Moment::whole(TODAY + 5))
    );
    // Within the day, not again; a day after, again.
    steerer.kernel.wall += (DAY - 1) * NANOSECONDS;
    steerer.kernel.boot += (DAY - 1) * NANOSECONDS;
    assert_eq!(
        steerer.answer(Request::Vouch),
        Reply::Refused(Refusal::NotDue)
    );
    steerer.kernel.wall += NANOSECONDS;
    steerer.kernel.boot += NANOSECONDS;
    assert_eq!(
        steerer.answer(Request::Vouch),
        Reply::Applied(Moment::whole(TODAY + 5 + DAY))
    );
    let writes = kept.0.lock().expect("the record");
    assert_eq!(
        writes.written,
        [TODAY + 5, TODAY + 5 + DAY].map(i64::cast_unsigned)
    );
    assert_eq!(writes.asked, 2);
    drop(writes);
    assert!(steerer.unkept().is_none());
}

/// Verifies: REQ-TIME-267. Technique: fault-injection. Oracle:
/// specification: a time the TPM does not keep is refused with its
/// cause kept to be said, and tried again a day later, not at every
/// asking.
#[test]
fn a_time_the_tpm_does_not_keep_is_tried_again_a_day_later() {
    let kept = Kept::default();
    let mut steerer = keeping(&kept, None);
    steerer.kernel.leap = Some(Leap::None);
    kept.0.lock().expect("the record").refuse = true;
    // The steerer's first request begins its hold; an hour on, held.
    assert_eq!(
        steerer.answer(Request::Floor),
        Reply::Applied(Moment::whole(EPOCH))
    );
    steerer.kernel.boot += HOUR * NANOSECONDS;
    assert_eq!(
        steerer.answer(Request::Vouch),
        Reply::Refused(Refusal::Unkept)
    );
    assert_eq!(
        steerer.unkept().map(ToString::to_string).as_deref(),
        Some("the TPM refused TPM2_NV_Write: TPM_RC_NV_RATE")
    );
    kept.0.lock().expect("the record").refuse = false;
    assert_eq!(
        steerer.answer(Request::Vouch),
        Reply::Refused(Refusal::NotDue)
    );
    assert_eq!(kept.0.lock().expect("the record").asked, 1);
    steerer.kernel.wall += DAY * NANOSECONDS;
    steerer.kernel.boot += DAY * NANOSECONDS;
    assert_eq!(
        steerer.answer(Request::Vouch),
        Reply::Applied(Moment::whole(TODAY + DAY))
    );
    assert!(steerer.unkept().is_none());
    assert_eq!(
        kept.0.lock().expect("the record").written,
        [(TODAY + DAY).cast_unsigned()]
    );
}

/// Verifies: REQ-TIME-266, REQ-TIME-267. Technique: partition -- a
/// record not read at the start, none given, a clock found set past
/// the horizon and one before the floor. Oracle: specification: what
/// was not read is never written, and no time outside the bounds is
/// kept.
#[test]
fn no_time_is_kept_unread_or_outside_the_bounds() {
    let kept = Kept::default();
    let unread = crate::vouched::judged(Err(atomos_tpm::Error::Missing(INDEX)), bounds());
    for mut steerer in [
        steerer().keeping(Box::new(kept.clone()), &unread),
        steerer(),
    ] {
        steerer.kernel.leap = Some(Leap::None);
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Refused(Refusal::Unanchored)
        );
        assert_eq!(steerer.floor(), (EPOCH, false));
    }
    assert_eq!(kept.0.lock().expect("the record").asked, 0);
    for (wall, refusal) in [
        (HORIZON + 1, Refusal::PastTheHorizon),
        (TODAY - 2 * DAY, Refusal::BeforeTheFloor),
    ] {
        let mut steerer = keeping(&kept, Some(TODAY - DAY));
        steerer.kernel.leap = Some(Leap::None);
        steerer.kernel.wall = wall * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Refused(refusal),
            "{wall}"
        );
    }
    assert_eq!(kept.0.lock().expect("the record").asked, 0);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-TIME-267, REQ-TIME-269. Technique: property.
    /// Oracle: relation: over any sequence of requests and of days
    /// passing, the clock never lands before the time vouched for, and
    /// a time is kept only of a clock set and marked synchronised,
    /// within the bounds, a day after the last at the earliest.
    #[test]
    fn no_sequence_of_requests_keeps_a_time_out_of_turn_or_lands_below_the_floor(
        marked in proptest::bool::ANY,
        vouched in proptest::option::of(EPOCH - DAY..TODAY),
        requests in proptest::collection::vec((request(), 0_i64..3 * DAY), 0..40),
    ) {
        let kept = Kept::default();
        let mut steerer = keeping(&kept, vouched);
        let floor = vouched.map_or(EPOCH, |vouched| vouched.max(EPOCH));
        steerer.kernel.leap = marked.then_some(Leap::None);
        for (request, passed) in requests {
            let before = steerer.kernel().wall;
            let asked = kept.0.lock().expect("the record").asked;
            let reply = steerer.answer(request);
            let after = steerer.kernel().wall;
            if after < before {
                prop_assert!(after >= floor * NANOSECONDS);
            }
            let writes = kept.0.lock().expect("the record");
            if writes.asked > asked {
                prop_assert_eq!(request, Request::Vouch);
                prop_assert!(matches!(steerer.kernel().leap, Some(Leap::None | Leap::Insert | Leap::Delete)));
                let count = writes.written.last().copied().unwrap_or(0).cast_signed();
                prop_assert_eq!(reply, Reply::Applied(Moment::whole(count)));
                prop_assert!((floor..=HORIZON).contains(&count));
                let previous = writes.written.iter().rev().nth(1).copied();
                prop_assert!(previous.is_none_or(|last| count - last.cast_signed() >= DAY));
            }
            drop(writes);
            steerer.kernel.wall = steerer.kernel.wall.saturating_add(passed * NANOSECONDS);
            steerer.kernel.boot = steerer.kernel.boot.saturating_add(passed * NANOSECONDS);
        }
    }
}

/// A steerer crashed about its grants (decision 0207, amended 2026-12-29):
/// stopped before its grant is kept, between keeping and making it, and
/// after -- the next one started over what it left grants nothing twice.
mod crashed {
    use super::{DAY, HOUR, Kept, Model, Outside, TODAY, bounds, keeping};
    use crate::steering::{
        Granted, Leap, Mark, Moment, NANOSECONDS, Refusal, Remembered, Reply, Request, Steerer,
    };

    /// Where a crash stops a steerer that is stepping the clock.
    #[derive(Debug, Clone, Copy)]
    enum Crash {
        BeforeTheMark,
        BetweenMarkAndGrant,
        AfterTheGrant,
    }

    /// Verifies: REQ-TIME-28, REQ-TIME-32. Technique: fault-injection,
    /// state-transition -- the first steerer of a boot stopped before its
    /// step is kept, between keeping and making it, and after; one started
    /// again over what that left is asked a step, and then a forged second
    /// one. Oracle: specification (decision 0207, amended 2026-12-29):
    /// the boot's step is granted once, and never twice.
    #[test]
    fn a_steerer_crashed_before_between_or_after_mark_and_grant_grants_no_second_step() {
        let year = 365 * 86_400 * NANOSECONDS;
        let today = || Model {
            wall: TODAY * NANOSECONDS,
            ..Model::default()
        };
        // The first steerer's step: its mark as the kernel was told, and
        // its mark and kernel after.
        let kept = Outside::default();
        let mut first = Steerer::new(
            Model {
                watched: Some(kept.clone()),
                ..today()
            },
            bounds(),
        )
        .marking(Box::new(kept));
        assert!(matches!(
            first.answer(Request::Step(year)),
            Reply::Applied(_)
        ));
        let stepped = Granted {
            set: true,
            raised: None,
        };
        assert_eq!(first.kernel().seen, [stepped], "kept before it is made");
        assert_eq!(first.kept(), stepped);
        let Steerer { kernel: after, .. } = first;
        for (crash, granted, kernel, step) in [
            (
                Crash::BeforeTheMark,
                Granted::default(),
                today(),
                Reply::Applied(Moment {
                    seconds: TODAY + 365 * 86_400,
                    nanoseconds: 0,
                }),
            ),
            (
                Crash::BetweenMarkAndGrant,
                stepped,
                today(),
                Reply::Refused(Refusal::AlreadySet),
            ),
            (
                Crash::AfterTheGrant,
                stepped,
                Model {
                    wall: after.wall,
                    leap: after.leap,
                    ..Model::default()
                },
                Reply::Refused(Refusal::AlreadySet),
            ),
        ] {
            let wall = kernel.wall;
            let mut again =
                Steerer::new(kernel, bounds()).marking(Box::new(Outside::holding(granted, None)));
            assert_eq!(again.answer(Request::Step(year)), step, "{crash:?}");
            assert_eq!(
                again.answer(Request::Step(year)),
                Reply::Refused(Refusal::AlreadySet),
                "{crash:?}: the forged second step"
            );
            let moved = if matches!(step, Reply::Applied(_)) {
                year
            } else {
                0
            };
            assert_eq!(again.kernel().wall, wall + moved, "{crash:?}");
            assert_eq!(again.kept(), stepped, "{crash:?}");
        }
    }

    /// Verifies: REQ-TIME-32. Technique: fault-injection -- the boot's
    /// raise made, the steerer crashed after it, a second raise forged.
    /// Oracle: specification: refused, the clock where the first left it.
    #[test]
    fn a_steerer_crashed_after_its_raise_raises_no_second_time() {
        let mark = Outside::default();
        let to = Moment {
            seconds: TODAY + 60,
            nanoseconds: 0,
        };
        let mut first = Steerer::new(
            Model {
                wall: TODAY * NANOSECONDS,
                ..Model::default()
            },
            bounds(),
        )
        .marking(Box::new(mark.clone()));
        assert_eq!(first.answer(Request::Raise { to }), Reply::Applied(to));
        let Steerer { kernel, .. } = first;
        let mut again = Steerer::new(kernel, bounds()).marking(Box::new(mark));
        let later = Moment {
            seconds: TODAY + 120,
            nanoseconds: 0,
        };
        assert_eq!(again.raised(), Some(60 * NANOSECONDS));
        assert_eq!(
            again.answer(Request::Raise { to: later }),
            Reply::Refused(Refusal::AlreadyRaised)
        );
        assert_eq!(again.kernel().wall, to.nanoseconds_since_1970());
    }

    /// Verifies: REQ-TIME-32. Technique: fault-injection. Oracle:
    /// specification: a grant whose mark cannot be kept is not made; what
    /// grants nothing is made still, and a clock the kernel marks
    /// synchronised that cannot be kept so leaves every request refused.
    #[test]
    fn a_grant_that_cannot_be_kept_is_not_made() {
        let mut steerer = Steerer::new(
            Model {
                wall: TODAY * NANOSECONDS,
                ..Model::default()
            },
            bounds(),
        )
        .marking(Box::new(Remembered {
            refusing: true,
            ..Remembered::default()
        }));
        let year = 365 * 86_400 * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Step(year)),
            Reply::Refused(Refusal::Unrecorded)
        );
        assert_eq!(
            steerer.answer(Request::Leap(Leap::None)),
            Reply::Refused(Refusal::Unrecorded)
        );
        assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS);
        assert_eq!(steerer.kernel().leap, None);
        assert!(matches!(
            steerer.answer(Request::Frequency(1e-6)),
            Reply::Applied(_)
        ));
        assert!(
            Refusal::Unrecorded
                .to_string()
                .contains("could not be kept")
        );
        let mut marked = Steerer::new(
            Model {
                wall: TODAY * NANOSECONDS,
                leap: Some(Leap::None),
                ..Model::default()
            },
            bounds(),
        )
        .marking(Box::new(Remembered {
            refusing: true,
            ..Remembered::default()
        }));
        assert_eq!(
            marked.answer(Request::Frequency(1e-6)),
            Reply::Refused(Refusal::Unrecorded)
        );
        assert!(marked.kernel().frequency.abs() < f64::EPSILON);
    }

    /// Verifies: REQ-TIME-32. Technique: fault-injection. Oracle:
    /// specification: a grant the kernel refuses is taken back from the
    /// mark; where it cannot be, the steerer holds what the mark says.
    #[test]
    fn a_grant_the_kernel_refuses_is_taken_back_from_the_mark() {
        let year = 365 * 86_400 * NANOSECONDS;
        let stepped = Granted {
            set: true,
            raised: None,
        };
        for (keeps, after) in [(None, Granted::default()), (Some(1), stepped)] {
            let mark = Outside::holding(Granted::default(), keeps);
            let mut steerer = Steerer::new(
                Model {
                    wall: TODAY * NANOSECONDS,
                    refuse: Some(1),
                    ..Model::default()
                },
                bounds(),
            )
            .marking(Box::new(mark.clone()));
            assert_eq!(
                steerer.answer(Request::Step(year)),
                Reply::Refused(Refusal::Kernel(1))
            );
            assert_eq!(mark.granted(), after, "{keeps:?}");
            steerer.kernel.refuse = None;
            let again = steerer.answer(Request::Step(year));
            assert_eq!(
                matches!(again, Reply::Applied(_)),
                after == Granted::default(),
                "{keeps:?}: {again:?}"
            );
        }
    }

    /// Verifies: REQ-TIME-32. Technique: fault-injection -- a clock the
    /// kernel marks synchronised, the mark cleared by the first request,
    /// the steerer crashed. Oracle: specification: the next one finds the
    /// clock set in its own mark, and steps it no more.
    #[test]
    fn a_clock_found_marked_synchronised_is_kept_set_across_a_crash() {
        let mark = Outside::default();
        let mut first = Steerer::new(
            Model {
                wall: TODAY * NANOSECONDS,
                leap: Some(Leap::None),
                ..Model::default()
            },
            bounds(),
        )
        .marking(Box::new(mark.clone()));
        assert!(matches!(
            first.answer(Request::Leap(Leap::Unsynchronised)),
            Reply::Applied(_)
        ));
        let Steerer { kernel, .. } = first;
        let mut again = Steerer::new(kernel, bounds()).marking(Box::new(mark));
        assert_eq!(
            again.answer(Request::Step(365 * 86_400 * NANOSECONDS)),
            Reply::Refused(Refusal::AlreadySet)
        );
    }

    /// Verifies: REQ-TIME-32, REQ-TIME-271. Technique: fault-injection,
    /// state-transition -- a steerer started again after the boot's step or
    /// raise, its mark saying so. Oracle: specification (decision 0207,
    /// amended 2026-12-29 and 2026-12-30): it keeps no time before a day of
    /// its hold, as after a step far ahead, and then it keeps the clock's.
    #[test]
    fn a_steerer_started_again_after_a_grant_keeps_no_time_before_a_day_of_its_hold() {
        let year = 365 * 86_400;
        let stepped = Granted {
            set: true,
            raised: None,
        };
        let raised = Granted {
            set: false,
            raised: Some(60 * NANOSECONDS),
        };
        for granted in [stepped, raised] {
            let kept = Kept::default();
            let mut again = keeping(&kept, None).marking(Box::new(Outside::holding(granted, None)));
            again.kernel.wall = (TODAY + year) * NANOSECONDS;
            again.kernel.leap = Some(Leap::None);
            // Its first request begins its hold.
            assert!(
                matches!(again.answer(Request::Floor), Reply::Applied(_)),
                "{granted:?}"
            );
            assert!(again.kept().set, "{granted:?}");
            again.kernel.wall += HOUR * NANOSECONDS;
            again.kernel.boot += HOUR * NANOSECONDS;
            assert_eq!(
                again.answer(Request::Vouch),
                Reply::Refused(Refusal::Unheld),
                "{granted:?}: an hour"
            );
            again.kernel.wall += (DAY - HOUR) * NANOSECONDS;
            again.kernel.boot += (DAY - HOUR) * NANOSECONDS;
            assert_eq!(
                again.answer(Request::Vouch),
                Reply::Applied(Moment::whole(TODAY + year + DAY)),
                "{granted:?}: a day"
            );
            assert_eq!(
                kept.0.lock().expect("the record").written,
                [(TODAY + year + DAY).cast_unsigned()],
                "{granted:?}"
            );
        }
    }
}
