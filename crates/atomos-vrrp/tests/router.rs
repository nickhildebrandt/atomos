// SPDX-License-Identifier: Apache-2.0

//! A member's virtual routers: RFC 9568's state machine as section 6.4
//! writes it -- the timers of section 6.1 to the microsecond, a leaving
//! partner, preemption -- and where decision 0151 departs from it: life
//! signs told both ways in place of advertisements, the interval
//! configured and not learned, priorities distinct and a tie broken by
//! them, a preemption delay, a member's eligibility, every life sign it
//! disagrees with said.
//!
//! Then two members on a wire of two ways, the router of each run as a
//! machine would run it: the time on the clock, each woken at its
//! deadline, what one tells heard by the other on every way that carries
//! it. Property tests drive the pair through any history of cut ways,
//! lost carriers, failed health, stops and starts, and hold it to what
//! the pair promises: one active member wherever one way connects them,
//! a dead partner followed within its down interval, and nothing told but
//! what a member may say.

use std::time::Duration;

use atomos_vrrp::life_sign::{Interval, LifeSign, Priority, Standing};
use atomos_vrrp::router::{
    self, Configuration, Disagreement, Error, Input, Output, PREEMPTION_DELAY, Router, State,
};
use proptest::prelude::*;

/// Member a's priority, and b's.
const PRIORITY_A: Priority = Priority::new(200).expect("a priority");
/// See [`PRIORITY_A`].
const PRIORITY_B: Priority = Priority::new(100).expect("a priority");

/// The link of a member's first group, and of its second where it has
/// two.
const LAN: usize = 0;
/// See [`LAN`].
const OFFICE: usize = 1;

/// Which member of the pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Member {
    /// The primary, of the higher priority.
    A,
    /// The other.
    B,
}

/// The moment `milliseconds` after the boot.
fn at(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

/// `microseconds` of time: a moment before a deadline is one less.
fn micros(microseconds: u64) -> Duration {
    Duration::from_micros(microseconds)
}

/// The priority `value`, 1 to 254.
fn priority(value: u8) -> Priority {
    Priority::new(value).expect("a priority")
}

/// The configuration of `member`, its groups on `links` links.
fn pair(member: Member, links: usize) -> Configuration {
    let (priority, partner) = match member {
        Member::A => (PRIORITY_A, PRIORITY_B),
        Member::B => (PRIORITY_B, PRIORITY_A),
    };
    Configuration {
        priority,
        partner,
        interval: Interval::SECOND,
        preemption_delay: PREEMPTION_DELAY,
        links,
    }
}

/// The life sign of `standing`, at the pair's interval.
fn sign(standing: Standing) -> Input {
    Input::Heard(LifeSign {
        standing,
        interval: Interval::SECOND,
    })
}

/// A started member, its groups on one link.
fn started(member: Member) -> Router {
    let mut router = Router::new(pair(member, 1)).expect("the pair's configuration runs");
    let priority = router.configuration().priority;
    assert_eq!(
        router.step(Input::Start, at(0)),
        [
            Output::Became(State::Backup),
            Output::Tell(Standing::Backup(priority))
        ]
    );
    router
}

/// A started member made active by waiting out its partner's silence.
fn active(member: Member) -> Router {
    let mut router = started(member);
    let down = router::down_interval(router.configuration().priority, Interval::SECOND);
    assert_eq!(took_over_at(&mut router), Some(down));
    router
}

/// `router` woken at each of its deadlines up to `to`, as a machine wakes
/// it: what it asked for, in order.
fn woken_until(router: &mut Router, to: Duration) -> Vec<Output> {
    let mut out = Vec::new();
    while let Some(deadline) = router.deadline().filter(|deadline| *deadline <= to) {
        out.extend(router.step(Input::Woken, deadline));
    }
    out
}

/// `router` woken at each of its deadlines until it takes over: when it
/// did, or none within a thousand wakes.
fn took_over_at(router: &mut Router) -> Option<Duration> {
    for _ in 0..1_000 {
        let deadline = router.deadline()?;
        if router
            .step(Input::Woken, deadline)
            .contains(&Output::Became(State::Active))
        {
            return Some(deadline);
        }
    }
    None
}

/// `router` hears its partner say `standing` every second from `from` to
/// before `until`, in milliseconds after the boot, woken at its deadlines
/// in between.
fn hears(router: &mut Router, standing: Standing, from: u64, until: u64) {
    for moment in (from..until).step_by(1_000) {
        woken_until(router, at(moment));
        router.step(sign(standing), at(moment));
    }
}

mod configuration {
    use super::*;

    /// a's configuration, changed by `change`, checked.
    fn checked(change: impl FnOnce(&mut Configuration)) -> Result<(), Error> {
        let mut configuration = pair(Member::A, 1);
        change(&mut configuration);
        configuration.check()
    }

    /// Verifies: REQ-NET-855. Technique: boundary. Oracle:
    /// specification (RFC 9568 section 5.2.4: 0 and 255 are no priority a
    /// member says; decision 0151: 1 an ineligible member's).
    #[test]
    fn a_member_s_priority_is_two_to_254_its_partner_s_alike() {
        assert_eq!(checked(|_| {}), Ok(()));
        assert_eq!(
            checked(|configuration| configuration.priority = Priority::INELIGIBLE),
            Err(Error::Ineligible)
        );
        assert_eq!(
            checked(|configuration| configuration.partner = Priority::INELIGIBLE),
            Err(Error::Ineligible)
        );
        for value in [2, 254] {
            assert_eq!(
                checked(|configuration| configuration.priority = priority(value)),
                Ok(())
            );
        }
    }

    /// Verifies: REQ-NET-855. Technique: partition. Oracle:
    /// specification (decision 0151: priorities distinct).
    #[test]
    fn the_members_share_no_priority() {
        assert_eq!(
            checked(|configuration| configuration.partner = PRIORITY_A),
            Err(Error::Tie(PRIORITY_A))
        );
    }

    /// Verifies: REQ-NET-855, REQ-CLUSTER-43. Technique: boundary. Oracle:
    /// specification (a member is a member of one group at least).
    #[test]
    fn a_member_is_a_member_of_a_group_on_one_link_at_least() {
        assert_eq!(
            checked(|configuration| configuration.links = 0),
            Err(Error::Empty)
        );
        assert_eq!(checked(|configuration| configuration.links = 1), Ok(()));
    }

    /// Verifies: REQ-NET-855. Technique: partition. Oracle:
    /// specification (a configuration that cannot run makes no router).
    #[test]
    fn a_configuration_that_cannot_run_makes_no_router() {
        let mut configuration = pair(Member::A, 1);
        configuration.partner = PRIORITY_A;
        assert_eq!(
            Router::new(configuration).map(|router| router.state()),
            Err(Error::Tie(PRIORITY_A))
        );
    }

    /// Verifies: REQ-NET-855. Technique: partition. Oracle:
    /// specification (each refusal says what it found).
    #[test]
    fn every_refusal_says_what_it_found() {
        for (error, said) in [
            (
                Error::Ineligible,
                "a priority of 1, where a member's own is 2 to 254: 1 is what an ineligible \
                 member says (decision 0151)",
            ),
            (
                Error::Tie(PRIORITY_B),
                "the priority 100 for both members, where each member's is its own: a tie would \
                 leave both active or neither",
            ),
            (
                Error::Empty,
                "no link with a virtual router on it to be a member of",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
    }
}

mod timers {
    use super::*;

    /// Verifies: REQ-NET-858. Technique: boundary. Oracle:
    /// specification (RFC 9568 section 6.1: `Skew_Time` = (256 -
    /// priority) * interval / 256, `Master_Down_Interval` = 3 * interval
    /// + `Skew_Time`).
    #[test]
    fn the_skew_and_the_down_interval_are_section_6_1_s_to_the_microsecond() {
        assert_eq!(
            router::skew(PRIORITY_B, Interval::SECOND).as_micros(),
            609_375
        );
        assert_eq!(
            router::down_interval(PRIORITY_B, Interval::SECOND).as_micros(),
            3_609_375
        );
        // 2 * 10_000 / 256 = 78.125 microseconds a centisecond: rounded
        // down, as the router computes it.
        assert_eq!(
            router::skew(priority(254), Interval::SECOND).as_micros(),
            7_812
        );
        let longest = Interval::LONGEST;
        assert_eq!(
            router::down_interval(priority(2), longest),
            longest.duration() * 3 + router::skew(priority(2), longest)
        );
    }

    /// Verifies: REQ-NET-858. Technique: state-transition. Oracle:
    /// specification (RFC 9568 section 6.4.1: no timer runs before
    /// `Startup`).
    #[test]
    fn a_member_not_started_waits_for_nothing_and_says_nothing() {
        let router = Router::new(pair(Member::A, 1)).expect("runs");
        assert_eq!(router.state(), State::Initialise);
        assert_eq!(router.deadline(), None);
        assert_eq!(router.standing(), None);
    }

    /// Verifies: REQ-NET-858. Technique: state-transition. Oracle:
    /// specification (RFC 9568 section 6.4.2: a backup unheard for its
    /// down interval becomes active and announces the addresses).
    #[test]
    fn a_started_member_waits_its_down_interval_and_then_takes_over() {
        let mut router = started(Member::B);
        let down = router::down_interval(PRIORITY_B, Interval::SECOND);
        // Woken a moment early, it tells its standing and waits on.
        let early = down.checked_sub(micros(1)).expect("after the boot");
        assert_eq!(
            router.step(Input::Woken, early),
            [Output::Tell(Standing::Backup(PRIORITY_B))]
        );
        assert_eq!(router.state(), State::Backup);
        assert_eq!(router.deadline(), Some(down));
        assert_eq!(
            router.step(Input::Woken, down),
            [
                Output::Became(State::Active),
                Output::Tell(Standing::Active(PRIORITY_B)),
                Output::Announce { link: LAN },
            ]
        );
    }

    /// Verifies: REQ-NET-858. Technique: state-transition. Oracle:
    /// specification (decision 0151: both members tell their standing
    /// every interval).
    #[test]
    fn both_states_tell_their_standing_every_interval() {
        let mut backup = started(Member::B);
        // Heard alive every half interval, b never takes over, and tells
        // its standing at each interval.
        for second in 1..=5 {
            backup.step(sign(Standing::Active(PRIORITY_A)), at(second * 1_000 - 500));
            assert_eq!(backup.deadline(), Some(at(second * 1_000)));
            assert_eq!(
                backup.step(Input::Woken, at(second * 1_000)),
                [Output::Tell(Standing::Backup(PRIORITY_B))]
            );
        }
        let mut router = active(Member::A);
        let took = router::down_interval(PRIORITY_A, Interval::SECOND);
        for interval in 1..=3 {
            let next = took + Interval::SECOND.duration() * interval;
            assert_eq!(router.deadline(), Some(next));
            assert_eq!(
                router.step(Input::Woken, next),
                [Output::Tell(Standing::Active(PRIORITY_A))]
            );
        }
    }

    /// Verifies: REQ-NET-858. Technique: state-transition. Oracle:
    /// specification (a woken member with nothing due does nothing).
    #[test]
    fn a_member_woken_before_anything_is_due_does_nothing() {
        let mut router = started(Member::A);
        assert_eq!(router.step(Input::Woken, at(500)), []);
        let mut stopped = Router::new(pair(Member::A, 1)).expect("runs");
        assert_eq!(stopped.step(Input::Woken, at(10_000)), []);
    }

    /// Verifies: REQ-NET-858. Technique: partition. Oracle:
    /// specification (the journal's words for RFC 9568's states).
    #[test]
    fn a_state_s_word_is_the_rfc_s_in_british_english() {
        assert_eq!(State::Initialise.word(), "initialise");
        assert_eq!(State::Backup.word(), "backup");
        assert_eq!(State::Active.word(), "active");
    }
}

mod partner {
    use super::*;

    /// Verifies: REQ-NET-484. Technique: state-transition. Oracle:
    /// specification (RFC 9568 section 6.4.2: an active router's word
    /// starts the backup's wait again).
    #[test]
    fn a_backup_that_hears_its_active_partner_never_takes_over() {
        let mut router = started(Member::B);
        for second in 1..=30 {
            let now = at(second * 1_000);
            router.step(sign(Standing::Active(PRIORITY_A)), now);
            assert_eq!(
                router.deadline(),
                Some(now),
                "its next life sign is due, the partner's wait well after"
            );
            router.step(Input::Woken, now);
            assert_eq!(router.state(), State::Backup);
        }
    }

    /// Verifies: REQ-NET-484. Technique: state-transition. Oracle:
    /// specification (a backup partner holds nothing: only an active
    /// partner's word keeps a backup waiting).
    #[test]
    fn a_backup_partner_s_word_keeps_nobody_waiting() {
        let mut router = started(Member::B);
        router.step(sign(Standing::Backup(PRIORITY_A)), at(1_000));
        let down = router::down_interval(PRIORITY_B, Interval::SECOND);
        router.step(Input::Woken, at(1_000));
        router.step(Input::Woken, at(2_000));
        router.step(Input::Woken, at(3_000));
        assert_eq!(router.deadline(), Some(down));
        router.step(Input::Woken, down);
        assert_eq!(router.state(), State::Active);
    }

    /// Verifies: REQ-NET-858. Technique: boundary. Oracle:
    /// specification (RFC 9568 section 6.4.2: a priority of nought sets
    /// the down timer to the skew).
    #[test]
    fn a_partner_that_leaves_is_followed_after_the_skew_alone() {
        let mut router = started(Member::B);
        hears(&mut router, Standing::Active(PRIORITY_A), 0, 1_001);
        woken_until(&mut router, at(1_200));
        router.step(sign(Standing::Leaving), at(1_200));
        let followed = at(1_200) + router::skew(PRIORITY_B, Interval::SECOND);
        assert_eq!(took_over_at(&mut router), Some(followed));
    }

    /// Verifies: REQ-NET-858. Technique: state-transition. Oracle:
    /// specification (RFC 9568 section 6.4.2: every priority of nought
    /// heard sets the down timer to the skew).
    #[test]
    fn the_wait_runs_from_the_last_leaving() {
        let mut router = started(Member::B);
        router.step(sign(Standing::Leaving), at(100));
        router.step(sign(Standing::Leaving), at(400));
        let skew = router::skew(PRIORITY_B, Interval::SECOND);
        assert_eq!(took_over_at(&mut router), Some(at(400) + skew));
    }

    /// Verifies: REQ-NET-858. Technique: state-transition. Oracle:
    /// specification (RFC 9568 section 6.4.3: an active router that hears
    /// a higher priority becomes a backup).
    #[test]
    fn an_active_member_steps_down_for_a_higher_active_partner() {
        let mut router = active(Member::B);
        let now = at(5_000);
        assert_eq!(
            router.step(sign(Standing::Active(PRIORITY_A)), now),
            [
                Output::Became(State::Backup),
                Output::Tell(Standing::Backup(PRIORITY_B))
            ]
        );
        assert_eq!(
            router.deadline(),
            Some(now + Interval::SECOND.duration()),
            "its next life sign, before its whole down interval"
        );
    }

    /// Verifies: REQ-NET-858. Technique: partition. Oracle:
    /// specification (RFC 9568 section 6.4.3: a lower priority is
    /// discarded by an active router; decision 0151: a leaving is not
    /// answered, a backup partner holds nothing).
    #[test]
    fn an_active_member_keeps_its_place_before_a_lower_a_backup_and_a_leaving_partner() {
        let mut router = active(Member::A);
        for standing in [
            Standing::Active(PRIORITY_B),
            Standing::Active(Priority::INELIGIBLE),
            Standing::Backup(PRIORITY_B),
            Standing::Leaving,
        ] {
            assert_eq!(router.step(sign(standing), at(5_000)), [], "{standing:?}");
            assert_eq!(router.state(), State::Active);
        }
    }

    /// Verifies: REQ-NET-854. Technique: boundary. Oracle:
    /// specification (decision 0151: a member preempts only once eligible
    /// for its preemption delay, then after its skew).
    #[test]
    fn a_backup_preempts_a_lower_partner_once_its_delay_is_over() {
        let mut router = started(Member::A);
        let delay = Interval::SECOND.duration() * u32::from(PREEMPTION_DELAY);
        let held = delay.checked_sub(micros(1)).expect("after the boot");
        // Within its delay, b's lower priority holds a as a higher one
        // would: not taken over at its skew, nor before its whole down
        // interval.
        router.step(sign(Standing::Active(PRIORITY_B)), held);
        router.step(
            Input::Woken,
            held + router::skew(PRIORITY_A, Interval::SECOND),
        );
        assert_eq!(router.state(), State::Backup);
        // Its delay over, the next one moves it after its skew.
        router.step(sign(Standing::Active(PRIORITY_B)), delay);
        let preempts = delay + router::skew(PRIORITY_A, Interval::SECOND);
        assert_eq!(router.deadline(), Some(preempts));
        let out = router.step(Input::Woken, preempts);
        assert_eq!(out[0], Output::Became(State::Active));
    }

    /// Verifies: REQ-NET-854. Technique: state-transition. Oracle:
    /// specification (decision 0151: an ineligible active partner is
    /// followed after the skew by a backup eligible for its delay).
    #[test]
    fn an_ineligible_active_partner_is_followed_after_the_skew() {
        let mut router = started(Member::B);
        // a active and eligible past b's preemption delay, then ineligible.
        hears(&mut router, Standing::Active(PRIORITY_A), 0, 10_001);
        let now = at(10_500);
        woken_until(&mut router, now);
        assert_eq!(router.state(), State::Backup);
        router.step(sign(Standing::Active(Priority::INELIGIBLE)), now);
        let followed = now + router::skew(PRIORITY_B, Interval::SECOND);
        assert_eq!(took_over_at(&mut router), Some(followed));
    }

    /// Verifies: REQ-NET-854, REQ-NET-856. Technique: state-transition.
    /// Oracle: specification (decision 0151: a member takes over from a
    /// lower partner only while it is eligible when its wait ends; an
    /// ineligible one waits its whole down interval).
    #[test]
    fn a_backup_that_falls_ill_within_its_skew_takes_over_nothing() {
        let mut router = started(Member::B);
        hears(&mut router, Standing::Active(PRIORITY_A), 0, 10_001);
        let heard = at(10_500);
        woken_until(&mut router, heard);
        router.step(sign(Standing::Active(Priority::INELIGIBLE)), heard);
        assert_eq!(
            router.step(Input::Health(false), heard + at(100)),
            [Output::Tell(Standing::Backup(Priority::INELIGIBLE))]
        );
        // Ineligible itself, it waits for the ineligible partner its whole
        // down interval from its last word, as for one that holds.
        let followed = heard + router::down_interval(Priority::INELIGIBLE, Interval::SECOND);
        assert_eq!(took_over_at(&mut router), Some(followed));
    }

    /// Verifies: REQ-NET-854. Technique: state-transition. Oracle:
    /// specification (decision 0151: a member that may not preempt yet
    /// waits for an ineligible partner as for a higher one).
    #[test]
    fn a_backup_within_its_delay_waits_on_an_ineligible_partner_as_on_a_higher_one() {
        // Silent early in the delay: followed as a higher partner would be,
        // its whole down interval after its last word.
        let mut router = started(Member::B);
        hears(
            &mut router,
            Standing::Active(Priority::INELIGIBLE),
            0,
            2_001,
        );
        let followed = at(2_000) + router::down_interval(PRIORITY_B, Interval::SECOND);
        assert_eq!(took_over_at(&mut router), Some(followed));
        // Heard until late in it: followed after the skew once it is over.
        let mut router = started(Member::B);
        hears(
            &mut router,
            Standing::Active(Priority::INELIGIBLE),
            0,
            9_001,
        );
        assert_eq!(router.state(), State::Backup);
        let delay = Interval::SECOND.duration() * u32::from(PREEMPTION_DELAY);
        let followed = delay + router::skew(PRIORITY_B, Interval::SECOND);
        assert_eq!(took_over_at(&mut router), Some(followed));
    }

    /// Verifies: REQ-NET-854, REQ-NET-858. Technique: state-transition.
    /// Oracle: specification (RFC 9568 section 6.4.2: a lower priority is
    /// discarded and the timer runs on; the skew runs from the first lower
    /// word, however often the partner tells).
    #[test]
    fn the_skew_runs_from_the_first_lower_word() {
        let half = Interval::new(50).expect("half a second");
        let mut router = started(Member::B);
        hears(&mut router, Standing::Active(PRIORITY_A), 0, 11_001);
        // First its own priority, which it never preempts, then a lower one
        // told every half second, more often than the skew.
        woken_until(&mut router, at(11_200));
        router.step(sign(Standing::Active(PRIORITY_B)), at(11_200));
        for moment in [11_500, 12_000] {
            woken_until(&mut router, at(moment));
            router.step(
                Input::Heard(LifeSign {
                    standing: Standing::Active(Priority::INELIGIBLE),
                    interval: half,
                }),
                at(moment),
            );
        }
        let followed = at(11_500) + router::skew(PRIORITY_B, Interval::SECOND);
        assert_eq!(took_over_at(&mut router), Some(followed));
    }

    /// Verifies: REQ-NET-855. Technique: decision-table. Oracle:
    /// specification (decision 0151: both active and both ineligible, the
    /// higher configured priority holds).
    #[test]
    fn an_ineligible_tie_goes_to_the_higher_configured_priority() {
        for (member, steps_down) in [(Member::A, false), (Member::B, true)] {
            let mut router = active(member);
            router.step(Input::Health(false), at(5_000));
            assert_eq!(router.priority(), Priority::INELIGIBLE);
            router.step(sign(Standing::Active(Priority::INELIGIBLE)), at(5_100));
            let expected = if steps_down {
                State::Backup
            } else {
                State::Active
            };
            assert_eq!(router.state(), expected, "{member:?}");
        }
    }

    /// Verifies: REQ-NET-855. Technique: state-transition. Oracle:
    /// specification (decision 0151: where both are ineligible the active
    /// one keeps serving).
    #[test]
    fn an_ineligible_backup_waits_on_an_ineligible_active_partner() {
        let mut router = started(Member::A);
        router.step(Input::Health(false), at(100));
        hears(
            &mut router,
            Standing::Active(Priority::INELIGIBLE),
            500,
            30_000,
        );
        assert_eq!(router.state(), State::Backup);
        // Waited for as a partner that holds the addresses: its whole down
        // interval after the last word, not its skew.
        assert_eq!(
            took_over_at(&mut router),
            Some(at(29_500) + router::down_interval(Priority::INELIGIBLE, Interval::SECOND))
        );
    }

    /// Verifies: REQ-NET-858. Technique: state-transition. Oracle:
    /// specification (RFC 9568 section 6.4.3: an active router that shuts
    /// down sends a priority of nought).
    #[test]
    fn a_member_that_stops_says_it_leaves_where_it_was_active() {
        let mut router = active(Member::A);
        assert_eq!(
            router.step(Input::Stop, at(5_000)),
            [
                Output::Tell(Standing::Leaving),
                Output::Became(State::Initialise)
            ]
        );
        assert_eq!(router.deadline(), None);
        let mut backup = started(Member::B);
        assert_eq!(
            backup.step(Input::Stop, at(5_000)),
            [Output::Became(State::Initialise)]
        );
        // Stopped twice, or started twice, nothing more.
        assert_eq!(backup.step(Input::Stop, at(5_100)), []);
        backup.step(Input::Start, at(5_200));
        assert_eq!(backup.step(Input::Start, at(5_300)), []);
    }

    /// Verifies: REQ-NET-858. Technique: partition. Oracle:
    /// specification (RFC 9568 section 6.4.1: in Initialize nothing is
    /// taken).
    #[test]
    fn a_member_not_started_takes_nothing_it_hears() {
        let mut router = Router::new(pair(Member::B, 1)).expect("runs");
        for standing in [
            Standing::Active(PRIORITY_A),
            Standing::Leaving,
            Standing::Backup(PRIORITY_A),
        ] {
            assert_eq!(router.step(sign(standing), at(100)), []);
        }
        assert_eq!(router.state(), State::Initialise);
        assert_eq!(router.deadline(), None);
    }
}

mod eligibility {
    use super::*;

    /// Verifies: REQ-NET-856. Technique: state-transition. Oracle:
    /// specification (decision 0151: an ineligible member says 1 at once).
    #[test]
    fn an_active_member_that_falls_ill_says_so_at_once() {
        let mut router = active(Member::A);
        assert_eq!(
            router.step(Input::Health(false), at(4_000)),
            [Output::Tell(Standing::Active(Priority::INELIGIBLE))]
        );
        assert!(!router.eligible());
        assert_eq!(router.deadline(), Some(at(5_000)));
        // Said twice, nothing more.
        assert_eq!(router.step(Input::Health(false), at(4_100)), []);
        assert_eq!(
            router.step(Input::Health(true), at(4_200)),
            [Output::Tell(Standing::Active(PRIORITY_A))]
        );
    }

    /// Verifies: REQ-NET-856. Technique: state-transition. Oracle:
    /// specification (decision 0151: a group's link without carrier makes
    /// a member ineligible; an active member announces a link's groups
    /// when it comes back).
    #[test]
    fn a_group_s_link_without_carrier_makes_a_member_ineligible() {
        let mut router = Router::new(pair(Member::A, 2)).expect("runs");
        router.step(Input::Start, at(0));
        let down = router::down_interval(PRIORITY_A, Interval::SECOND);
        router.step(Input::Woken, down);
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: OFFICE,
                    up: false
                },
                down + at(10)
            ),
            [Output::Tell(Standing::Active(Priority::INELIGIBLE))]
        );
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: OFFICE,
                    up: true
                },
                down + at(20)
            ),
            [
                Output::Tell(Standing::Active(PRIORITY_A)),
                Output::Announce { link: OFFICE }
            ]
        );
    }

    /// Verifies: REQ-NET-856. Technique: state-transition. Oracle:
    /// specification (decision 0151: a backup with no carrier on any of
    /// its groups' links takes over nothing, and is given its whole wait
    /// once one comes back).
    #[test]
    fn a_backup_without_carrier_on_its_groups_links_takes_over_nothing() {
        let mut router = started(Member::B);
        router.step(
            Input::Carrier {
                link: LAN,
                up: false,
            },
            at(100),
        );
        // Its partner silent long past its down interval: it waits on,
        // telling its standing, ineligible.
        for second in 1..=20 {
            let out = router.step(Input::Woken, at(second * 1_000));
            assert!(
                !out.contains(&Output::Became(State::Active)),
                "{second}: {out:?}"
            );
        }
        assert_eq!(router.deadline(), Some(at(21_000)));
        let back = at(20_500);
        router.step(
            Input::Carrier {
                link: LAN,
                up: true,
            },
            back,
        );
        let wait = back + router::down_interval(PRIORITY_B, Interval::SECOND);
        // Its whole wait, not taken over at once.
        router.step(Input::Woken, at(21_000));
        assert_eq!(router.state(), State::Backup);
        let mut now = at(21_000);
        while now < wait {
            now = router.deadline().expect("a backup's wait");
            router.step(Input::Woken, now);
        }
        assert_eq!(now, wait);
        assert_eq!(router.state(), State::Active);
    }

    /// Verifies: REQ-NET-856. Technique: partition. Oracle:
    /// specification (a carrier said twice, or of a link the member does
    /// not have, changes nothing).
    #[test]
    fn a_carrier_said_twice_or_of_no_link_changes_nothing() {
        let mut router = active(Member::A);
        let before = router.deadline();
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: LAN,
                    up: true
                },
                at(4_000)
            ),
            []
        );
        assert_eq!(
            router.step(Input::Carrier { link: 7, up: false }, at(4_000)),
            []
        );
        assert_eq!(router.deadline(), before);
        assert!(router.eligible());
    }

    /// Verifies: REQ-NET-856. Technique: state-transition. Oracle:
    /// specification (decision 0151: only a backup that could serve
    /// nothing is given its whole wait back; one that loses a link of two
    /// keeps its partner's last word).
    #[test]
    fn a_backup_that_loses_one_link_of_two_keeps_its_partner_s_leaving() {
        let mut router = Router::new(pair(Member::B, 2)).expect("runs");
        router.step(Input::Start, at(0));
        hears(&mut router, Standing::Active(PRIORITY_A), 0, 1_000);
        woken_until(&mut router, at(1_000));
        router.step(sign(Standing::Leaving), at(1_000));
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: OFFICE,
                    up: false
                },
                at(1_100)
            ),
            [Output::Tell(Standing::Backup(Priority::INELIGIBLE))]
        );
        let followed = at(1_000) + router::skew(Priority::INELIGIBLE, Interval::SECOND);
        assert_eq!(took_over_at(&mut router), Some(followed));
    }

    /// Verifies: REQ-NET-856, REQ-NET-854. Technique: state-transition.
    /// Oracle: specification (RFC 9568 section 6.4.1: a member not started
    /// sends nothing; decision 0151: the preemption delay counts from the
    /// start).
    #[test]
    fn a_member_not_started_tells_nothing_of_its_health_or_carrier() {
        let mut router = Router::new(pair(Member::A, 1)).expect("runs");
        assert_eq!(router.step(Input::Health(false), at(100)), []);
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: LAN,
                    up: false
                },
                at(200)
            ),
            []
        );
        assert_eq!(router.step(Input::Health(true), at(300)), []);
        assert_eq!(router.priority(), Priority::INELIGIBLE);
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: LAN,
                    up: true
                },
                at(400)
            ),
            []
        );
        assert_eq!(router.deadline(), None);
        // Started later, it is held from preempting for its delay from its
        // start, not from when its carrier came back.
        let start = at(5_000);
        router.step(Input::Start, start);
        let delay = Interval::SECOND.duration() * u32::from(PREEMPTION_DELAY);
        let held = (start + delay).checked_sub(at(1)).expect("after the boot");
        hears(&mut router, Standing::Active(PRIORITY_B), 5_000, 15_000);
        woken_until(&mut router, held);
        router.step(sign(Standing::Active(PRIORITY_B)), held);
        assert_eq!(router.state(), State::Backup);
        woken_until(
            &mut router,
            held + router::skew(PRIORITY_A, Interval::SECOND),
        );
        assert_eq!(router.state(), State::Backup);
    }

    /// Verifies: REQ-CLUSTER-43. Technique: state-transition. Oracle:
    /// specification (decision 0151: a member's groups move together; it
    /// takes over the groups whose links have carrier).
    #[test]
    fn a_member_of_several_links_takes_them_over_together_where_they_have_carrier() {
        let mut router = Router::new(pair(Member::A, 2)).expect("runs");
        router.step(Input::Start, at(0));
        let down = router::down_interval(PRIORITY_A, Interval::SECOND);
        assert_eq!(
            router.step(Input::Woken, down),
            [
                Output::Became(State::Active),
                Output::Tell(Standing::Active(PRIORITY_A)),
                Output::Announce { link: LAN },
                Output::Announce { link: OFFICE },
            ]
        );
        let mut other = Router::new(pair(Member::A, 2)).expect("runs");
        other.step(Input::Start, at(0));
        other.step(
            Input::Carrier {
                link: OFFICE,
                up: false,
            },
            at(100),
        );
        let down = router::down_interval(Priority::INELIGIBLE, Interval::SECOND);
        assert_eq!(
            other.step(Input::Woken, at(100).max(down)),
            [
                Output::Became(State::Active),
                Output::Tell(Standing::Active(Priority::INELIGIBLE)),
                Output::Announce { link: LAN },
            ]
        );
    }
}

mod disagreements {
    use super::*;

    /// The life sign of `standing` at `interval`.
    fn signed(standing: Standing, interval: Interval) -> Input {
        Input::Heard(LifeSign { standing, interval })
    }

    /// Verifies: REQ-NET-857. Technique: boundary. Oracle: specification
    /// (decision 0151: a partner of another interval is waited on with the
    /// longer of the two).
    #[test]
    fn an_active_partner_of_another_interval_is_said_and_waited_on_with_the_longer() {
        let three = Interval::new(300).expect("three seconds");
        let half = Interval::new(50).expect("half a second");
        for (interval, waited) in [(three, three), (half, Interval::SECOND)] {
            for member in [Member::A, Member::B] {
                let mut router = started(member);
                let partner = router.configuration().partner;
                woken_until(&mut router, at(2_000));
                assert_eq!(
                    router.step(signed(Standing::Active(partner), interval), at(2_000)),
                    [Output::Disagreed(Disagreement::Interval(interval))]
                );
                // b, below its partner, waits its whole down interval; a
                // preempts after its skew once its delay is over, unless
                // the partner's silence ends the wait first.
                let own = router.configuration().priority;
                let mut followed = at(2_000) + router::down_interval(own, waited);
                if member == Member::A {
                    let delay = Interval::SECOND.duration() * u32::from(PREEMPTION_DELAY);
                    followed = followed.min(delay + router::skew(own, waited));
                }
                assert_eq!(
                    took_over_at(&mut router),
                    Some(followed),
                    "{member:?} {interval}"
                );
            }
        }
    }

    /// Verifies: REQ-NET-857, REQ-NET-858. Technique: state-transition.
    /// Oracle: specification (RFC 9568 section 6.4.3: an active router
    /// that steps down waits from the higher word, at its interval).
    #[test]
    fn a_member_that_steps_down_waits_at_its_partner_s_longer_interval() {
        let four = Interval::new(400).expect("four seconds");
        let mut router = active(Member::B);
        let now = at(5_000);
        assert_eq!(
            router.step(signed(Standing::Active(PRIORITY_A), four), now),
            [
                Output::Disagreed(Disagreement::Interval(four)),
                Output::Became(State::Backup),
                Output::Tell(Standing::Backup(PRIORITY_B)),
            ]
        );
        let followed = now + router::down_interval(PRIORITY_B, four);
        assert_eq!(took_over_at(&mut router), Some(followed));
    }

    /// Verifies: REQ-NET-857. Technique: partition. Oracle:
    /// specification (decision 0151: a leaving partner of another interval
    /// is followed after the skew of the longer; a backup partner keeps
    /// nobody waiting).
    #[test]
    fn a_leaving_or_backup_partner_of_another_interval_is_said_and_taken_alike() {
        let three = Interval::new(300).expect("three seconds");
        let mut router = started(Member::B);
        hears(&mut router, Standing::Active(PRIORITY_A), 0, 1_001);
        assert_eq!(
            router.step(signed(Standing::Leaving, three), at(1_500)),
            [Output::Disagreed(Disagreement::Interval(three))]
        );
        let followed = at(1_500) + router::skew(PRIORITY_B, three);
        assert_eq!(took_over_at(&mut router), Some(followed));
        let mut router = started(Member::B);
        hears(&mut router, Standing::Active(PRIORITY_A), 0, 1_001);
        assert_eq!(
            router.step(signed(Standing::Backup(PRIORITY_A), three), at(1_500)),
            [Output::Disagreed(Disagreement::Interval(three))]
        );
        let followed = at(1_000) + router::down_interval(PRIORITY_B, Interval::SECOND);
        assert_eq!(took_over_at(&mut router), Some(followed));
    }

    /// Verifies: REQ-NET-857. Technique: decision-table. Oracle:
    /// specification (decision 0151: a partner's priority believed as
    /// configured, the ineligible one or leaving, any other said; the
    /// priorities said decide, the configuration only their tie).
    #[test]
    fn a_priority_the_configuration_does_not_give_the_partner_is_said_and_decided_on() {
        for (priority, steps_down) in [
            (priority(2), false),
            (PRIORITY_A, false),
            (priority(254), true),
        ] {
            let mut router = active(Member::A);
            let said = [Output::Disagreed(Disagreement::Priority(priority))];
            assert_eq!(
                router.step(sign(Standing::Backup(priority)), at(5_000)),
                said
            );
            let mut expected = said.to_vec();
            if steps_down {
                expected.extend([
                    Output::Became(State::Backup),
                    Output::Tell(Standing::Backup(PRIORITY_A)),
                ]);
            }
            assert_eq!(
                router.step(sign(Standing::Active(priority)), at(5_100)),
                expected,
                "{priority}"
            );
        }
    }

    /// Verifies: REQ-NET-857, REQ-NET-854. Technique: boundary. Oracle:
    /// specification (decision 0151: a backup preempts only a lower
    /// priority said, a disagreeing partner's as any).
    #[test]
    fn a_backup_never_preempts_a_partner_that_says_its_own_priority() {
        let mut router = started(Member::B);
        hears(&mut router, Standing::Active(PRIORITY_A), 0, 11_001);
        woken_until(&mut router, at(11_500));
        assert_eq!(
            router.step(sign(Standing::Active(PRIORITY_B)), at(11_500)),
            [Output::Disagreed(Disagreement::Priority(PRIORITY_B))]
        );
        let followed = at(11_500) + router::down_interval(PRIORITY_B, Interval::SECOND);
        assert_eq!(took_over_at(&mut router), Some(followed));
    }

    /// Verifies: REQ-NET-857. Technique: partition. Oracle:
    /// specification (each reason a sentence of its own).
    #[test]
    fn every_reason_is_said_as_a_sentence() {
        assert_eq!(
            Disagreement::Priority(priority(254)).said(),
            "the partner says the priority 254, which this member's configuration does not give it"
        );
        assert_eq!(
            Disagreement::Interval(Interval::new(300).expect("three seconds")).said(),
            "the partner says the interval 3.00 s, where this member's configuration says another"
        );
    }
}

/// Two members on a wire of two ways, run as a machine runs each: woken
/// at its deadline, what it tells heard at once by the other on each way
/// that carries it.
struct Wire {
    members: [Router; 2],
    /// Whether each way carries what is told on it.
    carries: [bool; 2],
    /// The time, in milliseconds.
    now: u64,
    /// Every state each member was in, with when.
    history: Vec<(u64, usize, State)>,
    /// Since when a way has carried without a break, none while none does.
    carried_since: Option<u64>,
    /// Every takeover from an active partner that said a priority as high
    /// or higher, heard for an interval at least: with when, and by whom.
    usurped: Vec<(u64, usize)>,
    /// The longer of the members' intervals, in milliseconds: within it of
    /// a way mended, a partner's word may be on its way still.
    heard_within: u64,
    /// When each member last began a wait of its own, unheard: its start,
    /// or a link's carrier changed. Within [`Wire::heard_within`] of it, a
    /// member of the shorter interval may count a partner silent that has
    /// not spoken yet.
    waits_from: [u64; 2],
}

/// What happens to the pair at a moment of its history.
#[derive(Debug, Clone, Copy)]
enum Event {
    /// A way cut or mended.
    Way { way: usize, carries: bool },
    /// A member's group's link lost or got its carrier.
    Carrier { member: usize, up: bool },
    /// A member's health.
    Health { member: usize, healthy: bool },
    /// A member stopped and started again.
    Restart { member: usize },
}

impl Wire {
    fn new() -> Self {
        Self::of([pair(Member::A, 1), pair(Member::B, 1)])
    }

    /// Two members of `configurations`, started.
    fn of(configurations: [Configuration; 2]) -> Self {
        let heard_within = configurations
            .iter()
            .map(|configuration| u64::from(configuration.interval.centiseconds()) * 10)
            .max()
            .unwrap_or(1_000);
        let mut wire = Self {
            members: configurations.map(|configuration| Router::new(configuration).expect("runs")),
            carries: [true; 2],
            now: 0,
            history: Vec::new(),
            carried_since: Some(0),
            usurped: Vec::new(),
            heard_within,
            waits_from: [0; 2],
        };
        for member in 0..2 {
            wire.step(member, Input::Start);
        }
        wire
    }

    /// `input` to `member` now, and what it asks carried out.
    fn step(&mut self, member: usize, input: Input) {
        let mut pending = vec![(member, input)];
        while let Some((member, input)) = pending.pop() {
            let now = at(self.now);
            let interval = self.members[member].configuration().interval;
            for output in self.members[member].step(input, now) {
                match output {
                    // Told at the teller's own interval.
                    Output::Tell(standing) => {
                        for _ in self.carries.iter().filter(|&&carries| carries) {
                            let told = LifeSign { standing, interval };
                            pending.push((1 - member, Input::Heard(told)));
                        }
                    }
                    Output::Became(state) => {
                        self.history.push((self.now, member, state));
                        let partner = &self.members[1 - member];
                        let heard = self
                            .carried_since
                            .is_some_and(|since| self.now >= since + self.heard_within)
                            && self.now >= self.waits_from[member] + self.heard_within;
                        if state == State::Active
                            && heard
                            && partner.state() == State::Active
                            && partner.priority() >= self.members[member].priority()
                        {
                            self.usurped.push((self.now, member));
                        }
                    }
                    Output::Announce { .. } | Output::Disagreed(_) => {}
                }
            }
        }
    }

    /// Time passes for `milliseconds`, each member woken at its deadline.
    fn run(&mut self, milliseconds: u64) {
        let end = self.now + milliseconds;
        loop {
            let next = self
                .members
                .iter()
                .filter_map(Router::deadline)
                // The millisecond the deadline falls in, rounded up: woken
                // before it, a member does nothing and asks again.
                .map(|deadline| u64::try_from(deadline.as_micros().div_ceil(1_000)).expect("short"))
                .min()
                // None waits for anything: time passes to the end.
                .map_or(end + 1, |next| next.max(self.now));
            if next > end {
                self.now = end;
                return;
            }
            self.now = next;
            for member in 0..2 {
                if self.members[member]
                    .deadline()
                    .is_some_and(|deadline| deadline <= at(self.now))
                {
                    self.step(member, Input::Woken);
                }
            }
        }
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::Way { way, carries } => {
                let carried = self.carries.contains(&true);
                self.carries[way] = carries;
                self.carried_since = match (carried, self.carries.contains(&true)) {
                    (_, false) => None,
                    (false, true) => Some(self.now),
                    (true, true) => self.carried_since,
                };
            }
            Event::Carrier { member, up } => {
                self.waits_from[member] = self.now;
                self.step(member, Input::Carrier { link: LAN, up });
            }
            Event::Health { member, healthy } => self.step(member, Input::Health(healthy)),
            Event::Restart { member } => {
                self.waits_from[member] = self.now;
                self.step(member, Input::Stop);
                self.step(member, Input::Start);
            }
        }
    }

    fn active(&self) -> usize {
        self.members
            .iter()
            .filter(|member| member.state() == State::Active)
            .count()
    }

    /// How often `member` took over since the history's `from`th entry.
    fn took_over(&self, from: usize, member: usize) -> usize {
        self.history[from..]
            .iter()
            .filter(|(_, who, state)| *who == member && *state == State::Active)
            .count()
    }
}

/// What settles a pair: longer than any member's down interval twice.
const SETTLE: u64 = 10_000;

fn event() -> impl Strategy<Value = Event> {
    prop_oneof![
        (0usize..2, any::<bool>()).prop_map(|(way, carries)| Event::Way { way, carries }),
        (0usize..2, any::<bool>()).prop_map(|(member, up)| Event::Carrier { member, up }),
        (0usize..2, any::<bool>()).prop_map(|(member, healthy)| Event::Health { member, healthy }),
        (0usize..2).prop_map(|member| Event::Restart { member }),
    ]
}

/// Verifies: REQ-NET-858. Technique: scenario. Oracle: specification
/// (RFC 9568 section 6.4: the higher priority is active).
#[test]
fn the_pair_settles_on_its_primary() {
    let mut wire = Wire::new();
    wire.run(SETTLE);
    assert_eq!(wire.members[0].state(), State::Active);
    assert_eq!(wire.members[1].state(), State::Backup);
}

/// Verifies: REQ-NET-484. Technique: fault-injection. Oracle:
/// specification (Q-378: a partner heard on one way is alive).
#[test]
fn either_way_lost_alone_splits_no_brain() {
    for way in 0..2 {
        let mut wire = Wire::new();
        wire.run(SETTLE);
        wire.apply(Event::Way {
            way,
            carries: false,
        });
        wire.run(6 * SETTLE);
        assert_eq!(wire.members[0].state(), State::Active, "{way}");
        assert_eq!(wire.members[1].state(), State::Backup, "{way}");
    }
}

/// Verifies: REQ-NET-858. Technique: scenario. Oracle: specification
/// (RFC 9568 section 6.4.2: a leaving partner followed after the skew).
#[test]
fn a_partner_that_stops_hands_over_within_the_skew() {
    let mut wire = Wire::new();
    wire.run(SETTLE);
    let left = wire.now;
    wire.step(0, Input::Stop);
    wire.run(SETTLE);
    let (when, member, state) = *wire.history.last().expect("a change");
    assert_eq!((member, state), (1, State::Active));
    let took = at(when - left);
    assert!(
        took <= router::skew(PRIORITY_B, Interval::SECOND) + at(1),
        "{took:?}"
    );
}

/// Verifies: REQ-NET-854. Technique: scenario. Oracle: specification
/// (decision 0151: an ineligible member hands over, and takes back
/// once eligible for its preemption delay).
#[test]
fn a_member_that_falls_ill_hands_over_and_takes_back_once_well() {
    let mut wire = Wire::new();
    wire.run(SETTLE);
    wire.apply(Event::Health {
        member: 0,
        healthy: false,
    });
    wire.run(SETTLE);
    assert_eq!(wire.members[1].state(), State::Active);
    assert_eq!(wire.members[0].state(), State::Backup);
    wire.apply(Event::Health {
        member: 0,
        healthy: true,
    });
    // Well again, a waits out its preemption delay before it takes back.
    wire.run(SETTLE / 2);
    assert_eq!(wire.members[1].state(), State::Active);
    wire.run(SETTLE);
    assert_eq!(wire.members[0].state(), State::Active);
    assert_eq!(wire.members[1].state(), State::Backup);
}

/// Verifies: REQ-NET-854. Technique: scenario. Oracle: specification
/// (decision 0151: a carrier that flaps moves the pair once, and back once
/// it holds for the delay).
#[test]
fn a_flapping_carrier_moves_the_pair_once_and_back_once_it_holds() {
    let mut wire = Wire::new();
    wire.run(SETTLE);
    let settled = wire.history.len();
    // a's group's link bounces every five seconds, a bad cable's way.
    for _ in 0..6 {
        wire.apply(Event::Carrier {
            member: 0,
            up: false,
        });
        wire.run(5_000);
        wire.apply(Event::Carrier {
            member: 0,
            up: true,
        });
        wire.run(5_000);
    }
    assert_eq!(wire.took_over(settled, 1), 1, "{:?}", wire.history);
    assert_eq!(wire.took_over(settled, 0), 0, "{:?}", wire.history);
    assert_eq!(wire.members[1].state(), State::Active);
    // The carrier steady: a takes back once, its delay over.
    wire.run(2 * SETTLE);
    assert_eq!(wire.took_over(settled, 0), 1, "{:?}", wire.history);
    assert_eq!(wire.members[0].state(), State::Active);
    assert_eq!(wire.members[1].state(), State::Backup);
}

/// Verifies: REQ-NET-484. Technique: fault-injection. Oracle:
/// specification (RFC 9568 section 9: a true split cannot be told from a
/// dead partner; one way mended makes one active again).
#[test]
fn a_true_split_makes_both_active_and_a_mended_way_one_again() {
    let mut wire = Wire::new();
    wire.run(SETTLE);
    for way in 0..2 {
        wire.apply(Event::Way {
            way,
            carries: false,
        });
    }
    wire.run(SETTLE);
    assert_eq!(
        wire.active(),
        2,
        "a split cannot be told from a dead partner"
    );
    wire.apply(Event::Way {
        way: 1,
        carries: true,
    });
    wire.run(SETTLE);
    assert_eq!(wire.members[0].state(), State::Active);
    assert_eq!(wire.members[1].state(), State::Backup);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NET-484. Technique: property. Oracle: invariant (one
    /// active member wherever one way connects two eligible members).
    #[test]
    fn wherever_one_way_connects_the_pair_one_member_is_active(
        events in proptest::collection::vec((event(), 0u64..8_000), 0..24),
        mend in 0usize..2,
    ) {
        let mut wire = Wire::new();
        for (event, pause) in events {
            wire.apply(event);
            wire.run(pause);
        }
        // Whatever happened: both healthy again, their groups' links with
        // carrier, and one way mended at least.
        for member in 0..2 {
            wire.apply(Event::Health { member, healthy: true });
            wire.apply(Event::Carrier { member, up: true });
        }
        wire.apply(Event::Way { way: mend, carries: true });
        wire.run(3 * SETTLE);
        prop_assert_eq!(wire.active(), 1, "{:?}", wire.history);
        // Nor did a member, at any moment, take over from an active partner
        // it heard that said a priority as high as its own or higher: an
        // ineligible member from an ineligible one, say.
        prop_assert_eq!(&wire.usurped, &Vec::new(), "{:?}", wire.history);
        // And the primary holds, its preemption delay long over.
        prop_assert_eq!(wire.members[0].state(), State::Active);
    }

    /// Verifies: REQ-NET-484, REQ-NET-858. Technique: property. Oracle:
    /// specification (RFC 9568 section 6.4.2: a backup takes over the down
    /// interval after its active partner's last word, whichever way it
    /// came on). A dead partner says nothing more on any way: the router
    /// reads no way's carrier, so a death that drops the link of the
    /// members' own with it is the same history.
    #[test]
    fn a_partner_that_dies_is_followed_within_the_down_interval_of_its_last_word(
        alive in 1u64..30,
        offset in 0u64..1_000,
    ) {
        let mut router = started(Member::B);
        let mut last = Duration::ZERO;
        for interval in 0..alive {
            last = at(interval * 1_000 + offset);
            woken_until(&mut router, last);
            router.step(sign(Standing::Active(PRIORITY_A)), last);
        }
        let followed = last + router::down_interval(PRIORITY_B, Interval::SECOND);
        let mut became = None;
        while became.is_none() {
            let deadline = router.deadline().expect("a backup's wait");
            prop_assert!(deadline <= followed);
            if router.step(Input::Woken, deadline).contains(&Output::Became(State::Active)) {
                became = Some(deadline);
            }
        }
        prop_assert_eq!(became, Some(followed));
    }

    /// Verifies: REQ-NET-857. Technique: property. Oracle: equivalence
    /// (a priority the configuration does not give the partner is said,
    /// and moves the member as it moves one whose configuration gives it).
    #[test]
    fn a_priority_the_members_disagree_on_moves_a_member_as_an_agreed_one(
        partner in (2u8..=254).prop_map(priority),
        standing in 0u8..3,
        is_active in any::<bool>(),
        moment in 5_000u64..20_000,
    ) {
        prop_assume!(partner != PRIORITY_A && partner != PRIORITY_B);
        let standing = match standing {
            0 => Standing::Backup(partner),
            1 => Standing::Active(partner),
            _ => Standing::Leaving,
        };
        let mut agreed = pair(Member::B, 1);
        agreed.partner = partner;
        let mut twin = Router::new(agreed).expect("runs");
        twin.step(Input::Start, at(0));
        let mut router = started(Member::B);
        if is_active {
            router = active(Member::B);
            took_over_at(&mut twin);
        }
        woken_until(&mut router, at(moment));
        woken_until(&mut twin, at(moment));
        let out = router.step(sign(standing), at(moment));
        let expected = twin.step(sign(standing), at(moment));
        let rest = match out.split_first() {
            Some((Output::Disagreed(Disagreement::Priority(said)), rest)) => {
                prop_assert_eq!(*said, partner);
                rest
            }
            _ => &out[..],
        };
        // Said for a standing with a priority, and only for one.
        let said = usize::from(standing != Standing::Leaving);
        prop_assert_eq!(out.len() - rest.len(), said);
        prop_assert_eq!(rest, &expected[..]);
        prop_assert_eq!(router.state(), twin.state());
        prop_assert_eq!(router.deadline(), twin.deadline());
        prop_assert_eq!(took_over_at(&mut router), took_over_at(&mut twin));
    }

    /// Verifies: REQ-NET-857, REQ-NET-484. Technique: property. Oracle:
    /// invariant (two members whose configurations disagree on the
    /// numbers -- priorities and intervals -- but not on which is the
    /// higher, as while one is updated before the other: one active
    /// wherever a way connects them, and no member taking over from an
    /// active partner it hears say as high a priority or higher).
    #[test]
    fn members_that_disagree_on_the_numbers_keep_one_active(
        primary in 101u8..=254,
        secondary in 2u8..=100,
        believed_secondary in 2u8..=253,
        believed_primary in 3u8..=254,
        intervals in (0usize..3, 0usize..3),
        events in proptest::collection::vec((event(), 0u64..20_000), 0..16),
        mend in 0usize..2,
    ) {
        let centiseconds = [100, 200, 400];
        let interval = |at: usize| Interval::new(centiseconds[at]).expect("an interval");
        let configurations = [
            Configuration {
                priority: priority(primary),
                partner: priority(believed_secondary.min(primary - 1)),
                interval: interval(intervals.0),
                preemption_delay: PREEMPTION_DELAY,
                links: 1,
            },
            Configuration {
                priority: priority(secondary),
                partner: priority(believed_primary.max(secondary + 1)),
                interval: interval(intervals.1),
                preemption_delay: PREEMPTION_DELAY,
                links: 1,
            },
        ];
        let mut wire = Wire::of(configurations);
        for (event, pause) in events {
            wire.apply(event);
            wire.run(pause);
        }
        for member in 0..2 {
            wire.apply(Event::Health { member, healthy: true });
            wire.apply(Event::Carrier { member, up: true });
        }
        wire.apply(Event::Way { way: mend, carries: true });
        // Longer than the longest preemption delay and down interval.
        wire.run(12 * SETTLE);
        prop_assert_eq!(wire.active(), 1, "{:?}", wire.history);
        prop_assert_eq!(wire.members[0].state(), State::Active);
        prop_assert_eq!(&wire.usurped, &Vec::new(), "{:?}", wire.history);
    }

    /// Verifies: REQ-NET-856, REQ-NET-858. Technique: property.
    /// Oracle: invariant (a member tells only its own standing: active only
    /// while active, its own priority or the ineligible one, leaving only
    /// as it stops from active; it announces only while active).
    #[test]
    fn a_member_tells_only_what_it_may(
        events in proptest::collection::vec((event(), 0u64..4_000, any::<u8>()), 0..32),
    ) {
        let mut router = Router::new(pair(Member::A, 1)).expect("runs");
        let mut now = 0;
        router.step(Input::Start, at(now));
        for (event, pause, heard) in events {
            let input = match event {
                Event::Way { carries, .. } => sign(if carries {
                    Standing::Active(PRIORITY_B)
                } else {
                    Standing::Leaving
                }),
                Event::Carrier { up, .. } => Input::Carrier { link: LAN, up },
                Event::Health { healthy, .. } => Input::Health(healthy),
                Event::Restart { .. } => {
                    if heard % 2 == 0 { Input::Stop } else { sign(Standing::Active(Priority::INELIGIBLE)) }
                }
            };
            now += pause;
            let mut state = router.state();
            for (input, outputs) in [
                (input, router.step(input, at(now))),
                (Input::Woken, router.step(Input::Woken, at(now))),
            ] {
                for output in outputs {
                    match output {
                        Output::Became(became) => state = became,
                        Output::Tell(Standing::Active(priority)) => {
                            prop_assert_eq!(state, State::Active, "after {:?}", input);
                            prop_assert!(priority == PRIORITY_A || priority == Priority::INELIGIBLE);
                        }
                        Output::Tell(Standing::Backup(priority)) => {
                            prop_assert_eq!(state, State::Backup, "after {:?}", input);
                            prop_assert!(priority == PRIORITY_A || priority == Priority::INELIGIBLE);
                        }
                        Output::Tell(Standing::Leaving) => {
                            prop_assert_eq!(input, Input::Stop);
                            prop_assert_eq!(state, State::Active);
                        }
                        Output::Announce { .. } => {
                            prop_assert_eq!(state, State::Active, "announced after {:?}", input);
                        }
                        Output::Disagreed(_) => {}
                    }
                }
            }
            if router.state() == State::Initialise {
                router.step(Input::Start, at(now));
            }
        }
    }
}
