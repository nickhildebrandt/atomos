// SPDX-License-Identifier: Apache-2.0

//! A member's virtual routers: RFC 9568's state machine as section 6.4
//! writes it -- the timers of section 6.1 to the microsecond, a priority of
//! nought, preemption -- and where decision 0151 departs from it: the
//! interval configured and not learned, a tie broken by the configured
//! priorities, a nought answered for its group alone. Q-378's two ways, a
//! member's eligibility, and every advertisement it does not take, each
//! said.
//!
//! Then two members on a wire of two ways, the router of each run as a
//! machine would run it: the time on the clock, each woken at its
//! deadline, what one sends heard by the other on every way that carries
//! it. Property tests drive the pair through any history of cut ways,
//! failed health, stops and starts and hold it to what the pair promises:
//! one active member wherever one way connects them -- the link of their
//! own lost, the shared link lost, a stranger's advertisements --, and two
//! only where nothing does, which is what VRRP cannot tell from a dead
//! partner.

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_vrrp::advertisement::{Advertisement, Interval};
use atomos_vrrp::packet::Heard;
use atomos_vrrp::router::{
    self, Configuration, Discard, Error, Group, INELIGIBLE, Input, Link, Output, PREEMPTION_DELAY,
    Router, State,
};
use proptest::prelude::*;

use common::{
    ID, LAN, LAN_A, LAN_B, Member, PAIR, PAIR_A, PAIR_B, PRIORITY_A, PRIORITY_B, STRANGER, VIRTUAL,
    advertisement, pair,
};

/// The moment `milliseconds` after the boot.
fn at(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

/// A started member of the lab's pair, with the link of their own.
fn started(member: Member) -> Router {
    let mut router = Router::new(pair(member, true)).expect("the lab's configuration runs");
    assert_eq!(
        router.step(Input::Start, at(0)),
        [Output::Became(State::Backup)]
    );
    router
}

/// What `member`'s partner sends at `priority` on `link`, as heard.
fn from_partner(member: Member, link: usize, priority: u8) -> Input {
    let source = match (member, link) {
        (Member::A, LAN) => LAN_B,
        (Member::A, _) => PAIR_B,
        (Member::B, LAN) => LAN_A,
        (Member::B, _) => PAIR_A,
    };
    Input::Heard {
        link,
        heard: Heard {
            source,
            advertisement: advertisement(ID, priority, &[VIRTUAL]),
        },
    }
}

/// The advertisement a member of `priority` sends on `link`.
fn advertised(link: usize, priority: u8) -> Output {
    Output::Advertise {
        link,
        advertisement: advertisement(ID, priority, &[VIRTUAL]),
    }
}

/// An active member a, made so by waiting out its partner's silence.
fn active_a() -> Router {
    let mut router = started(Member::A);
    let down = router::down_interval(PRIORITY_A, Interval::SECOND);
    let out = router.step(Input::Woken, down);
    assert_eq!(out[0], Output::Became(State::Active));
    router
}

mod configuration {
    use super::*;

    /// The lab's configuration of a, changed by `change`, checked.
    fn checked(change: impl FnOnce(&mut Configuration)) -> Result<(), Error> {
        let mut configuration = pair(Member::A, true);
        change(&mut configuration);
        configuration.check()
    }

    #[test]
    fn the_lab_s_configuration_runs() {
        assert_eq!(checked(|_| {}), Ok(()));
        assert!(Router::new(pair(Member::B, false)).is_ok());
    }

    #[test]
    fn a_member_s_priority_is_two_to_254_its_partner_s_alike() {
        for priority in [0, 1, 255] {
            assert_eq!(
                checked(|c| c.priority = priority),
                Err(Error::Priority(priority))
            );
            assert_eq!(
                checked(|c| c.peer.priority = priority),
                Err(Error::Priority(priority))
            );
        }
        assert_eq!(checked(|c| c.priority = 2), Ok(()));
        assert_eq!(checked(|c| c.priority = 254), Ok(()));
    }

    #[test]
    fn a_partner_has_an_address_on_every_link() {
        assert_eq!(
            checked(|c| {
                c.peer.addresses.pop();
            }),
            Err(Error::PeerAddresses(1, 2))
        );
    }

    #[test]
    fn the_members_share_no_address_on_a_link() {
        assert_eq!(
            checked(|c| c.peer.addresses[LAN] = LAN_A),
            Err(Error::Shared(LAN_A))
        );
        assert_eq!(
            checked(|c| c.peer.addresses[PAIR] = PAIR_A),
            Err(Error::Shared(PAIR_A))
        );
    }

    #[test]
    fn the_members_share_no_priority() {
        assert_eq!(
            checked(|c| c.peer.priority = PRIORITY_A),
            Err(Error::Tie(PRIORITY_A))
        );
    }

    #[test]
    fn a_virtual_address_is_no_member_s_own_on_its_link() {
        for own in [LAN_A, LAN_B] {
            assert_eq!(
                checked(|c| c.groups[0].addresses.push(own)),
                Err(Error::Owned(own))
            );
        }
        // A member's address on another link is no address of this one.
        assert_eq!(checked(|c| c.groups[0].addresses.push(PAIR_A)), Ok(()));
    }

    #[test]
    fn a_virtual_address_is_held_once() {
        assert_eq!(
            checked(|c| c.groups[0].addresses.push(VIRTUAL)),
            Err(Error::Repeated(VIRTUAL))
        );
        let mut configuration = two_groups(Member::A);
        configuration.groups[1].addresses.push(VIRTUAL);
        assert_eq!(configuration.check(), Err(Error::Repeated(VIRTUAL)));
    }

    #[test]
    fn every_link_named_is_there() {
        assert_eq!(checked(|c| c.dedicated = Some(2)), Err(Error::Link(2, 2)));
        assert_eq!(checked(|c| c.groups[0].link = 5), Err(Error::Link(5, 2)));
    }

    #[test]
    fn a_member_is_a_member_of_one_virtual_router_at_least() {
        assert_eq!(checked(|c| c.groups.clear()), Err(Error::Empty));
    }

    #[test]
    fn a_virtual_router_s_id_is_one_to_255_and_once() {
        assert_eq!(checked(|c| c.groups[0].id = 0), Err(Error::Id(0)));
        assert_eq!(
            checked(|c| c.groups.push(c.groups[0].clone())),
            Err(Error::Id(ID))
        );
    }

    #[test]
    fn a_virtual_router_holds_one_to_255_addresses() {
        assert_eq!(
            checked(|c| c.groups[0].addresses.clear()),
            Err(Error::Addresses(ID, 0))
        );
        assert_eq!(
            checked(|c| {
                c.groups[0].addresses = (0..256u32)
                    .map(|n| Ipv4Addr::from_bits(0x0a00_0000 + n))
                    .collect();
            }),
            Err(Error::Addresses(ID, 256))
        );
    }

    #[test]
    fn the_link_of_the_members_own_carries_no_group() {
        assert_eq!(
            checked(|c| c.groups[0].link = PAIR),
            Err(Error::Dedicated(ID))
        );
    }

    #[test]
    fn a_configuration_that_cannot_run_makes_no_router() {
        let mut configuration = pair(Member::A, true);
        configuration.groups.clear();
        assert_eq!(Router::new(configuration).err(), Some(Error::Empty));
    }

    #[test]
    fn every_refusal_says_what_it_found() {
        for (error, said) in [
            (
                Error::Priority(255),
                "a priority of 255, where a member's is 2 to 254: 0 is a leaving active router's, \
                 1 an ineligible member's and 255 an owner's of the addresses (RFC 9568, section \
                 5.2.4)",
            ),
            (
                Error::Tie(150),
                "the priority 150 for both members, where each member's is its own: a tie would \
                 be broken by addresses, which differ from link to link",
            ),
            (Error::Link(3, 2), "link 3 named, where 2 are configured"),
            (
                Error::PeerAddresses(1, 2),
                "a partner with 1 addresses, where 2 links are configured",
            ),
            (
                Error::Shared(LAN_A),
                "192.0.2.2 is both members' address on one link",
            ),
            (Error::Empty, "no virtual router to be a member of"),
            (
                Error::Id(0),
                "the virtual router's id 0, which is 1 to 255 and once in a configuration",
            ),
            (
                Error::Addresses(7, 0),
                "the virtual router 7 with 0 addresses, where it holds 1 to 255",
            ),
            (
                Error::Dedicated(7),
                "the virtual router 7 on the link of the members' own, which carries no group",
            ),
            (
                Error::Owned(LAN_B),
                "192.0.2.3 is a virtual address and a member's own on its link: the active member \
                 would hold its partner's address",
            ),
            (
                Error::Repeated(VIRTUAL),
                "192.0.2.1 is held twice: a virtual address belongs to one virtual router, once",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
    }
}

mod timers {
    use super::*;

    #[test]
    fn the_skew_and_the_down_interval_are_section_6_1_s_to_the_microsecond() {
        // (256 - 100) * 100 cs / 256 = 60.9375 cs.
        assert_eq!(
            router::skew(100, Interval::SECOND),
            Duration::from_micros(609_375)
        );
        assert_eq!(
            router::down_interval(100, Interval::SECOND),
            Duration::from_micros(3_609_375)
        );
        assert_eq!(
            router::skew(254, Interval::SECOND),
            Duration::from_micros(7_812)
        );
        assert_eq!(
            router::skew(1, Interval::LONGEST),
            Duration::from_micros(255 * 4_095 * 10_000 / 256)
        );
    }

    #[test]
    fn a_member_not_started_waits_for_nothing() {
        let mut router = Router::new(pair(Member::A, true)).expect("runs");
        assert_eq!(router.state(), State::Initialise);
        assert_eq!(router.deadline(), None);
        assert_eq!(router.step(Input::Woken, at(10_000)), []);
        assert_eq!(router.configuration(), &pair(Member::A, true));
    }

    #[test]
    fn a_started_member_waits_the_down_interval_and_then_takes_over() {
        let mut router = started(Member::A);
        let down = router::down_interval(PRIORITY_A, Interval::SECOND);
        assert_eq!(router.deadline(), Some(down));
        assert_eq!(router.step(Input::Woken, down.saturating_sub(at(1))), []);
        assert_eq!(router.state(), State::Backup);
        assert_eq!(
            router.step(Input::Woken, down),
            [
                Output::Became(State::Active),
                advertised(LAN, PRIORITY_A),
                advertised(PAIR, PRIORITY_A),
                Output::Announce { group: 0 },
            ]
        );
        assert_eq!(router.deadline(), Some(down + at(1_000)));
    }

    #[test]
    fn an_active_member_advertises_every_interval_on_every_way() {
        let mut router = active_a();
        let next = router.deadline().expect("an active member's timer");
        assert_eq!(router.step(Input::Woken, next.saturating_sub(at(1))), []);
        assert_eq!(
            router.step(Input::Woken, next),
            [advertised(LAN, PRIORITY_A), advertised(PAIR, PRIORITY_A)]
        );
        assert_eq!(router.deadline(), Some(next + at(1_000)));
    }

    #[test]
    fn a_state_s_word_is_the_rfc_s_in_british_english() {
        assert_eq!(State::Initialise.word(), "initialise");
        assert_eq!(State::Backup.word(), "backup");
        assert_eq!(State::Active.word(), "active");
    }
}

mod two_ways {
    use super::*;

    #[test]
    fn a_backup_that_hears_its_partner_on_the_link_of_their_own_never_takes_over() {
        let mut router = started(Member::B);
        for second in 0..60 {
            let now = at(second * 1_000);
            router.step(from_partner(Member::B, PAIR, PRIORITY_A), now);
            router.step(Input::Woken, now + at(999));
            assert_eq!(router.state(), State::Backup);
        }
    }

    #[test]
    fn while_the_link_of_their_own_has_carrier_a_shared_link_keeps_nobody_alive() {
        // What the shared link carries -- the partner's, or a stranger's in
        // its name -- keeps no backup from taking over from a partner
        // silent on the link of their own.
        let mut router = started(Member::B);
        let down = router::down_interval(PRIORITY_B, Interval::SECOND);
        for second in 0..3 {
            router.step(from_partner(Member::B, LAN, PRIORITY_A), at(second * 1_000));
        }
        assert_eq!(router.deadline(), Some(down));
        router.step(from_partner(Member::B, LAN, PRIORITY_A), at(3_000));
        assert_eq!(
            router.step(Input::Woken, down)[0],
            Output::Became(State::Active)
        );
    }

    #[test]
    fn without_carrier_on_the_link_of_their_own_a_shared_link_keeps_the_partner_alive() {
        let mut router = started(Member::B);
        router.step(
            Input::Carrier {
                link: PAIR,
                up: false,
            },
            at(0),
        );
        for second in 0..60 {
            let now = at(second * 1_000);
            router.step(from_partner(Member::B, LAN, PRIORITY_A), now);
            router.step(Input::Woken, now + at(999));
            assert_eq!(router.state(), State::Backup);
        }
    }

    #[test]
    fn a_backup_takes_over_once_its_partner_is_silent_on_both_ways() {
        let mut router = started(Member::B);
        router.step(from_partner(Member::B, LAN, PRIORITY_A), at(1_000));
        router.step(from_partner(Member::B, PAIR, PRIORITY_A), at(2_000));
        // The last way heard decides.
        let silent = at(2_000) + router::down_interval(PRIORITY_B, Interval::SECOND);
        assert_eq!(router.deadline(), Some(silent));
        assert_eq!(router.step(Input::Woken, silent.saturating_sub(at(1))), []);
        assert_eq!(
            router.step(Input::Woken, silent)[0],
            Output::Became(State::Active)
        );
    }

    #[test]
    fn a_partner_that_leaves_on_both_ways_is_followed_after_the_skew_alone() {
        let mut router = started(Member::B);
        router.step(from_partner(Member::B, LAN, 0), at(1_000));
        router.step(from_partner(Member::B, PAIR, 0), at(1_000));
        let skew = router::skew(PRIORITY_B, Interval::SECOND);
        assert_eq!(router.deadline(), Some(at(1_000) + skew));
        assert_eq!(
            router.step(Input::Woken, at(1_000) + skew),
            [
                Output::Became(State::Active),
                advertised(LAN, PRIORITY_B),
                advertised(PAIR, PRIORITY_B),
                Output::Announce { group: 0 },
            ]
        );
    }

    #[test]
    fn a_leaving_forged_on_the_shared_link_alone_moves_nothing() {
        let mut router = started(Member::B);
        for second in 0..30 {
            let now = at(second * 1_000);
            router.step(from_partner(Member::B, PAIR, PRIORITY_A), now);
            router.step(from_partner(Member::B, LAN, 0), now);
            router.step(Input::Woken, now + at(999));
            assert_eq!(router.state(), State::Backup);
        }
    }

    #[test]
    fn a_way_without_carrier_counts_as_silent() {
        let mut router = started(Member::B);
        router.step(from_partner(Member::B, LAN, PRIORITY_A), at(1_000));
        router.step(from_partner(Member::B, PAIR, PRIORITY_A), at(1_000));
        router.step(
            Input::Carrier {
                link: PAIR,
                up: false,
            },
            at(1_500),
        );
        // The shared link's wait alone is left.
        router.step(from_partner(Member::B, LAN, PRIORITY_A), at(2_000));
        let silent = at(2_000) + router::down_interval(PRIORITY_B, Interval::SECOND);
        assert_eq!(router.deadline(), Some(silent));
        assert_eq!(
            router.step(Input::Woken, silent)[0],
            Output::Became(State::Active)
        );
    }

    #[test]
    fn a_way_that_comes_back_is_given_its_whole_wait() {
        let mut router = started(Member::B);
        router.step(
            Input::Carrier {
                link: PAIR,
                up: false,
            },
            at(0),
        );
        router.step(from_partner(Member::B, LAN, PRIORITY_A), at(1_000));
        router.step(
            Input::Carrier {
                link: PAIR,
                up: true,
            },
            at(3_000),
        );
        let back = at(3_000) + router::down_interval(PRIORITY_B, Interval::SECOND);
        assert_eq!(router.deadline(), Some(back));
        let lan_silent = at(1_000) + router::down_interval(PRIORITY_B, Interval::SECOND);
        assert_eq!(router.step(Input::Woken, lan_silent), []);
        assert_eq!(
            router.step(Input::Woken, back)[0],
            Output::Became(State::Active)
        );
    }

    #[test]
    fn a_backup_without_carrier_on_its_groups_links_takes_over_nothing() {
        let mut router = started(Member::B);
        router.step(
            Input::Carrier {
                link: LAN,
                up: false,
            },
            at(0),
        );
        // The link of their own, with carrier, carries no group to serve.
        assert_eq!(router.deadline(), None);
        assert_eq!(router.step(Input::Woken, at(60_000)), []);
        router.step(
            Input::Carrier {
                link: PAIR,
                up: false,
            },
            at(61_000),
        );
        assert_eq!(router.deadline(), None);
        assert_eq!(router.step(Input::Woken, at(62_000)), []);
        assert_eq!(router.state(), State::Backup);
        // Back, the group's link is given its whole wait to hear the
        // partner on.
        router.step(
            Input::Carrier {
                link: LAN,
                up: true,
            },
            at(70_000),
        );
        let back = at(70_000) + router::down_interval(PRIORITY_B, Interval::SECOND);
        assert_eq!(router.deadline(), Some(back));
        assert_eq!(router.step(Input::Woken, back.saturating_sub(at(1))), []);
        assert_eq!(
            router.step(Input::Woken, back),
            [
                Output::Became(State::Active),
                advertised(LAN, PRIORITY_B),
                Output::Announce { group: 0 },
            ]
        );
    }

    #[test]
    fn an_active_member_steps_down_for_a_higher_priority_on_the_link_of_their_own() {
        let mut router = active_a();
        router.step(Input::Health(false), at(5_000));
        assert_eq!(router.priority(), INELIGIBLE);
        let out = router.step(from_partner(Member::A, PAIR, PRIORITY_B), at(5_100));
        assert_eq!(out, [Output::Became(State::Backup)]);
        assert_eq!(
            router.deadline(),
            Some(at(5_100) + router::down_interval(INELIGIBLE, Interval::SECOND))
        );
    }

    #[test]
    fn a_higher_priority_on_the_shared_link_alone_is_said_and_changes_nothing() {
        let mut router = active_a();
        router.step(Input::Health(false), at(5_000));
        let out = router.step(from_partner(Member::A, LAN, PRIORITY_B), at(5_100));
        assert_eq!(
            out,
            [Output::Discarded {
                link: LAN,
                source: LAN_B,
                reason: Discard::Unconfirmed,
            }]
        );
        assert_eq!(router.state(), State::Active);
    }

    /// `router`, active, hearing its partner's `priority` on the shared
    /// link every second from `from`: nothing until the higher priority
    /// has been heard over [`router::CHALLENGE`] intervals, then a step
    /// down.
    fn challenged_for_three_intervals(router: &mut Router, from: u64, priority: u8) {
        for second in 0..u64::from(router::CHALLENGE) {
            let now = at(from + second * 1_000);
            assert_eq!(
                router.step(from_partner(Member::A, LAN, priority), now),
                [],
                "{now:?}"
            );
            assert_eq!(router.state(), State::Active);
        }
        let now = at(from + u64::from(router::CHALLENGE) * 1_000);
        assert_eq!(
            router.step(from_partner(Member::A, LAN, priority), now),
            [Output::Became(State::Backup)]
        );
    }

    #[test]
    fn without_carrier_on_the_link_of_their_own_the_shared_link_decides_over_the_challenge() {
        let mut router = active_a();
        router.step(Input::Health(false), at(5_000));
        router.step(
            Input::Carrier {
                link: PAIR,
                up: false,
            },
            at(5_050),
        );
        challenged_for_three_intervals(&mut router, 5_100, PRIORITY_B);
    }

    #[test]
    fn without_a_link_of_their_own_the_shared_link_decides_over_the_challenge() {
        let mut router = Router::new(pair(Member::A, false)).expect("runs");
        router.step(Input::Start, at(0));
        router.step(Input::Woken, at(10_000));
        assert_eq!(router.state(), State::Active);
        router.step(Input::Health(false), at(10_100));
        challenged_for_three_intervals(&mut router, 10_200, PRIORITY_B);
    }

    #[test]
    fn a_challenge_lapses_after_a_pause_and_starts_again() {
        let mut router = Router::new(pair(Member::A, false)).expect("runs");
        router.step(Input::Start, at(0));
        router.step(Input::Woken, at(10_000));
        router.step(Input::Health(false), at(10_100));
        // Heard for two intervals, then a pause longer than two.
        for now in [11_000, 12_000, 13_000] {
            assert_eq!(
                router.step(from_partner(Member::A, LAN, PRIORITY_B), at(now)),
                []
            );
        }
        // Past the lapse, a challenge starts anew.
        challenged_for_three_intervals(&mut router, 15_001, PRIORITY_B);
    }

    #[test]
    fn a_challenge_held_up_to_the_lapse_counts_on() {
        let mut router = Router::new(pair(Member::A, false)).expect("runs");
        router.step(Input::Start, at(0));
        router.step(Input::Woken, at(10_000));
        router.step(Input::Health(false), at(10_100));
        // Two intervals between each: one advertisement lost, every time.
        for now in [11_000, 13_000] {
            assert_eq!(
                router.step(from_partner(Member::A, LAN, PRIORITY_B), at(now)),
                []
            );
        }
        assert_eq!(
            router.step(from_partner(Member::A, LAN, PRIORITY_B), at(15_000)),
            [Output::Became(State::Backup)]
        );
    }

    #[test]
    fn the_advertisement_that_completes_a_challenge_may_come_a_moment_early() {
        let mut router = Router::new(pair(Member::A, false)).expect("runs");
        router.step(Input::Start, at(0));
        router.step(Input::Woken, at(10_000));
        router.step(Input::Health(false), at(10_100));
        for now in [11_000, 12_000, 13_000] {
            assert_eq!(
                router.step(from_partner(Member::A, LAN, PRIORITY_B), at(now)),
                []
            );
        }
        // Its sender's timer a few milliseconds early: the step down is not
        // put off for a whole interval.
        assert_eq!(
            router.step(from_partner(Member::A, LAN, PRIORITY_B), at(13_995)),
            [Output::Became(State::Backup)]
        );
    }

    #[test]
    fn a_challenge_is_never_decided_before_half_an_interval_short_of_its_intervals() {
        let mut router = Router::new(pair(Member::A, false)).expect("runs");
        router.step(Input::Start, at(0));
        router.step(Input::Woken, at(10_000));
        router.step(Input::Health(false), at(10_100));
        // However thick they come, a burst is no run of three intervals.
        for now in (11_000..13_500).step_by(50) {
            assert_eq!(
                router.step(from_partner(Member::A, LAN, PRIORITY_B), at(now)),
                [],
                "{now}"
            );
        }
        assert_eq!(
            router.step(from_partner(Member::A, LAN, PRIORITY_B), at(13_500)),
            [Output::Became(State::Backup)]
        );
        assert_eq!(router::challenge(Interval::SECOND), at(2_500));
    }

    #[test]
    fn a_new_active_term_starts_without_a_challenge() {
        let mut router = Router::new(pair(Member::A, false)).expect("runs");
        router.step(Input::Start, at(0));
        router.step(Input::Woken, at(10_000));
        router.step(Input::Health(false), at(10_100));
        challenged_for_three_intervals(&mut router, 11_000, PRIORITY_B);
        // Back to active by the partner's silence, an earlier challenge's
        // start counts for nothing.
        let deadline = router.deadline().expect("a backup's wait");
        assert_eq!(
            router.step(Input::Woken, deadline)[0],
            Output::Became(State::Active)
        );
        let now = deadline.as_millis();
        let now = u64::try_from(now).expect("short") + 100;
        challenged_for_three_intervals(&mut router, now, PRIORITY_B);
    }
}

mod rfc_9568 {
    use super::*;

    #[test]
    fn an_active_member_answers_a_leaving_at_once_and_keeps_its_interval() {
        let mut router = active_a();
        let deadline = router.deadline();
        let out = router.step(from_partner(Member::A, LAN, 0), at(4_000));
        assert_eq!(
            out,
            [advertised(LAN, PRIORITY_A), advertised(PAIR, PRIORITY_A)]
        );
        assert_eq!(router.deadline(), deadline);
    }

    #[test]
    fn an_active_member_keeps_its_place_before_a_lower_priority() {
        let mut router = active_a();
        let deadline = router.deadline();
        assert_eq!(
            router.step(from_partner(Member::A, PAIR, PRIORITY_B), at(4_000)),
            []
        );
        assert_eq!(router.state(), State::Active);
        assert_eq!(router.deadline(), deadline);
    }

    #[test]
    fn a_backup_preempts_a_lower_priority_once_its_delay_is_over() {
        let mut router = started(Member::A);
        let delay = Interval::SECOND.duration() * u32::from(PREEMPTION_DELAY);
        let down = router::down_interval(PRIORITY_A, Interval::SECOND);
        for second in 0..u64::from(PREEMPTION_DELAY) {
            let now = at(second * 1_000);
            for link in [LAN, PAIR] {
                router.step(from_partner(Member::A, link, PRIORITY_B), now);
            }
            // Held: the lower priority is waited for as a higher one.
            assert_eq!(router.deadline(), Some(now + down));
            assert_eq!(router.step(Input::Woken, now + at(999)), []);
        }
        // Eligible for its delay, it preempts the next advertisement after
        // its skew.
        for link in [LAN, PAIR] {
            router.step(from_partner(Member::A, link, PRIORITY_B), delay);
        }
        let skew = router::skew(PRIORITY_A, Interval::SECOND);
        assert_eq!(router.deadline(), Some(delay + skew));
        assert_eq!(
            router.step(Input::Woken, delay + skew)[0],
            Output::Became(State::Active)
        );
    }

    #[test]
    fn an_ineligible_active_member_is_followed_after_the_skew() {
        let mut router = started(Member::B);
        for second in 0..=10 {
            for link in [LAN, PAIR] {
                router.step(
                    from_partner(Member::B, link, PRIORITY_A),
                    at(second * 1_000),
                );
            }
        }
        // a's shared link lost: it says so on the link of their own alone,
        // which counts for every way.
        router.step(from_partner(Member::B, PAIR, INELIGIBLE), at(11_000));
        let skew = router::skew(PRIORITY_B, Interval::SECOND);
        assert_eq!(router.deadline(), Some(at(11_000) + skew));
        assert_eq!(
            router.step(Input::Woken, at(11_000) + skew)[0],
            Output::Became(State::Active)
        );
    }

    #[test]
    fn a_leaving_said_on_the_link_of_their_own_counts_for_every_way() {
        let mut router = started(Member::B);
        router.step(from_partner(Member::B, LAN, PRIORITY_A), at(1_000));
        router.step(from_partner(Member::B, PAIR, 0), at(1_100));
        let skew = router::skew(PRIORITY_B, Interval::SECOND);
        assert_eq!(router.deadline(), Some(at(1_100) + skew));
    }

    #[test]
    fn a_leaving_is_answered_once_a_skew() {
        let mut router = active_a();
        let skew = router::skew(PRIORITY_A, Interval::SECOND);
        let answer = [advertised(LAN, PRIORITY_A), advertised(PAIR, PRIORITY_A)];
        assert_eq!(
            router.step(from_partner(Member::A, LAN, 0), at(4_000)),
            answer
        );
        // A flood of forged noughts within the skew draws out nothing more.
        for millisecond in 1..218 {
            assert_eq!(
                router.step(from_partner(Member::A, LAN, 0), at(4_000 + millisecond)),
                [],
                "{millisecond}"
            );
        }
        assert_eq!(
            router.step(from_partner(Member::A, PAIR, 0), at(4_000) + skew),
            answer
        );
    }

    #[test]
    fn an_ineligible_tie_goes_to_the_higher_configured_priority() {
        let ill = |member| {
            let mut router = Router::new(pair(member, true)).expect("runs");
            router.step(Input::Start, at(0));
            router.step(Input::Woken, at(10_000));
            assert_eq!(router.state(), State::Active);
            router.step(Input::Health(false), at(10_050));
            router
        };
        // b, configured below a, gives way; a, above it, keeps its place.
        let mut b = ill(Member::B);
        assert_eq!(
            b.step(from_partner(Member::B, PAIR, INELIGIBLE), at(10_100)),
            [Output::Became(State::Backup)]
        );
        let mut a = ill(Member::A);
        assert_eq!(
            a.step(from_partner(Member::A, PAIR, INELIGIBLE), at(10_100)),
            []
        );
        assert_eq!(a.state(), State::Active);
    }

    #[test]
    fn a_member_that_stops_says_it_leaves_where_it_was_active() {
        let mut router = active_a();
        assert_eq!(
            router.step(Input::Stop, at(4_500)),
            [
                advertised(LAN, 0),
                advertised(PAIR, 0),
                Output::Became(State::Initialise),
            ]
        );
        assert_eq!(router.deadline(), None);
        assert_eq!(router.step(Input::Stop, at(4_600)), []);
        let mut backup = started(Member::B);
        assert_eq!(
            backup.step(Input::Stop, at(100)),
            [Output::Became(State::Initialise)]
        );
        assert_eq!(
            backup.step(Input::Start, at(200)),
            [Output::Became(State::Backup)]
        );
        assert_eq!(backup.step(Input::Start, at(300)), []);
    }

    #[test]
    fn a_member_not_started_takes_nothing_it_hears() {
        let mut router = Router::new(pair(Member::B, true)).expect("runs");
        assert_eq!(
            router.step(from_partner(Member::B, LAN, PRIORITY_A), at(0)),
            []
        );
        assert_eq!(router.state(), State::Initialise);
    }
}

mod eligibility {
    use super::*;

    #[test]
    fn an_active_member_that_falls_ill_says_so_at_once() {
        let mut router = active_a();
        assert!(router.eligible());
        assert_eq!(
            router.step(Input::Health(false), at(4_200)),
            [advertised(LAN, INELIGIBLE), advertised(PAIR, INELIGIBLE)]
        );
        assert!(!router.eligible());
        assert_eq!(router.deadline(), Some(at(5_200)));
        assert_eq!(router.step(Input::Health(false), at(4_300)), []);
        assert_eq!(
            router.step(Input::Health(true), at(4_400)),
            [advertised(LAN, PRIORITY_A), advertised(PAIR, PRIORITY_A)]
        );
    }

    #[test]
    fn a_group_s_link_without_carrier_makes_a_member_ineligible() {
        let mut router = active_a();
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: LAN,
                    up: false
                },
                at(4_200)
            ),
            [advertised(PAIR, INELIGIBLE)]
        );
        assert_eq!(router.priority(), INELIGIBLE);
        // Back, it says who holds the group there, and announces it.
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: LAN,
                    up: true
                },
                at(4_300)
            ),
            [
                advertised(LAN, PRIORITY_A),
                advertised(PAIR, PRIORITY_A),
                Output::Announce { group: 0 },
            ]
        );
    }

    #[test]
    fn a_link_back_without_a_change_of_priority_is_told_on_its_own_ways() {
        let mut router = active_a();
        router.step(Input::Health(false), at(4_100));
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: LAN,
                    up: false
                },
                at(4_200)
            ),
            []
        );
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: LAN,
                    up: true
                },
                at(4_300)
            ),
            [advertised(LAN, INELIGIBLE), Output::Announce { group: 0 }]
        );
    }

    #[test]
    fn the_link_of_their_own_back_is_told_who_holds_the_groups() {
        let mut router = active_a();
        router.step(
            Input::Carrier {
                link: PAIR,
                up: false,
            },
            at(4_200),
        );
        assert!(router.eligible(), "the link of their own carries no group");
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: PAIR,
                    up: true
                },
                at(4_300)
            ),
            [advertised(PAIR, PRIORITY_A)]
        );
    }

    #[test]
    fn a_carrier_said_twice_or_of_no_link_changes_nothing() {
        let mut router = active_a();
        assert_eq!(
            router.step(
                Input::Carrier {
                    link: LAN,
                    up: true
                },
                at(4_200)
            ),
            []
        );
        assert_eq!(
            router.step(Input::Carrier { link: 9, up: false }, at(4_200)),
            []
        );
        assert!(router.eligible());
        let mut idle = Router::new(pair(Member::A, true)).expect("runs");
        assert_eq!(
            idle.step(
                Input::Carrier {
                    link: LAN,
                    up: false
                },
                at(0)
            ),
            []
        );
        assert_eq!(
            idle.step(
                Input::Carrier {
                    link: LAN,
                    up: true
                },
                at(1)
            ),
            []
        );
    }

    #[test]
    fn an_ineligible_backup_takes_an_ineligible_active_member_s_advertisements() {
        let mut router = started(Member::B);
        router.step(Input::Health(false), at(0));
        router.step(from_partner(Member::B, LAN, INELIGIBLE), at(1_000));
        router.step(from_partner(Member::B, PAIR, INELIGIBLE), at(1_000));
        assert_eq!(
            router.deadline(),
            Some(at(1_000) + router::down_interval(INELIGIBLE, Interval::SECOND))
        );
    }
}

mod discarded {
    use super::*;

    /// What a started b says of `heard` on `link`.
    fn said_of(link: usize, heard: Heard) -> Vec<Output> {
        let mut router = started(Member::B);
        let deadline = router.deadline();
        let out = router.step(Input::Heard { link, heard }, at(500));
        assert_eq!(router.state(), State::Backup);
        assert_eq!(
            router.deadline(),
            deadline,
            "a discarded advertisement waits for nothing"
        );
        out
    }

    /// `heard` as b discards it on `link` for `reason`.
    fn discarded(link: usize, source: Ipv4Addr, reason: Discard) -> Vec<Output> {
        vec![Output::Discarded {
            link,
            source,
            reason,
        }]
    }

    #[test]
    fn a_stranger_s_advertisement_is_said_and_taken_from_nobody() {
        for priority in [0, 1, PRIORITY_A, 254, 255] {
            let heard = Heard {
                source: STRANGER,
                advertisement: advertisement(ID, priority, &[VIRTUAL]),
            };
            assert_eq!(
                said_of(LAN, heard),
                discarded(LAN, STRANGER, Discard::Stranger)
            );
        }
    }

    #[test]
    fn the_partner_s_address_on_the_other_link_is_a_stranger_s_here() {
        let heard = Heard {
            source: PAIR_A,
            advertisement: advertisement(ID, PRIORITY_A, &[VIRTUAL]),
        };
        assert_eq!(
            said_of(LAN, heard),
            discarded(LAN, PAIR_A, Discard::Stranger)
        );
    }

    #[test]
    fn an_advertisement_from_the_member_s_own_address_is_said() {
        let heard = Heard {
            source: LAN_B,
            advertisement: advertisement(ID, PRIORITY_A, &[VIRTUAL]),
        };
        assert_eq!(said_of(LAN, heard), discarded(LAN, LAN_B, Discard::Own));
    }

    #[test]
    fn an_advertisement_on_a_link_not_configured_is_said() {
        let heard = Heard {
            source: LAN_A,
            advertisement: advertisement(ID, PRIORITY_A, &[VIRTUAL]),
        };
        assert_eq!(said_of(7, heard), discarded(7, LAN_A, Discard::Link));
    }

    #[test]
    fn another_virtual_router_s_advertisement_is_said() {
        let heard = Heard {
            source: LAN_A,
            advertisement: advertisement(11, PRIORITY_A, &[VIRTUAL]),
        };
        assert_eq!(
            said_of(LAN, heard),
            discarded(LAN, LAN_A, Discard::Group(11))
        );
    }

    #[test]
    fn other_addresses_than_the_virtual_router_s_are_said() {
        for addresses in [vec![LAN_A], vec![VIRTUAL, LAN_A]] {
            let heard = Heard {
                source: LAN_A,
                advertisement: advertisement(ID, PRIORITY_A, &addresses),
            };
            assert_eq!(
                said_of(LAN, heard),
                discarded(LAN, LAN_A, Discard::Addresses)
            );
        }
    }

    #[test]
    fn the_addresses_are_taken_in_any_order() {
        let mut configuration = pair(Member::B, false);
        configuration.groups[0].addresses = vec![VIRTUAL, Ipv4Addr::new(192, 0, 2, 4)];
        let mut router = Router::new(configuration).expect("runs");
        router.step(Input::Start, at(0));
        let heard = Heard {
            source: LAN_A,
            advertisement: advertisement(ID, PRIORITY_A, &[Ipv4Addr::new(192, 0, 2, 4), VIRTUAL]),
        };
        assert_eq!(router.step(Input::Heard { link: LAN, heard }, at(500)), []);
        assert_eq!(
            router.deadline(),
            Some(at(500) + router::down_interval(PRIORITY_B, Interval::SECOND))
        );
    }

    #[test]
    fn a_priority_the_partner_does_not_advertise_is_said() {
        for priority in [2, PRIORITY_B, 254, 255] {
            let heard = Heard {
                source: LAN_A,
                advertisement: advertisement(ID, priority, &[VIRTUAL]),
            };
            assert_eq!(
                said_of(LAN, heard),
                discarded(LAN, LAN_A, Discard::Priority(priority))
            );
        }
    }

    #[test]
    fn an_interval_the_members_are_not_configured_with_is_said() {
        for centiseconds in [1, 99, 101, 300, 0x0fff] {
            let interval = Interval::new(centiseconds).expect("an interval");
            let mut forged = advertisement(ID, PRIORITY_A, &[VIRTUAL]);
            forged.interval = interval;
            let heard = Heard {
                source: LAN_A,
                advertisement: forged,
            };
            assert_eq!(
                said_of(LAN, heard),
                discarded(LAN, LAN_A, Discard::Interval(interval))
            );
        }
    }

    #[test]
    fn every_reason_is_said_as_a_sentence() {
        for (reason, said) in [
            (
                Discard::Link,
                "heard on a link this member is not configured with",
            ),
            (Discard::Own, "sent from this member's own address"),
            (
                Discard::Stranger,
                "sent from an address no member has on the link",
            ),
            (
                Discard::Group(9),
                "for the virtual router 9, which the link does not carry",
            ),
            (
                Discard::Addresses,
                "with other addresses than the virtual router's",
            ),
            (
                Discard::Priority(254),
                "with the priority 254, which the member does not advertise",
            ),
            (
                Discard::Interval(Interval::new(300).expect("three seconds")),
                "with the interval 3.00 s, which the members are not configured with",
            ),
            (
                Discard::Unconfirmed,
                "a higher priority heard on a shared link, not on the link of the members' own",
            ),
        ] {
            assert_eq!(reason.said(), said);
        }
    }
}

/// Two members on a wire of two ways, run as a machine runs each: woken
/// at its deadline, what it sends heard at once by the other on each way
/// that carries it.
struct Wire {
    members: [Router; 2],
    /// Whether each way carries what is sent on it: the shared link, the
    /// link of their own.
    carries: [bool; 2],
    /// The time, in milliseconds.
    now: u64,
    /// Every state each member was in, with when.
    history: Vec<(u64, usize, State)>,
}

/// What happens to the pair at a moment of its history.
#[derive(Debug, Clone, Copy)]
enum Event {
    /// A way cut or mended, its carrier with it where `seen` says so.
    Way {
        way: usize,
        carries: bool,
        seen: bool,
    },
    /// A member's health.
    Health { member: usize, healthy: bool },
    /// A member stopped and started again.
    Restart { member: usize },
    /// A stranger on the shared link sends a member's advertisement from
    /// its own address.
    Stranger { priority: u8 },
    /// A stranger on the shared link sends an advertisement from a
    /// member's address there, with any priority and interval.
    Forged {
        member: usize,
        priority: u8,
        interval: Interval,
    },
}

impl Wire {
    fn new() -> Self {
        let mut wire = Self {
            members: [
                Router::new(pair(Member::A, true)).expect("runs"),
                Router::new(pair(Member::B, true)).expect("runs"),
            ],
            carries: [true; 2],
            now: 0,
            history: Vec::new(),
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
            for output in self.members[member].step(input, now) {
                match output {
                    Output::Advertise {
                        link,
                        advertisement,
                    } => {
                        if self.carries[link] {
                            let other = 1 - member;
                            let source = self.members[member].configuration().links[link].own;
                            pending.push((
                                other,
                                Input::Heard {
                                    link,
                                    heard: Heard {
                                        source,
                                        advertisement,
                                    },
                                },
                            ));
                        }
                    }
                    Output::Became(state) => self.history.push((self.now, member, state)),
                    Output::Announce { .. } | Output::Discarded { .. } => {}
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
            Event::Way { way, carries, seen } => {
                self.carries[way] = carries;
                if seen {
                    for member in 0..2 {
                        self.step(
                            member,
                            Input::Carrier {
                                link: way,
                                up: carries,
                            },
                        );
                    }
                }
            }
            Event::Health { member, healthy } => self.step(member, Input::Health(healthy)),
            Event::Restart { member } => {
                self.step(member, Input::Stop);
                self.step(member, Input::Start);
            }
            Event::Stranger { priority } => {
                self.forge(STRANGER, &advertisement(ID, priority, &[VIRTUAL]));
            }
            Event::Forged {
                member,
                priority,
                interval,
            } => {
                let mut forged = advertisement(ID, priority, &[VIRTUAL]);
                forged.interval = interval;
                let source = self.members[member].configuration().links[LAN].own;
                self.forge(source, &forged);
            }
        }
    }

    /// `advertisement` from `source`, heard by both members on the shared
    /// link where it carries.
    fn forge(&mut self, source: Ipv4Addr, advertisement: &Advertisement) {
        if !self.carries[LAN] {
            return;
        }
        for member in 0..2 {
            self.step(
                member,
                Input::Heard {
                    link: LAN,
                    heard: Heard {
                        source,
                        advertisement: advertisement.clone(),
                    },
                },
            );
        }
    }

    fn active(&self) -> usize {
        self.members
            .iter()
            .filter(|member| member.state() == State::Active)
            .count()
    }
}

/// What settles a pair: longer than any member's down interval twice.
const SETTLE: u64 = 10_000;

fn event() -> impl Strategy<Value = Event> {
    prop_oneof![
        (0usize..2, any::<bool>(), any::<bool>()).prop_map(|(way, carries, seen)| Event::Way {
            way,
            carries,
            seen
        }),
        (0usize..2, any::<bool>()).prop_map(|(member, healthy)| Event::Health { member, healthy }),
        (0usize..2).prop_map(|member| Event::Restart { member }),
        any::<u8>().prop_map(|priority| Event::Stranger { priority }),
        (0usize..2, any::<u8>(), interval()).prop_map(|(member, priority, interval)| {
            Event::Forged {
                member,
                priority,
                interval,
            }
        }),
    ]
}

/// Any interval, the configured one as likely as all others.
fn interval() -> impl Strategy<Value = Interval> {
    prop_oneof![
        Just(Interval::SECOND),
        (1u16..=0x0fff).prop_map(|centiseconds| Interval::new(centiseconds).expect("an interval")),
    ]
}

#[test]
fn the_pair_settles_on_its_primary() {
    let mut wire = Wire::new();
    wire.run(SETTLE);
    assert_eq!(wire.members[0].state(), State::Active);
    assert_eq!(wire.members[1].state(), State::Backup);
}

#[test]
fn a_lost_link_of_their_own_is_no_split_brain() {
    let mut wire = Wire::new();
    wire.run(SETTLE);
    wire.apply(Event::Way {
        way: PAIR,
        carries: false,
        seen: true,
    });
    wire.run(6 * SETTLE);
    assert_eq!(wire.members[0].state(), State::Active);
    assert_eq!(wire.members[1].state(), State::Backup);
}

#[test]
fn a_link_of_their_own_that_carries_nothing_with_its_carrier_up_splits_the_brain() {
    // Decision 0151's named consequence: the link of their own believed
    // while it has carrier, a switch or converter that keeps the carrier
    // and drops the frames makes both members active -- why that link is a
    // direct cable.
    let mut wire = Wire::new();
    wire.run(SETTLE);
    wire.apply(Event::Way {
        way: PAIR,
        carries: false,
        seen: false,
    });
    wire.run(2 * SETTLE);
    assert_eq!(wire.active(), 2, "{:?}", wire.history);
}

#[test]
fn a_priority_of_nought_hands_over_within_the_skew() {
    let mut wire = Wire::new();
    wire.run(SETTLE);
    let left = wire.now;
    wire.step(0, Input::Stop);
    wire.run(SETTLE);
    let (when, member, state) = *wire.history.last().expect("a change");
    assert_eq!((member, state), (1, State::Active));
    let took = Duration::from_millis(when - left);
    assert!(
        took <= router::skew(PRIORITY_B, Interval::SECOND) + at(1),
        "{took:?}"
    );
}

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

#[test]
fn a_flapping_carrier_moves_the_pair_once_and_back_once_it_holds() {
    let mut wire = Wire::new();
    wire.run(SETTLE);
    let settled = wire.history.len();
    let took_over = |wire: &Wire, member| {
        wire.history[settled..]
            .iter()
            .filter(|(_, who, state)| *who == member && *state == State::Active)
            .count()
    };
    // a's shared link bounces every five seconds, a bad cable's way.
    for _ in 0..6 {
        wire.step(
            0,
            Input::Carrier {
                link: LAN,
                up: false,
            },
        );
        wire.run(5_000);
        wire.step(
            0,
            Input::Carrier {
                link: LAN,
                up: true,
            },
        );
        wire.run(5_000);
    }
    assert_eq!(took_over(&wire, 1), 1, "{:?}", wire.history);
    assert_eq!(took_over(&wire, 0), 0, "{:?}", wire.history);
    assert_eq!(wire.members[1].state(), State::Active);
    // The carrier steady: a takes back once, its delay over.
    wire.run(2 * SETTLE);
    assert_eq!(took_over(&wire, 0), 1, "{:?}", wire.history);
    assert_eq!(wire.members[0].state(), State::Active);
    assert_eq!(wire.members[1].state(), State::Backup);
}

#[test]
fn a_true_split_makes_both_active_and_a_mended_way_one_again() {
    let mut wire = Wire::new();
    wire.run(SETTLE);
    for way in [LAN, PAIR] {
        wire.apply(Event::Way {
            way,
            carries: false,
            seen: false,
        });
    }
    wire.run(SETTLE);
    assert_eq!(
        wire.active(),
        2,
        "VRRP cannot tell a split from a dead partner"
    );
    wire.apply(Event::Way {
        way: PAIR,
        carries: true,
        seen: false,
    });
    wire.run(SETTLE);
    assert_eq!(wire.members[0].state(), State::Active);
    assert_eq!(wire.members[1].state(), State::Backup);
}

proptest! {
    #[test]
    fn a_partner_that_dies_is_followed_whatever_is_forged_in_its_name_on_the_shared_link(
        alive in 1u64..8,
        forged in proptest::collection::vec(
            (0u64..1_500, prop_oneof![Just(PRIORITY_A), Just(INELIGIBLE), Just(0u8)]),
            0..40,
        ),
    ) {
        // b hears a on both ways every second while a lives; a dies after
        // its last advertisement, and a stranger forges a's advertisements
        // on the shared link at any rate, with any priority a may say.
        let mut router = started(Member::B);
        for second in 0..alive {
            for link in [LAN, PAIR] {
                router.step(from_partner(Member::B, link, PRIORITY_A), at(second * 1_000));
            }
        }
        let last = at((alive - 1) * 1_000);
        let followed = last + router::down_interval(PRIORITY_B, Interval::SECOND);
        prop_assert_eq!(router.deadline(), Some(followed));
        let mut now = last;
        let mut became = None;
        for (gap, priority) in forged {
            now += at(gap);
            if became.is_none() && router.deadline().is_some_and(|deadline| deadline <= now) {
                let deadline = router.deadline().expect("a backup's wait");
                if router.step(Input::Woken, deadline).contains(&Output::Became(State::Active)) {
                    became = Some(deadline);
                }
            }
            router.step(from_partner(Member::B, LAN, priority), now);
        }
        if became.is_none() {
            let deadline = router.deadline().expect("a backup's wait");
            if router.step(Input::Woken, deadline).contains(&Output::Became(State::Active)) {
                became = Some(deadline);
            }
        }
        // Taken over within the down interval of a's last word on the link
        // of their own, and held whatever was forged after.
        prop_assert_eq!(became, Some(followed));
        prop_assert_eq!(router.state(), State::Active);
    }

    #[test]
    fn forged_higher_priorities_on_a_shared_link_alone_move_no_active_member_within_the_challenge(
        dedicated in any::<bool>(),
        gaps in proptest::collection::vec(1u64..=2_500, 1..24),
    ) {
        // b active, the link of their own without carrier or none: a
        // stranger forges a's priority on the shared link at any times.
        let mut router = Router::new(pair(Member::B, dedicated)).expect("runs");
        router.step(Input::Start, at(0));
        let start = router.deadline().expect("a backup's wait");
        router.step(Input::Woken, start);
        prop_assert_eq!(router.state(), State::Active);
        if dedicated {
            router.step(Input::Carrier { link: PAIR, up: false }, start);
        }
        let interval = Interval::SECOND.duration();
        let challenge = router::challenge(Interval::SECOND);
        let mut now = start;
        let mut since: Option<(Duration, Duration)> = None;
        for gap in gaps {
            now += at(gap);
            // The run of advertisements this one continues: none more than
            // two intervals after the one before.
            let run = match since {
                Some((first, last)) if now <= last + interval * 2 => first,
                _ => now,
            };
            since = Some((run, now));
            router.step(from_partner(Member::B, LAN, PRIORITY_A), now);
            if now < run + challenge {
                prop_assert_eq!(router.state(), State::Active, "{:?} into a run of {:?}", now.saturating_sub(run), run);
            } else {
                prop_assert_eq!(router.state(), State::Backup, "{:?}", now.saturating_sub(run));
                break;
            }
        }
        // A real partner, advertising every interval, still moves it --
        // within the challenge and the one interval its run may start late.
        if router.state() == State::Active {
            let mut moved = false;
            for second in 1..=u64::from(router::CHALLENGE) + 1 {
                router.step(from_partner(Member::B, LAN, PRIORITY_A), now + at(second * 1_000));
                if router.state() == State::Backup {
                    moved = true;
                    break;
                }
            }
            prop_assert!(moved);
        }
    }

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
        // Whatever happened, both healthy again and one way mended at
        // least, and seen where its carrier went: one member is active.
        for member in 0..2 {
            wire.apply(Event::Health { member, healthy: true });
        }
        wire.apply(Event::Way { way: mend, carries: true, seen: true });
        // The shared link carries the group: where its carrier is down a
        // member has nothing to serve and takes nothing over. Up, it need
        // not carry.
        for member in 0..2 {
            wire.step(member, Input::Carrier { link: LAN, up: true });
        }
        // A way whose carrier is up and that carries nothing hides a
        // split from the member that steps down by it alone: said, and
        // not this property's.
        if !wire.carries[PAIR] && mend == LAN {
            wire.apply(Event::Way { way: PAIR, carries: false, seen: true });
        }
        wire.run(3 * SETTLE);
        prop_assert_eq!(wire.active(), 1, "{:?}", wire.history);
    }

    #[test]
    fn a_stranger_on_the_shared_link_never_moves_the_pair(
        forgeries in proptest::collection::vec(
            (
                prop_oneof![
                    any::<u8>().prop_map(|priority| Event::Stranger { priority }),
                    (0usize..2, any::<u8>(), interval()).prop_map(
                        |(member, priority, interval)| Event::Forged { member, priority, interval }
                    ),
                ],
                0u64..1_500,
            ),
            1..40,
        ),
    ) {
        // A stranger who forges the members' own addresses, priorities and
        // intervals on the shared link moves nothing while the link of
        // their own carries.
        let mut wire = Wire::new();
        wire.run(SETTLE);
        let before = wire.history.len();
        for (forgery, pause) in forgeries {
            wire.apply(forgery);
            wire.run(pause);
        }
        prop_assert_eq!(wire.history.len(), before);
        prop_assert_eq!(wire.members[0].state(), State::Active);
    }

    #[test]
    fn an_active_member_advertises_only_what_it_may(
        events in proptest::collection::vec((event(), 0u64..4_000), 0..24),
    ) {
        let mut router = Router::new(pair(Member::A, true)).expect("runs");
        let mut now = 0;
        router.step(Input::Start, at(now));
        for (event, pause) in events {
            let input = match event {
                Event::Way { way, carries, .. } => Input::Carrier { link: way, up: carries },
                Event::Health { healthy, .. } => Input::Health(healthy),
                Event::Restart { .. } => Input::Stop,
                Event::Stranger { priority } => from_partner(Member::A, PAIR, priority),
                Event::Forged { priority, interval, .. } => {
                    let mut heard = from_partner(Member::A, LAN, priority);
                    if let Input::Heard { heard, .. } = &mut heard {
                        heard.advertisement.interval = interval;
                    }
                    heard
                }
            };
            now += pause;
            // Followed through its outputs, it advertises only while it is
            // active: its own priority or the ineligible one, and nought
            // only as it stops.
            let mut state = router.state();
            for (input, outputs) in [
                (input.clone(), router.step(input.clone(), at(now))),
                (Input::Woken, router.step(Input::Woken, at(now))),
            ] {
                for output in outputs {
                    match output {
                        Output::Became(now) => state = now,
                        Output::Advertise { advertisement: Advertisement { priority, interval, .. }, .. } => {
                            prop_assert_eq!(state, State::Active, "advertised after {:?}", input);
                            prop_assert_eq!(interval, Interval::SECOND);
                            prop_assert!(
                                priority == PRIORITY_A
                                    || priority == INELIGIBLE
                                    || (priority == 0 && input == Input::Stop),
                                "{priority} after {input:?}"
                            );
                        }
                        Output::Announce { .. } => {
                            prop_assert_eq!(state, State::Active, "announced after {:?}", input);
                        }
                        Output::Discarded { .. } => {}
                    }
                }
            }
            if router.state() == State::Initialise {
                router.step(Input::Start, at(now));
            }
        }
    }
}

#[test]
fn a_member_of_several_groups_moves_them_together() {
    let mut router = Router::new(two_groups(Member::A)).expect("runs");
    router.step(Input::Start, at(0));
    let out = router.step(Input::Woken, at(10_000));
    let advertised: Vec<(usize, u8)> = out
        .iter()
        .filter_map(|output| match output {
            Output::Advertise {
                link,
                advertisement,
            } => Some((*link, advertisement.id)),
            _ => None,
        })
        .collect();
    assert_eq!(advertised, [(LAN, ID), (PAIR, ID), (2, 11), (PAIR, 11)]);
    assert!(out.contains(&Output::Announce { group: 1 }));
    // A leaving heard for the second group is answered for it alone.
    let leaving = Input::Heard {
        link: 2,
        heard: Heard {
            source: Ipv4Addr::new(203, 0, 113, 3),
            advertisement: Advertisement {
                id: 11,
                priority: 0,
                interval: Interval::SECOND,
                addresses: vec![Ipv4Addr::new(203, 0, 113, 1)],
            },
        },
    };
    let answered: Vec<(usize, u8)> = router
        .step(leaving, at(10_500))
        .iter()
        .filter_map(|output| match output {
            Output::Advertise {
                link,
                advertisement,
            } => Some((*link, advertisement.id)),
            _ => None,
        })
        .collect();
    assert_eq!(answered, [(2, 11), (PAIR, 11)]);
    // The partner heard on the second group's ways alone is alive.
    let mut b = Router::new(two_groups(Member::B)).expect("runs");
    b.step(Input::Start, at(0));
    for second in 0..30 {
        let now = at(second * 1_000);
        for (link, source) in [(2, Ipv4Addr::new(203, 0, 113, 2)), (PAIR, PAIR_A)] {
            b.step(
                Input::Heard {
                    link,
                    heard: Heard {
                        source,
                        advertisement: Advertisement {
                            id: 11,
                            priority: PRIORITY_A,
                            interval: Interval::SECOND,
                            addresses: vec![Ipv4Addr::new(203, 0, 113, 1)],
                        },
                    },
                },
                now,
            );
        }
        b.step(Input::Woken, now + at(999));
        assert_eq!(b.state(), State::Backup);
    }
}

#[test]
fn a_member_takes_over_its_groups_where_their_links_have_carrier() {
    let mut router = Router::new(two_groups(Member::A)).expect("runs");
    router.step(Input::Start, at(0));
    router.step(Input::Carrier { link: 2, up: false }, at(100));
    let out = router.step(Input::Woken, at(10_000));
    assert_eq!(out[0], Output::Became(State::Active));
    // The second group's link is down: nothing sent or announced there.
    assert!(out.contains(&Output::Announce { group: 0 }));
    assert!(!out.contains(&Output::Announce { group: 1 }));
    assert!(
        out.iter()
            .all(|output| !matches!(output, Output::Advertise { link: 2, .. }))
    );
}

/// The lab's pair with a second group, 11, on a third link.
fn two_groups(member: Member) -> Configuration {
    let (own, peer) = match member {
        Member::A => (Ipv4Addr::new(203, 0, 113, 2), Ipv4Addr::new(203, 0, 113, 3)),
        Member::B => (Ipv4Addr::new(203, 0, 113, 3), Ipv4Addr::new(203, 0, 113, 2)),
    };
    let mut configuration = pair(member, true);
    configuration.links.push(Link { own });
    configuration.peer.addresses.push(peer);
    configuration.groups.push(Group {
        id: 11,
        link: 2,
        addresses: vec![Ipv4Addr::new(203, 0, 113, 1)],
    });
    configuration
}
