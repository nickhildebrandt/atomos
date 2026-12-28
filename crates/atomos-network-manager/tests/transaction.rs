// SPDX-License-Identifier: Apache-2.0

//! Transactions against the tests' own kernel and a firewall's writer of
//! the tests' own: T0's refusals; tightening published and waited for
//! before anything comes up, the wait made ever longer while it is not
//! acknowledged; a loss admitted at once, barrier or not; loosening last; a
//! storm coalesced to its last value; a way out's lease held down after its
//! loss; what expires taken away; and invariant S -- no flow permitted that
//! both the old and the new intended states forbid -- at every write the
//! kernel takes, a restart from the kept model at any of them; with the
//! persons' profiles changed, checkpoints taken, confirmed, rolled back and
//! expiring, and a card's carrier coming and going among the steps, and the
//! profiles' directory held at every step to what is confirmed (research
//! section 4.10: nothing under an open checkpoint is written).

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant};

use atomos_hardware_address::HardwareAddress;
use atomos_ip_address::Prefix;
use atomos_netlink::route::{KernelKind, Observed};
use atomos_network_manager::control::{ElementRequest, Fact};
use atomos_network_manager::intended::{Facts, Lease, Served, awaited};
use atomos_network_manager::kernel::{Action, Devices, Kernel};
use atomos_network_manager::model::{Cause, CauseKind, Delta, Kind, Model, enforcement_key};
use atomos_network_manager::netlink::Error;
use atomos_network_manager::profile::Profile;
use atomos_network_manager::profile::layer::{Change, Key, Layer, Retained};
use atomos_network_manager::server::{Asked, Asking};
use atomos_network_manager::snapshot::{self, Kept, layers};
use atomos_network_manager::transaction::{
    Advanced, BARRIER, ELEMENTS, HOLD_DOWN, LAST_BARRIER, LAST_ROLLBACK, Layers, Refusal, SERVED,
    Started, Transactions,
};
use atomos_syscall::event::PollFlags;
use proptest::prelude::{prop_assert, prop_oneof, proptest};
use proptest::strategy::{Just, Strategy};

use common::persons::{directory_written, wireless_cafe, wireless_home};
use common::{CARDS, Fake, WALL, asked, gateway, lineage, name, prefix};

/// The set the tests' elements are of.
const SET: &str = "respond.quarantined";

/// The uplink's lease of address `10 + which`.
fn lease(which: u8) -> Fact {
    Fact::Lease {
        network: name("uplink"),
        lease: Lease {
            local: prefix(&format!("203.0.113.{}/24", 10 + which)),
            router: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            routes: Vec::new(),
        },
    }
}

/// The uplink's lease, ended.
fn lease_gone() -> Fact {
    Fact::LeaseGone {
        network: name("uplink"),
    }
}

/// The element of address `60 + which` on the lan, added or taken away,
/// held for `timeout`.
fn element(which: u8, remove: bool, timeout: Option<u32>) -> ElementRequest {
    ElementRequest {
        set: SET.to_owned(),
        element: prefix(&format!("192.168.10.{}/32", 60 + which)),
        timeout,
        cause: "a test".to_owned(),
        remove,
    }
}

/// The served lease of the lan's `address`, ending at `expires`.
fn served(address: Ipv4Addr, expires: u64) -> Fact {
    Fact::ServedLease {
        network: name("lan"),
        address,
        served: Served {
            hardware: HardwareAddress([2, 0, 0, 0, 0, 1]),
            hostname: Some("printer".to_owned()),
            expires,
        },
    }
}

/// `admitted`'s refusal in words.
fn worded(admitted: Result<Option<u64>, Refusal>) -> Result<Option<u64>, String> {
    admitted.map_err(|refusal| atomos_error::said(&refusal))
}

/// What a test drives: the transactions, the model, the kernel and a
/// clock.
struct Bench {
    transactions: Transactions,
    model: Model,
    fake: Fake,
    started: Instant,
    passed: Duration,
}

impl Bench {
    /// The gateway's, its kernel with every card, settled.
    fn new() -> Self {
        let mut bench = Self {
            transactions: Transactions::new(gateway(), false, Layers::default()),
            model: Model {
                lineage: lineage(1),
                ..Model::default()
            },
            fake: Fake::with_cards(&CARDS),
            started: Instant::now(),
            passed: Duration::ZERO,
        };
        bench.advance(None, Some(CauseKind::Start));
        bench
    }

    /// The time now.
    fn now(&self) -> (Instant, u64) {
        (self.started + self.passed, WALL + self.passed.as_secs())
    }

    /// One advance, the firewall's writer at `acknowledged`.
    fn advance(&mut self, acknowledged: Option<u64>, look: Option<CauseKind>) -> Advanced {
        let now = self.now();
        self.transactions
            .advance(&mut self.fake, &mut self.model, acknowledged, now, look)
            .expect("an advance")
    }

    /// Whether the kernel holds `address` anywhere.
    fn holds(&self, address: &str) -> bool {
        let address = prefix(address);
        self.fake
            .held
            .addresses
            .iter()
            .any(|held| held.local == address)
    }

    /// The enforcement the model publishes, by key.
    fn published(&self) -> BTreeSet<String> {
        self.model
            .entries
            .keys()
            .filter(|key| key.0 == Kind::Enforcement)
            .map(|key| key.1.clone())
            .collect()
    }
}

/// Verifies: REQ-NET-851. Technique: exhaustive. Oracle: specification
/// (research section 4.12, amended 2026-12-30: `ATOMOS_CAUSE` one word of
/// a closed list).
/// Every kind of cause the model knows is started by one word of the
/// journal's closed list, and that word's kind is the model's again -- but
/// a hold-down's end, which is a time's, as an expiry is.
#[test]
fn every_cause_of_the_model_is_one_word_of_the_journal_s_list() {
    let words: Vec<(&str, CauseKind)> = CAUSE_KINDS
        .into_iter()
        .map(|kind| {
            let started = Started::looked(kind);
            (started.word(), started.kind())
        })
        .collect();
    assert_eq!(
        words,
        [
            ("start", CauseKind::Start),
            ("outside", CauseKind::Kernel),
            ("retry", CauseKind::Retry),
            ("verdict", CauseKind::Fact),
            ("request", CauseKind::Request),
            ("expiry", CauseKind::Expiry),
            ("expiry", CauseKind::Expiry),
        ]
    );
    assert_eq!(Started::Profile.word(), "profile");
    assert_eq!(Started::Profile.kind(), CauseKind::Request);
}

/// The model's kinds of cause, in their order.
const CAUSE_KINDS: [CauseKind; 7] = [
    CauseKind::Start,
    CauseKind::Kernel,
    CauseKind::Retry,
    CauseKind::Fact,
    CauseKind::Request,
    CauseKind::Expiry,
    CauseKind::HoldDown,
];

#[test]
fn a_lease_naming_its_own_address_as_router_is_refused_whole() {
    let mut bench = Bench::new();
    let own = Fact::Lease {
        network: name("uplink"),
        lease: Lease {
            local: prefix("203.0.113.10/24"),
            router: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
            routes: Vec::new(),
        },
    };
    let refused = worded(
        bench
            .transactions
            .admit(asked(1, Asking::Facts(vec![lease(1), own]))),
    );
    assert_eq!(
        refused,
        Err("the lease of uplink names its own address 203.0.113.10 as its router".to_owned())
    );
    assert!(!bench.transactions.busy(), "nothing of it waits");
}

#[test]
fn a_lease_of_an_address_another_link_holds_is_refused() {
    let mut bench = Bench::new();
    let taken = Fact::Lease {
        network: name("uplink"),
        lease: Lease {
            local: prefix("192.168.10.1/24"),
            router: None,
            routes: Vec::new(),
        },
    };
    assert_eq!(
        worded(
            bench
                .transactions
                .admit(asked(1, Asking::Facts(vec![taken])))
        ),
        Err(
            "the lease of uplink gives the address 192.168.10.1, which the link lan holds: no \
             address is on two links"
                .to_owned()
        )
    );
    // A lease of a network the plan has not is the scope's to refuse.
    let elsewhere = Fact::Lease {
        network: name("nowhere"),
        lease: Lease {
            local: prefix("192.168.10.1/24"),
            router: None,
            routes: Vec::new(),
        },
    };
    assert_eq!(
        bench
            .transactions
            .admit(asked(1, Asking::Facts(vec![elsewhere]))),
        Ok(None)
    );
}

#[test]
fn a_served_lease_out_of_its_network_or_past_the_most_is_refused() {
    let mut bench = Bench::new();
    assert_eq!(
        worded(bench.transactions.admit(asked(
            1,
            Asking::Facts(vec![served(Ipv4Addr::new(192, 168, 30, 5), WALL + 60)])
        ))),
        Err("the served lease of 192.168.30.5 is of no prefix of lan's".to_owned())
    );
    let elsewhere = Fact::ServedLease {
        network: name("nowhere"),
        address: Ipv4Addr::new(192, 168, 10, 5),
        served: Served {
            hardware: HardwareAddress([2, 0, 0, 0, 0, 1]),
            hostname: None,
            expires: WALL,
        },
    };
    assert_eq!(
        bench
            .transactions
            .admit(asked(1, Asking::Facts(vec![elsewhere]))),
        Ok(None)
    );
    // The most a network holds: the next one refused, counted within one
    // call too, and one held already never.
    let mut plan = gateway().into_plan();
    for address in &mut plan.addresses {
        if address.link == name("lan") {
            address.local = prefix("10.0.0.1/16");
        }
    }
    let plan = plan.ordered().expect("an order");
    let mut transactions = Transactions::new(plan, false, Layers::default());
    let many = (1..=u32::try_from(SERVED).expect("small"))
        .map(|index| served(Ipv4Addr::from(0x0a00_0000 + index), WALL + 600))
        .collect::<Vec<_>>();
    assert_eq!(transactions.admit(asked(1, Asking::Facts(many))), Ok(None));
    let next = u32::try_from(SERVED).expect("small") + 1;
    assert_eq!(
        worded(transactions.admit(asked(
            2,
            Asking::Facts(vec![
                served(Ipv4Addr::from(0x0a00_0001), WALL + 900),
                served(Ipv4Addr::from(0x0a00_0000 + next), WALL + 600),
            ])
        ))),
        Err(format!(
            "lan holds {SERVED} served leases, the most the model holds"
        ))
    );
    assert_eq!(
        transactions.admit(asked(
            3,
            Asking::Facts(vec![served(Ipv4Addr::from(0x0a00_0001), WALL + 900)])
        )),
        Ok(None)
    );
}

#[test]
fn a_set_past_the_most_elements_is_refused_and_a_removal_never_is() {
    let mut bench = Bench::new();
    let many = (0..ELEMENTS)
        .map(|index| {
            let index = u32::try_from(index).expect("small");
            ElementRequest {
                element: Prefix::try_from(format!("10.{}.{}.0/24", index / 256, index % 256))
                    .expect("a prefix"),
                ..element(0, false, None)
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(
        bench.transactions.admit(asked(1, Asking::Elements(many))),
        Ok(None)
    );
    assert_eq!(
        worded(
            bench
                .transactions
                .admit(asked(2, Asking::Elements(vec![element(1, false, None)])))
        ),
        Err(format!(
            "the set {SET} holds {ELEMENTS} elements, the most the model holds"
        ))
    );
    assert_eq!(
        bench
            .transactions
            .admit(asked(2, Asking::Elements(vec![element(1, true, None)]))),
        Ok(None)
    );
    // Counted within one call: the most, and one more.
    let mut bench = Bench::new();
    let more = (0..=ELEMENTS)
        .map(|index| {
            let index = u32::try_from(index).expect("small");
            ElementRequest {
                element: Prefix::try_from(format!("10.{}.{}.0/24", index / 256, index % 256))
                    .expect("a prefix"),
                ..element(0, false, None)
            }
        })
        .collect::<Vec<_>>();
    assert!(
        bench
            .transactions
            .admit(asked(1, Asking::Elements(more)))
            .is_err()
    );
}

#[test]
fn a_fact_that_tightens_nothing_is_one_transaction_answered_at_once() {
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(7, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    assert!(bench.transactions.busy());
    let advanced = bench.advance(None, None);
    assert!(bench.holds("203.0.113.10/24"));
    assert_eq!(advanced.answered, [(7, bench.model.generation)]);
    assert!(advanced.pass.is_some_and(|pass| pass.converged));
    assert!(!bench.transactions.busy());
    let last = bench.model.history.back().expect("a transaction");
    assert_eq!(last.causes.to_string(), "a fact of tester");
}

#[test]
fn tightening_is_published_and_waited_for_before_anything_comes_up() {
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(3, Asking::Elements(vec![element(0, false, None)])))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(4, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    let advanced = bench.advance(None, None);
    let barrier = bench.model.generation;
    assert_eq!(advanced.deltas.len(), 1, "the tightening alone");
    assert!(
        bench
            .published()
            .contains(&enforcement_key(SET, prefix("192.168.10.60/32")))
    );
    assert_eq!(advanced.answered, Vec::<(u64, u64)>::new());
    assert!(
        !bench.holds("203.0.113.10/24"),
        "nothing comes up before the firewall's writer holds the tightening"
    );
    let (now, wall) = bench.now();
    assert_eq!(bench.transactions.due(now, wall), Some(now + BARRIER));
    // Missed: said, and waited for again, twice as long each time.
    let mut waits = Vec::new();
    for _ in 0..6 {
        let (now, wall) = bench.now();
        let due = bench.transactions.due(now, wall).expect("a deadline");
        bench.passed += due - now;
        let advanced = bench.advance(None, Some(CauseKind::Kernel));
        assert_eq!(advanced.said.len(), 1, "{:?}", advanced.said);
        waits.push(advanced.said[0].clone());
        assert!(!bench.holds("203.0.113.10/24"));
    }
    assert_eq!(
        waits[0],
        format!(
            "the firewall's writer has not acknowledged generation {barrier} within 5s: nothing \
             is loosened and nothing new goes up until it does"
        )
    );
    assert!(
        waits[5].contains(&format!("within {LAST_BARRIER:?}")),
        "{waits:?}"
    );
    // Acknowledged: the lease comes up, and both calls are answered.
    let advanced = bench.advance(Some(barrier), None);
    assert!(bench.holds("203.0.113.10/24"));
    let answered = advanced
        .answered
        .iter()
        .map(|(caller, _)| *caller)
        .collect::<BTreeSet<_>>();
    assert_eq!(answered, BTreeSet::from([3, 4]));
    assert!(
        advanced.answered.contains(&(3, barrier)),
        "the enforcement call by the generation that carried it"
    );
}

#[test]
fn a_rollback_while_a_transaction_waits_for_its_barrier_drops_the_changes_it_carries() {
    // State transition: a change of the profiles under an open checkpoint
    // rides a transaction that waits for a tightening's barrier; the
    // checkpoint rolled back meanwhile, the transaction finishes without
    // it. The oracle is the layer rolled back to, the directory's.
    let directory = BTreeMap::from([(wireless_home().key(), wireless_home())]);
    let mut bench = Bench::new();
    bench.transactions = Transactions::new(gateway(), false, seated_layers(&directory));
    bench.advance(None, Some(CauseKind::Start));
    let number = bench
        .transactions
        .admit(asked(
            1,
            Asking::Profiles {
                changes: vec![Change::Keep(wireless_cafe())],
                rollback: Some(LAST_ROLLBACK),
            },
        ))
        .expect("admitted")
        .expect("a checkpoint");
    bench.advance(None, None);
    bench
        .transactions
        .admit(asked(2, Asking::Elements(vec![element(0, false, None)])))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(
            3,
            Asking::Profiles {
                changes: vec![Change::Forget(wireless_home().key())],
                rollback: None,
            },
        ))
        .expect("admitted");
    bench.advance(None, None);
    let barrier = bench.model.generation;
    assert!(
        bench.transactions.busy(),
        "the transaction waits for its barrier"
    );
    bench
        .transactions
        .admit(asked(4, Asking::RollBack(number)))
        .expect("admitted");
    bench.advance(Some(barrier), None);
    bench.advance(Some(bench.model.generation), None);
    assert_eq!(kept_profiles(&bench.transactions), directory);
    assert_eq!(bench.transactions.checkpoint(), None);
}

#[test]
fn a_loss_is_admitted_at_once_while_a_barrier_is_waited_for() {
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(1, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    bench.advance(None, None);
    assert!(bench.holds("203.0.113.10/24"));
    bench
        .transactions
        .admit(asked(2, Asking::Elements(vec![element(0, false, None)])))
        .expect("admitted");
    bench.advance(None, None);
    // The barrier is not acknowledged; the lease is lost all the same.
    bench
        .transactions
        .admit(asked(3, Asking::Facts(vec![lease_gone()])))
        .expect("admitted");
    bench.advance(None, None);
    assert!(
        !bench.holds("203.0.113.10/24"),
        "failover never waits for a barrier"
    );
    // And a lease that comes after it, coalesced with its loss under the
    // barrier, is taken back by the loss.
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(2, Asking::Elements(vec![element(0, false, None)])))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(1, Asking::Facts(vec![lease(1)])))
        .expect("admitted");
    bench.advance(None, None);
    let barrier = bench.model.generation;
    bench
        .transactions
        .admit(asked(3, Asking::Facts(vec![lease_gone()])))
        .expect("admitted");
    bench.advance(None, None);
    bench.advance(Some(barrier), None);
    assert!(
        !bench.holds("203.0.113.11/24"),
        "the latest value of an object wins"
    );
}

#[test]
fn loosening_comes_last_and_its_call_waits_for_the_firewall_s_writer() {
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(1, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(2, Asking::Elements(vec![element(0, false, None)])))
        .expect("admitted");
    bench.advance(None, None);
    let generation = bench.model.generation;
    bench.advance(Some(generation), None);
    // Taken away with the lease: the kernel first, then the enforcement.
    bench
        .transactions
        .admit(asked(3, Asking::Facts(vec![lease_gone()])))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(4, Asking::Elements(vec![element(0, true, None)])))
        .expect("admitted");
    let advanced = bench.advance(Some(generation), None);
    assert!(!bench.holds("203.0.113.10/24"));
    assert!(bench.published().is_empty());
    let loosened = bench.model.generation;
    assert_eq!(advanced.answered, [(3, loosened)]);
    // Missed, it is said and not waited for.
    bench.passed += BARRIER;
    let advanced = bench.advance(None, None);
    assert_eq!(
        advanced.said,
        [format!(
            "the firewall's writer has not acknowledged generation {loosened} within 5s: the \
             firewall stays tighter than intended until it does"
        )]
    );
    assert_eq!(advanced.answered, Vec::<(u64, u64)>::new());
    let advanced = bench.advance(Some(loosened), None);
    assert_eq!(advanced.answered, [(4, loosened)]);
    let (now, wall) = bench.now();
    assert_eq!(bench.transactions.due(now, wall), None);
}

#[test]
fn a_storm_of_a_lease_s_changes_is_one_transaction_with_the_last() {
    let mut bench = Bench::new();
    let before = bench.model.history.len();
    for round in 0..200 {
        bench
            .transactions
            .admit(Asked {
                oneway: true,
                ..asked(1, Asking::Facts(vec![lease(round % 3)]))
            })
            .expect("admitted");
    }
    let advanced = bench.advance(None, None);
    assert!(advanced.answered.is_empty(), "one-way, nobody is answered");
    assert_eq!(bench.model.history.len(), before + 1);
    // 199 % 3 is 1.
    assert!(bench.holds("203.0.113.11/24"));
    assert!(!bench.holds("203.0.113.10/24"));
}

#[test]
fn a_way_out_s_lease_back_soon_after_its_loss_is_held_down() {
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(1, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    bench.advance(None, None);
    bench
        .transactions
        .admit(asked(2, Asking::Facts(vec![lease_gone()])))
        .expect("admitted");
    bench.advance(None, None);
    let lost = bench.now().0;
    bench.passed += Duration::from_secs(1);
    bench
        .transactions
        .admit(asked(3, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    let advanced = bench.advance(None, None);
    assert_eq!(advanced.answered, Vec::<(u64, u64)>::new());
    assert!(!bench.holds("203.0.113.10/24"), "held down");
    let (now, wall) = bench.now();
    assert_eq!(bench.transactions.due(now, wall), Some(lost + HOLD_DOWN));
    bench.passed = HOLD_DOWN;
    let advanced = bench.advance(None, None);
    assert!(bench.holds("203.0.113.10/24"));
    assert_eq!(advanced.answered, [(3, bench.model.generation)]);
}

#[test]
fn a_lease_held_down_past_the_transaction_that_answered_it_is_made_for_its_end() {
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(1, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    bench.advance(None, None);
    bench
        .transactions
        .admit(asked(2, Asking::Facts(vec![lease_gone()])))
        .expect("admitted");
    bench.advance(None, None);
    // Back within the hold-down, beside a served lease that is not held:
    // the transaction of the served lease answers both calls' causes.
    bench
        .transactions
        .admit(asked(3, Asking::Facts(vec![lease(1)])))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(
            4,
            Asking::Facts(vec![served(Ipv4Addr::new(192, 168, 10, 50), WALL + 600)]),
        ))
        .expect("admitted");
    let advanced = bench.advance(None, None);
    assert!(!bench.holds("203.0.113.11/24"));
    assert_eq!(
        advanced.answered,
        [(4, bench.model.generation)],
        "the call of the lease held down waits for it"
    );
    bench.passed = HOLD_DOWN;
    let advanced = bench.advance(None, None);
    assert!(bench.holds("203.0.113.11/24"));
    assert_eq!(advanced.answered, [(3, bench.model.generation)]);
    // Made for the hold-down's end of what the tester told, which the
    // transaction answered before it never named.
    let last = bench.model.history.back().expect("a transaction");
    assert_eq!(
        Vec::from(last.causes.clone()),
        [Cause::from(CauseKind::HoldDown, "tester")]
    );
}

#[test]
fn a_fact_beside_an_enforcement_call_is_answered_without_the_firewall_s_writer() {
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(1, Asking::Elements(vec![element(0, false, None)])))
        .expect("admitted");
    bench.advance(None, None);
    let held = bench.model.generation;
    bench.advance(Some(held), None);
    // Taken away beside a lease: the lease's call is answered at once, the
    // removal's once the firewall's writer holds it.
    bench
        .transactions
        .admit(asked(2, Asking::Elements(vec![element(0, true, None)])))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(3, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    let advanced = bench.advance(Some(held), None);
    let loosened = bench.model.generation;
    assert_eq!(advanced.answered, [(3, loosened)]);
    let advanced = bench.advance(Some(loosened), None);
    assert_eq!(advanced.answered, [(2, loosened)]);
}

#[test]
fn an_element_and_a_served_lease_are_taken_away_when_they_expire() {
    let mut bench = Bench::new();
    let address = Ipv4Addr::new(192, 168, 10, 50);
    bench
        .transactions
        .admit(asked(1, Asking::Facts(vec![served(address, WALL + 20)])))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(
            2,
            Asking::Elements(vec![element(0, false, Some(30))]),
        ))
        .expect("admitted");
    bench.advance(None, None);
    let generation = bench.model.generation;
    bench.advance(Some(generation), None);
    let (now, wall) = bench.now();
    assert_eq!(
        bench.transactions.due(now, wall),
        Some(now + Duration::from_secs(20))
    );
    bench.passed = Duration::from_secs(20);
    bench.advance(Some(generation), None);
    assert!(bench.transactions.admitted().facts.served.is_empty());
    let (now, wall) = bench.now();
    assert_eq!(
        bench.transactions.due(now, wall),
        Some(now + Duration::from_secs(10))
    );
    bench.passed = Duration::from_secs(30);
    bench.advance(Some(generation), None);
    assert!(bench.published().is_empty());
    let last = bench.model.history.back().expect("a transaction");
    assert_eq!(
        Vec::from(last.causes.clone()),
        [Cause::of(CauseKind::Expiry)]
    );
}

#[test]
fn a_refresh_or_a_renewal_at_its_expiry_keeps_what_it_refreshes_behind_a_barrier() {
    let mut bench = Bench::new();
    let address = Ipv4Addr::new(192, 168, 10, 50);
    bench
        .transactions
        .admit(asked(1, Asking::Facts(vec![served(address, WALL + 20)])))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(
            2,
            Asking::Elements(vec![element(0, false, Some(20))]),
        ))
        .expect("admitted");
    bench.advance(None, None);
    let generation = bench.model.generation;
    bench.advance(Some(generation), None);
    // A tightening the firewall's writer is slow to hold: a barrier waits.
    bench
        .transactions
        .admit(asked(3, Asking::Elements(vec![element(1, false, None)])))
        .expect("admitted");
    bench.advance(Some(generation), None);
    let behind = bench.model.generation;
    assert!(behind > generation, "the tightening is published");
    // At the expiry, the responder refreshes its element and Kea renews
    // its lease; each advance before the barrier is held sees them
    // expired.
    bench.passed = Duration::from_secs(20);
    bench
        .transactions
        .admit(asked(
            4,
            Asking::Elements(vec![element(0, false, Some(30))]),
        ))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(5, Asking::Facts(vec![served(address, WALL + 80)])))
        .expect("admitted");
    bench.advance(Some(generation), None);
    // Nothing of them is due while they wait: the barrier's deadline is
    // what the loop waits for, never a spin on the expiry they replace.
    let (now, wall) = bench.now();
    let due = bench.transactions.due(now, wall);
    assert!(due.is_some_and(|due| due > now), "{due:?} at {now:?}");
    bench.passed = Duration::from_secs(25);
    bench.advance(Some(generation), None);
    // The barrier held, then every generation after it.
    for _ in 0..4 {
        let latest = bench.model.generation;
        bench.advance(Some(latest), None);
    }
    let admitted = bench.transactions.admitted();
    let refreshed = admitted
        .enforcement
        .elements
        .get(&(SET.to_owned(), prefix("192.168.10.60/32")))
        .expect("the refreshed element is still held");
    // Its timeout counts from when the barrier let it through.
    assert_eq!(refreshed.expires, Some(WALL + 25 + 30));
    assert_eq!(
        admitted
            .facts
            .served
            .get(&(name("lan"), address))
            .map(|served| served.expires),
        Some(WALL + 80)
    );
    assert_eq!(bench.published().len(), 2, "{:?}", bench.published());
    assert!(!bench.transactions.busy());
}

#[test]
fn an_element_refreshed_after_its_removal_began_is_never_taken_away() {
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(
            1,
            Asking::Elements(vec![element(0, false, Some(10))]),
        ))
        .expect("admitted");
    bench.advance(None, None);
    let held = bench.model.generation;
    bench.advance(Some(held), None);
    // At its expiry another element tightens: the removal and the
    // tightening begin together, and the barrier waits.
    bench.passed = Duration::from_secs(10);
    bench
        .transactions
        .admit(asked(2, Asking::Elements(vec![element(1, false, None)])))
        .expect("admitted");
    bench.advance(Some(held), None);
    // The refresh comes while it waits; the barrier is then held.
    bench
        .transactions
        .admit(asked(
            3,
            Asking::Elements(vec![element(0, false, Some(10))]),
        ))
        .expect("admitted");
    let key = enforcement_key(SET, prefix("192.168.10.60/32"));
    for _ in 0..4 {
        let latest = bench.model.generation;
        bench.advance(Some(latest), None);
        assert!(bench.published().contains(&key), "{:?}", bench.published());
    }
    assert!(!bench.transactions.busy());
    let refreshed = bench
        .transactions
        .admitted()
        .enforcement
        .elements
        .get(&(SET.to_owned(), prefix("192.168.10.60/32")))
        .map(|enforced| enforced.expires);
    assert_eq!(refreshed, Some(Some(WALL + 20)));
}

#[test]
fn what_an_advance_committed_before_the_kernel_stopped_it_is_handed_on() {
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(1, Asking::Elements(vec![element(0, false, None)])))
        .expect("admitted");
    let now = bench.now();
    let stopped = bench
        .transactions
        .advance(
            &mut Blind {
                fake: &mut bench.fake,
                looks: 1,
            },
            &mut bench.model,
            None,
            now,
            Some(CauseKind::Kernel),
        )
        .expect_err("stopped");
    // The tightening was committed before the pass: it is handed on, to
    // be kept and told, and the error says why.
    assert_eq!(stopped.advanced.deltas.len(), 1);
    assert_eq!(
        stopped.advanced.deltas[0].generation,
        bench.model.generation
    );
    assert_eq!(stopped.to_string(), "an advance was stopped by the kernel");
    assert_eq!(
        atomos_error::said(&stopped),
        "an advance was stopped by the kernel: the netlink socket failed: Input/output \
         error (os error 5)"
    );
}

#[test]
fn behind_a_barrier_nothing_but_the_barrier_and_withdrawals_is_due() {
    let mut bench = Bench::new();
    let address = Ipv4Addr::new(192, 168, 10, 50);
    bench
        .transactions
        .admit(asked(1, Asking::Elements(vec![element(1, false, Some(1))])))
        .expect("admitted");
    bench.advance(None, None);
    let generation = bench.model.generation;
    bench.advance(Some(generation), None);
    bench
        .transactions
        .admit(asked(2, Asking::Elements(vec![element(0, false, None)])))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(3, Asking::Facts(vec![served(address, WALL + 3)])))
        .expect("admitted");
    bench.advance(None, None);
    // The first element expired at once, its removal waits: no deadline
    // in the past keeps the loop from waiting.
    bench.passed = Duration::from_secs(2);
    bench.advance(None, None);
    let (now, wall) = bench.now();
    assert_eq!(
        bench.transactions.due(now, wall),
        Some(now + Duration::from_secs(3))
    );
}

#[test]
fn a_restart_brings_nothing_up_before_the_firewall_s_writer_holds_what_it_took_up() {
    // A tightening kept before its barrier was held.
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(1, Asking::Elements(vec![element(0, false, None)])))
        .expect("admitted");
    bench.advance(None, None);
    let kept = snapshot::read(&Kept::of(&bench.model, &Retained::default()).json()).expect("kept");
    let taken = layers(&kept.model).expect("its layers");
    assert_eq!(taken.enforcement.elements.len(), 1);
    // Taken up: the same element asked again tightens nothing, and the
    // lease still waits for the writer.
    let mut bench = Bench {
        transactions: Transactions::new(gateway(), false, taken),
        model: kept.model,
        ..Bench::new()
    };
    let generation = bench.model.generation;
    bench
        .transactions
        .admit(asked(2, Asking::Elements(vec![element(0, false, None)])))
        .expect("admitted");
    bench
        .transactions
        .admit(asked(3, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    let advanced = bench.advance(None, Some(CauseKind::Start));
    assert!(!bench.holds("203.0.113.10/24"));
    assert_eq!(advanced.answered, Vec::<(u64, u64)>::new());
    let (now, wall) = bench.now();
    assert_eq!(bench.transactions.due(now, wall), Some(now + BARRIER));
    let advanced = bench.advance(Some(generation), None);
    assert!(bench.holds("203.0.113.10/24"));
    assert_eq!(advanced.answered.len(), 2);
}

/// The gateway restarted on `fake`, the kernel the last run left, having
/// taken up `taken` -- what was kept, or nothing --, its learnt networks
/// awaited as the program awaits them at its start.
fn restarted(fake: Fake, mut taken: Layers) -> Bench {
    taken.facts.awaited = awaited(&gateway(), &taken.facts);
    let mut bench = Bench {
        transactions: Transactions::new(gateway(), false, taken),
        model: Model {
            lineage: lineage(2),
            ..Model::default()
        },
        fake,
        started: Instant::now(),
        passed: Duration::ZERO,
    };
    bench.advance(None, Some(CauseKind::Start));
    bench
}

/// Verifies: REQ-NET-12. Technique: state-transition. Oracle: specification.
#[test]
fn a_restart_keeps_the_last_lease_until_the_engine_tells_it_and_then_follows_it() {
    for (told, kept) in [(lease_gone(), false), (lease(1), true)] {
        let mut bench = Bench::new();
        bench
            .transactions
            .admit(asked(1, Asking::Facts(vec![lease(0)])))
            .expect("admitted");
        bench.advance(None, None);
        assert!(bench.holds("203.0.113.10/24"));
        // A restart that kept nothing: the first converged pass keeps the
        // lease's address.
        let mut bench = restarted(bench.fake, Layers::default());
        assert!(bench.holds("203.0.113.10/24"), "held after the restart");
        bench
            .transactions
            .admit(asked(2, Asking::Facts(vec![told.clone()])))
            .expect("admitted");
        bench.advance(None, None);
        assert!(!bench.holds("203.0.113.10/24"), "{told:?}");
        assert_eq!(bench.holds("203.0.113.11/24"), kept, "{told:?}");
    }
}

/// Verifies: REQ-NET-12. Technique: state-transition. Oracle: specification.
#[test]
fn a_second_restart_while_the_lease_is_awaited_keeps_awaiting_it() {
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(1, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    bench.advance(None, None);
    let mut bench = restarted(bench.fake, Layers::default());
    // Something else is kept while the lease is awaited.
    bench
        .transactions
        .admit(asked(2, Asking::Elements(vec![element(0, false, None)])))
        .expect("admitted");
    bench.advance(None, None);
    bench.advance(Some(bench.model.generation), None);
    let kept = snapshot::read(&Kept::of(&bench.model, &Retained::default()).json()).expect("kept");
    let taken = layers(&kept.model).expect("its layers");
    assert_eq!(taken.facts.leases.len(), 0, "the kept model holds no lease");
    let bench = restarted(bench.fake, taken);
    assert!(
        bench.holds("203.0.113.10/24"),
        "held after the second restart"
    );
}

/// Verifies: REQ-NET-12. Technique: partition. Oracle: specification.
#[test]
fn a_network_whose_lease_was_taken_up_is_not_awaited() {
    let plan = gateway();
    assert_eq!(
        awaited(&plan, &Facts::default()),
        [name("uplink")].into_iter().collect()
    );
    let Fact::Lease { network, lease } = lease(0) else {
        panic!("a lease");
    };
    let facts = Facts {
        leases: [(network, lease)].into_iter().collect(),
        ..Facts::default()
    };
    assert_eq!(awaited(&plan, &facts), BTreeSet::new());
}

/// The tests' kernel, unreadable for its next `looks`.
struct Blind<'a> {
    fake: &'a mut Fake,
    looks: usize,
}

impl Kernel for Blind<'_> {
    fn devices(&mut self, observed: &Observed) -> Result<Devices, Error> {
        self.fake.devices(observed)
    }

    fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        Vec::new()
    }

    fn heard(&mut self) -> Result<bool, Error> {
        self.fake.heard()
    }

    fn observe(&mut self) -> Result<Observed, Error> {
        if self.looks > 0 {
            self.looks -= 1;
            return Err(Error::Socket(std::io::Error::from_raw_os_error(5)));
        }
        self.fake.observe()
    }

    fn apply(&mut self, action: &Action) -> Result<(), Error> {
        self.fake.apply(action)
    }
}

#[test]
fn a_transaction_whose_kernel_cannot_be_read_stays_open_until_it_can() {
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(1, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    let now = bench.now();
    let failed = bench.transactions.advance(
        &mut Blind {
            fake: &mut bench.fake,
            looks: 1,
        },
        &mut bench.model,
        None,
        now,
        None,
    );
    assert!(failed.is_err());
    assert!(bench.transactions.busy(), "still open");
    let advanced = bench.advance(None, None);
    assert!(bench.holds("203.0.113.10/24"));
    assert_eq!(advanced.answered, [(1, bench.model.generation)]);
    assert!(bench.transactions.adopted());
    assert!(!bench.transactions.contained());
    assert_eq!(bench.transactions.plan(), &gateway().into_plan());
}

// Invariant S, by property: random calls, a firewall's writer that reads
// and acknowledges when it will, time passing, and restarts at any write.

/// One step of a run.
#[derive(Debug, Clone)]
enum Step {
    /// The uplink leased one of three addresses.
    Lease(u8),
    /// The uplink's lease lost.
    LeaseGone,
    /// One of three elements added, held for so many seconds or until it
    /// is taken away.
    Add(u8, Option<u8>),
    /// One of three elements taken away.
    Remove(u8),
    /// The firewall's writer reads the model and acknowledges it.
    Acknowledge,
    /// The service advances, looking at the kernel or not.
    Advance(bool),
    /// The service advances, and the kernel cannot be read.
    Blind,
    /// Time passes.
    Wait(u8),
    /// The service stops after this many more writes, and starts again
    /// from the model it kept.
    Crash(u8),
    /// A change of the persons' profiles -- `cafe` kept or forgotten,
    /// `home` joined on the card `enx0` or what is joined there left --,
    /// under a checkpoint of so many seconds where it names one.
    Profiles(u8, Option<u8>),
    /// The open checkpoint confirmed.
    Confirm,
    /// The open checkpoint rolled back.
    RollBack,
    /// The card `enx0`'s carrier comes or goes.
    Carrier(bool),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (0..3u8).prop_map(Step::Lease),
        Just(Step::LeaseGone),
        (0..3u8, proptest::option::of(5..40u8))
            .prop_map(|(which, timeout)| Step::Add(which, timeout)),
        (0..3u8).prop_map(Step::Remove),
        Just(Step::Acknowledge),
        proptest::bool::ANY.prop_map(Step::Advance),
        Just(Step::Blind),
        (1..20u8).prop_map(Step::Wait),
        (0..12u8).prop_map(Step::Crash),
        (0..4u8, proptest::option::of(5..40u8))
            .prop_map(|(which, rollback)| Step::Profiles(which, rollback)),
        Just(Step::Confirm),
        Just(Step::RollBack),
        proptest::bool::ANY.prop_map(Step::Carrier),
    ]
}

/// The change `which` of the runs' profiles.
fn profile_change(which: u8) -> Change {
    match which {
        0 => Change::Keep(wireless_cafe()),
        1 => Change::Forget(wireless_cafe().key()),
        2 => Change::Join {
            key: wireless_home().key(),
            link: name("enx0"),
        },
        _ => Change::Leave(name("enx0")),
    }
}

/// The profiles `transactions` admitted keep, by key.
fn kept_profiles(transactions: &Transactions) -> BTreeMap<Key, Profile> {
    transactions
        .admitted()
        .profiles
        .kept()
        .map(|profile| (profile.key(), profile.clone()))
        .collect()
}

/// The layers a run starts from, or starts again from with `directory`:
/// persons sit at the machine.
fn seated_layers(directory: &BTreeMap<Key, Profile>) -> Layers {
    Layers {
        profiles: Layer::new(true, directory.values().cloned()),
        ..Layers::default()
    }
}

/// An intended state as the test sees it: the uplink's lease, and the
/// elements.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    lease: Option<u8>,
    elements: BTreeSet<u8>,
}

impl Target {
    /// Whether it permits the flow from element `from` to the lease's
    /// address `to`.
    fn permits(&self, from: u8, to: u8) -> bool {
        self.lease == Some(to) && !self.elements.contains(&from)
    }

    /// The intended state `transactions` admitted, by the tests' numbers.
    fn admitted(transactions: &Transactions) -> Self {
        let layers = transactions.admitted();
        Self {
            lease: layers.facts.leases.get(&name("uplink")).and_then(|lease| {
                (0..3u8)
                    .find(|which| lease.local == prefix(&format!("203.0.113.{}/24", 10 + which)))
            }),
            elements: (0..3u8)
                .filter(|which| {
                    layers.enforcement.elements.contains_key(&(
                        SET.to_owned(),
                        prefix(&format!("192.168.10.{}/32", 60 + which)),
                    ))
                })
                .collect(),
        }
    }
}

/// Flows, each from an element to a lease's address, by the tests' numbers.
type Flows = BTreeSet<(u8, u8)>;

/// The flows the kernel and the firewall's writer `firewall` permit: from
/// each element the writer does not hold to each lease's address the kernel
/// holds.
fn flows(fake: &Fake, firewall: &BTreeSet<u8>) -> Flows {
    let mut flows = BTreeSet::new();
    for to in 0..3u8 {
        let address = prefix(&format!("203.0.113.{}/24", 10 + to));
        if fake.held.addresses.iter().any(|held| held.local == address) {
            flows.extend(
                (0..3u8)
                    .filter(|from| !firewall.contains(from))
                    .map(|from| (from, to)),
            );
        }
    }
    flows
}

/// What the flows are checked against: the intended states since the last
/// settled one, and what the firewall's writer holds. Invariant S holds a
/// transaction to its old and its new state; where calls come faster than
/// transactions settle, each target asked for in between was the intended
/// state of its moment, and coalescing may pass through any of them -- so
/// a flow is held to the window of them, never to a state nobody asked for.
///
/// Each transaction is held to its own old and new state too: a flow that
/// a write of an advance permits, and that was not permitted as the advance
/// began, must be permitted by what was in force as the advance began --
/// the facts admitted, and of the enforcement admitted what the firewall's
/// writer held, since a tightening is its transaction's new state until the
/// writer holds it -- or by what was admitted after it; and a flow the
/// firewall's writer permits by reading the model must be permitted by what
/// is admitted as it reads, or by what an advance or a restart admitted
/// since a pass last brought the kernel to what was admitted. Across a
/// restart the kernel holds what a stopped transaction wrote until a pass
/// takes it away, and the layers the restart takes up -- the last state the
/// service kept, which its model publishes again -- are the old state of
/// every transaction after it until a pass brings the kernel to what is
/// admitted. So a restart enters them anew: the stopped advance's pass may
/// have converged and cleared what came before, while the state that
/// advance admitted is lost with the restart.
#[derive(Debug, Default)]
struct Watch {
    window: Vec<Target>,
    firewall: BTreeSet<u8>,
    violations: Vec<String>,
    /// Every flow permitted at a write of the advance under way.
    written: Flows,
    /// What each advance and each restart admitted since a pass last
    /// brought the kernel to what was admitted.
    since: Vec<Target>,
    /// The lineage the firewall's writer follows, and the last generation
    /// of it it read.
    follows: Option<(String, u64)>,
}

impl Watch {
    /// The flows `now` permits that `before` did not, each held to what
    /// one of `states` permits: at `when`.
    fn transaction(&mut self, (before, now): (&Flows, &Flows), states: &[&Target], when: &str) {
        for &(from, to) in now.difference(before) {
            if !states.iter().any(|state| state.permits(from, to)) {
                self.violations.push(format!(
                    "{when}: a flow from element {from} to lease {to} that each of {states:?} \
                     forbids"
                ));
            }
        }
    }

    /// Every flow the kernel and the firewall permit, checked against the
    /// window: at `when`.
    fn check(&mut self, fake: &Fake, when: &str) {
        for to in 0..3u8 {
            let address = prefix(&format!("203.0.113.{}/24", 10 + to));
            if !fake.held.addresses.iter().any(|held| held.local == address) {
                continue;
            }
            for from in 0..3u8 {
                if self.firewall.contains(&from) {
                    continue;
                }
                if !self.window.iter().any(|target| target.permits(from, to)) {
                    self.violations.push(format!(
                        "{when}: a flow from element {from} to lease {to} that every intended \
                         state of {:?} forbids, the firewall holding {:?}",
                        self.window, self.firewall
                    ));
                }
            }
        }
    }
}

/// The tests' kernel, watched at every write it takes, and stopped after
/// a number of them.
struct Watched<'a> {
    fake: &'a mut Fake,
    watch: &'a mut Watch,
    writes_left: Option<usize>,
    /// Whether it cannot be read.
    blind: bool,
}

impl Kernel for Watched<'_> {
    fn devices(&mut self, observed: &Observed) -> Result<Devices, Error> {
        self.fake.devices(observed)
    }

    fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        Vec::new()
    }

    fn heard(&mut self) -> Result<bool, Error> {
        self.fake.heard()
    }

    fn observe(&mut self) -> Result<Observed, Error> {
        if self.blind {
            return Err(Error::Socket(std::io::Error::from_raw_os_error(5)));
        }
        self.fake.observe()
    }

    fn apply(&mut self, action: &Action) -> Result<(), Error> {
        match &mut self.writes_left {
            Some(0) => {
                return Err(Error::Socket(std::io::Error::from_raw_os_error(5)));
            }
            Some(left) => *left -= 1,
            None => {}
        }
        let applied = self.fake.apply(action);
        self.watch.check(self.fake, &format!("after {action}"));
        let permitted = flows(self.fake, &self.watch.firewall);
        self.watch.written.extend(permitted);
        applied
    }
}

/// Whether `deltas` change what a restart keeps, as the loop decides it.
fn kept_changes(deltas: &[Delta]) -> bool {
    deltas.iter().any(|delta| {
        delta.changes.iter().any(|change| {
            matches!(
                change.key.0,
                Kind::Lease | Kind::ServedLease | Kind::Enforcement
            )
        })
    })
}

/// The elements the model publishes, by the tests' numbers.
fn published(model: &Model) -> BTreeSet<u8> {
    (0..3u8)
        .filter(|which| {
            let key = (
                Kind::Enforcement,
                enforcement_key(SET, prefix(&format!("192.168.10.{}/32", 60 + which))),
            );
            model.entries.contains_key(&key)
        })
        .collect()
}

/// What a run of steps came to.
#[derive(Debug)]
struct Run {
    /// Every violation of invariant S.
    violations: Vec<String>,
    /// The flows the kernel and the firewall's writer permit at its end.
    permitted: Flows,
}

/// A run of `steps`.
#[expect(
    clippy::too_many_lines,
    reason = "one run of the service, its callers and its firewall, step by step"
)]
fn run(steps: &[Step]) -> Run {
    let mut fake = Fake::with_cards(&CARDS);
    fake.add("enx0", KernelKind::Device, None);
    let mut watch = Watch::default();
    let mut target = Target {
        lease: None,
        elements: BTreeSet::new(),
    };
    watch.window.push(target.clone());
    // The profiles' directory, and what it held as the open checkpoint was
    // taken.
    let mut directory = BTreeMap::from([(wireless_home().key(), wireless_home())]);
    let mut held: Option<(u64, BTreeMap<Key, Profile>)> = None;
    let mut transactions = Transactions::new(gateway(), false, seated_layers(&directory));
    let mut model = Model {
        lineage: lineage(1),
        ..Model::default()
    };
    let mut kept: Option<Vec<u8>> = None;
    let mut acknowledged = None;
    // When each element asked for so long ends, as the caller counts it.
    let mut timeouts: BTreeMap<u8, Duration> = BTreeMap::new();
    // The lineages a start without a kept model drew.
    let mut fresh = 1;
    let started = Instant::now();
    let mut passed = Duration::ZERO;
    let mut callers = 0;
    // A call, and the checkpoint its changes are made under, where they
    // are.
    let mut call = |transactions: &mut Transactions, asking: Asking| {
        callers += 1;
        // Refused calls change nothing; the steps make none but of the
        // profiles, whose T0 refuses a change the layer cannot make.
        transactions
            .admit(Asked {
                caller: callers,
                who: "tester".to_owned(),
                uid: 1000,
                asking,
                oneway: false,
            })
            .ok()
            .flatten()
    };
    let advance = |transactions: &mut Transactions,
                   model: &mut Model,
                   (kept, directory): (&mut Option<Vec<u8>>, &mut BTreeMap<Key, Profile>),
                   fake: &mut Fake,
                   watch: &mut Watch,
                   (acknowledged, passed): (Option<u64>, Duration),
                   (look, writes_left, blind): (bool, Option<usize>, bool)| {
        let mut old = Target::admitted(transactions);
        old.elements
            .retain(|element| watch.firewall.contains(element));
        let before = flows(fake, &watch.firewall);
        watch.written.clear();
        let advanced = transactions.advance(
            &mut Watched {
                fake,
                watch,
                writes_left,
                blind,
            },
            model,
            acknowledged,
            (started + passed, WALL + passed.as_secs()),
            look.then_some(CauseKind::Kernel),
        );
        let written = std::mem::take(&mut watch.written);
        let new = Target::admitted(transactions);
        watch.transaction((&before, &written), &[&old, &new], "an advance");
        let converged = advanced
            .as_ref()
            .is_ok_and(|advanced| advanced.pass.as_ref().is_some_and(|pass| pass.converged));
        if converged {
            watch.since.clear();
        }
        watch.since.push(new);
        // What it committed is kept as the loop keeps it, stopped by the
        // kernel or not; a crash keeps nothing of its advance.
        let done = match &advanced {
            Ok(advanced) => advanced,
            Err(stopped) => &*stopped.advanced,
        };
        // A crash writes nothing of its advance either; the program writes
        // the directory before it keeps the model.
        if writes_left.is_none() {
            directory_written(directory, &done.stored);
            if done.retained || kept_changes(&done.deltas) {
                *kept = Some(Kept::of(model, &transactions.retained()).json());
            }
        }
    };
    for step in steps {
        let mut changed = true;
        match step {
            Step::Lease(which) => {
                target.lease = Some(*which);
                call(&mut transactions, Asking::Facts(vec![lease(*which)]));
            }
            Step::LeaseGone => {
                target.lease = None;
                call(&mut transactions, Asking::Facts(vec![lease_gone()]));
            }
            Step::Add(which, timeout) => {
                target.elements.insert(*which);
                match timeout {
                    Some(seconds) => {
                        timeouts.insert(*which, passed + Duration::from_secs(u64::from(*seconds)));
                    }
                    None => {
                        timeouts.remove(which);
                    }
                }
                call(
                    &mut transactions,
                    Asking::Elements(vec![element(*which, false, timeout.map(u32::from))]),
                );
            }
            Step::Remove(which) => {
                target.elements.remove(which);
                timeouts.remove(which);
                call(
                    &mut transactions,
                    Asking::Elements(vec![element(*which, true, None)]),
                );
            }
            Step::Acknowledge => {
                changed = false;
                let before = flows(&fake, &watch.firewall);
                // A snapshot of the lineage it follows, not behind it, is
                // the whole truth; across a break it keeps what it holds.
                let whole = watch.follows.as_ref().is_none_or(|(lineage, generation)| {
                    *lineage == model.lineage && model.generation >= *generation
                });
                let read = published(&model);
                if whole {
                    watch.firewall = read;
                } else {
                    watch.firewall.extend(read);
                }
                watch.follows = Some((model.lineage.clone(), model.generation));
                acknowledged = Some(model.generation);
                watch.check(&fake, "the firewall's writer read the model");
                let admitted = Target::admitted(&transactions);
                let since = watch.since.clone();
                let states: Vec<&Target> = std::iter::once(&admitted).chain(&since).collect();
                let now = flows(&fake, &watch.firewall);
                let read = "the firewall's writer read the model";
                watch.transaction((&before, &now), &states, read);
            }
            Step::Advance(look) => {
                changed = false;
                advance(
                    &mut transactions,
                    &mut model,
                    (&mut kept, &mut directory),
                    &mut fake,
                    &mut watch,
                    (acknowledged, passed),
                    (*look, None, false),
                );
            }
            Step::Blind => {
                changed = false;
                advance(
                    &mut transactions,
                    &mut model,
                    (&mut kept, &mut directory),
                    &mut fake,
                    &mut watch,
                    (acknowledged, passed),
                    (true, None, true),
                );
            }
            Step::Wait(seconds) => {
                passed += Duration::from_secs(u64::from(*seconds));
                // An element asked for so long is no longer asked for: the
                // service takes it away at its own expiry, no sooner.
                let ended: Vec<u8> = timeouts
                    .iter()
                    .filter(|(_, until)| **until <= passed)
                    .map(|(which, _)| *which)
                    .collect();
                for which in ended {
                    timeouts.remove(&which);
                    target.elements.remove(&which);
                }
            }
            Step::Crash(writes) => {
                changed = false;
                advance(
                    &mut transactions,
                    &mut model,
                    (&mut kept, &mut directory),
                    &mut fake,
                    &mut watch,
                    (acknowledged, passed),
                    (true, Some(usize::from(*writes)), false),
                );
                // The restart: the kept model taken up, the kernel and the
                // firewall's writer as they are, the acknowledgement gone
                // with the connection, and every caller asking again.
                let (taken_model, mut taken_layers, retained) = kept.as_ref().map_or_else(
                    || {
                        fresh += 1;
                        let fresh = Model {
                            lineage: lineage(fresh),
                            ..Model::default()
                        };
                        (fresh, Layers::default(), Retained::default())
                    },
                    |kept| {
                        let kept = snapshot::read(kept).expect("the kept model");
                        let layers = layers(&kept.model).expect("its layers");
                        (kept.model, layers, kept.profiles)
                    },
                );
                // The profiles from their directory, joined as the model
                // kept them, an open checkpoint rolled back.
                taken_layers.profiles = seated_layers(&directory).profiles;
                taken_layers.profiles.take_up(&retained, &gateway());
                held = None;
                model = taken_model;
                transactions = Transactions::new(gateway(), false, taken_layers);
                transactions.number_checkpoints_from(retained.checkpoints);
                // What it took up is admitted again: the old state of the
                // transactions after it.
                watch.since.push(Target::admitted(&transactions));
                acknowledged = None;
                call(
                    &mut transactions,
                    Asking::Facts(vec![target.lease.map_or_else(lease_gone, lease)]),
                );
                let elements = (0..3u8)
                    .map(|which| {
                        let left = timeouts.get(&which).map(|until| {
                            u32::try_from(until.saturating_sub(passed).as_secs().max(1))
                                .unwrap_or(u32::MAX)
                        });
                        element(which, !target.elements.contains(&which), left)
                    })
                    .collect();
                call(&mut transactions, Asking::Elements(elements));
            }
            Step::Profiles(which, rollback) => {
                changed = false;
                let asking = Asking::Profiles {
                    changes: vec![profile_change(*which)],
                    rollback: rollback.map(|seconds| Duration::from_secs(u64::from(seconds))),
                };
                // What the checkpoint rolls back to: what the layer had made
                // as it was taken, which the directory holds once the writes
                // asked before it are made.
                // A call without a time of its own is told the checkpoint
                // open, which it is made under.
                let open = transactions.checkpoint().map(|(number, _)| number);
                let told = call(&mut transactions, asking);
                if rollback.is_some()
                    && let Some(number) = told
                {
                    held = Some((number, kept_profiles(&transactions)));
                } else if rollback.is_none() && told.is_some() && told != open {
                    watch.violations.push(format!(
                        "a change without a checkpoint was told {told:?}, not {open:?}"
                    ));
                }
            }
            Step::Confirm | Step::RollBack => {
                changed = false;
                if let Some((number, _)) = transactions.checkpoint() {
                    let asking = if matches!(step, Step::Confirm) {
                        Asking::Confirm(number)
                    } else {
                        Asking::RollBack(number)
                    };
                    call(&mut transactions, asking);
                }
            }
            Step::Carrier(carrier) => {
                changed = false;
                for link in fake
                    .held
                    .links
                    .iter_mut()
                    .filter(|link| link.name == "enx0")
                {
                    link.carrier = *carrier;
                }
            }
        }
        // The directory holds what is confirmed, once nothing waits: while a
        // checkpoint is open, what the layer had made as it was taken; with
        // none open, what the layer keeps.
        match (transactions.checkpoint(), &held) {
            _ if transactions.busy() => {}
            (Some((number, _)), Some((taken, before))) if number == *taken => {
                if directory != *before {
                    watch.violations.push(format!(
                        "under checkpoint {number}, the directory {directory:?} is no longer \
                         {before:?}"
                    ));
                }
            }
            (Some((number, _)), _) => watch
                .violations
                .push(format!("checkpoint {number} is open, and was never taken")),
            (None, _) => {
                if directory != kept_profiles(&transactions) {
                    watch.violations.push(format!(
                        "nothing is open or waits, and the directory {directory:?} is not what \
                         the layer keeps, {:?}",
                        kept_profiles(&transactions)
                    ));
                }
            }
        }
        if changed && watch.window.last() != Some(&target) {
            watch.window.push(target.clone());
        }
        // Settled: the kernel and the firewall hold the target, nothing
        // waits -- the window starts again from it.
        let leased = (0..3u8)
            .filter(|which| {
                let address = prefix(&format!("203.0.113.{}/24", 10 + which));
                fake.held.addresses.iter().any(|held| held.local == address)
            })
            .collect::<Vec<_>>();
        if !transactions.busy()
            && leased == target.lease.into_iter().collect::<Vec<_>>()
            && watch.firewall == target.elements
        {
            watch.window = vec![target.clone()];
        }
    }
    Run {
        permitted: flows(&fake, &watch.firewall),
        violations: watch.violations,
    }
}

proptest! {
    // A run is a few dozen passes over the tests' own kernel.
    #![proptest_config(atomos_testkit::properties::with_cases(512))]

    #[test]
    fn no_flow_both_states_forbid_is_ever_permitted(
        steps in proptest::collection::vec(step(), 1..48)
    ) {
        let violations = run(&steps).violations;
        prop_assert!(violations.is_empty(), "{violations:#?}");
    }
}

#[test]
fn the_firewall_s_writer_may_reach_the_state_a_restart_took_up() {
    // The service keeps lease 1 with element 2 taken away (generation 3)
    // while the firewall's writer still holds element 2 (generation 1). It
    // stops as it tightens element 2 again, before it keeps or publishes
    // that, and takes up generation 3; a lease 0 is admitted, but the
    // kernel cannot be read, so the kernel holds lease 1 and the model
    // generation 3 still. The writer then reads generation 3 and lets
    // element 2 reach lease 1: what the restart took up permits it, the old
    // state of the transaction to lease 0 (the property's random input,
    // shrunk, 2026-12-25).
    let steps = [
        Step::Add(2, None),
        Step::Advance(false),
        Step::Acknowledge,
        Step::Lease(1),
        Step::Remove(2),
        Step::Advance(false),
        Step::Advance(false),
        Step::Add(2, None),
        Step::Crash(0),
        Step::Lease(0),
        Step::Remove(2),
        Step::Blind,
        Step::Acknowledge,
    ];
    let came = run(&steps);
    assert_eq!(came.violations, Vec::<String>::new());
    assert_eq!(came.permitted, BTreeSet::from([(0, 1), (1, 1), (2, 1)]));
}

#[test]
fn the_property_sees_a_flow_let_through_before_its_tightening() {
    // The property's own check: a kernel holding the lease while the
    // firewall holds nothing, against a window that forbids it.
    let mut fake = Fake::with_cards(&CARDS);
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(1, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    bench.advance(None, None);
    fake.held = bench.fake.held.clone();
    let mut watch = Watch {
        window: vec![
            Target {
                lease: None,
                elements: BTreeSet::new(),
            },
            Target {
                lease: Some(0),
                elements: BTreeSet::from([0, 1, 2]),
            },
        ],
        ..Watch::default()
    };
    watch.check(&fake, "now");
    assert_eq!(watch.violations.len(), 3, "{:?}", watch.violations);
}

#[test]
fn the_property_holds_each_transaction_to_its_old_and_new_state() {
    // A window that allows the flow -- some state asked for in between
    // permits it -- and a transaction whose old and new state both forbid
    // it: the transaction's check sees it.
    let permits = Target {
        lease: Some(0),
        elements: BTreeSet::new(),
    };
    let forbids = Target {
        lease: Some(0),
        elements: BTreeSet::from([1]),
    };
    let mut watch = Watch {
        window: vec![permits.clone(), forbids.clone()],
        ..Watch::default()
    };
    let mut fake = Fake::with_cards(&CARDS);
    let mut bench = Bench::new();
    bench
        .transactions
        .admit(asked(1, Asking::Facts(vec![lease(0)])))
        .expect("admitted");
    bench.advance(None, None);
    fake.held = bench.fake.held.clone();
    watch.check(&fake, "now");
    assert!(watch.violations.is_empty(), "{:?}", watch.violations);
    let now = flows(&fake, &watch.firewall);
    watch.transaction((&BTreeSet::new(), &now), &[&forbids, &forbids], "now");
    assert_eq!(
        watch.violations,
        [
            "now: a flow from element 1 to lease 0 that each of [Target { lease: Some(0), \
          elements: {1} }, Target { lease: Some(0), elements: {1} }] forbids"
        ]
    );
    // Held to either state, it passes.
    watch.violations.clear();
    watch.transaction((&BTreeSet::new(), &now), &[&forbids, &permits], "now");
    assert!(watch.violations.is_empty(), "{:?}", watch.violations);
}

/// One step of [`every_change_is_named_by_the_cause_that_carried_it`]: a
/// fact or a request, each kind from a teller of its own, an advance with
/// the firewall's writer holding what it was sent or not, or time passing.
#[derive(Debug, Clone)]
enum Told {
    /// The uplink's engine tells a lease, of address `10 + which`.
    Lease(u8),
    /// The uplink's engine tells the lease ended.
    LeaseGone,
    /// Kea's reader tells a served lease of the lan's host `50 + which`,
    /// ending in so many seconds.
    Served(u8, u8),
    /// The responder asks for the element `which`, held so many seconds,
    /// or for its removal.
    Element(u8, Option<u8>, bool),
    /// The service advances; the firewall's writer holds what it was sent
    /// where it says so.
    Advance(bool),
    /// Time passes.
    Wait(u8),
}

/// The tellers: each kind of fact or request from one account of its own.
const LEASES: &str = "the engine of uplink";
const KEA: &str = "atomos-kea-leases";
const RESPONDER: &str = "atomos-respond";

fn told() -> impl Strategy<Value = Told> {
    prop_oneof![
        (0..3u8).prop_map(Told::Lease),
        Just(Told::LeaseGone),
        (0..3u8, 5..40u8).prop_map(|(which, expires)| Told::Served(which, expires)),
        (0..3u8, proptest::option::of(5..40u8), proptest::bool::ANY)
            .prop_map(|(which, timeout, remove)| Told::Element(which, timeout, remove)),
        proptest::bool::ANY.prop_map(Told::Advance),
        (1..15u8).prop_map(Told::Wait),
    ]
}

/// The call of `who` asking `asking`.
fn asked_by(caller: u64, who: &str, asking: Asking) -> Asked {
    Asked {
        who: who.to_owned(),
        ..asked(caller, asking)
    }
}

/// `steps` made; the first change of an object whose transaction does not
/// name the cause that carried it, where there is one: a lease the
/// uplink's engine told -- or its hold-down's end --, a served lease Kea's
/// reader told or its expiry, an element the responder asked for or its
/// expiry.
fn unnamed_change(steps: &[Told]) -> Option<String> {
    let mut bench = Bench::new();
    for (caller, step) in (1..).zip(steps) {
        let asking = match step {
            Told::Lease(which) => Some((LEASES, Asking::Facts(vec![lease(*which)]))),
            Told::LeaseGone => Some((LEASES, Asking::Facts(vec![lease_gone()]))),
            Told::Served(which, expires) => {
                let (_, wall) = bench.now();
                let address = Ipv4Addr::new(192, 168, 10, 50 + which);
                let fact = served(address, wall + u64::from(*expires));
                Some((KEA, Asking::Facts(vec![fact])))
            }
            Told::Element(which, timeout, remove) => {
                let request = element(*which, *remove, timeout.map(u32::from));
                Some((RESPONDER, Asking::Elements(vec![request])))
            }
            Told::Advance(held) => {
                let acknowledged = held.then_some(bench.model.generation);
                let advanced = bench.advance(acknowledged, None);
                for delta in &advanced.deltas {
                    let Some(transaction) = bench
                        .model
                        .history
                        .iter()
                        .find(|transaction| transaction.generation == delta.generation)
                    else {
                        return Some(format!("no transaction of {}", delta.generation));
                    };
                    let causes: Vec<Cause> = transaction.causes.iter().cloned().collect();
                    for change in &delta.changes {
                        let named = match change.key.0 {
                            Kind::Lease => [
                                Cause::from(CauseKind::Fact, LEASES),
                                Cause::from(CauseKind::HoldDown, LEASES),
                            ]
                            .iter()
                            .any(|cause| causes.contains(cause)),
                            Kind::ServedLease => {
                                causes.contains(&Cause::from(CauseKind::Fact, KEA))
                                    || causes.contains(&Cause::of(CauseKind::Expiry))
                            }
                            Kind::Enforcement => {
                                causes.contains(&Cause::from(CauseKind::Request, RESPONDER))
                                    || causes.contains(&Cause::of(CauseKind::Expiry))
                            }
                            _ => true,
                        };
                        if !named {
                            return Some(format!(
                                "{:?} changed at {} by {}",
                                change.key, delta.generation, transaction.causes
                            ));
                        }
                    }
                }
                None
            }
            Told::Wait(seconds) => {
                bench.passed += Duration::from_secs((*seconds).into());
                None
            }
        };
        if let Some((who, asking)) = asking {
            let _ = bench.transactions.admit(asked_by(caller, who, asking));
        }
    }
    None
}

proptest! {
    // Up to forty steps of six kinds: the orders that matter -- a lease
    // held down across a barrier, a loss beside an open transaction, an
    // expiry coalesced with a request -- are rare among them, so twice the
    // tier's default.
    #![proptest_config(atomos_testkit::properties::with_cases(512))]

    /// Verifies: REQ-OBSERVE-287. Technique: property. Oracle: invariant.
    ///
    /// For any order of facts, requests, barriers held or missed and time
    /// passing: every object a transaction changes is named among its
    /// causes by what carried it -- whatever else the transaction
    /// coalesced, however long a lease was held down, whether a loss went
    /// in beside a transaction begun before.
    #[test]
    fn every_change_is_named_by_the_cause_that_carried_it(
        steps in proptest::collection::vec(told(), 1..40)
    ) {
        let unnamed = unnamed_change(&steps);
        prop_assert!(unnamed.is_none(), "{unnamed:?}");
    }
}

/// Verifies: REQ-OBSERVE-287. Technique: scenario. Oracle: specification.
///
/// A served lease and an element asked for before one advance are one
/// transaction, which names both its causes -- the fact first by kind.
#[test]
fn a_transaction_names_every_cause_it_coalesced() {
    let mut bench = Bench::new();
    let address = Ipv4Addr::new(192, 168, 10, 50);
    bench
        .transactions
        .admit(asked_by(
            1,
            KEA,
            Asking::Facts(vec![served(address, WALL + 600)]),
        ))
        .expect("admitted");
    bench
        .transactions
        .admit(asked_by(
            2,
            RESPONDER,
            Asking::Elements(vec![element(0, false, None)]),
        ))
        .expect("admitted");
    bench.advance(None, None);
    let last = bench.model.history.back().expect("a transaction");
    assert_eq!(
        last.causes.to_string(),
        "a fact of atomos-kea-leases and a request of atomos-respond"
    );
}
