// SPDX-License-Identifier: Apache-2.0

//! A router whose way out is cut while its clients ask, and given back:
//! its resolver answers again within two seconds of the way's return where
//! the cut kept its address, and within the probe's delay where it took it
//! (block outagedns, roadmap M5.248, measurement 0440).

use std::time::{Duration, Instant};

use atomos_testkit::qemu::{self, Machine, Machines, enclosing, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::building::enrolled_firmware;
use crate::acceptance::prober::{the_world, the_world_s_wire};
use crate::acceptance::router::{WORLD_CARD, on_wires_alone, router_and_world_built, the_router};
use crate::common::fixtures::WAY_OUT;

/// The claim that asks the world through the router's resolver anew: the
/// name forgotten first, so that it holds only where the resolver reaches
/// its servers now.
const ANSWERS: &str = "dns:answers_for_the_world";

/// The claim that the way out is up: its device has a carrier and an
/// address a DHCP server gave it.
const UP: &str = "networks:up/uplink";

/// The claim that the router's resolver asks nothing in the clear.
const CLEAR: &str = "dns:nothing_in_the_clear";

/// Each outage: how long it lasts, and how soon after the way out is up
/// again the resolver answers anew. A moment, which keeps the router's
/// address -- the lease the world hands out lasts a minute --, held to
/// [`HOLE`]; a minute, in which the router loses its address, and five,
/// long enough for Unbound to count both resolvers out of reach for its
/// infrastructure cache's fifteen minutes, were it not told to probe them,
/// each held to [`PROBED`].
const OUTAGES: [(u64, Duration); 3] = [(10, HOLE), (60, PROBED), (300, PROBED)];

/// How soon a cut that keeps the router's address is answered: the brief's
/// two seconds, which the oracle's `hole-10` holds the pinned Unbound to,
/// and in which QEMU's ten-second cut was answered in every run, 0.21 s to
/// 1.02 s (measurement 0440).
const HOLE: Duration = Duration::from_secs(2);

/// How soon a cut that takes the router's address too is answered: the
/// probe's delay at the cap of 12 seconds the image holds a resolver's
/// timeout to, 13 s from a probe sent before the return, and the probe's
/// own connection (REQ-UNBOUND-23) -- answered whenever the next probe
/// goes, 2.82 s after the five-minute cut in one run, and up to 11.9 s in
/// the lab (measurement 0440). Without the mend, the resolvers counted out
/// of reach for fifteen minutes, nothing right came in the 30 s after the
/// five-minute cut. The brief's two seconds for these come with the
/// Network Manager's telling (roadmap M5.248 and M21.27, by 2027-01-31).
const PROBED: Duration = Duration::from_secs(18);

/// Verifies: REQ-UNBOUND-23. Technique: scenario. Oracle: observation.
///
/// The router of `acceptance::router`, its way out to the prober as its
/// world, which hands it its address by DHCP and answers as its resolvers
/// over TLS. Once it has said every claim, its way out is cut three times
/// -- the world's end of the wire unplugged, so that the router keeps its
/// carrier and what it sends reaches nobody, as behind a modem whose line
/// died -- for 10, 60 and 300 seconds, while its daemon asks the world
/// through its resolver all the while, as clients would: each question
/// fails, and teaches Unbound that its resolvers are gone. Each time the
/// wire is plugged in again, the way out is asked until it is up -- the
/// address back from the world's DHCP server -- and from that moment the
/// world through the resolver: answered within the outage's bound
/// ([`OUTAGES`]). And at the end, nothing asked in the clear
/// (`dns:nothing_in_the_clear`).
#[test]
fn a_router_s_resolver_answers_within_the_probe_s_delay_of_its_way_out_s_return() {
    let at = workspace();
    let (router_at, world_at) = (at.directory("router"), at.directory("world"));
    let (router_file, (vault, own)) = router_and_world_built(&router_at, &world_at);

    let world_described = the_world(&world_at, &router_file, (WAY_OUT, WORLD_CARD));
    let router_described = atomos_qemu::machine::Machine {
        // On the prober's wire: started in the test's workspace, which
        // holds both machines' directories.
        directory: enclosing(&[&router_at, &world_at]),
        ..the_router(
            &router_at,
            (&vault, &own),
            the_world_s_wire(&world_at),
            &["networks:aggregated/private"],
        )
    };
    on_wires_alone(&[&world_described, &router_described]);

    // The world and the router beside it, as they are described.
    let _machines = qemu::declared(
        Machines::like(1, &world_described).and(Machines::like(1, &router_described)),
    );
    let world = Machine::start(
        &enrolled_firmware(&world_at.join("keys"), &world_at),
        &world_at,
        &world_described,
    );
    let standing = world.until(&["TESTD probing"], Timeout::Boot.duration());
    assert!(
        standing.contains("TESTD probing"),
        "the prober did not stand as the router's world:\n{}",
        tail(&standing)
    );
    let mut router = Machine::start(
        &enrolled_firmware(&router_at.join("keys"), &router_at),
        &router_at,
        &router_described,
    );
    let settled = plain(&router.until(&["TESTD summary"], Timeout::Scenario.duration()));
    assert!(
        settled.contains(&format!("TESTD ok {ANSWERS} ")),
        "the router did not answer for the world before its way out was cut:\n{}",
        tail(&settled)
    );

    // Every outage measured before any is judged, so that one run says
    // all three.
    let measured: Vec<(String, Option<Duration>)> = OUTAGES
        .iter()
        .map(|(seconds, _)| cut_and_given_back(&mut router, &world, *seconds))
        .collect();
    println!("{measured:#?}");
    let firsts = measured.iter().map(|(_, first)| *first).collect::<Vec<_>>();
    assert_eq!(
        late(&firsts),
        Vec::<u64>::new(),
        "the outages of these lengths, in seconds, were not answered within their bounds \
         ({OUTAGES:?}) of the way out's return: {measured:#?}"
    );
    // And through all of it, nothing asked in the clear: the router's own
    // claim, its resolver started again under a cut of its own.
    let clear = router.asked_once(CLEAR, Timeout::Scenario.duration());
    assert!(clear.starts_with("TESTD ok "), "after the outages: {clear}");
    router
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// The outages of [`OUTAGES`], by their lengths in seconds, whose first
/// right answer -- `firsts`, in their order -- came later than their bound
/// after the way out was up, or never.
fn late(firsts: &[Option<Duration>]) -> Vec<u64> {
    OUTAGES
        .iter()
        .zip(firsts)
        .filter(|((_, bound), first)| !first.is_some_and(|took| took <= *bound))
        .map(|((seconds, _), _)| *seconds)
        .collect()
}

/// Verifies: REQ-UNBOUND-23. Technique: boundary. Oracle: specification.
///
/// Each outage judged by its own bound: the ten-second cut, which keeps
/// the address, late past two seconds, where the cuts that take the address
/// are not until the probe's delay; at its bound each is in time, and one
/// never answered is late.
#[test]
fn a_cut_that_keeps_the_address_is_late_past_two_seconds_and_one_that_takes_it_at_the_probe_s_delay()
 {
    let at = |seconds: f64| Some(Duration::from_secs_f64(seconds));
    assert_eq!(late(&[at(2.0), at(18.0), at(18.0)]), Vec::<u64>::new());
    assert_eq!(late(&[at(2.01), at(15.0), at(15.0)]), [10]);
    assert_eq!(late(&[at(0.2), at(18.01), None]), [60, 300]);
}

/// The way out of `router` cut for `seconds` -- the world's end of the wire
/// unplugged, its one card -- while the world is asked through its
/// resolver all along, each answer failed; plugged in again, the way out
/// asked until it is up, and from then the world, again and again, for as
/// long as one answer may take at most ([`Timeout::Answer`]), so that an
/// answer later than its bound ([`OUTAGES`]) is measured too: what was
/// measured, said,
/// and how long after the way out was up the first right answer came, if
/// one came.
fn cut_and_given_back(
    router: &mut Machine,
    world: &Machine,
    seconds: u64,
) -> (String, Option<Duration>) {
    world
        .cable(0, false)
        .unwrap_or_else(|why| panic!("unplugging the world's end: {why}"));
    let cut = Instant::now();
    let mut asked = 0;
    while cut.elapsed() < Duration::from_secs(seconds) {
        let answer = router.asked_once(ANSWERS, Timeout::Answer.duration());
        assert!(
            answer.starts_with("TESTD failed "),
            "answered for the world {:?} into a {seconds} s outage, its way out cut: {answer}",
            cut.elapsed()
        );
        asked += 1;
    }
    world
        .cable(0, true)
        .unwrap_or_else(|why| panic!("plugging the world's end in again: {why}"));
    let returned = Instant::now();
    let up = loop {
        let answer = router.asked_once(UP, Timeout::Answer.duration());
        if answer.starts_with("TESTD ok ") {
            break Instant::now();
        }
        assert!(
            returned.elapsed() < Timeout::Scenario.duration(),
            "the way out was not up again {:?} after a {seconds} s outage: {answer}",
            returned.elapsed()
        );
    };
    let mut answers = Vec::new();
    let first = loop {
        let answer = router.asked_once(ANSWERS, Timeout::Answer.duration());
        let at = up.elapsed();
        let right = answer.starts_with("TESTD ok ");
        answers.push(format!("{at:?}: {answer}"));
        if right {
            break Some(at);
        }
        if at > Timeout::Answer.duration() {
            break None;
        }
    };
    (
        format!(
            "{seconds} s cut, asked {asked} times: the way out up {:?} after the wire; then \
             {answers:#?}",
            up.duration_since(returned)
        ),
        first,
    )
}
