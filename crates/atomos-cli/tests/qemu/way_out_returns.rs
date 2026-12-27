// SPDX-License-Identifier: Apache-2.0

//! A router whose way out is cut while its clients ask, and given back:
//! its resolver answers again within the probe's delay of the way's return
//! (block outagedns, roadmap M5.248, measurement 0440).

use std::time::{Duration, Instant};

use atomos_testkit::qemu::{Machine, enclosing, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::building::{built, enrolled_firmware};
use crate::acceptance::kept::vault_secret;
use crate::acceptance::prober::{PROBER_CONFIGURATION, the_world, the_world_s_wire};
use crate::acceptance::router::{
    WORLD_CARD, on_wires_alone, router_building, the_router, the_router_s_project,
};
use crate::acceptance::vm::alone_in_a_project;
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

/// How long each outage lasts: a moment, a minute -- the lease the world
/// hands out lasts one, so the router loses its address in it -- and five,
/// long enough for Unbound to count both resolvers out of reach for its
/// infrastructure cache's fifteen minutes, were it not told to probe them.
const OUTAGES: [u64; 3] = [10, 60, 300];

/// How soon after the way out is up again the resolver answers anew: the
/// probe's delay at the cap of 12 seconds the image holds a resolver's
/// timeout to, 13 s from a probe sent before the return, and the probe's
/// own connection (REQ-UNBOUND-18). A cut that takes the router's address
/// too is answered whenever the next probe goes: 2.82 s after the
/// five-minute cut in one run, and up to 11.9 s in the lab (measurement
/// 0440). Without the mend, the resolvers counted out of reach for fifteen
/// minutes, nothing right came in the 30 s after the five-minute cut. The
/// brief's two seconds come with the Network Manager's telling (M21.27); a
/// time debt until then.
const WITHIN: Duration = Duration::from_secs(18);

/// Verifies: REQ-UNBOUND-18. Technique: scenario. Oracle: observation.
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
/// world through the resolver: answered within [`WITHIN`]. And at the
/// end, nothing asked in the clear (`dns:nothing_in_the_clear`).
#[test]
fn a_router_s_resolver_answers_within_the_probe_s_delay_of_its_way_out_s_return() {
    let at = workspace();
    let (router_at, world_at) = (at.directory("router"), at.directory("world"));
    let (project, settings) = the_router_s_project(&router_at);
    let router_file = std::thread::scope(|all| {
        let world = all.spawn(|| {
            let prober = alone_in_a_project(&world_at, PROBER_CONFIGURATION);
            built(&world_at, &prober.display().to_string(), true, None);
        });
        let router = router_building(&router_at, &project, &settings);
        world.join().expect("the prober built");
        router
    });
    let own = vault_secret(&project, "passphrase_router");

    let world_described = the_world(&world_at, &router_file, (WAY_OUT, WORLD_CARD));
    let router_described = atomos_qemu::machine::Machine {
        // On the prober's wire: started in the test's workspace, which
        // holds both machines' directories.
        directory: enclosing(&[&router_at, &world_at]),
        ..the_router(
            &router_at,
            &own,
            the_world_s_wire(&world_at),
            &["networks:aggregated/private"],
        )
    };
    on_wires_alone(&[&world_described, &router_described]);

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
        .map(|seconds| cut_and_given_back(&mut router, &world, *seconds))
        .collect();
    println!("{measured:#?}");
    assert!(
        measured
            .iter()
            .all(|(_, first)| first.is_some_and(|took| took <= WITHIN)),
        "not answered within {WITHIN:?} of the way out's return each time: {measured:#?}"
    );
    // And through all of it, nothing asked in the clear: the router's own
    // claim, its resolver started again under a cut of its own.
    let clear = router.told(
        &format!("ask {CLEAR}"),
        nothing_in_the_clear,
        Timeout::Scenario.duration(),
    );
    assert!(clear.starts_with("TESTD ok "), "after the outages: {clear}");
    router
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// The way out of `router` cut for `seconds` -- the world's end of the wire
/// unplugged, its one card -- while the world is asked through its
/// resolver all along, each answer failed; plugged in again, the way out
/// asked until it is up, and from then the world, again and again, for as
/// long as one answer may take at most ([`Timeout::Answer`]), so that an
/// answer later than [`WITHIN`] is measured too: what was measured, said,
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
        let answer = router.told(
            &format!("ask {ANSWERS}"),
            the_world_s_answer,
            Timeout::Answer.duration(),
        );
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
        let answer = router.told(
            &format!("ask {UP}"),
            the_way_s_answer,
            Timeout::Answer.duration(),
        );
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
        let answer = router.told(
            &format!("ask {ANSWERS}"),
            the_world_s_answer,
            Timeout::Answer.duration(),
        );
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

/// The daemon's answer to `ask` [`ANSWERS`] in `said`, once its line
/// ended.
fn the_world_s_answer(said: &str) -> Option<&str> {
    answer_of(said, ANSWERS)
}

/// The daemon's answer to `ask` [`CLEAR`] in `said`, once its line ended.
fn nothing_in_the_clear(said: &str) -> Option<&str> {
    answer_of(said, CLEAR)
}

/// The daemon's answer to `ask` [`UP`] in `said`, once its line ended.
fn the_way_s_answer(said: &str) -> Option<&str> {
    answer_of(said, UP)
}

/// The daemon's answer to claim `id` in `said`, whatever it said of it,
/// from its `TESTD` on -- the console puts the kernel's time and the
/// journal's name of the daemon before it -- once its line ended.
fn answer_of<'a>(said: &'a str, id: &str) -> Option<&'a str> {
    said.split_inclusive('\n')
        .filter(|line| line.ends_with('\n'))
        .filter_map(|line| line.find("TESTD ").map(|at| &line[at..]))
        .map(|line| line.trim_end_matches('\n').trim_end_matches('\r'))
        .find(|line| line.split_whitespace().nth(2) == Some(id))
}
