// SPDX-License-Identifier: Apache-2.0

//! The router's resolver over TLS (Q-634, roadmap M5.132): across a cold
//! boot whose vault waits for its passphrase, and to a client whose clock
//! stands at its image's epoch. The machines of `acceptance::router`, the
//! router opening its vault by a passphrase asked on its console or handed
//! by its hypervisor, and the prober as the world on its way out.

use std::path::Path;

use atomos_qemu::machine::{self, Credential};
use atomos_testkit::qemu::{
    self, Machine, Machines, Said, Transcript, asked, bench, booted_from, card, deferred,
    described, enclosing, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    claim_held, every_failure_read, it_handed_over, not_passed, reported, tail,
};
use crate::acceptance::building::{enrolled_firmware, started_from, wire};
use crate::acceptance::kept::said_times;
use crate::acceptance::prober::{standing, the_world, the_world_s_wire};
use crate::acceptance::router::{
    CLIENT_CARDS, CLIENT_SLOTS, DEFERRING, WORLD_CARD, on_wires_alone,
    router_client_and_world_built, router_client_and_world_built_as, the_router,
    the_router_s_project_asking,
};
use crate::clocked::{as_the_clock_starts, the_image_s_date, the_time_service_s};
use crate::common::fixtures::WAY_OUT;

/// What the router asks on its console for its vault.
const QUESTION: &str = "the passphrase of this machine's vault";

/// The router's claims that Unbound's port of the front is reached by the
/// front's account alone, as the firewall's rules for it say: by its
/// connections, and by its datagrams, which Unbound takes there too; that
/// what leaves the port is Unbound's alone, another account bound there
/// while Unbound is stopped answering nobody; and that a frame a packet
/// socket writes for the loopback, past every wall, is a martian.
const WALLS: [&str; 4] = [
    "dns:proxied_for_the_front_alone",
    "dns:proxied_datagrams_for_the_front_alone",
    "dns:answered_by_unbound_alone",
    "dns:proxied_frames_martian",
];

/// The claims of a round `said` whose ids begin `dns:reaches/`: the
/// project's resolvers the client asks over TLS, each straight under its
/// name -- one at least.
fn reaches(said: &impl AsRef<Transcript>) -> Vec<String> {
    let mut ids: Vec<String> = reported(said)
        .into_iter()
        .filter_map(|line| line.split_whitespace().nth(2))
        .filter(|id| id.starts_with("dns:reaches/"))
        .map(str::to_owned)
        .collect();
    ids.sort();
    ids.dedup();
    assert_ne!(
        ids,
        Vec::<String>::new(),
        "no resolver asked:\n{}",
        tail(said.as_ref())
    );
    ids
}

/// Requirement: Q-634 and the coordinator's ruling of 2026-12-28 on the
/// clientdns review (its first finding) -- port 853 is served, a client
/// that finds no TLS says so and asks nothing in the clear instead, and
/// every name a client asks resolves once the router's vault is opened,
/// however late, with nothing started again by hand. Technique: state
/// transition across a cold boot -- the router started with its vault shut
/// (no passphrase handed, its console asking), the client booted beside it
/// then; the passphrase typed once the client's round has ended; the
/// client's claims asked again. Oracle: the daemons' own rounds -- while
/// the vault is shut, the client's resolver over TLS is not answered
/// (`dns:reaches/<address>` and `dns:resolves_by_the_project` fail) and
/// nothing leaves it for port 53 (`dns:nothing_in_the_clear` holds); once
/// it is open, every claim of the router's own holds -- its service of DNS
/// over TLS confined and running among them -- the wall before Unbound's
/// port of the front fails broken and holds mended (`WALLS`), and every
/// `dns:` claim of the client's holds in a round asked again.
#[test]
fn every_name_a_client_asks_resolves_once_the_router_s_vault_is_opened_after_a_cold_boot() {
    let at = workspace();
    let (router_at, client_at, world_at) = (
        at.directory("router"),
        at.directory("client"),
        at.directory("world"),
    );
    let (router_file, (vault, own)) = router_client_and_world_built_as(
        the_router_s_project_asking(&router_at),
        &router_at,
        &client_at,
        &world_at,
    );
    let world_described = the_world(&world_at, &router_file, (WAY_OUT, WORLD_CARD));
    // Nothing handed by the hypervisor: the vault waits for its console.
    let mut its_router = the_router(&router_at, (&vault, &own), the_world_s_wire(&world_at), &[]);
    its_router.credentials.retain(
        |credential| !matches!(credential, Credential::Value { name, .. } if name == "atomos.vault"),
    );
    let router_described = machine::Machine {
        directory: enclosing(&[&router_at, &world_at]),
        ..its_router
    };
    let client_described = the_client(&router_at, &client_at);
    on_wires_alone(&[&world_described, &router_described, &client_described]);
    // The world, the router and the client at once.
    let _machines = qemu::declared(
        Machines::like(1, &world_described)
            .and(Machines::like(1, &router_described))
            .and(Machines::like(1, &client_described)),
    );

    let _world = standing(&world_at, &world_described);
    let mut router = Machine::start(
        &enrolled_firmware(&router_at.join("keys"), &router_at),
        &router_at,
        &router_described,
    );
    let asked_for = said_times(&router, QUESTION, 1, Timeout::Scenario.duration());
    assert!(
        asked_for.contains(QUESTION),
        "the router did not ask for its passphrase:\n{}",
        tail(&asked_for)
    );

    // The client, booted while the router's vault is shut: its whole round,
    // which ends within its settling window however much fails.
    let mut client = Machine::start(
        &enrolled_firmware(&client_at.join("keys"), &client_at),
        &client_at,
        &client_described,
    );
    let client_said = client
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Scenario.duration(),
        )
        .plain();
    while_the_vault_is_shut(&client_said, &router);

    // The passphrase, typed long after its console's agent began to read:
    // its prompt was on the serial line before the client was started.
    router.type_line(&own);
    let router_said = router
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Scenario.duration(),
        )
        .plain();
    the_router_s_claims_hold(&router_said);
    the_wall_breaks_and_mends(&mut router);

    // The client asked again, nothing of it started again: every name it
    // asks answered over TLS, by the router's name, through its own
    // resolver as every program asks it.
    let round = client.ask_again(Timeout::Scenario.duration());
    every_name_resolves(&round);
}

/// Requirement: the coordinator's rulings of 2026-12-29 on the clientdns
/// review (H1, its form (i)): no name is asked in the clear on port 53, so
/// a client whose clock stands at its image's epoch -- a first start, a
/// dead battery -- finds its time servers only by names it resolves over
/// TLS under the router's certificate, which begins after that epoch; and
/// decision 0207's "names over TLS" (REQ-TIME-282 to REQ-TIME-286): its
/// time service asks the router's front itself for its servers' names,
/// over TLS under the router's name, the chain ending in the project's root
/// and judged while the clock is not set by the rule its key exchange is
/// judged by -- a certificate not valid yet taken -- where its own Unbound,
/// judging by the clock, answers SERVFAIL. It holds by that rule, whatever
/// the router's leaf begins at. Technique: boundary value of the client's
/// clock -- started at its
/// image's date (Q-277), the earliest PID 1 and its time service let it
/// stand at -- on a bench, with no hypervisor's clock, so that only time
/// servers it reaches over the network set it; the router on its
/// hypervisor's clock, its time right, its round deferred until the client
/// stands. Oracle: the daemons' own rounds -- the router's
/// `time:synchronised` holds, and then the client's -- the client's time
/// service's lines on its console kept with the verdict.
#[test]
fn a_client_started_at_its_image_s_epoch_reaches_the_time_by_a_router_whose_clock_is_right() {
    let at = workspace();
    let (router_at, client_at, world_at) = (
        at.directory("router"),
        at.directory("client"),
        at.directory("world"),
    );
    let (router_file, (vault, own)) =
        router_client_and_world_built(&router_at, &client_at, &world_at);
    let world_described = the_world(&world_at, &router_file, (WAY_OUT, WORLD_CARD));
    let mut its_router = the_router(&router_at, (&vault, &own), the_world_s_wire(&world_at), &[]);
    its_router.credentials.push(deferred());
    let router_described = machine::Machine {
        directory: enclosing(&[&router_at, &world_at]),
        ..its_router
    };
    let epoch = the_image_s_date(&client_at);
    let client_described = machine::Machine {
        // A bench: no hypervisor's clock (`ptp_kvm`) to read the host's
        // time from, and its real-time clock at its image's date.
        identity: bench(&client_at),
        clock: Some(as_the_clock_starts(epoch)),
        ..the_client(&router_at, &client_at)
    };
    on_wires_alone(&[&world_described, &router_described, &client_described]);
    // The world, the router and the client at once.
    let _machines = qemu::declared(
        Machines::like(1, &world_described)
            .and(Machines::like(1, &router_described))
            .and(Machines::like(1, &client_described)),
    );

    let _world = standing(&world_at, &world_described);
    let mut router = Machine::start(
        &enrolled_firmware(&router_at.join("keys"), &router_at),
        &router_at,
        &router_described,
    );
    // The client once the router's daemon waits: by then its time service,
    // its resolver and its front serve the client's networks.
    let waiting = router
        .until(
            &["Reached target multi-user.target", DEFERRING],
            Timeout::Boot.duration(),
        )
        .plain();
    assert!(
        waiting.holds_any(&[DEFERRING]),
        "the router's daemon did not wait:\n{}",
        tail(&waiting)
    );
    let client = Machine::start(
        &enrolled_firmware(&client_at.join("keys"), &client_at),
        &client_at,
        &client_described,
    );
    let client_said = client
        .until(&["TESTD summary"], Timeout::Scenario.duration())
        .plain();
    let router_round = router.ask_again(Timeout::Scenario.duration());
    assert!(
        claim_held(&router_round, "time:synchronised"),
        "the router's clock was not right:\n{}",
        tail(&router_round)
    );
    it_handed_over(&client_said);
    assert!(
        claim_held(&client_said, "time:synchronised"),
        "a client started at its image's date, {epoch:?}, did not reach the time; its time \
         service said:\n{}\n{}",
        the_time_service_s(&client_said),
        tail(&client_said)
    );
}

/// The client of `acceptance::router` built in `client_at`, its two cards
/// each on a wire of the router's in `router_at`, its line open to be asked
/// again.
fn the_client(router_at: &Path, client_at: &Path) -> machine::Machine {
    machine::Machine {
        memory: atomos_qemu::machine::mebibytes(2048),
        disks: vec![booted_from(&started_from(client_at))],
        cards: vec![
            card(
                CLIENT_CARDS[0],
                Some(CLIENT_SLOTS[0]),
                wire(router_at, 0, false),
            ),
            card(
                CLIENT_CARDS[1],
                Some(CLIENT_SLOTS[1]),
                wire(router_at, 1, false),
            ),
        ],
        ports: vec![asked(client_at)],
        directory: enclosing(&[router_at, client_at]),
        ..described(client_at)
    }
}

/// The client's round `client_said` while the router's vault is shut: its
/// resolver over TLS not answered, nothing asked in the clear instead, and
/// the router still waiting.
fn while_the_vault_is_shut(client_said: &Said, router: &Machine) {
    it_handed_over(client_said);
    every_failure_read(client_said);
    for unanswered in reaches(client_said)
        .into_iter()
        .chain(std::iter::once("dns:resolves_by_the_project".to_owned()))
    {
        assert!(
            !claim_held(client_said, &unanswered),
            "{unanswered} held while the router's vault was shut:\n{}",
            tail(client_said)
        );
    }
    assert!(
        claim_held(client_said, "dns:nothing_in_the_clear"),
        "the client asked in the clear while the router's vault was shut:\n{}",
        tail(client_said)
    );
    // The router still waits: nothing of it went on without the vault.
    assert!(
        !router.said().holds_any(&["TESTD summary"]),
        "the router's round ended before its vault was opened"
    );
}

/// The router's round once its vault is open: every claim of its own holds,
/// its service of DNS over TLS confined and running among them and its
/// wall before Unbound's port of the front standing.
fn the_router_s_claims_hold(router_said: &Said) {
    it_handed_over(router_said);
    every_failure_read(router_said);
    // Every claim of the router's own holds -- but the bond's agreement,
    // which its client's boot before the round may or may not have made.
    let failed: Vec<&str> = reported(router_said)
        .into_iter()
        .filter_map(not_passed)
        .filter(|failure| !failure.starts_with("networks:aggregated/"))
        .collect();
    assert_eq!(
        failed,
        Vec::<&str>::new(),
        "the router's claims after its vault opened:\n{}",
        tail(router_said)
    );
    for claim in [
        "dns:served_over_tls_given",
        "dns:proxied_to_unbound_alone",
        "hardening:confined/atomos-resolver-tls.service",
        "hardening:running/atomos-resolver-tls.service",
    ]
    .into_iter()
    .chain(WALLS)
    {
        assert!(
            claim_held(router_said, claim),
            "{claim}:\n{}",
            tail(router_said)
        );
    }
}

/// The client's round asked again once the router's vault is open: every
/// `dns:` claim holds, its resolver over TLS answered.
fn every_name_resolves(round: &Transcript) {
    every_failure_read(round);
    let names: Vec<&str> = reported(round)
        .into_iter()
        .filter_map(not_passed)
        .filter(|failure| failure.starts_with("dns:"))
        .collect();
    assert_eq!(
        names,
        Vec::<&str>::new(),
        "the client's names once the router's vault opened:\n{}",
        tail(round)
    );
    for held in reaches(round)
        .into_iter()
        .chain(["dns:resolves_by_the_project", "dns:nothing_in_the_clear"].map(str::to_owned))
    {
        assert!(claim_held(round, &held), "{held}:\n{}", tail(round));
    }
}

/// The router's walls about Unbound's port of the front, each broken by
/// its claim's breaker -- the firewall's rule for the port's connections,
/// for its datagrams or for its answers taken away, which lets another
/// account's through, or the loopback's settings that make a frame for it
/// a martian turned on -- the claim failing then, and holding again once
/// mended (the coordinator's rulings of 2026-12-28 and 2026-12-29).
fn the_wall_breaks_and_mends(router: &mut Machine) {
    let patience = Timeout::Scenario.duration();
    for wall in WALLS {
        let broke = router.broke(wall, patience);
        // Each wall's breaker plans another answer (expectations/firewall.rs,
        // `without_rules_of`; expectations/dns.rs, the martian frames).
        assert_eq!(
            broke.trim_end(),
            format!(
                "TESTD broke {wall} {}",
                atomos_test_world::answer::Outcome::Otherwise.word()
            )
        );
        let broken = router.asked_once(wall, patience);
        assert!(
            broken.starts_with(&format!("TESTD failed {wall} ")),
            "the wall held with its rule taken away: {broken}"
        );
        let mended = router.mended(wall, patience);
        assert_eq!(mended.trim_end(), format!("TESTD mended {wall}"));
        let held = router.asked_once(wall, patience);
        assert!(
            held.starts_with(&format!("TESTD ok {wall} ")),
            "the wall failed once mended: {held}"
        );
    }
}
