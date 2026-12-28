// SPDX-License-Identifier: Apache-2.0

//! The router's resolver over TLS (Q-634, roadmap M5.132) across a cold
//! boot whose vault waits for its passphrase: the machines of
//! `acceptance::router`, the router opening its vault by a passphrase asked
//! on its console, and the prober as the world on its way out.

use atomos_qemu::machine::{self, Credential};
use atomos_testkit::qemu::{
    Machine, asked, booted_from, card, described, enclosing, plain, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    claim_held, every_failure_read, it_handed_over, not_passed, reported, tail,
};
use crate::acceptance::building::{enrolled_firmware, started_from, wire};
use crate::acceptance::kept::said_times;
use crate::acceptance::prober::{standing, the_world, the_world_s_wire};
use crate::acceptance::router::{
    CLIENT_CARDS, CLIENT_SLOTS, WORLD_CARD, on_wires_alone, router_client_and_world_built,
    the_router, the_router_s_project_asking,
};
use crate::common::fixtures::WAY_OUT;

/// What the router asks on its console for its vault.
const QUESTION: &str = "the passphrase of this machine's vault";

/// The router's claim that Unbound's port of the front is reached by the
/// front's account alone, as the firewall's rules for it say.
const WALL: &str = "dns:proxied_for_the_front_alone";

/// The claims of a round `said` whose ids begin `dns:reaches/`: the
/// project's resolvers the client asks over TLS, each straight under its
/// name -- one at least.
fn reaches(said: &str) -> Vec<String> {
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
        tail(said)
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
/// port of the front fails broken and holds mended (`WALL`), and every
/// `dns:` claim of the client's holds in a round asked again.
#[test]
fn every_name_a_client_asks_resolves_once_the_router_s_vault_is_opened_after_a_cold_boot() {
    let at = workspace();
    let (router_at, client_at, world_at) = (
        at.directory("router"),
        at.directory("client"),
        at.directory("world"),
    );
    let (router_file, own) = router_client_and_world_built(
        the_router_s_project_asking(&router_at),
        &router_at,
        &client_at,
        &world_at,
    );
    let world_described = the_world(&world_at, &router_file, (WAY_OUT, WORLD_CARD));
    // Nothing handed by the hypervisor: the vault waits for its console.
    let mut its_router = the_router(&router_at, &own, the_world_s_wire(&world_at), &[]);
    its_router.credentials.retain(
        |credential| !matches!(credential, Credential::Value { name, .. } if name == "atomos.vault"),
    );
    let router_described = machine::Machine {
        directory: enclosing(&[&router_at, &world_at]),
        ..its_router
    };
    let client_described = machine::Machine {
        memory: atomos_qemu::machine::mebibytes(2048),
        disks: vec![booted_from(&started_from(&client_at))],
        cards: vec![
            card(
                CLIENT_CARDS[0],
                Some(CLIENT_SLOTS[0]),
                wire(&router_at, 0, false),
            ),
            card(
                CLIENT_CARDS[1],
                Some(CLIENT_SLOTS[1]),
                wire(&router_at, 1, false),
            ),
        ],
        // Asked again on its line once the router's vault is open.
        ports: vec![asked(&client_at)],
        directory: enclosing(&[&router_at, &client_at]),
        ..described(&client_at)
    };
    on_wires_alone(&[&world_described, &router_described, &client_described]);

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
    let client_said = plain(&client.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Scenario.duration(),
    ));
    while_the_vault_is_shut(&client_said, &router);

    // The passphrase, typed long after its console's agent began to read:
    // its prompt was on the serial line before the client was started.
    router.type_line(&own);
    let router_said = plain(&router.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Scenario.duration(),
    ));
    the_router_s_claims_hold(&router_said);
    the_wall_breaks_and_mends(&mut router);

    // The client asked again, nothing of it started again: every name it
    // asks answered over TLS, by the router's name, through its own
    // resolver as every program asks it.
    let round = client.ask_again(Timeout::Scenario.duration());
    every_name_resolves(&round);
}

/// The client's round `client_said` while the router's vault is shut: its
/// resolver over TLS not answered, nothing asked in the clear instead, and
/// the router still waiting.
fn while_the_vault_is_shut(client_said: &str, router: &Machine) {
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
        !plain(&router.said()).contains("TESTD summary"),
        "the router's round ended before its vault was opened"
    );
}

/// The router's round once its vault is open: every claim of its own holds,
/// its service of DNS over TLS confined and running among them and its
/// wall before Unbound's port of the front standing.
fn the_router_s_claims_hold(router_said: &str) {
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
        WALL,
        "hardening:confined/atomos-resolver-tls.service",
        "hardening:running/atomos-resolver-tls.service",
    ] {
        assert!(
            claim_held(router_said, claim),
            "{claim}:\n{}",
            tail(router_said)
        );
    }
}

/// The client's round asked again once the router's vault is open: every
/// `dns:` claim holds, its resolver over TLS answered.
fn every_name_resolves(round: &str) {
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

/// The router's wall before Unbound's port of the front, broken by its
/// claim's breaker -- the firewall's rules for the port taken away, which
/// lets another account's connection through -- the claim failing then,
/// and holding again once mended (the coordinator's ruling of 2026-12-28).
fn the_wall_breaks_and_mends(router: &mut Machine) {
    let patience = Timeout::Scenario.duration();
    let broke = router.broke(WALL, patience);
    assert_eq!(broke.trim_end(), format!("TESTD broke {WALL}"));
    let broken = router.asked_once(WALL, patience);
    assert!(
        broken.starts_with(&format!("TESTD failed {WALL} ")),
        "the wall held with its rules taken away: {broken}"
    );
    let mended = router.mended(WALL, patience);
    assert_eq!(mended.trim_end(), format!("TESTD mended {WALL}"));
    let held = router.asked_once(WALL, patience);
    assert!(
        held.starts_with(&format!("TESTD ok {WALL} ")),
        "the wall failed once mended: {held}"
    );
}
