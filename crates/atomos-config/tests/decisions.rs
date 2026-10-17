// SPDX-License-Identifier: Apache-2.0

//! What a configuration decides without saying so, said out loud (§6a).
//!
//! Every derivation here is one a person could get wrong by reading the file:
//! nothing in `role: provider` says "and the machine now forwards packets".
//! What is asserted is that each decision is there, that it says what it was
//! derived from, and that it changes when what it was derived from does.

use atomos_config::decisions::{Decision, derive};
use atomos_config::parse;
use indoc::indoc;

fn decided(source: &str) -> Vec<Decision> {
    derive(&parse("gw.yaml", source).expect("the fixture parses"))
}

fn about<'a>(decisions: &'a [Decision], what: &str) -> &'a Decision {
    decisions
        .iter()
        .find(|decision| decision.about == what)
        .unwrap_or_else(|| panic!("nothing was decided about {what}: {decisions:?}"))
}

#[test]
fn a_machine_that_serves_a_network_asks_itself_and_forwards() {
    let decisions = decided(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 130
            address: 192.168.10.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    let resolver = about(&decisions, "resolver");
    assert_eq!(resolver.decided, "this machine, on the loopback");
    assert!(resolver.because.contains("private"), "{resolver:?}");
    assert_eq!(about(&decisions, "forwarding").decided, "on");
}

#[test]
fn a_machine_that_only_joins_takes_what_it_is_given_and_does_not_route() {
    let decisions = decided(indoc! {"
        name: laptop
        networks:
          - name: office
            role: consumer
            address: dhcp
    "});
    assert_eq!(
        about(&decisions, "resolver").decided,
        "whatever the network hands out"
    );
    let forwarding = about(&decisions, "forwarding");
    assert_eq!(forwarding.decided, "off");
    assert!(forwarding.because.contains("consumer"), "{forwarding:?}");

    // And a machine on no network of its own making says that instead, rather
    // than blaming a role nobody wrote.
    let alone = decided("name: gw\n");
    assert!(
        about(&alone, "forwarding").because.contains("no network"),
        "{alone:?}"
    );
}

/// An installation with one pool, which is what makes it persistent.
const WITH_A_POOL: &str = "name: gw\nstorage:\n  pools:\n    - name: data\n      \
                           disks: 1\n      enforce_integrity: false\n      subvolumes:\n        \
                           - name: srv\n          mount: /srv\n";

#[test]
fn the_first_boot_follows_the_pools_and_says_whether_the_target_was_written() {
    // A default is a decision too, and it should read as one: "the default
    // target" rather than a quotation of a line that is not in the file.
    let default = decided(WITH_A_POOL);
    let first_boot = about(&default, "first boot");
    assert_eq!(first_boot.decided, "remembered");
    assert!(first_boot.because.contains("default"), "{first_boot:?}");

    let written = decided(&WITH_A_POOL.replace("name: gw\n", "name: gw\ntarget: installation\n"));
    assert!(
        about(&written, "first boot")
            .because
            .contains("`target: installation`")
    );

    // Persistence is the configuration's, not the delivery's (Q-114): an
    // installation without a pool keeps nothing either.
    let nothing_kept = decided("name: gw\n");
    assert_eq!(about(&nothing_kept, "first boot").decided, "every boot");
    let network = decided("name: gw\ntarget: network_boot\n");
    assert_eq!(about(&network, "first boot").decided, "every boot");
}

#[test]
fn a_stateless_image_says_it_is_one_and_a_persistent_one_says_nothing() {
    let stateless = decided("name: gw\n");
    let said = about(&stateless, "persistence");
    assert_eq!(said.decided, "none: a stateless image");
    assert!(said.because.contains("installer"), "{said:?}");
    assert!(!said.because.contains("mounts"), "{said:?}");
    // A filesystem somebody else made does outlive a boot, and the decision
    // does not say otherwise.
    let mounting = decided("name: gw\nmounts:\n  - path: /srv/cache\n    label: cache\n");
    let said = about(&mounting, "persistence");
    assert_eq!(said.decided, "none: a stateless image");
    assert!(
        said.because.contains("but what goes onto its mounts"),
        "{said:?}"
    );
    assert!(
        !decided(WITH_A_POOL)
            .iter()
            .any(|d| d.about == "persistence"),
        "said only of a stateless image"
    );
}

#[test]
fn the_journal_says_where_it_is_kept_how_long_and_how_much() {
    // Q-136: on the first pool where there is one, in memory where there is
    // not -- and whether the days and the size are somebody's or atomos's.
    let said = about(&decided("name: gw\n"), "journal").clone();
    assert_eq!(said.decided, "in memory, at most 64 MiB, 90 days");
    assert!(said.because.contains("no pool"), "{said:?}");
    assert!(said.because.contains("atomos's own"), "{said:?}");

    let said = about(&decided(WITH_A_POOL), "journal").clone();
    assert!(
        said.decided.starts_with("kept on the pool ")
            && said
                .decided
                .ends_with(", 90 days, a tenth of the pool at most"),
        "{said:?}"
    );

    let kept = format!("{WITH_A_POOL}journal:\n  keep: 30d\n  size: 2GiB\n");
    let said = about(&decided(&kept), "journal").clone();
    assert!(
        said.decided.ends_with(", 30 days, at most 2GiB"),
        "{said:?}"
    );
    assert!(
        said.because.contains("what `journal.keep` says"),
        "{said:?}"
    );
}

#[test]
fn the_order_is_settled_so_two_runs_print_the_same_log() {
    let source = "name: gw\n";
    assert_eq!(decided(source), decided(source));
    let order: Vec<&str> = decided(source).iter().map(|d| d.about).collect();
    assert_eq!(
        order,
        [
            "resolver",
            "forwarding",
            "persistence",
            "first boot",
            "journal",
            "output"
        ]
    );
}

#[test]
fn a_wireless_card_says_which_country_it_was_given_and_why() {
    let decisions = decided(indoc! {"
        name: gw
        system:
          timezone: Europe/Vienna
        drivers: [wifi]
    "});
    let country = about(&decisions, "wireless country");
    assert_eq!(country.decided, "AT");
    assert!(country.because.contains("Europe/Vienna"), "{country:?}");

    // A machine with no wireless card has no country to decide.
    let wired = decided("name: gw\ndrivers: [audio]\n");
    assert!(!wired.iter().any(|d| d.about == "wireless country"));
}

#[test]
fn a_virtual_machine_remembers_its_first_boot_exactly_when_it_has_a_pool() {
    // Q-071: with a data partition it remembers like an installation, without
    // one it repeats like a network boot -- derived, and said.
    let stateless = decided("name: runner\ntarget: vm\n");
    let first_boot = about(&stateless, "first boot");
    assert_eq!(first_boot.decided, "every boot");
    assert!(first_boot.because.contains("no pool"), "{first_boot:?}");

    let stateful = decided(indoc! {"
        name: runner
        target: vm
        storage:
          pools:
            - name: data
              disks: 1
              enforce_integrity: false
              subvolumes:
                - name: work
                  mount: /srv/work
        vm:
          pools:
            data: 8GiB
    "});
    let first_boot = about(&stateful, "first boot");
    assert_eq!(first_boot.decided, "remembered");
    assert!(
        first_boot.because.contains("data partition"),
        "{first_boot:?}"
    );

    // And what it is built as, when the file does not say.
    let output = about(&stateless, "output");
    assert_eq!(output.decided, "qcow2");
    assert!(output.because.contains("virtual machine"), "{output:?}");
}
