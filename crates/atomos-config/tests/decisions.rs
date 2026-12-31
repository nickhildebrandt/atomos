// SPDX-License-Identifier: Apache-2.0

//! What a configuration decides without saying so, said out loud (§6a).
//!
//! Every derivation here is one a person could get wrong by reading the file:
//! nothing in `role: provider` says "and the machine now forwards packets".
//! What is asserted is that each decision is there, that it says what it was
//! derived from, and that it changes when what it was derived from does.

mod common;

use atomos_config::decisions::{Decision, derive};
use indoc::indoc;

use common::projects::{alone, machine, on};

/// What the machine `gw`, its file `source` alone, decides.
fn decided(source: &str) -> Vec<Decision> {
    derive(&alone(source).expect("the fixture assembles"))
}

/// What the machine `gw`, its file `source` in a project of `blocks`,
/// decides.
fn decided_on(blocks: &str, source: &str) -> Vec<Decision> {
    derive(&on(blocks, source).expect("the fixture assembles"))
}

/// What the machine `name` decides, of a project `project_source` whose
/// machines' files are `files`, each by its machine's name.
fn decided_in(project_source: &str, files: &[(&str, &str)], name: &str) -> Vec<Decision> {
    let config = atomos_config::recommended::by_name(project_source, files)
        .unwrap_or_else(|error| panic!("the project assembles:\n{}", atomos_error::said(&error)))
        .into_iter()
        .find(|config| config.name.value == name)
        .unwrap_or_else(|| panic!("no machine {name}"));
    derive(&config)
}

/// Every decision about `what`.
fn all_about<'a>(decisions: &'a [Decision], what: &str) -> Vec<&'a Decision> {
    decisions
        .iter()
        .filter(|decision| decision.about == what)
        .collect()
}

/// A project's private network `gw` provides, and an uplink the internet
/// reaches into.
const PRIVATE_AND_WAN: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: private
        range: 192.168.10.0/24
        vlan: 130
      - name: wan
        internet: exposed
"};

fn about<'a>(decisions: &'a [Decision], what: &str) -> &'a Decision {
    decisions
        .iter()
        .find(|decision| decision.about == what)
        .unwrap_or_else(|| panic!("nothing was decided about {what}: {decisions:?}"))
}

#[test]
fn a_machine_that_serves_a_network_asks_itself_and_forwards() {
    let source = indoc! {"
        vault:
          unlock: passphrase
        networks:
          - network: private
            role: provider
          - network: wan
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "};
    let decisions = decided_on(PRIVATE_AND_WAN, source);
    let resolver = about(&decisions, "resolver");
    assert_eq!(resolver.decided, "this machine, on the loopback");
    assert!(resolver.because.contains("private"), "{resolver:?}");
    assert_eq!(about(&decisions, "forwarding").decided, "on");
    // And what its resolver passes on is checked (Q-151), unless the
    // configuration says otherwise -- which is said, with its line.
    let dnssec = about(&decisions, "dnssec");
    assert_eq!(
        dnssec.decided,
        "every answer checked against the root's keys"
    );
    assert!(dnssec.because.contains("its clients ask it"), "{dnssec:?}");
    let unchecked = decided_on(PRIVATE_AND_WAN, &format!("{source}  dnssec: false\n"));
    let dnssec = about(&unchecked, "dnssec");
    assert_eq!(dnssec.decided, "answers passed on unchecked");
    assert_eq!(dnssec.because, "`dns.dnssec` at line 9 says so");
    // A machine that runs no resolver decides nothing about it.
    assert!(
        !decided("")
            .iter()
            .any(|decision| decision.about == "dnssec")
    );
}

#[test]
fn a_machine_that_only_joins_takes_what_it_is_given_and_does_not_route() {
    let decisions = decided_on(
        "networks:\n  - name: office\n    internet: none\n",
        "networks:\n  - network: office\n",
    );
    assert_eq!(
        about(&decisions, "resolver").decided,
        "whatever the network hands out"
    );
    let forwarding = about(&decisions, "forwarding");
    assert_eq!(forwarding.decided, "off");
    assert!(forwarding.because.contains("consumer"), "{forwarding:?}");

    // And a machine on no network of its own making says that instead, rather
    // than blaming a role nobody wrote -- and that it asks nobody.
    let alone = decided("");
    assert!(
        about(&alone, "forwarding").because.contains("no network"),
        "{alone:?}"
    );
    assert_eq!(
        about(&alone, "resolver").decided,
        "none: it asks nothing beyond itself"
    );
}

#[test]
fn a_machine_whose_dns_block_names_its_resolvers_asks_them_through_its_own() {
    // A server behind somebody else's router: its address fixed on a network
    // nobody here runs, its resolvers in its `dns` block -- asked by its own
    // resolver, which checks their answers, and it forwards no packet.
    let behind = "networks:\n  - name: office\n    range: 192.168.40.0/24\n    \
                  internet: outbound\n";
    let source = "networks:\n  - network: office\n    address: 192.168.40.10\n    \
                  gateway: 192.168.40.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
    let decisions = decided_on(behind, source);
    let resolver = about(&decisions, "resolver");
    assert_eq!(resolver.decided, "this machine, on the loopback");
    assert_eq!(
        resolver.because,
        "its `dns` block names the resolvers it asks"
    );
    assert_eq!(about(&decisions, "forwarding").decided, "off");
    let dnssec = about(&decisions, "dnssec");
    assert_eq!(
        dnssec.decided,
        "every answer checked against the root's keys"
    );
    assert_eq!(dnssec.because, "it asks its own resolver");

    // Without the block, and no way out, nothing names it one.
    let decisions = decided_on(
        "networks:\n  - name: office\n    range: 192.168.40.0/24\n    internet: none\n",
        "networks:\n  - network: office\n    address: 192.168.40.10\n",
    );
    let resolver = about(&decisions, "resolver");
    assert_eq!(
        resolver.decided,
        "none: it asks nothing beyond its networks"
    );
    assert!(resolver.because.contains("fixed"), "{resolver:?}");
}

/// An installation with one pool, which is what makes it persistent.
const WITH_A_POOL: &str = "pools:\n  - name: data\n    disks: 1\n    \
                           datasets:\n      - name: srv\n        path: /srv\n";

#[test]
fn persistence_follows_the_pools_and_names_the_target() {
    let written = decided(WITH_A_POOL);
    let kept = about(&written, "persistence");
    assert_eq!(kept.decided, "on the pool data");
    assert!(kept.because.contains("`target: installation`"), "{kept:?}");

    // Persistence is the configuration's, not the delivery's (Q-114): an
    // installation without a pool keeps nothing either.
    let nothing_kept = decided("");
    assert_eq!(
        about(&nothing_kept, "persistence").decided,
        "none: a stateless image"
    );
}

/// A file of one pool `data` of `disks` disks, with one dataset.
fn with_a_pool_of(disks: u32) -> String {
    format!(
        "pools:\n  - name: data\n    disks: {disks}\n    datasets:\n      - name: srv\n        \
         path: /srv\n"
    )
}

#[test]
fn the_boot_set_is_said_by_its_level_and_where_it_comes_from() {
    // Requirement: Q-508 and the storage design's §3.1, the boot set's
    // level among what validate says it decided -- written or the standard
    // -- and three recommended where a pool survives two of its disks.
    // Technique: partition -- the standard, each level written, a pool
    // that survives one and one that survives two, a virtual machine.
    // Oracle: §3.1's table and its names.
    let standard = decided("");
    let said = about(&standard, "boot set");
    assert_eq!(
        said.decided,
        "2 disks, mirrored boot: the machine starts with 1 of them lost"
    );
    assert_eq!(
        said.because,
        "it is atomos's standard where `boot.disks` is not written (Q-508, decision 0100)"
    );
    let single = decided("boot:\n  disks: 1\n");
    let said = about(&single, "boot set");
    assert_eq!(
        said.decided,
        "1 disk, a single boot disk: the machine does not start once it is lost"
    );
    assert_eq!(said.because, "`boot.disks: 1`, line 2 of its file");
    let three = decided("boot:\n  disks: 3\n");
    assert_eq!(
        about(&three, "boot set").decided,
        "3 disks, three-way mirrored boot: the machine starts with 2 of them lost"
    );
    // A pool of two disks survives one: the standard alone.
    let mirrored = decided(&with_a_pool_of(2));
    assert!(
        !about(&mirrored, "boot set").because.contains("recommended"),
        "{:?}",
        about(&mirrored, "boot set")
    );
    // A pool of four survives two: three boot disks recommended.
    let four = decided(&with_a_pool_of(4));
    assert_eq!(
        about(&four, "boot set").because,
        "it is atomos's standard where `boot.disks` is not written (Q-508, decision 0100); the \
         pool data survives 2 of its disks, and `boot.disks: 3` starts the machine as long as \
         it lives where three of its disks suit -- recommended (the storage design's §3.1)"
    );
    // Written, nothing is recommended over it.
    let written = decided(&format!("boot:\n  disks: 3\n{}", with_a_pool_of(4)));
    assert_eq!(
        about(&written, "boot set").because,
        "`boot.disks: 3`, line 2 of its file"
    );
    // A virtual machine's one disk is the hypervisor's to keep.
    assert!(
        !decided("target: vm\n")
            .iter()
            .any(|decision| decision.about == "boot set")
    );
}

#[test]
fn a_machine_with_a_pool_is_told_its_filesystem_is_zfs_and_one_without_is_told_nothing() {
    let pooled = decided(WITH_A_POOL);
    let said = about(&pooled, "filesystem");
    assert_eq!(said.decided, "ZFS, OpenZFS built for this image's kernel");
    assert!(said.because.contains("decision 0054"), "{said:?}");
    // One db key, the project's, signs every machine's (REQ-SIGN-62).
    assert!(
        said.because.contains("the project's Secure Boot db key"),
        "{said:?}"
    );
    assert!(
        decided("")
            .iter()
            .all(|decision| decision.about != "filesystem"),
        "a stateless image has no filesystem of its own to decide"
    );
}

#[test]
fn a_stateless_image_says_it_is_one_and_a_persistent_one_names_its_pool() {
    let stateless = decided("");
    let said = about(&stateless, "persistence");
    assert_eq!(said.decided, "none: a stateless image");
    // The clarity review r27: an installation without a pool is installed
    // onto its own disks all the same (C16-f(1), option (a)).
    assert!(
        said.because.ends_with(
            "nothing written while it runs outlives a boot, and atomos Setup creates none when it \
             installs the machine (Q-370 as amended), but lays out the disks of its boot set all \
             the same"
        ),
        "{said:?}"
    );
    assert!(!said.because.contains("no installer"), "{said:?}");
    assert!(
        said.because
            .contains("declares no pool, so nothing written while it runs outlives a boot"),
        "{said:?}"
    );
    assert_eq!(
        about(&decided(WITH_A_POOL), "persistence").decided,
        "on the pool data"
    );
}

/// Verifies: REQ-CONFIG-731. Technique: partition. Oracle: specification.
/// A stateless image's persistence decision names its desktop's people's
/// homes among what does not outlive a boot, and a persistent one's does
/// not: a desktop without a pool, with one, and a machine without a
/// desktop, held to Q-114 (a configuration
/// without a pool is stateless, "which says so") and D-20261229-1348 (a
/// person's home lies on a pool).
#[test]
fn a_stateless_desktop_names_its_people_s_homes_among_what_no_boot_outlives() {
    let desk = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                users: [ada]\n";
    let stateless = decided(desk);
    let said = about(&stateless, "persistence");
    assert_eq!(said.decided, "none: a stateless image");
    assert_eq!(
        said.because,
        "`target: installation` declares no pool, so nothing written while it runs outlives a \
         boot -- not even what is saved in the home of ada --, and atomos Setup creates none \
         when it installs the machine (Q-370 as amended), but lays out the disks of its boot set \
         all the same"
    );
    // Without a desktop, no home is named.
    assert!(
        !about(&decided(""), "persistence").because.contains("home"),
        "{said:?}"
    );
    // With a pool, it is its pool that is decided.
    let kept = decided(&format!("{desk}{WITH_A_POOL}"));
    assert_eq!(about(&kept, "persistence").decided, "on the pool data");
}

#[test]
fn what_the_services_keep_is_said_kept_on_the_pool_or_lost_and_the_proven_version_anchored() {
    // Decision 0094: a machine that hands out addresses keeps Kea's leases
    // -- and, as a provider, the threat feeds' zones -- on its first pool,
    // or in memory without one; every machine keeps the last time its clock
    // was known synchronised beside them, and the timers' records (roadmap
    // M24.61), so that a run missed while it was off is made up.
    let leased = "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
                  vlan: 10\n    dhcp: 192.168.10.100-192.168.10.200\n  - name: wan\n    \
                  internet: exposed\n";
    let router = "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                  provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
    let kept = decided_on(leased, &format!("{router}{WITH_A_POOL}"));
    let said = all_about(&kept, "state");
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        said[0].decided,
        "kept on the pool data: Kea's leases, the threat feeds' zones and lists and what the \
         fetcher knows of each, the last time the clock was known synchronised, the timers' \
         records"
    );
    assert!(
        said[0].because.ends_with(
            "data/atomos-kea at /var/lib/kea, data/atomos-feeds at /var/lib/atomos-feeds, \
             data/atomos-timesync at /var/lib/systemd/timesync, data/atomos-timers at \
             /var/lib/systemd/timers"
        ),
        "{said:?}"
    );
    let lost = decided_on(leased, router);
    let said = all_about(&lost, "state");
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0]
            .decided
            .starts_with("in memory, lost at every boot: Kea's leases"),
        "{said:?}"
    );
    assert!(
        said[0].because.starts_with(
            "no pool is declared to keep it on, so the machine loses \
                                     every lease Kea handed out"
        ),
        "{said:?}"
    );
    // A machine that hands nothing out keeps its clock's saved time and the
    // timers' records alone, on its pool or in memory, said with what their
    // loss costs (roadmap M24.61).
    let clocked = decided(WITH_A_POOL);
    let said = all_about(&clocked, "state");
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        said[0].decided,
        "kept on the pool data: the last time the clock was known synchronised, the timers' \
         records"
    );
    let alone = decided("");
    let said = all_about(&alone, "state");
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        said[0].decided,
        "in memory, lost at every boot: the last time the clock was known synchronised, the \
         timers' records"
    );
    assert!(
        said[0].because.contains(
            "the machine loses when each timer last fired, so that a run missed while the \
             machine was off or restarting is not made up"
        ),
        "{said:?}"
    );
    // A machine that takes updates keeps the last version marked good in its
    // TPM, with a pool or without.
    let mut updated = on(leased, router).expect("the fixture assembles");
    updated.published = Some(atomos_config::schema::update::Published {
        project: "home".to_owned(),
        at: atomos_config::error::Location { line: 9, column: 9 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    let anchored = derive(&updated);
    let said = all_about(&anchored, "state");
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(
        said[1].decided,
        "the last version marked good kept in the TPM"
    );
    assert!(
        said[1].because.contains("with a pool or without"),
        "{said:?}"
    );
}

#[test]
fn the_journal_says_where_it_is_kept_and_how_long() {
    // Q-136: on the pool that holds the state where there is one, in memory
    // where there is not -- a bound of atomos's standard either way, and
    // the security evidence's days the project's `retention` says, at its
    // line there (decision 0160).
    let said = about(
        &decided_on("retention:\n  security_evidence: 30d\n", ""),
        "journal",
    )
    .clone();
    assert_eq!(said.decided, "in memory, at most 64 MiB, 30 days");
    assert!(said.because.contains("no pool"), "{said:?}");
    assert!(
        said.because.contains(
            "the project's `retention.security_evidence` says 30 days, line 2 of its file"
        ),
        "{said:?}"
    );

    let said = about(&decided(WITH_A_POOL), "journal").clone();
    assert!(
        said.decided.starts_with("kept on the pool ")
            && said.decided.ends_with(", a tenth of it at most, 90 days"),
        "{said:?}"
    );
    assert!(said.because.contains("atomos's standard"), "{said:?}");
}

#[test]
fn the_detail_is_normal_unless_the_image_raises_it() {
    // Decision 0352: absent, the block is the standard and says why; written,
    // the components it raises, the day it expires and the line that does.
    let said = about(&decided(""), "detail").clone();
    assert!(said.decided.starts_with("normal: "), "{said:?}");
    assert!(said.because.contains("§12d"), "{said:?}");

    let expires = atomos_vault::administrator::Day::of(std::time::SystemTime::now()).days_later(30);
    let said = about(
        &decided(&format!(
            "diagnostics:\n  debug: [time, networks]\n  expires: {expires}\n"
        )),
        "detail",
    )
    .clone();
    assert_eq!(
        said.decided,
        format!("debug for networks, time, into the diagnostic record, until {expires}")
    );
    assert!(said.because.contains("`diagnostics`, line 2"), "{said:?}");
}

#[test]
fn what_the_internet_reaches_is_said_where_there_is_an_internet() {
    // Q-336: what is named for it, service by service, and in so many words
    // nothing else -- or nothing at all.
    let project = "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: \
                   exposed\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n";
    let public = "networks:\n  - network: uplink\n  - network: lan\n    role: provider\ndns:\n  \
                  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";
    let said = about(&decided_on(project, public), "exposure").clone();
    assert_eq!(said.decided, "nothing");
    assert!(
        said.because
            .contains("the internet reaches into uplink, and reaches what is named for it"),
        "{said:?}"
    );
    let tunnelled = format!(
        "{project}    vpn:\n      peers:\n        - name: phone\n          address: \
         192.168.10.30\n          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
    );
    let said = about(&decided_on(&tunnelled, public), "exposure").clone();
    assert_eq!(
        said.decided,
        "WireGuard into lan on udp/51820, and nothing else"
    );
    // A public service is said beside it.
    let public_service = format!(
        "{public}services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    speaks: \
         [https]\n    reachable_from: [uplink]\n"
    );
    let said = about(&decided_on(&tunnelled, &public_service), "exposure").clone();
    assert!(
        said.decided.contains("on tcp/443") && said.decided.ends_with(", and nothing else"),
        "{said:?}"
    );
    // A machine on no internet has nothing to say of it.
    assert!(
        !decided("")
            .iter()
            .any(|decision| decision.about == "exposure")
    );
}

#[test]
fn several_ways_out_are_said_in_their_order_and_each_reached_once() {
    // Multi-WAN (Q-272): fibre first, DSL next, each one the internet reaches
    // into -- its order said with the tables its places derive, and what
    // the internet reaches said once, though it is opened on each.
    let project = "domain: office.example.com\nnetworks:\n  - name: dsl\n    internet: \
                   exposed\n  - name: fibre\n    internet: exposed\n  - name: lan\n    range: \
                   192.168.10.0/24\n    vlan: 10\n    vpn:\n      peers:\n        - name: \
                   phone\n          address: 192.168.10.30\n          key: \
                   AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";
    let source = "networks:\n  - network: dsl\n    priority: 2\n  - network: fibre\n    \
                  priority: 1\n  - network: lan\n    role: provider\ndns:\n  upstream: \
                  [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";
    let all = decided_on(project, source);
    let ways = about(&all, "ways out");
    assert!(
        ways.decided
            .starts_with("fibre (table 1001), then dsl (table 1002): the first while it is up"),
        "{ways:?}"
    );
    assert!(ways.because.contains("at lines 5 and 3"), "{ways:?}");
    assert!(
        ways.because
            .contains("what arrives by one, and what this machine answers from its address there"),
        "{ways:?}"
    );
    // WireGuard on each way out, kept from the tracker on each.
    assert_eq!(
        about(&all, "untracked").decided,
        "udp/51820 on dsl, udp/51820 on fibre"
    );
    let exposure = about(&all, "exposure");
    assert_eq!(
        exposure.decided,
        "WireGuard into lan on udp/51820, and nothing else"
    );
    assert!(
        exposure
            .because
            .contains("the internet reaches into fibre and dsl"),
        "{exposure:?}"
    );
    // One way out has no order to say.
    assert!(
        !decided("")
            .iter()
            .any(|decision| decision.about == "ways out")
    );
}

#[test]
fn the_order_is_settled_so_two_runs_print_the_same_log() {
    let source = "";
    assert_eq!(decided(source), decided(source));
    let order: Vec<&str> = decided(source).iter().map(|d| d.about).collect();
    assert_eq!(
        order,
        [
            "host name",
            "timezone",
            "plane",
            "resolver",
            "forwarding",
            "persistence",
            "state",
            "boot set",
            "journal",
            "detail",
            "proprietary",
            "built"
        ]
    );
}

#[test]
fn a_wireless_card_says_which_country_it_was_given_and_why() {
    let decisions = decided_on(
        "sites:\n  - name: here\n    timezone: Europe/Vienna\n",
        "hardware: [wifi]\n",
    );
    let country = about(&decisions, "wireless country");
    assert_eq!(country.decided, "AT");
    assert!(country.because.contains("Europe/Vienna"), "{country:?}");

    // A machine with no wireless card has no country to decide.
    let wired = decided("hardware: [audio]\n");
    assert!(!wired.iter().any(|d| d.about == "wireless country"));

    // A country the site writes is said with the line that writes it.
    let decisions = decided_on(
        "sites:\n  - name: here\n    timezone: Europe/Berlin\n    country: DE\n",
        "hardware: [wifi]\n",
    );
    let written = about(&decisions, "wireless country");
    assert_eq!(written.decided, "DE");
    assert_eq!(
        written.because,
        "its site's `country`, line 4 of the project file"
    );
}

#[test]
fn a_virtual_machine_keeps_what_it_writes_exactly_when_it_has_a_pool() {
    // Q-071: with a data partition it keeps like an installation, without
    // one nothing outlives a boot -- derived, and said.
    let stateless = decided("target: vm\n");
    // Built as its UKI, as every machine is: its disk is the installer's,
    // the one raw image every hypervisor imports (decision 0141 as amended,
    // Q-427).
    let built = about(&stateless, "built");
    assert_eq!(built.decided, "uki");
    assert!(
        built.because.contains("`target: vm`, line ")
            && built
                .because
                .contains("the one raw image every hypervisor imports (`atomos installer write <file>.img <machine>`)"),
        "{built:?}"
    );
    let installation = decided("");
    let installed = about(&installation, "built");
    assert!(
        installed
            .because
            .contains("the installer lays onto the machine's disks"),
        "{installed:?}"
    );
    let kept = about(&stateless, "persistence");
    assert_eq!(kept.decided, "none: a stateless image");
    assert!(kept.because.contains("no pool"), "{kept:?}");

    let stateful = decided(indoc! {"
        target: vm
        pools:
          - name: data
            capacity: 8GiB
            disks: 1
            datasets:
              - name: work
                path: /srv/work
    "});
    let kept = about(&stateful, "persistence");
    assert_eq!(kept.decided, "on the pool data");
    assert!(kept.because.contains("data partition"), "{kept:?}");
}

#[test]
fn a_machine_s_host_name_is_its_name_in_the_project_and_a_class_s_device_s_is_derived() {
    // No file writes a host name: a single machine's is its entry's name,
    // said with the line it is at; a class's machine's is the class's name
    // and digits of its machine ID (Q-273).
    let single = about(&decided(""), "host name").clone();
    assert_eq!(single.decided, "gw");
    assert_eq!(single.because, "its name in the project, line 7");
    let class = machine(
        "name: lobby\nmachines:\n  - name: kiosk\n    instances: many\n",
        "kiosk",
        "",
    )
    .expect("assembles");
    let said = about(&derive(&class), "host name").clone();
    assert_eq!(
        said.decided,
        "kiosk-<the first eight digits of its machine ID>"
    );
    assert_eq!(
        said.because,
        "kiosk is a class, `instances: many`: each machine is named at its first boot, apart \
         from the others"
    );
}

#[test]
fn a_machine_s_timezone_is_its_site_s() {
    let vienna = decided_on("sites:\n  - name: here\n    timezone: Europe/Vienna\n", "");
    let said = about(&vienna, "timezone");
    assert_eq!(said.decided, "Europe/Vienna");
    assert_eq!(
        said.because,
        "its site's `timezone`, line 3 of the project file"
    );
}

/// A project of a router, which provides `lan` and goes out by `wan`, and a
/// desk on `lan`, neither of whose files writes an address.
const ROUTED: &str = indoc! {"
    name: office
    domain: office.example.com
    networks:
      - name: wan
        internet: exposed
      - name: lan
        range: 192.168.10.0/24
        vlan: 10
    machines:
      - name: router
        instances: one
      - name: desk
        instances: one
"};

/// The router's file in [`ROUTED`].
const ROUTER: &str = indoc! {"
    vault:
      unlock: passphrase
    networks:
      - network: wan
      - network: lan
        role: provider
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
"};

/// What [`ROUTER`] adds to route `lan` out by `wan`.
const ROUTE: &str = "firewall:\n  routes:\n    - from: lan\n      to: wan\n";

/// A service of the router's own in [`ROUTED`]: the reason its project
/// needs a plane.
const SERVICE: &str =
    "services:\n  - name: web\n    package: nginx\n    command: [/usr/sbin/nginx]\n";

/// Verifies: REQ-PLANE-31. Technique: partition. Oracle: specification.
#[test]
fn a_project_with_no_plane_says_why_on_every_machine_and_what_would_ask_one() {
    // Principle 4 (every derived value explained) for D-20261229-2348-3:
    // the router of [`ROUTED`] and the desk it serves have no plane, and
    // each says so -- the router naming the network it serves as no
    // reason, the desk serving none -- with what would make the project
    // managed. Nothing recommended a plane: the files' choices are
    // written as atomos recommends them, and none is the plane.
    let files = [
        ("router", ROUTER),
        ("desk", "networks:\n  - network: lan\n"),
    ];
    let router = decided_in(ROUTED, &files, "router");
    let said = about(&router, "plane");
    assert_eq!(said.decided, "none: an image project");
    assert_eq!(
        said.because,
        format!(
            "{NO_REASON}; serving lan, as this machine does, is none (D-20261229-2348-3){ASKED}"
        )
    );
    let desk = decided_in(ROUTED, &files, "desk");
    let said = about(&desk, "plane");
    assert_eq!(said.decided, "none: an image project");
    assert_eq!(said.because, format!("{NO_REASON}{ASKED}"));
    // The breaker: a service of the router's own makes the project managed,
    // and every machine says where its plane runs -- the desk, off the
    // perimeter, as atomos recommends it.
    let serving = format!("{ROUTER}{SERVICE}");
    let files = [
        ("router", serving.as_str()),
        ("desk", "networks:\n  - network: lan\n"),
    ];
    let router = decided_in(ROUTED, &files, "router");
    assert_eq!(
        about(&router, "plane").decided,
        "the project's Management Plane runs on desk"
    );
    let desk = decided_in(ROUTED, &files, "desk");
    assert_eq!(
        about(&desk, "plane").decided,
        "the project's Management Plane runs here, whole"
    );
}

/// Why a machine of an image project has no plane, as its row says it
/// before what it serves: the reasons none of which holds.
const NO_REASON: &str = "no machine of the project offers a service of its own or holds its \
                         site's backups, no site link joins two of its machines, no site of it \
                         runs a cluster, and no `plane` is written (Q-511, Q-621)";

/// What the row says after: what would ask a plane.
const ASKED: &str = "; any one of these makes the project managed, and `atomos validate` then \
                     asks where its plane runs";

/// Verifies: REQ-PLANE-31. Technique: partition. Oracle: specification.
#[test]
fn a_router_ending_a_wireguard_access_of_written_peers_says_they_ask_no_plane() {
    // D-20261231-0202, on the owner's Q-360: the router of [`ROUTED`]
    // ending `vpn`, whose peers the project writes, is no reason for a
    // plane, and its row says so beside the networks it serves; the desk,
    // which ends none, says nothing of it.
    let source = ROUTED.replacen(
        "machines:\n",
        &format!("{}machines:\n", common::wireguard::VPN),
        1,
    );
    let router_file = ROUTER.replacen(
        "    role: provider\n",
        "    role: provider\n  - network: vpn\n    role: provider\n",
        1,
    );
    assert_ne!(router_file, ROUTER);
    let files = [
        ("router", router_file.as_str()),
        ("desk", "networks:\n  - network: lan\n"),
    ];
    let router = decided_in(&source, &files, "router");
    let said = about(&router, "plane");
    assert_eq!(said.decided, "none: an image project");
    assert_eq!(
        said.because,
        format!(
            "{NO_REASON}; serving lan, vpn, as this machine does, is none \
             (D-20261229-2348-3){ASKED}; admitting the WireGuard peers of vpn, each written in \
             the project, asks none either (Q-360, D-20261231-0202)"
        )
    );
    let desk = decided_in(&source, &files, "desk");
    assert_eq!(about(&desk, "plane").because, format!("{NO_REASON}{ASKED}"));
}

/// Verifies: REQ-PLANE-31. Technique: partition. Oracle: specification.
#[test]
fn a_machine_of_no_project_says_it_has_no_plane_and_why() {
    // A machine's file read with no project beside it is never managed,
    // whatever it provides (Q-511): its plane's row says so, a service of
    // its own included.
    for source in ["", SERVICE] {
        let decisions = decided(source);
        let said = about(&decisions, "plane");
        assert_eq!(said.decided, "none: a machine of no project", "{source}");
        assert_eq!(
            said.because,
            "its file is read with no project beside it, and a plane is written in a project's \
             file (Q-511), whatever the machine provides; written into a project, that project's \
             files decide"
        );
    }
}

#[test]
fn an_address_nothing_writes_and_no_name_leads_to_is_said_with_where_it_comes_from() {
    // A provider's is its range's first host; one on somebody else's
    // network is asked of its DHCP server (D5, D8).
    let files = [
        ("router", ROUTER),
        ("desk", "networks:\n  - network: lan\n"),
    ];
    let router = decided_in(ROUTED, &files, "router");
    let said: Vec<(&str, &str)> = all_about(&router, "address")
        .into_iter()
        .map(|decision| (decision.decided.as_str(), decision.because.as_str()))
        .collect();
    assert_eq!(
        said,
        [
            (
                "asked of wan's DHCP server",
                "nothing writes one, and the network hands its machines theirs"
            ),
            (
                "192.168.10.1/24 on lan",
                "this machine provides lan: its range's first host"
            ),
        ]
    );
    // The desk's on lan is its name's, which is said as that, once.
    let desk = decided_in(ROUTED, &files, "desk");
    let said = all_about(&desk, "address");
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].decided.ends_with(" on lan, from its name"),
        "{said:?}"
    );
    // A session's is the session's; an address written is no decision.
    let dialled = decided_on(
        "networks:\n  - name: external\n    internet: exposed\n  - name: office\n    range: \
         192.168.20.0/24\n    internet: none\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: external\n    pppoe:\n      \
         username: isp\n      password: vault:isp\n  - network: office\n    address: \
         192.168.20.5\n",
    );
    let said: Vec<(&str, &str)> = all_about(&dialled, "address")
        .into_iter()
        .map(|decision| (decision.decided.as_str(), decision.because.as_str()))
        .collect();
    assert_eq!(
        said,
        [(
            "the PPPoE session's on external",
            "its `pppoe` block dials the session, which is given the address"
        )]
    );
}

#[test]
fn a_way_out_the_project_derives_is_said_and_one_of_the_machine_s_own_is_not() {
    // The desk is on one network whose provider routes it to the internet:
    // that is its way out, though nothing writes it (Q-272).
    let router = format!("{ROUTER}{ROUTE}");
    let desk = "networks:\n  - network: lan\n";
    let files = [("router", router.as_str()), ("desk", desk)];
    let desk = decided_in(ROUTED, &files, "desk");
    let said = about(&desk, "way out");
    // Its address is from its name, fixed: the provider is its router.
    assert!(
        said.decided.starts_with("lan, through its provider at "),
        "{said:?}"
    );
    // Taken by DHCP from the run the router hands out, the router comes with
    // the address.
    let handing = ROUTED.replace(
        "    vlan: 10\n",
        "    vlan: 10\n    dhcp: 192.168.10.100-192.168.10.199\n",
    );
    let leased = [
        ("router", router.as_str()),
        ("desk", "networks:\n  - network: lan\n    address: dhcp\n"),
    ];
    assert_eq!(
        about(&decided_in(&handing, &leased, "desk"), "way out").decided,
        "lan"
    );
    assert_eq!(
        said.because,
        "the one network desk is on whose provider routes it to the internet"
    );
    // The router's own way out is the project's to say, not derived.
    assert!(
        all_about(&decided_in(ROUTED, &files, "router"), "way out").is_empty(),
        "the router goes out by its own"
    );
    // Written, the way out is stated, and nothing is derived.
    let written = [
        ("router", router.as_str()),
        (
            "desk",
            "networks:\n  - network: lan\n    address: dhcp\n    way_out: true\n",
        ),
    ];
    assert_eq!(
        all_about(&decided_in(&handing, &written, "desk"), "way out"),
        Vec::<&Decision>::new()
    );
}

/// The project of [`PUBLIC`]: an uplink the internet reaches, and `lan`,
/// with a tunnel of its own beside its wire.
const PUBLIC_PROJECT: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: uplink
        internet: exposed
      - name: lan
        vlan: 10
        range: 192.168.10.0/24
        vpn:
          peers:
            - name: phone
              address: 192.168.10.30
              key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
"};

/// A router of [`PUBLIC_PROJECT`] whose uplink the internet reaches at an
/// address it routes to, and a page the internet reaches there: everything
/// the flood and spoofing protection decides.
const PUBLIC: &str = indoc! {"
    networks:
      - network: uplink
        address: 5.1.0.20/24
        gateway: 5.1.0.1
      - network: lan
        role: provider
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    vault:
      unlock: passphrase
    services:
      - name: web
        command: [/usr/sbin/nginx]
        speaks: [https]
        reachable_from: [uplink]
"};

#[test]
fn what_is_filtered_before_the_connection_tracker_is_said_where_it_is_derived() {
    let decisions = decided_on(PUBLIC_PROJECT, PUBLIC);
    let proxy = about(&decisions, "syn proxy");
    assert_eq!(
        proxy.decided,
        "tcp/443 on uplink, under a flood, with segments of 1380"
    );
    assert!(
        proxy
            .because
            .contains("atomos-connection-table derives from the table at every start"),
        "{proxy:?}"
    );
    assert_eq!(
        about(&decisions, "untracked").decided,
        "udp/51820 on uplink"
    );
    assert_eq!(about(&decisions, "bogons").decided, "refused on uplink");
    assert_eq!(
        about(&decisions, "reverse path").decided,
        "strict, but loose on lan-wg"
    );
    // WireGuard's port on uplink, and no route out: lan alone needs none.
    assert_eq!(
        about(&decisions, "fragments").decided,
        "to this machine, dropped on lan"
    );
    let connections = about(&decisions, "connections");
    assert_eq!(
        connections.decided,
        "6 % of the memory, 131072 entries at least"
    );
    assert!(
        connections
            .because
            .contains("carries other machines' connections"),
        "{connections:?}"
    );
    // Nothing translated: no route out.
    assert!(
        !decisions
            .iter()
            .any(|decision| decision.about == "idle timeout"),
        "{decisions:?}"
    );
    let routed = decided_on(
        PUBLIC_PROJECT,
        &format!("{PUBLIC}firewall:\n  routes:\n    - from: lan\n      to: uplink\n"),
    );
    assert_eq!(
        about(&routed, "idle timeout").decided,
        "7440 s for a connection out of uplink, the kernel's 432000 s for every other"
    );
    // A machine of nothing derives none of it.
    let alone = decided("");
    for what in [
        "syn proxy",
        "untracked",
        "idle timeout",
        "bogons",
        "reverse path",
        "fragments",
        "connections",
    ] {
        assert!(
            !alone.iter().any(|decision| decision.about == what),
            "{what}: {alone:?}"
        );
    }
}

#[test]
fn a_seat_session_says_what_its_logins_hold_of_the_memory_and_why() {
    // Measurement 0193: the seat session runs as logins do, so its
    // logins hold all but the services' floor -- said with the line of the
    // desktop session it follows from.
    let decisions = decided(indoc! {"
        users:
          - name: ada
            service: false
            shell: /bin/bash
        desktop:
          users: [ada]
    "});
    let memory = about(&decisions, "memory");
    assert_eq!(
        memory.decided,
        "every login together holds 60% of the memory and 15% more in swap, each login 20%, \
         each account 25% but ada's, which hold what every login together may; the services' \
         floor of 25% is no login's, 8% of the memory guaranteed the services and each that \
         must survive what it runs in, and 30% of the logins' protected from the machine's \
         background work"
    );
    assert!(
        memory.because.contains("the desktop session, line 6")
            && memory.because.contains("measurement 0193"),
        "{memory:?}"
    );
    // A kiosk is a seat session as well: one memory model, said from the
    // kiosk's line, its account holding what the desktop's person does.
    let decisions = decided(indoc! {"
        users:
          - name: kiosk
            service: true
        kiosk:
          user: kiosk
          url: https://intranet.example.com/lobby
    "});
    let memory = about(&decisions, "memory");
    assert_eq!(
        memory.decided,
        "every login together holds 60% of the memory and 15% more in swap, each login 20%, \
         each account 25% but kiosk's, which hold what every login together may; the \
         services' floor of 25% is no login's, 8% of the memory guaranteed the services and \
         each that must survive what it runs in, and 30% of the logins' protected from the \
         machine's background work"
    );
    assert!(
        memory
            .because
            .starts_with("the kiosk, line 5, runs as logins do")
            && memory.because.contains("measurement 0193"),
        "{memory:?}"
    );
    // Without one, the quarter every image holds its logins to is no
    // derivation of the file's, and nothing is said.
    let without = decided("");
    let said = all_about(&without, "memory");
    assert!(said.is_empty(), "{said:?}");
}

/// Ada at a desktop whose block says `choice` beside her.
fn a_desktop_choosing(choice: &str) -> String {
    format!(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
         desktop:\n  users: [ada]\n{choice}"
    )
}

#[test]
fn a_desktop_says_the_applications_it_takes_what_came_with_them_and_what_nothing_opens() {
    // Requirement: what a desktop takes is said where it is decided, with
    // what came with each application unasked -- the programs it needs --
    // and each media type no application of the atomos Desktop on the image
    // opens because the one that would was left out (the owner, 2026-12-22:
    // never silently added or silently missing; rules.md "Derived, and
    // said"). Technique:
    // equivalence classes of the choice. Oracle: the Archive Manager's, the
    // Calculator's, the Clocks' and the Console's manifests (their needs) --
    // Files' one need, the decode helper, the session carries for the
    // Settings already -- and the Text Editor's and Files' desktop entries
    // (their MimeType).
    let every = decided(&a_desktop_choosing(""));
    let taken = about(&every, "applications");
    assert_eq!(
        taken.decided,
        "archive_manager, calculator, clocks, console, files, sound_recorder, system_monitor, \
         text_editor, and with them what they need: archive_manager: \
         atomos-archive-reader; calculator: atomos-calculator-answers; clocks: \
         atomos-clocks-alarms and atomos-wake; console: atomos-console-host"
    );
    assert_eq!(
        taken.because,
        "the block writes neither `applications` nor `without`: every application of the atomos \
         Desktop, its utilities whole, and one atomos adds later too"
    );

    let clocks = decided(&a_desktop_choosing("  applications: [clocks]\n"));
    let taken = about(&clocks, "applications");
    assert_eq!(
        taken.decided,
        "clocks, and with them what they need: clocks: atomos-clocks-alarms and atomos-wake"
    );
    assert_eq!(
        taken.because,
        format!(
            "`applications` names them, and no other comes; no application of the atomos \
             Desktop here opens {}, which archive_manager opens, left out; no application of \
             the atomos Desktop here opens inode/directory, which files opens, left out; no \
             application of the atomos Desktop here opens text/plain, application/x-zerosize, \
             which text_editor opens, left out",
            atomos_programs::ARCHIVE_MANAGER.opens.join(", ")
        )
    );

    let calculator = decided(&a_desktop_choosing("  applications: [calculator]\n"));
    assert_eq!(
        about(&calculator, "applications").decided,
        "calculator, and with them what they need: calculator: atomos-calculator-answers"
    );

    // An application that needs no program beside it is named alone.
    let editor = decided(&a_desktop_choosing("  applications: [text_editor]\n"));
    assert_eq!(about(&editor, "applications").decided, "text_editor");

    let alone = decided(&a_desktop_choosing("  applications: []\n"));
    assert_eq!(
        about(&alone, "applications").decided,
        "none: the session alone, with the Settings"
    );

    let without = decided(&a_desktop_choosing("  without: [text_editor]\n"));
    let taken = about(&without, "applications");
    assert_eq!(
        taken.because,
        "every application of the atomos Desktop but those `without` names, and one atomos adds \
         later too; no application of the atomos Desktop here opens text/plain, \
         application/x-zerosize, which text_editor opens, left out"
    );
    // A machine without a desktop decides nothing of applications.
    assert!(
        all_about(&decided(""), "applications").is_empty(),
        "no desktop, no applications"
    );
}
