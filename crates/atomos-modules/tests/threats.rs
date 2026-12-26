// SPDX-License-Identifier: Apache-2.0

//! The DNS threat protection (decision 0089): what the build writes for the
//! fetcher, the loader and the resolver -- and Unbound itself, started on
//! what the build wrote, refusing what a feed lists, answering what is
//! allowed for whom it is allowed, and reading a zone again when it changed.

mod common;

use atomos_feeds::feed::Feed;
use atomos_feeds::zone::{Action, Trigger};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::Legacy as _;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_modulekit::written::Written;
use atomos_modules::threats::Threats;

use common::files::text;
use common::oracle::{contained, laid_out, program_laid, scratch};
use common::sandboxes::Nothing;
use common::{build_config, of_a_project, on};

/// The project of [`ROUTER`]: an office, which takes the free feeds, as
/// recommended.
const OFFICE: &str = "\
domain: office.example.com
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
  - name: external
    internet: exposed
";

/// An office's router, which asks upstream and lets nothing through.
const ROUTER: &str = "\
dns:
  upstream: [9.9.9.9, 149.112.112.112]
networks:
  - network: lan
    role: provider
  - network: external
    role: consumer
    address: dhcp
vault:
  unlock: passphrase
";

/// The project of a club: it takes every feed, abuse.ch's keyed ones too,
/// and lets names through: two for the printers' network, one for `lan`,
/// two for every client.
const CLUB: &str = "\
name: club
domain: club.example.org
threats:
  - feed: feodo
  - feed: drop
  - feed: urlhaus
    key: vault:feeds-key
  - feed: threatfox
    key: vault:feeds-key
allowances:
  - name: files.example.net
    because: the printers' firmware is fetched from there
    networks: [printers]
  - name: tools.example.net
    because: the lab's tools, which a feed listed once by mistake
    networks: [lan]
  - name: shared.example.net
    because: the club's calendar
  - name: c2.example.net
    because: the printers' vendor, whose address a feed lists
    networks: [printers]
  - name: partner.example.net
    because: the partner club's results, on every machine
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
  - name: guests
    range: 192.168.20.0/24
    vlan: 20
  - name: printers
    range: 192.168.30.0/24
    vlan: 30
  - name: uplink
    internet: exposed
machines:
  - name: gw
    instances: one
";

/// Its router, which fetches with abuse.ch's key and serves every network
/// the project's allowances name.
const CLUB_ROUTER: &str = "\
networks:
  - network: lan
    role: provider
  - network: guests
    role: provider
  - network: printers
    role: provider
  - network: uplink
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

const SETTINGS: &str = "/etc/atomos/feeds";
const FRAGMENT: &str = "/etc/unbound/atomos.d/20-threats.conf";
const PASSED: &str = "/etc/unbound/policies/passthru.atomos.ts13.de.rpz";

/// Verifies: REQ-FIREWALL-105. Technique: partition. Oracle: specification.
#[test]
fn a_machine_that_asks_upstream_refuses_what_its_project_s_feeds_list() {
    // The free feeds: of names, Feodo Tracker alone.
    let image = build_config(&on(OFFICE, ROUTER), &Nothing);
    let settings = text(&image, SETTINGS);
    let said: Vec<&str> = settings
        .lines()
        .filter(|line| !line.starts_with('#') && !line.starts_with("passed "))
        .collect();
    assert_eq!(
        said,
        [
            "feed feodo",
            "needed 9.9.9.9 a resolver the machine asks upstream",
            "needed 149.112.112.112 a resolver the machine asks upstream"
        ]
    );
    // Each name never refused, whose addresses Feodo Tracker may not list.
    for name in ["office.example.com", "deb.debian.org", "ptbtime1.ptb.de"] {
        assert!(
            settings.contains(&format!("\npassed {name}\n")),
            "{name} in:\n{settings}"
        );
    }
    let fragment = text(&image, FRAGMENT);
    assert!(
        fragment.contains(
            "\nrpz:\n    name: \"feodo.threats.atomos.ts13.de.\"\n    zonefile: \
             \"/var/lib/atomos-feeds/feodo.rpz\"\n    # Whatever a zone says, a refusal: \
             NXDOMAIN, logged.\n    rpz-action-override: nxdomain\n"
        ),
        "{fragment}"
    );
    assert!(
        fragment.contains("    rpz-log-name: \"feodo\"\n"),
        "{fragment}"
    );
    // The versions' zone, local data the fetcher writes, before the feeds,
    // its cover beside it.
    assert!(
        fragment.contains(
            "\nrpz:\n    name: \"versions.threats.atomos.ts13.de.\"\n    zonefile: \
             \"/var/lib/atomos-feeds/versions.rpz\"\n\nforward-zone:\n    name: \
             \"versions.threats.atomos.ts13.de.\"\n"
        ),
        "{fragment}"
    );
    assert!(
        fragment.find("name: \"versions.").expect("the versions")
            < fragment.find("name: \"feodo.").expect("the feed")
    );
    // The names never refused come first, and pass every name below them.
    assert!(
        fragment.find("passthru.atomos.ts13.de").expect("passed")
            < fragment.find("feodo.threats").expect("the feed")
    );
    let passed = text(&image, PASSED);
    for name in [
        "office.example.com",
        "feodotracker.abuse.ch",
        "ptbtime1.ptb.de",
        "gbg1.nts.netnod.se",
        "bevtime2.metrologie.at",
        "time.cloudflare.com",
    ] {
        assert!(
            passed.contains(&format!(
                "\n{name} CNAME rpz-passthru.\n*.{name} CNAME rpz-passthru.\n"
            )),
            "{name} in:\n{passed}"
        );
    }
    assert!(!passed.contains("urlhaus"), "{passed}");
    // Answers are held to the zones before their signatures are checked.
    assert!(
        text(&image, atomos_modules::unbound::CONFIGURATION)
            .contains("\n    module-config: \"respip validator iterator\"\n"),
    );
    assert!(!fragment.contains("define-tag"), "{fragment}");
}

#[test]
fn threats_writes_its_goldens() {
    // A company's router, the free feeds; and a club's, abuse.ch's key
    // given and names let through, for two networks and every client.
    common::built_on(OFFICE, ROUTER).golden("threats", "threats/free");
    common::built_assembled(of_a_project(CLUB, CLUB_ROUTER)).golden("threats", "threats/club");
}

/// Verifies: REQ-UNBOUND-5. Technique: scenario. Oracle: specification.
#[test]
fn the_fetcher_has_the_internet_and_the_loader_the_resolver_s_socket_alone() {
    let image = build_config(&on(OFFICE, ROUTER), &Nothing);
    let fetcher = text(&image, "/etc/systemd/system/atomos-feeds.service");
    for line in [
        "\nExecStart=/usr/lib/atomos/atomos-feeds fetch\n",
        "\nUser=atomos-feeds\n",
        "\nStateDirectory=atomos-feeds\n",
        // Its requests to the loaders, its group's to take one away.
        "\nRuntimeDirectory=atomos-feeds\nRuntimeDirectoryPreserve=yes\nRuntimeDirectoryMode=0770\n",
        // Up once executed: the boot never waits for the world, and a run
        // that could not reach a publisher is started again after one, two,
        // four and eight minutes (decision 0089).
        "\nType=exec\n",
        "\nRuntimeMaxSec=10min\n",
        "\nRestart=no\nRestartForceExitStatus=75\nRestartSec=1min\nRestartSteps=3\n\
         RestartMaxDelaySec=8min\n",
    ] {
        assert!(fetcher.contains(line), "{line:?} in:\n{fetcher}");
    }
    assert!(!fetcher.contains("unbound\n"), "{fetcher}");
    assert!(!fetcher.contains("LoadCredential"), "{fetcher}");
    let timer = text(&image, "/etc/systemd/system/atomos-feeds.timer");
    assert!(timer.contains("\nOnCalendar=*:0/15\n"), "{timer}");
    let loader = text(&image, "/etc/systemd/system/atomos-feeds-load.service");
    // The fetcher's request taken first; then the resolver told, by the
    // program's own client, to read each feed's zone again, the versions'
    // last.
    assert!(
        loader.contains(
            "\nExecStartPre=/usr/lib/atomos/atomos-feeds take changed\n\
             ExecStart=/usr/lib/atomos/atomos-feeds reload feodo.threats.atomos.ts13.de \
             versions.threats.atomos.ts13.de\n"
        ),
        "{loader}"
    );
    assert!(
        loader.contains("\nSupplementaryGroups=unbound atomos-feeds\n"),
        "{loader}"
    );
    // The requests' directory alone, where it is there; and why a user of
    // the moment that may write it leaves nothing there.
    for line in [
        "\nReadWritePaths=-/run/atomos-feeds\n",
        "\nX-AtomosLeavesNothing=it writes nothing in /run/atomos-feeds but takes the request \
         the fetcher left there\n",
    ] {
        assert!(loader.contains(line), "{line:?} in:\n{loader}");
    }
    assert!(loader.contains("\nDynamicUser=yes\n"), "{loader}");
    // No network of its own, and no address family but the local one: the
    // resolver's socket alone.
    for line in [
        "\nPrivateNetwork=yes\n",
        "\nRestrictAddressFamilies=AF_UNIX\n",
    ] {
        assert!(loader.contains(line), "{line:?} in:\n{loader}");
    }
    let watching = text(&image, "/etc/systemd/system/atomos-feeds-load.path");
    assert!(
        watching.contains("\nPathExists=/run/atomos-feeds/changed\n"),
        "{watching}"
    );
    assert!(image.exists("/etc/systemd/system/paths.target.wants/atomos-feeds-load.path"));
    // Started with the timers, once the clock is known, and on its quarter
    // hours: no target of the boot waits for it (decision 0207).
    assert!(image.exists("/etc/systemd/system/timers.target.wants/atomos-feeds.timer"));
    assert!(image.exists("/etc/systemd/system/timers.target.wants/atomos-feeds.service"));
    assert!(
        fetcher.ends_with(
            "\n[Install]\nWantedBy=timers.target\nX-AtomosStartedBecause=the feeds fetched \
             since the last start are taken as soon as the clock is known\n"
        ),
        "{fetcher}"
    );
    assert!(text(&image, "/etc/passwd").contains("\natomos-feeds:x:"));
}

#[test]
fn a_machine_with_no_way_out_refuses_nothing_as_a_threat() {
    // Q-268: it asks nobody, and its resolver refuses every name it does
    // not serve already.
    let built = common::built_assembled(common::router_of(false));
    assert!(!built.image.exists(SETTINGS));
    assert!(!built.image.exists(FRAGMENT));
    assert!(
        !built
            .text(atomos_modules::unbound::CONFIGURATION)
            .contains("respip")
    );
}

#[test]
fn a_project_that_takes_abuse_ch_s_keyed_feeds_fetches_with_its_key() {
    let config = of_a_project(CLUB, CLUB_ROUTER);
    let image = build_config(&config, &Nothing);
    assert_eq!(
        text(&image, SETTINGS)
            .lines()
            .filter(|line| line.starts_with("feed "))
            .collect::<Vec<_>>(),
        ["feed feodo", "feed urlhaus", "feed threatfox"]
    );
    let table = text(&image, "/etc/atomos/credentials.d/threats");
    assert!(
        table.contains("\ngive\tatomos-feeds.service\tfeeds_key\tfeeds-key\n"),
        "{table}"
    );
    let fetcher = text(&image, "/etc/systemd/system/atomos-feeds.service");
    assert!(
        fetcher.contains("\nLoadCredential=feeds_key:/run/atomos-keyring/give\n"),
        "{fetcher}"
    );
    // Given the vault's key: the vault opened waited for (Q-499).
    assert!(
        fetcher.contains(
            "\nRequires=atomos-vault-opened.service\nAfter=atomos-vault-opened.service\nConditionPathExists=/run/atomos-keyring/give\n"
        ),
        "{fetcher}"
    );
    let passed = text(&image, PASSED);
    for name in [
        "club.example.org",
        "urlhaus-api.abuse.ch",
        "threatfox-api.abuse.ch",
    ] {
        assert!(
            passed.contains(&format!("\n{name} CNAME")),
            "{name} in:\n{passed}"
        );
    }
}

#[test]
fn a_project_that_declares_its_collection_fetches_it_with_its_credentials() {
    // Roadmap M5.175: the organisation's own TAXII 2.1 collection, beside
    // abuse.ch's keyed feeds -- each secret a credential of the fetcher's.
    let url = "https://cti.partner.example.net/taxii2/api1/collections/\
               91a7b528-80eb-42ed-a74d-c6fbd5a26116/";
    let project = CLUB.replace(
        "    key: vault:feeds-key\nallowances:",
        &format!(
            "    key: vault:feeds-key\n  - collection: {url}\n    key: vault:cti\nallowances:"
        ),
    );
    let image = build_config(&of_a_project(&project, CLUB_ROUTER), &Nothing);
    let settings = text(&image, SETTINGS);
    assert!(
        settings.contains("feed threatfox\nfeed collection\n"),
        "{settings}"
    );
    assert!(
        settings.ends_with(&format!("collection {url}\n")),
        "{settings}"
    );
    let table = text(&image, "/etc/atomos/credentials.d/threats");
    assert!(
        table.ends_with(
            "\ngive\tatomos-feeds.service\tfeeds_key\tfeeds-key\n\
             give\tatomos-feeds.service\tcollection_key\tcti\n"
        ),
        "{table}"
    );
    let fetcher = text(&image, "/etc/systemd/system/atomos-feeds.service");
    assert!(
        fetcher.contains("\nLoadCredential=collection_key:/run/atomos-keyring/give\n"),
        "{fetcher}"
    );
    assert!(
        text(&image, PASSED).contains("\ncti.partner.example.net CNAME"),
        "the collection's server never refused"
    );
}

/// The names of the clauses of `kind` -- `rpz`, `auth-zone`,
/// `forward-zone` -- in `configuration`, Unbound's files read in order.
fn clauses(configuration: &str, kind: &str) -> Vec<String> {
    let opened = format!("{kind}:");
    let mut names = Vec::new();
    let mut within = false;
    for line in configuration.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            within = line == opened;
            continue;
        }
        if within && let Some(name) = line.trim().strip_prefix("name: ") {
            names.push(name.trim_matches('"').to_owned());
        }
    }
    names
}

/// Verifies: REQ-UNBOUND-6. Technique: partition. Oracle: specification.
///
/// Every zone Unbound holds as an authority -- each zone of a policy's the
/// build writes -- stands beside a zone forwarded to the machine's
/// resolvers at its very name, and the zone of what none holds comes last,
/// holding every name beneath each of them and itself: Unbound resolves a
/// name beneath an authority's zone from the root's servers, in the clear,
/// unless a zone forwarded stands at its name. Partitioned by the free
/// feeds and every feed with allowances for some clients, and by the
/// resolvers asked over TLS and in the clear, over the whole configuration
/// the build writes; expected by Unbound's own grammar of its clauses and
/// the resolvers the `dns` block names.
#[test]
fn every_zone_of_a_policy_s_stands_beside_its_cover_and_the_absent_zone_holds_beneath_each() {
    // Each cover forwarded as the root's own zone is: the same resolvers,
    // over TLS where the machine asks them so, and in the clear where its
    // configuration says `tls_name: none`.
    const OVER_TLS: &str = "    forward-tls-upstream: yes\n    forward-addr: \
                            9.9.9.9@853#dns.quad9.net\n    forward-addr: \
                            149.112.112.112@853#dns.quad9.net\n";
    const IN_THE_CLEAR: &str = "    forward-addr: 9.9.9.9\n    forward-addr: 149.112.112.112\n";
    let in_the_clear = ROUTER.replace(
        "  upstream: [9.9.9.9, 149.112.112.112]\n",
        "  upstream: [9.9.9.9, 149.112.112.112]\n  tls_name: none\n",
    );
    for (what, project, machine, asked) in [
        ("the free feeds", None, ROUTER, OVER_TLS),
        ("every feed", Some(CLUB), CLUB_ROUTER, OVER_TLS),
        ("in the clear", None, in_the_clear.as_str(), IN_THE_CLEAR),
    ] {
        let config =
            project.map_or_else(|| on(OFFICE, machine), |club| of_a_project(club, machine));
        let image = build_config(&config, &Nothing);
        let written = format!(
            "{}{}",
            text(&image, "/etc/unbound/unbound.conf"),
            text(&image, FRAGMENT)
        );
        let zones = [clauses(&written, "rpz"), clauses(&written, "auth-zone")].concat();
        let forwarded = clauses(&written, "forward-zone");
        assert!(zones.len() >= 4, "{what}: {written}");
        for zone in &zones {
            assert!(
                forwarded.contains(zone),
                "{what}: {zone} uncovered:\n{written}"
            );
        }
        assert_eq!(
            zones.last().map(String::as_str),
            Some("absent.atomos.ts13.de."),
            "{what}"
        );
        for zone in &zones {
            assert!(
                written.contains(&format!(
                    "forward-zone:\n    name: \"{zone}\"\n    # Beneath the zone above, what \
                     reaches a resolution is asked of the\n    # machine's resolvers, as every \
                     name: never the root's servers.\n    forward-first: no\n{asked}"
                )),
                "{what}: {zone}:\n{written}"
            );
        }
        let absent = text(&image, "/etc/unbound/policies/absent.atomos.ts13.de.rpz");
        for zone in &zones {
            let zone = zone.trim_end_matches('.');
            assert!(
                absent.contains(&format!("\n{zone} CNAME .\n*.{zone} CNAME .\n")),
                "{what}: {zone} in:\n{absent}"
            );
        }
        assert!(
            written.contains(
                "    zonefile: \"/etc/unbound/policies/absent.atomos.ts13.de.rpz\"\n    \
                 rpz-log: yes\n    rpz-log-name: \"absent\"\n"
            ),
            "{what}: {written}"
        );
    }
}

/// Verifies: REQ-UNBOUND-6. Technique: partition. Oracle: specification.
///
/// Zones of a policy's are never written for a machine that asks no
/// resolver: their covers would forward to nobody, which Unbound reads as
/// resolving from the root. The invalid class: the step without its
/// resolvers, refused in its own words.
#[test]
fn zones_of_a_policy_s_with_no_resolver_to_cover_them_are_refused() {
    let mut step = step_of(&on(OFFICE, ROUTER));
    step.inputs.remove("upstream");
    let why = threats_ran(&step, &mut common::image()).expect_err("refused");
    assert!(
        why.contains(
            "zones of a policy's on a machine that asks no resolver: a name beneath them would \
             be resolved from the root's servers, in the clear"
        ),
        "{why}"
    );
}

#[test]
fn an_allowance_is_let_through_for_the_clients_it_names() {
    let image = build_config(&of_a_project(CLUB, CLUB_ROUTER), &Nothing);
    let fragment = text(&image, FRAGMENT);
    for line in [
        "    define-tag: \"network-lan network-printers\"\n",
        "    access-control-tag: 192.168.10.0/24 \"network-lan\"\n",
        "    access-control-tag: 192.168.30.0/24 \"network-printers\"\n",
        "    name: \"allow-1.atomos.ts13.de.\"\n    zonefile: \
         \"/etc/unbound/policies/allow-1.atomos.ts13.de.rpz\"\n    tags: \"network-printers\"\n",
        "    name: \"allow-2.atomos.ts13.de.\"\n    zonefile: \
         \"/etc/unbound/policies/allow-2.atomos.ts13.de.rpz\"\n    tags: \"network-lan\"\n",
    ] {
        assert!(fragment.contains(line), "{line:?} in:\n{fragment}");
    }
    assert!(
        fragment.contains(
            "    name: \"allow-3.atomos.ts13.de.\"\n    zonefile: \
             \"/etc/unbound/policies/allow-3.atomos.ts13.de.rpz\"\n\nforward-zone:"
        ),
        "every client's, untagged:\n{fragment}"
    );
    // A network is told apart by its range, and nothing inside it by an
    // address of its own.
    assert!(!fragment.contains("/32"), "{fragment}");
    assert!(!fragment.contains("access-control-view"), "{fragment}");
    let allowed = text(&image, "/etc/unbound/policies/allow-2.atomos.ts13.de.rpz");
    assert!(
        allowed.contains(
            "; Let through by the project's allowances: tools.example.net: the lab's tools, \
             which a feed listed once by mistake\n"
        ),
        "{allowed}"
    );
    assert!(
        allowed.ends_with("*.tools.example.net CNAME rpz-passthru.\n"),
        "{allowed}"
    );
}

/// The module's one step for `config`, as the planner writes it.
fn step_of(config: &atomos_config::schema::Config) -> Step {
    let mut steps = Threats
        .steps(config, &Generated::default())
        .expect("its steps");
    assert_eq!(steps.len(), 1, "{steps:?}");
    steps.remove(0)
}

/// `step` run into `image`, or what refused it, as the journal says it.
fn threats_ran(step: &Step, image: &mut Rootfs) -> Result<(), String> {
    Threats
        .run(
            step,
            &mut Build {
                image,
                sources: &common::nothing_to_read(),
                sandbox: &Nothing,
                written: &Written::default(),
            },
        )
        .map_err(|error| atomos_error::said(&error))
}

#[test]
fn the_clients_are_tagged_for_the_allowances_that_name_them_alone() {
    // lan is named by no allowance here: it carries no tag, and guests and
    // the printers, which one names each, their own.
    let config = of_a_project(
        &CLUB.replace("networks: [lan]", "networks: [guests]"),
        CLUB_ROUTER,
    );
    let step = step_of(&config);
    assert_eq!(
        step.inputs.get("tagged").map(String::as_str),
        Some("192.168.20.0/24\tnetwork-guests\n192.168.30.0/24\tnetwork-printers"),
        "{step:?}"
    );
    // A network with no subnet of its own has no clients to name: its
    // allowance tags nobody, and the feeds refuse for them as for anybody.
    let mut unaddressed = config;
    for network in &mut unaddressed.networks {
        if network.name.value == "guests" {
            network.address.value = atomos_config::schema::networks::Addressing::Dhcp;
        }
    }
    let step = step_of(&unaddressed);
    assert_eq!(
        step.inputs.get("tagged").map(String::as_str),
        Some("192.168.30.0/24\tnetwork-printers"),
        "{step:?}"
    );
}

#[test]
fn a_step_the_planner_does_not_write_is_refused_with_its_reason() {
    let step = step_of(&of_a_project(CLUB, CLUB_ROUTER));
    for missing in [
        "feeds",
        "resolved",
        "blocked",
        "countries",
        "needed",
        "passed",
        "allowed",
        "tagged",
    ] {
        let mut without = step.clone();
        without.inputs.remove(missing);
        let why = threats_ran(&without, &mut common::image()).expect_err("refused");
        assert!(
            why.contains(&format!(
                "a step with no {missing} in it, which the planner does not produce"
            )),
            "{why}"
        );
    }
    let unknown = step.clone().with("feeds", "feodo spamhaus");
    let why = threats_ran(&unknown, &mut common::image()).expect_err("refused");
    assert!(why.contains("spamhaus"), "{why}");
    let unlocated = step.clone().with("countries", "DE de");
    let why = threats_ran(&unlocated, &mut common::image()).expect_err("refused");
    assert!(why.contains("\"de\" is no country"), "{why}");
    let unaddressed = step.clone().with("needed", "resolver\ta resolver");
    let why = threats_ran(&unaddressed, &mut common::image()).expect_err("refused");
    assert!(why.contains("\"resolver\" is no address"), "{why}");
    let unsaid = step.clone().with("needed", "9.9.9.9");
    let why = threats_ran(&unsaid, &mut common::image()).expect_err("refused");
    assert!(
        why.contains("\"9.9.9.9\" is no address, then what it is"),
        "{why}"
    );
    let unnamed = step.clone().with("passed", "com\tno name of a feed's");
    let why = threats_ran(&unnamed, &mut common::image()).expect_err("refused");
    assert!(why.contains("a name never refused: "), "{why}");
    let uncollected = step.clone().with("collection", "http://cti.example/");
    let why = threats_ran(&uncollected, &mut common::image()).expect_err("refused");
    assert!(
        why.contains("\"http://cti.example/\" is no collection's URL: it is not of HTTPS"),
        "{why}"
    );
    let unreadable = step.with("allowed", "-files-.example.net\tno reason\t");
    let why = threats_ran(&unreadable, &mut common::image()).expect_err("refused");
    assert!(why.contains("a name the check step lets through"), "{why}");
}

#[test]
fn a_keyring_table_that_cannot_be_written_says_which_part() {
    // The table's directory a link, refused rather than followed.
    let step = step_of(&of_a_project(CLUB, CLUB_ROUTER));
    let mut image = common::image();
    image
        .link("/etc/atomos/credentials.d", "../../run/credentials")
        .expect("a link");
    let why = threats_ran(&step, &mut image).expect_err("refused");
    assert!(why.contains("its part of the keyring's table"), "{why}");
}

/// The zone the fetcher keeps of `feed` listing `triggers`, as it writes it.
fn kept(feed: Feed, triggers: &[Trigger]) -> String {
    let mut triggers = triggers.to_vec();
    triggers.push(Trigger::Name(feed.canary()));
    atomos_feeds::zone::written(
        &feed.zone(),
        &atomos_feeds::program::about(feed),
        Action::Blocked,
        &triggers,
    )
}

/// A zone as URLhaus publishes one, listing `names`, each exactly.
fn published(names: &[&str]) -> String {
    let mut text = "$TTL 30\n@ SOA rpz.urlhaus.abuse.ch. hostmaster.urlhaus.abuse.ch. 1 300 \
                    1800 604800 30\n NS localhost.\n; abuse.ch URLhaus\n"
        .to_owned();
    for name in names {
        text.push_str(name);
        text.push_str(" CNAME . ; Malware download\n");
    }
    text
}

/// atomos's own store, which Unbound reads (Q-568), laid from `image`
/// where the build writes it, in a layer of its own to lay over `/etc`:
/// [`STORED`] then binds the distribution's roots onto it, as a machine's
/// holds them.
fn atomos_s_store(image: &Rootfs) -> tempfile::TempDir {
    let store = scratch("atomos-store-");
    laid_out(image, &["etc/atomos/roots.pem"], store.path());
    store
}

/// The distribution's roots in atomos's own store, laid by
/// [`atomos_s_store`].
const STORED: &str = "mount --bind /etc/ssl/certs/ca-certificates.crt /etc/atomos/roots.pem\n";

/// What the resolver of the club's router answers: a server standing for
/// the internet on 127.0.0.2, which answers every test name, and the
/// router's own Unbound on what the build wrote, the feeds' zones as the
/// fetcher keeps them; asked from a client of `lan`, a printer on
/// `printers`, a client of `guests`, and a stranger on `elsewhere`, a
/// network the router does not serve. What an answer says of why it is
/// what it is (an Extended DNS Error, RFC 8914) follows it as `ede=`.
const ASKED: &str = "\
ip link set lo up && ip link add lan type dummy && ip link set lan up
ip address add 192.168.10.1/24 dev lan && ip address add 192.168.10.5/24 dev lan
ip link add printers type dummy && ip link set printers up
ip address add 192.168.30.1/24 dev printers && ip address add 192.168.30.50/24 dev printers
ip link add guests type dummy && ip link set guests up
ip address add 192.168.20.1/24 dev guests && ip address add 192.168.20.5/24 dev guests
ip link add elsewhere type dummy && ip link set elsewhere up
ip address add 172.16.9.5/24 dev elsewhere
mount -t tmpfs tmpfs /run && mkdir -p /run/unbound
unbound -d -c /etc/unbound/internet.conf >/run/internet.log 2>&1 &
unbound -d >/run/unbound.log 2>&1 &
i=0; until unbound-control status >/dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || exit 1; sleep 0.1; done
asked() { r=$(dig +time=1 +tries=1 -b $2 @$3 $1); s=$(echo \"$r\" | sed -n 's/.*status: \\([A-Z]*\\).*/\\1/p'); \
f=$(echo \"$r\" | sed -n 's/.*flags: \\([a-z ]*\\);.*/\\1/p'); a=$(echo \"$r\" | awk '/^[a-z].*IN.A/ {print $5}'); \
e=$(echo \"$r\" | sed -n 's/^; EDE: \\(.*\\)$/ ede=\\1/p'); echo \"$4=$s $f $a$e\"; }
";

/// What the oracle's Unbound reads beside what the build wrote, beneath
/// `at`: its log on its standard error; and the internet, as a server of
/// the test's own on the loopback, which answers the names unsigned, with
/// addresses on the internet -- the router refuses an answer naming a
/// private one.
fn stood_in(at: &std::path::Path) {
    std::fs::write(
        at.join("etc/unbound/atomos.d/99-contained.conf"),
        "server:\n    use-syslog: no\n    do-not-query-localhost: no\n    \
         domain-insecure: \"example.net\"\n    domain-insecure: \"abuse.ch\"\n\n\
         forward-zone:\n    name: \"example.net.\"\n    forward-addr: 127.0.0.2@5353\n\n\
         forward-zone:\n    name: \"abuse.ch.\"\n    forward-addr: 127.0.0.2@5353\n",
    )
    .expect("written");
    std::fs::write(
        at.join("etc/unbound/internet.conf"),
        "server:\n    interface: 127.0.0.2@5353\n    access-control: 127.0.0.0/8 allow\n    \
         username: \"\"\n    chroot: \"\"\n    pidfile: \"\"\n    do-ip6: no\n    \
         local-zone: \"example.net.\" static\n    \
         local-zone: \"abuse.ch.\" static\n    \
         local-data: \"feodotracker.abuse.ch. 300 IN A 45.33.32.157\"\n    \
         local-data: \"neighbour.example.net. 300 IN A 45.33.32.157\"\n    \
         local-data: \"evil.example.net. 300 IN A 45.33.32.66\"\n    \
         local-data: \"c2.example.net. 300 IN A 45.33.32.156\"\n    \
         local-data: \"fine.example.net. 300 IN A 45.33.32.7\"\n    \
         local-data: \"files.example.net. 300 IN A 45.33.32.8\"\n    \
         local-data: \"tools.example.net. 300 IN A 45.33.32.9\"\n    \
         local-data: \"www.shared.example.net. 300 IN A 45.33.32.10\"\n\
         local-data: \"rebinding.example.net. 300 IN A 192.168.1.5\"\n\
         remote-control:\n    control-enable: no\n",
    )
    .expect("written");
}

/// The feeds' zones beneath `at`, as the fetcher keeps them: Feodo's
/// addresses, one of them the address of the host Feodo Tracker is fetched
/// from, a name never refused; URLhaus's own zone, included unchanged, which
/// lists the instance's domain exactly; ThreatFox's never fetched, which the
/// resolver starts without; and the versions' zone.
fn kept_zones(at: &std::path::Path) {
    let zones = at.join("var/lib/atomos-feeds");
    std::fs::create_dir_all(&zones).expect("a directory");
    std::fs::write(
        zones.join("feodo.rpz"),
        kept(
            Feed::Feodo,
            &["45.33.32.156", "45.33.32.157"]
                .map(|address| Trigger::Address(address.parse().expect("an address"))),
        ),
    )
    .expect("written");
    let listed = [
        "evil.example.net",
        "files.example.net",
        "tools.example.net",
        "www.shared.example.net",
        "club.example.org",
    ];
    std::fs::write(zones.join("urlhaus.published"), published(&listed)).expect("written");
    std::fs::write(
        zones.join("urlhaus.rpz"),
        atomos_feeds::zone::including(
            &atomos_feeds::program::about(Feed::Urlhaus),
            &atomos_feeds::kept::published_file(
                std::path::Path::new(atomos_feeds::program::DIRECTORY),
                Feed::Urlhaus,
            ),
            &Feed::Urlhaus.canary(),
        ),
    )
    .expect("written");
    // The versions' zone, as the fetcher says what it keeps.
    std::fs::write(
        zones.join(atomos_feeds::kept::VERSIONS),
        atomos_feeds::zone::stated(
            atomos_feeds::zone::VERSIONS,
            &[],
            &[(Feed::Feodo.version(), "since=5 entries=2".to_owned())],
        ),
    )
    .expect("written");
}

/// The operator's test that a name a feed lists is not answered on `lan`
/// (Q-186), which its breaker is to make answered for a moment, beneath
/// the feeds' zones.
const LISTED_TEST: &str = "tests:\n  - name: files-refused\n    resolves: files.example.net\n    \
                           from: lan\n    holds: false\n";

#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control, unbound-checkconf, ip and dig, and unshare, and the mechanism stage runs it"]
fn unbound_refuses_what_a_feed_lists_and_lets_through_what_is_allowed() {
    let config = of_a_project(CLUB, &format!("{CLUB_ROUTER}{LISTED_TEST}"));
    // The operator's test of a listed name, broken as `atomos test` breaks
    // it: answered from `lan`'s view, before the feeds' zones are asked
    // (unbound.md, "The names the machine answers from its own data").
    let Some(atomos_config::expectations::Breaker::Commands { breaks, mends }) =
        atomos_config::expectations::derive(&config)
            .into_iter()
            .find(|claim| claim.id == "tests:files-refused")
            .map(|claim| claim.breaker)
    else {
        panic!("the operator's test of a listed name, broken by commands");
    };
    let image = build_config(&config, &Nothing);
    let temporary = scratch("atomos-feeds-");
    let at = temporary.path();
    laid_out(&image, &["etc/unbound/"], at);
    stood_in(at);
    kept_zones(at);
    // The breaker tells the resolver's view through the test daemon, as on
    // the machine.
    program_laid(at, &atomos_programs::TESTD);
    let store = atomos_s_store(&image);
    let script = format!(
        "{STORED}\
         mount --bind {at}/etc/unbound /etc/unbound && mount --bind {at}/var/lib /var/lib\n\
         echo checked=$(unbound-checkconf 2>&1 | grep -c ' error: ')\n{ASKED}\
         asked evil.example.net 192.168.10.5 192.168.10.1 evil\n\
         asked c2.example.net 192.168.10.5 192.168.10.1 command\n\
         asked fine.example.net 192.168.10.5 192.168.10.1 fine\n\
         asked c2.example.net 192.168.30.50 192.168.30.1 command-printer\n\
         asked canary.urlhaus.threats.atomos.ts13.de 192.168.10.5 192.168.10.1 canary\n\
         asked files.example.net 192.168.10.5 192.168.10.1 files-lan\n\
         asked files.example.net 192.168.30.50 192.168.30.1 files-printer\n\
         asked tools.example.net 192.168.10.5 192.168.10.1 tools-lan\n\
         asked tools.example.net 192.168.20.5 192.168.20.1 tools-guests\n\
         asked www.shared.example.net 192.168.20.5 192.168.20.1 shared\n\
         asked club.example.org 192.168.10.5 192.168.10.1 own\n\
         asked rebinding.example.net 192.168.10.5 192.168.10.1 rebinding\n\
         asked feodotracker.abuse.ch 192.168.10.5 192.168.10.1 feed-host\n\
         asked neighbour.example.net 192.168.10.5 192.168.10.1 neighbour\n\
         asked fine.example.net 172.16.9.5 192.168.10.1 stranger\n\
         echo version=$(dig +short +time=1 +tries=1 -b 192.168.10.5 @192.168.10.1 TXT \
         feodo.versions.threats.atomos.ts13.de)\n\
         sed -i 's/^evil.example.net CNAME .*$/fine.example.net CNAME ./' \
         /var/lib/atomos-feeds/urlhaus.published\n\
         unbound-control auth_zone_reload urlhaus.threats.atomos.ts13.de >/dev/null\n\
         r=0; unbound-control auth_zone_reload threatfox.threats.atomos.ts13.de || r=$?\n\
         echo unfetched-reloaded=$r\n\
         asked fine.example.net 192.168.10.5 192.168.10.1 reloaded\n\
         echo logged=$(grep -c 'rpz: applied \\[urlhaus\\] evil.example.net. rpz-nxdomain \
         192.168.10.5@' /run/unbound.log)\n\
         echo logged-address=$(grep -c 'rpz: applied \\[feodo\\] 45.33.32.156/32 rpz-nxdomain' \
         /run/unbound.log)\n\
         echo allowed-unlogged=$(grep -c 'rpz: applied \\[allow' /run/unbound.log)\n\
         echo unexplained=$(unbound-control set_option ede: no)\n\
         asked fine.example.net 172.16.9.5 192.168.10.1 stranger-unexplained\n\
         {breaks}\n\
         asked files.example.net 192.168.10.5 192.168.10.1 listed-broken\n\
         {mends}\n\
         asked files.example.net 192.168.10.5 192.168.10.1 listed-mended\n\
         unbound-control stop >/dev/null",
        at = at.display()
    );
    let (ran, said) = contained(&[at, store.path()], &script);
    let answers: Vec<&str> = said.lines().filter(|line| line.contains('=')).collect();
    assert!(ran, "{said}");
    assert_eq!(
        answers,
        [
            // Unbound's own checker reads every zone the build wrote; it says
            // what it cannot read, and ends well all the same.
            "checked=0",
            // A listed name: refused, with authority and recursion said
            // unavailable, which tells a refusal by name from a name that
            // does not exist.
            "evil=NXDOMAIN qr aa rd ",
            // An answer naming a listed address: refused -- recursion said
            // available, as for a name that does not exist: the log tells.
            "command=NXDOMAIN qr rd ra ",
            "fine=NOERROR qr rd ra 45.33.32.7",
            // A name let through ends the search: an address a later zone
            // lists does not refuse its answer.
            "command-printer=NOERROR qr rd ra 45.33.32.156",
            "canary=NXDOMAIN qr aa rd ",
            // Let through for the printers' network alone.
            "files-lan=NXDOMAIN qr aa rd ",
            "files-printer=NOERROR qr rd ra 45.33.32.8",
            // For the network `lan`, and not `guests`.
            "tools-lan=NOERROR qr rd ra 45.33.32.9",
            "tools-guests=NXDOMAIN qr aa rd ",
            // For every client, the name and every name below it.
            "shared=NOERROR qr rd ra 45.33.32.10",
            // The instance's own domain, which URLhaus lists exactly, is
            // never refused: answered as it would be, without authority,
            // from the internet the namespace has not.
            "own=SERVFAIL qr rd ra ",
            // A private address in an answer from the internet, which the
            // response policy's module before the validator leaves Unbound
            // to strip all the same: answered, without it.
            "rebinding=NOERROR qr rd ra ",
            // The host Feodo Tracker is fetched from, at an address Feodo
            // lists, is answered all the same; a name of no account at that
            // address is refused.
            "feed-host=NOERROR qr rd ra 45.33.32.157",
            "neighbour=NXDOMAIN qr rd ra ",
            // A stranger -- a client of no network the router serves -- is
            // refused, and told why in the answer itself (M5.199).
            "stranger=REFUSED qr rd ad  ede=18 (Prohibited)",
            // What the machine keeps, answered as local data.
            "version=\"since=5 entries=2\"",
            // A feed never fetched read again with the rest: the loader
            // ends well, and the boot is not held back by it.
            "unfetched-reloaded=0",
            // The zone read again: what it lists now is refused.
            "reloaded=NXDOMAIN qr aa rd ",
            "logged=1",
            "logged-address=1",
            // A name let through is answered, and nobody's question logged.
            "allowed-unlogged=0",
            // The breaker: the resolver told to say nothing of why, and
            // the stranger is refused as Unbound refuses without an
            // Extended DNS Error -- no reason, and no `ad` echoed.
            "unexplained=ok",
            "stranger-unexplained=REFUSED qr rd ",
            // The operator's test that a listed name is not answered, broken:
            // answered from the view's zone of its own, which is asked before
            // the feeds' -- and refused by the feed again once mended.
            "listed-broken=NOERROR qr aa rd ra 192.0.2.53",
            "listed-mended=NXDOMAIN qr aa rd ",
        ],
        "{said}"
    );
}

/// The names asked of the club's router while its resolvers are out of
/// reach, each beneath a zone of a policy's Unbound holds: a feed's
/// canary, as `dns:threats/feodo` asks it; a feed's version, as
/// `dns:threats/feodo/version` does; and a name beneath the names never
/// refused, one let through, the versions' zone and the zone of what none
/// holds.
const BENEATH: [(&str, &str); 6] = [
    ("A", "canary.feodo.threats.atomos.ts13.de"),
    ("TXT", "feodo.versions.threats.atomos.ts13.de"),
    ("A", "unlisted.passthru.atomos.ts13.de"),
    ("A", "unlisted.allow-1.atomos.ts13.de"),
    ("A", "unlisted.versions.threats.atomos.ts13.de"),
    ("A", "unlisted.absent.atomos.ts13.de"),
];

/// Verifies: REQ-UNBOUND-6. Technique: scenario, partition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control, nft, ip and dig, and unshare, and the mechanism stage runs it"]
fn unbound_asks_nothing_in_the_clear_while_its_resolvers_over_tls_are_out_of_reach() {
    use std::fmt::Write as _;
    // The router of 2026-12-26 (rootleak): its resolvers over TLS out of
    // reach and no feed fetched yet, as at a first start whose way out is
    // down, it asked the root's servers in the clear for every name beneath
    // a zone of a policy's -- Unbound resolves a name beneath an
    // authority's zone by itself, from the root, unless a zone forwarded
    // stands at the very same name (iter_fwd.c, `make_auth_holes`).
    // Partitioned by where a name is: beneath the machine's own zones --
    // answered here, absent, logged as such, and were it resolved, forwarded
    // as every other name (Unbound's own account of where it would ask) --
    // or the world's, which only the resolvers answer. Oracle: the kernel's
    // own count of what leaves the uplink, by port.
    let config = of_a_project(CLUB, CLUB_ROUTER);
    let image = build_config(&config, &Nothing);
    let temporary = scratch("atomos-cut-");
    let at = temporary.path();
    laid_out(&image, &["etc/unbound/"], at);
    std::fs::write(
        at.join("etc/unbound/atomos.d/99-contained.conf"),
        "server:\n    use-syslog: no\n",
    )
    .expect("written");
    // Nothing fetched yet; Feodo's zone, as its fetcher keeps it, laid
    // beside to be fetched later.
    std::fs::create_dir_all(at.join("var/lib/atomos-feeds")).expect("a directory");
    std::fs::write(at.join("feodo.rpz"), kept(Feed::Feodo, &[])).expect("written");
    let mut asked = String::new();
    for (kind, name) in BENEATH.iter().chain(&[("A", "a.root-servers.net")]) {
        let _ = writeln!(
            asked,
            "echo \"{name}=$(dig +time=5 +tries=1 @127.0.0.1 {kind} {name} | sed -n \
             's/.*status: \\([A-Z]*\\).*/\\1/p')\""
        );
    }
    let mut looked_up = String::new();
    for (_, name) in BENEATH {
        let _ = writeln!(
            looked_up,
            "echo \"forwarded-{name}=$(unbound-control lookup {name} | grep -c \
             '^forwarding request:')\""
        );
    }
    // The uplink a card that sends nowhere, the way out through it: what
    // Unbound sends there is counted as it leaves, and reaches nobody; its
    // resolvers refuse it at once, as the world's did when they were not
    // listening -- a reset for every connection.
    let store = atomos_s_store(&image);
    let script = format!(
        "{STORED}\
         mount --bind {at}/etc/unbound /etc/unbound && mount --bind {at}/var/lib /var/lib\n\
         ip link set lo up && ip link add uplink type dummy && ip link set uplink up\n\
         ip address add 198.18.0.10/24 dev uplink && ip route add default via 198.18.0.1\n\
         nft add table inet watched\n\
         nft add counter inet watched clear && nft add counter inet watched encrypted\n\
         nft add chain inet watched out '{{ type filter hook output priority 0; }}'\n\
         nft add rule inet watched out oifname uplink meta l4proto '{{ tcp, udp }}' th dport 53 \
         counter name clear\n\
         nft add rule inet watched out oifname uplink tcp dport 853 counter name encrypted \
         reject with tcp reset\n\
         mount -t tmpfs tmpfs /run && mkdir -p /run/unbound\n\
         unbound -d >/run/unbound.log 2>&1 &\n\
         i=0; until unbound-control status >/dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || \
         exit 1; sleep 0.1; done\n\
         {asked}{looked_up}\
         echo \"world-reason=$(dig +time=5 +tries=1 @127.0.0.1 A example.org | sed -n \
         's/^; EDE: //p')\"\n\
         counted() {{ nft list counter inet watched $1 | \
         sed -n 's/.*packets \\([0-9]*\\).*/\\1/p'; }}\n\
         echo clear=$(counted clear)\n\
         echo encrypted-asked=$([ \"$(counted encrypted)\" -gt 0 ] && echo yes || echo no)\n\
         cp {at}/feodo.rpz /var/lib/atomos-feeds/feodo.rpz\n\
         unbound-control auth_zone_reload feodo.threats.atomos.ts13.de >/dev/null\n\
         echo fetched-canary=$(dig +time=5 +tries=1 @127.0.0.1 canary.feodo.threats.atomos.ts13.de \
         | sed -n 's/.*status: \\([A-Z]*\\).*/\\1/p')\n\
         unbound-control stop >/dev/null\n\
         echo fetched-logged=$(grep -c \
         'rpz: applied \\[feodo\\] canary.feodo.threats.atomos.ts13.de. rpz-nxdomain' \
         /run/unbound.log)\n\
         echo absent-logged=$(grep -c 'rpz: applied \\[absent\\] .* rpz-nxdomain' \
         /run/unbound.log)\n\
         echo servfail-logged=$(grep -c 'SERVFAIL' /run/unbound.log)\n\
         echo '-- unbound said:'; cat /run/unbound.log",
        at = at.display()
    );
    let (ran, said) = contained(&[store.path()], &script);
    assert!(ran, "{said}");
    let answers: Vec<&str> = said
        .lines()
        .take_while(|line| !line.starts_with("-- unbound said:"))
        .filter(|line| line.contains('='))
        .collect();
    assert_eq!(
        answers,
        [
            // Beneath the machine's own zones, what none of them holds --
            // the canary and the version of a feed not fetched yet among
            // them -- is absent, said here.
            "canary.feodo.threats.atomos.ts13.de=NXDOMAIN",
            "feodo.versions.threats.atomos.ts13.de=NXDOMAIN",
            "unlisted.passthru.atomos.ts13.de=NXDOMAIN",
            "unlisted.allow-1.atomos.ts13.de=NXDOMAIN",
            "unlisted.versions.threats.atomos.ts13.de=NXDOMAIN",
            "unlisted.absent.atomos.ts13.de=NXDOMAIN",
            // The world's name: only the resolvers could answer it.
            "a.root-servers.net=SERVFAIL",
            // And were any of them resolved, it would be asked of the
            // resolvers, as every name.
            "forwarded-canary.feodo.threats.atomos.ts13.de=1",
            "forwarded-feodo.versions.threats.atomos.ts13.de=1",
            "forwarded-unlisted.passthru.atomos.ts13.de=1",
            "forwarded-unlisted.allow-1.atomos.ts13.de=1",
            "forwarded-unlisted.versions.threats.atomos.ts13.de=1",
            "forwarded-unlisted.absent.atomos.ts13.de=1",
            // A name of the world's fails, and Unbound 1.26.3 tells the
            // client that asked no reason for it, `ede: yes` or not: the
            // iterator attaches the reason of a failure every resolver it
            // forwards to gave only where it logs it too (`errinf`,
            // `log-servfail`), which would put the client's question in the
            // log. Which resolver is out of reach the claims of each say,
            // `dns:reaches/<address>`, asking it themselves.
            "world-reason=",
            // Not one packet to port 53 left the uplink: only the
            // resolvers were asked, over TLS.
            "clear=0",
            "encrypted-asked=yes",
            // Once the feed is fetched and its zone read again -- as the
            // loader tells the resolver after every fetch -- its canary is
            // its own refusal: the feed's zone comes before the zone of
            // what none holds, and nothing of the earlier answer is kept.
            "fetched-canary=NXDOMAIN",
            "fetched-logged=1",
            // Each name beneath the zones logged as absent before, which
            // tells a person why it failed.
            "absent-logged=6",
            // Nothing of a client's question is in the log.
            "servfail-logged=0",
        ],
        "{said}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_fetcher_and_the_loader_under_their_ceilings() {
    // The ceilings the booted machine is held to
    // (`hardening:confined/atomos-feeds.service` and its loader's), asked
    // of the units as the build writes them, with abuse.ch's key and without.
    use atomos_config::expectations::{THREATS_EXPOSURE, THREATS_LOADER_EXPOSURE};
    for (name, config) in [
        ("keyless", on(OFFICE, ROUTER)),
        ("keyed", of_a_project(CLUB, CLUB_ROUTER)),
    ] {
        let image = build_config(&config, &Nothing);
        let temporary = scratch(&format!("atomos-feeds-units-{name}-"));
        let root = temporary.path();
        laid_out(&image, &["etc/systemd/system/"], root);
        // The program both units run.
        let program = root.join("usr/lib/atomos/atomos-feeds");
        std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
        std::fs::write(&program, b"").expect("the program");
        for (unit, ceiling) in [
            ("atomos-feeds.service", THREATS_EXPOSURE),
            ("atomos-feeds-load.service", THREATS_LOADER_EXPOSURE),
        ] {
            let out = atomos_testkit::run::pinned("systemd-analyze")
                .arg("security")
                .arg("--offline=true")
                .arg(format!("--root={}", root.display()))
                .arg(format!("--threshold={ceiling}"))
                .arg(unit)
                .env("LANG", "C")
                .output()
                .expect("unshare runs");
            let said = String::from_utf8_lossy(&out.stdout);
            let score = said
                .lines()
                .find(|line| line.contains("Overall exposure level"))
                .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
            assert!(
                out.status.success(),
                "{name} {unit}: over {ceiling}: {score}\n{said}"
            );
            eprintln!("{name} {unit}: {score}");
        }
    }
}
