// SPDX-License-Identifier: Apache-2.0

//! A machine's DNS threat protection, as its file and its project write it
//! (decisions 0089 and 0100): the feeds the project's `threats` names, the
//! names never refused, the names let through for whom and why -- refused
//! where they contradict the rest, said as decisions, and claimed of the
//! running machine.

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_config::error::Error;
use atomos_config::expectations::{Argv, Breaker, Check, Stopped, derive};
use atomos_config::threats::{Allowed, Layer, Rule, of};
use atomos_feeds::feed::Feed;
use atomos_test_world::answer::Outcome;

use common::places::written;
use common::projects::{alone, machine, named, on};
use common::refusals::expect_invalid_on;

/// The project of [`ROUTER`]: its domain, and the networks it serves and
/// goes out by.
const OFFICE: &str = "\
domain: office.example.com
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
  - name: wan
    internet: exposed
";

/// A router of [`OFFICE`] that asks upstream.
const ROUTER: &str = "\
vault:
  unlock: passphrase
networks:
  - network: lan
    role: provider
  - network: wan
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
";

/// The project's `threats`, every free feed and both of abuse.ch's keyed
/// ones with its key: what a club takes, whose use the terms allow.
const KEYED: &str = "threats:\n  - feed: feodo\n  - feed: drop\n  - feed: urlhaus\n    key: \
                     vault:feeds-key\n  - feed: threatfox\n    key: vault:feeds-key\n";

/// The project of [`ROUTER`]'s machine, `gw`, whose feeds are `threats`, its
/// `threats` block as written.
fn club_project(threats: &str) -> String {
    format!(
        "name: club\ndomain: club.example.org\n{threats}sites:\n  - name: here\n    \
         timezone: UTC\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
         10\n  - name: wan\n    internet: exposed\nmachines:\n  - name: gw\n    instances: one\n"
    )
}

/// `gw` of [`club_project`], its own file `vault` and `dns` as written.
fn of_the_club(
    threats: &str,
    unlock: &str,
    dns: &str,
) -> Result<atomos_config::schema::Config, Error> {
    machine(
        &club_project(threats),
        "gw",
        &format!(
            "networks:\n  - network: lan\n    role: provider\n  - network: wan\n    role: \
             consumer\n    address: dhcp\nvault:\n  unlock: {unlock}\ndns:\n  upstream: \
             [9.9.9.9, 149.112.112.112]\n{dns}"
        ),
    )
}

/// `gw`'s file `source`, a machine of [`OFFICE`].
fn machine_read(source: &str) -> atomos_config::schema::Config {
    on(OFFICE, source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// [`OFFICE`] with the project's `allowances`, whose entries are `entries`:
/// the blocks of a project the tests' machines are read on.
fn office_allowing(entries: &str) -> String {
    format!("{OFFICE}allowances:\n{entries}")
}

/// [`ROUTER`], a machine of [`OFFICE`] whose project lets through what
/// `entries` say ([`office_allowing`]).
fn router_allowing(entries: &str) -> atomos_config::schema::Config {
    on(&office_allowing(entries), ROUTER)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `gw`, the one machine of a project that says nothing else, and its file
/// nothing at all.
fn bare() -> atomos_config::schema::Config {
    alone("").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn the_project_s_threats_are_the_feeds_its_resolver_refuses_by() {
    // As atomos recommends: every free feed, of which the resolver's is
    // Feodo Tracker's.
    let protection = of(&machine_read(ROUTER)).expect("protected");
    assert_eq!(protection.feeds, [Feed::Feodo]);
    // abuse.ch's feeds beside it, with their key.
    let club = of_the_club(KEYED, "passphrase", "").expect("assembled");
    assert_eq!(
        of(&club).expect("protected").feeds,
        [Feed::Feodo, Feed::Urlhaus, Feed::Threatfox]
    );
    assert_eq!(atomos_config::threats::keys(&club).len(), 2);
    // The key in a vault a TPM opens, which opens at boot as every vault
    // does (decision 0258): the keyed feeds are taken alike.
    let sealed = of_the_club(KEYED, "tpm", "").expect("assembled");
    assert!(sealed.vault_opened_at_boot().is_some());
    assert_eq!(
        of(&sealed).expect("protected").feeds,
        [Feed::Feodo, Feed::Urlhaus, Feed::Threatfox]
    );
    // A project that takes no feed of names: nothing refused.
    let none = of_the_club("threats:\n  - feed: drop\n", "passphrase", "").expect("assembled");
    assert_eq!(of(&none).expect("asks upstream").feeds, []);
}

#[test]
fn a_machine_that_asks_nobody_upstream_has_nothing_to_protect() {
    assert_eq!(of(&bare()), None);
    let alone = ROUTER
        .replace(
            "  - network: wan\n    role: consumer\n    address: dhcp\n",
            "",
        )
        .replace(
            "[9.9.9.9, 149.112.112.112]",
            "[192.168.10.53, 192.168.10.54]\n  tls_name: none",
        );
    // Its resolvers on its own network: asked upstream all the same.
    assert!(of(&machine_read(&alone)).is_some());
}

/// `gw` of [`club_project`], taking every feed, its own file `dns` as
/// written.
fn taking_every_feed(dns: &str) -> atomos_config::schema::Config {
    of_the_club(KEYED, "passphrase", dns)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn the_names_never_refused_are_what_the_machine_needs_each_once() {
    let config = taking_every_feed("");
    let passed = of(&config).expect("protected").passed;
    let names: Vec<&str> = passed.iter().map(|passed| passed.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "api.met.no",
            "bevtime1.metrologie.at",
            "bevtime2.metrologie.at",
            "chromiumdash.appspot.com",
            "club.example.org",
            "deb.debian.org",
            "digicert.com",
            "dns.quad9.net",
            "epss.empiricalsecurity.com",
            "feodotracker.abuse.ch",
            "gbg1.nts.netnod.se",
            "github.com",
            "globalsign.com",
            "lencr.org",
            "letsencrypt.org",
            "ntppool3.time.nl",
            "ntppool4.time.nl",
            "nvd.nist.gov",
            "objects.githubusercontent.com",
            "osv-vulnerabilities.storage.googleapis.com",
            "pki.goog",
            "ptbtime1.ptb.de",
            "ptbtime4.ptb.de",
            "release-assets.githubusercontent.com",
            "sectigo.com",
            "security-tracker.debian.org",
            "snapshot.debian.org",
            "static.crates.io",
            "sth1.nts.netnod.se",
            "threatfox-api.abuse.ch",
            "time.cloudflare.com",
            "urlhaus-api.abuse.ch",
            "usertrust.com",
            "www.cisa.gov",
            "www.ecb.europa.eu",
        ]
    );
    let why = |name: &str| {
        passed
            .iter()
            .find(|passed| passed.name == name)
            .map(|passed| passed.why.as_str())
    };
    assert_eq!(why("club.example.org"), Some("the instance's domain"));
    assert_eq!(
        why("feodotracker.abuse.ch"),
        Some("where abuse.ch Feodo Tracker is fetched from")
    );
    assert_eq!(
        why("dns.quad9.net"),
        Some("the name the resolvers prove over TLS")
    );
    // A clock of the project's own: the recommended servers are not reached.
    let timed = of(&on(
        &format!("{OFFICE}time:\n  servers: [ntp.example.net]\n"),
        ROUTER,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
    .expect("protected");
    assert!(
        !timed
            .passed
            .iter()
            .any(|passed| passed.name.ends_with("ptb.de")),
        "{:?}",
        timed.passed
    );
}

#[test]
fn a_name_a_test_asks_is_no_need_of_the_machine_s_and_not_passed() {
    // A test observes; it declares nothing the machine needs. A name it
    // resolves that a feed lists is refused, and the test fails, until an
    // allowance lets it through with its reason.
    let asked = of(&machine_read(&format!(
        "{ROUTER}tests:\n  - name: the-shop-is-found\n    resolves: shop.example.net\n    \
         from: lan\n"
    )))
    .expect("protected");
    assert!(
        !asked
            .passed
            .iter()
            .any(|passed| passed.name == "shop.example.net"),
        "{:?}",
        asked.passed
    );
    // A page the kiosk shows is one: the machine reaches it.
    let shown = of(&machine_read(&format!(
        "{ROUTER}users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
         https://board.example.net/\n"
    )))
    .expect("protected");
    assert!(
        shown
            .passed
            .iter()
            .any(|passed| passed.name == "board.example.net"),
        "{:?}",
        shown.passed
    );
}

#[test]
fn abuse_ch_s_key_is_a_reference_to_the_vault_and_never_the_key() {
    // A secret is a reference, refused written as itself (the rulebook,
    // "Secrets") as the project's file is read, and the refusal does not
    // quote it.
    let (path, at) = common::refusals::expect_secret_refused(
        of_the_club(
            "threats:\n  - feed: urlhaus\n    key: the-key-itself-written-here\n",
            "passphrase",
            "",
        ),
        "the-key-itself-written-here",
    );
    assert_eq!(
        (path.as_str(), at.column),
        (atomos_config::project::FILE, 10)
    );
}

#[test]
fn a_name_below_another_never_refused_is_passed_by_it() {
    // The kiosk's page under the instance's domain is the domain's.
    let passed = of(&machine_read(&format!(
        "{ROUTER}users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
         https://board.office.example.com/\n"
    )))
    .expect("protected")
    .passed;
    assert!(
        passed
            .iter()
            .any(|passed| passed.name == "office.example.com")
    );
    assert!(
        !passed
            .iter()
            .any(|passed| passed.name == "board.office.example.com")
    );
}

#[test]
fn a_name_of_one_label_is_never_a_feed_s_and_is_not_passed() {
    // A test's own address: a name of one label, which no feed lists, and
    // which no zone of a policy's could name below the root.
    let passed = of(&machine_read(&format!(
        "{ROUTER}users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
         https://board:8443/\n"
    )))
    .expect("protected")
    .passed;
    assert!(
        !passed.iter().any(|passed| passed.name == "board"),
        "{passed:?}"
    );
    assert!(
        passed
            .iter()
            .any(|passed| passed.name == "office.example.com"),
        "{passed:?}"
    );
}

#[test]
fn an_allowance_is_read_with_its_reason_and_its_clients() {
    let allowed = of(&router_allowing(
        "  - name: Files.Example.NET.\n    because: the firmware\n    networks: [lan]\n  - \
         name: shared.example.net\n    because: the calendar\n",
    ))
    .expect("protected")
    .allowed;
    assert_eq!(allowed.len(), 2);
    let Allowed {
        name,
        because,
        networks,
        ..
    } = &allowed[0];
    assert_eq!(
        (name.as_str(), because.as_str()),
        ("files.example.net", "the firmware")
    );
    assert_eq!(networks.as_slice(), &["lan".to_owned()][..]);
    assert!(!allowed[0].everywhere());
    assert!(allowed[1].everywhere());
    // Its line in the project's file: after OFFICE's seven, and `allowances`.
    assert_eq!(allowed[0].at.line, 9);
    // Each value where it is written, for the claim of it to be said there.
    assert_eq!(
        (allowed[0].because_at.line, allowed[0].because_at.column),
        (10, 14)
    );
    assert_eq!(
        allowed[0].networks_at.map(|at| (at.line, at.column)),
        Some((11, 16))
    );
    assert_eq!(allowed[1].networks_at, None);
}

/// The protection of a club's router that takes every feed and lets
/// through `files.example.net` for the clients on `lan` alone, and
/// `vendor.example.net` for every client: its project's `allowances`.
fn protected_with_allowances() -> atomos_config::threats::Protection {
    let config = gw_of(&club_with(
        "  - name: files.example.net\n    because: the firmware\n    networks: [lan]\n  - \
         name: vendor.example.net\n    because: the vendor's updates\n",
        KEYED,
        false,
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    of(&config).expect("protected")
}

/// Verifies: decision 0089. Technique: example, a machine with each kind
/// of rule. Oracle: specification -- the rules written out by hand, in the
/// order decision 0089 gives: every name never refused, then every name let
/// through, then every feed, each kind in the order the project's
/// `allowances` and `threats` write it.
#[test]
fn the_rules_are_the_passes_then_the_allowances_then_the_feeds_each_in_its_order() {
    let protection = protected_with_allowances();
    assert_eq!(Layer::ORDER, [Layer::Passed, Layer::Allowed, Layer::Fed]);
    let rules: Vec<Rule<'_>> = protection.rules().collect();
    let never_refused = protection.passed.len();
    assert!(never_refused > 0);
    assert!(
        rules[..never_refused]
            .iter()
            .all(|rule| matches!(rule, Rule::Passed(_))),
        "{rules:?}"
    );
    let rest: Vec<String> = rules[never_refused..]
        .iter()
        .map(|rule| match rule {
            Rule::Passed(passed) => format!("passed {}", passed.name),
            Rule::Allowed(allowed) => format!("allowed {}", allowed.name),
            Rule::Fed(feed) => format!("fed {}", feed.word()),
        })
        .collect();
    assert_eq!(
        rest,
        [
            "allowed files.example.net",
            "allowed vendor.example.net",
            "fed feodo",
            "fed urlhaus",
            "fed threatfox",
        ]
    );
}

/// Verifies: decision 0089. Technique: example. Oracle: specification.
/// A protected machine's fetcher is told the names never refused that its
/// resolver passes and `atomos dns why` reads: one list, the protection's,
/// not a second derivation beside it.
#[test]
fn the_fetcher_and_the_resolver_hold_one_list_of_names_never_refused() {
    let config = gw_of(&club_with(
        "  - name: vendor.example.net\n    because: the vendor's updates\n",
        KEYED,
        false,
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let protection = of(&config).expect("protected");
    let fetched = atomos_config::threats::fetched(&config).expect("fetched");
    assert_ne!(protection.passed.len(), 0, "the feeds' own names at least");
    assert_eq!(fetched.passed, protection.passed);
}

/// Verifies: decision 0089. Technique: partition. Oracle: specification.
/// A name is decided by the first rule that holds it for its client: a
/// pass before an allowance and a feed that list it; an allowance for every
/// client before a feed; an allowance for some networks for their clients
/// alone, a feed that lists the name for every other; and nothing where no
/// rule holds it. Technique: partition, by the rule that holds the name
/// (pass, allowance for every client, allowance for one network, none) and
/// the client (on the allowance's network, on another, on none), each feed
/// listing it or none. Oracle: decision 0089's precedence, the names never
/// refused first, then those let through, the feeds last.
#[test]
fn a_name_is_decided_by_the_first_rule_that_holds_it_for_its_client() {
    let protection = protected_with_allowances();
    let name = |text: &str| atomos_feeds::name::read(text).expect("a name");
    let every = |_: Feed| true;
    let none = |_: Feed| false;
    let pass = protection
        .passed
        .iter()
        .find(|passed| passed.name == "deb.debian.org")
        .expect("Debian's archive, never refused");
    for network in [None, Some("lan"), Some("wan")] {
        assert_eq!(
            protection.deciding(&name("security.deb.debian.org"), network, every),
            Some(Rule::Passed(pass)),
            "a pass holds the names below it, whatever a feed lists"
        );
        assert_eq!(
            protection.deciding(&name("dl.vendor.example.net"), network, every),
            Some(Rule::Allowed(&protection.allowed[1])),
            "an allowance for every client before any feed"
        );
        assert_eq!(
            protection.deciding(&name("c2.example.com"), network, none),
            None,
            "a name no rule holds is answered as upstream answers it"
        );
    }
    let scoped = name("fw.files.example.net");
    assert_eq!(
        protection.deciding(&scoped, Some("lan"), every),
        Some(Rule::Allowed(&protection.allowed[0]))
    );
    for network in [None, Some("wan")] {
        assert_eq!(
            protection.deciding(&scoped, network, every),
            Some(Rule::Fed(Feed::Feodo)),
            "the first feed refuses it for a client the allowance is not for"
        );
        assert_eq!(protection.deciding(&scoped, network, none), None);
    }
    assert_eq!(
        protection.deciding(&name("c2.example.com"), None, |feed| feed
            == Feed::Threatfox),
        Some(Rule::Fed(Feed::Threatfox)),
        "the feed that lists it refuses it"
    );
    // What each rule holds and whom it applies to, by itself.
    assert!(Rule::Fed(Feed::Urlhaus).holds(&scoped, every));
    assert!(!Rule::Fed(Feed::Urlhaus).holds(&scoped, none));
    assert!(!Rule::Passed(pass).holds(&scoped, every));
    assert!(Rule::Passed(pass).applies_to(None) && Rule::Fed(Feed::Feodo).applies_to(None));
    assert!(!Rule::Allowed(&protection.allowed[0]).applies_to(None));
}

#[test]
fn an_allowance_that_is_no_name_twice_or_without_a_reason_is_refused() {
    let refused = |entries: &str| expect_invalid_on(&office_allowing(entries), ROUTER);
    let invalid = refused("  - name: com\n    because: a whole top-level domain\n");
    assert_eq!(invalid.field, "allowances.name");
    assert!(
        invalid.problem.contains("not a name a feed can list"),
        "{}",
        invalid.problem
    );
    let twice = refused(
        "  - name: a.example.net\n    because: one\n  - name: A.example.net.\n    because: two\n",
    );
    assert!(
        twice.problem.contains("allowed already, at line"),
        "{}",
        twice.problem
    );
    let silent = refused("  - name: a.example.net\n    because: \"  \"\n");
    assert_eq!(silent.field, "allowances.because");
    // The reason `atomos dns` proposes, pasted unedited, is refused at its
    // line as every placeholder atomos proposes is, by the field's one path
    // and the one thing it takes.
    let proposed = refused(&format!(
        "  - name: a.example.net\n    because: {}\n",
        atomos_config::schema::dns::ALLOWANCE_REASON_PROPOSED
    ));
    assert_eq!(
        (proposed.field.as_str(), proposed.problem.as_str()),
        (
            "allowances.because",
            atomos_config::diagnostic::PLACEHOLDER_LEFT_IN
        )
    );
    assert_eq!(proposed.expected, silent.expected);
    let networks = refused("  - name: a.example.net\n    because: one\n    networks: [lan, lan]\n");
    assert_eq!(networks.field, "allowances.networks");
}

/// The office with two routers, `gw` serving `lan` and `ap` serving
/// `guests`, each asking upstream on its own way out, and the project's
/// allowances `entries`.
fn two_routers(entries: &str) -> String {
    format!(
        "domain: office.example.com\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
         vlan: 10\n  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n  - name: \
         wan\n    internet: exposed\nallowances:\n{entries}name: office\nmachines:\n  - \
         name: gw\n    instances: one\n  - name: ap\n    instances: one\n"
    )
}

/// A router's file serving `network`, its way out `wan`.
fn router_serving(network: &str) -> String {
    format!(
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: {network}\n    role: \
         provider\n  - network: wan\n    role: consumer\n    address: dhcp\ndns:\n  \
         upstream: [9.9.9.9, 149.112.112.112]\n"
    )
}

/// The machines of [`two_routers`] with `entries`, as assembled.
fn routers_allowing(entries: &str) -> Result<Vec<atomos_config::schema::Config>, Error> {
    atomos_config::recommended::by_name(
        &two_routers(entries),
        &[
            ("gw", &router_serving("lan")),
            ("ap", &router_serving("guests")),
        ],
    )
}

/// What `config` lets through: each name, and the networks it is for.
fn allowed_on(config: &atomos_config::schema::Config) -> Vec<(String, Vec<String>)> {
    of(config)
        .expect("protected")
        .allowed
        .into_iter()
        .map(|allowed| (allowed.name, allowed.networks))
        .collect()
}

/// Verifies: S-FILE-2. Technique: decision-table. Oracle: specification.
#[test]
fn a_project_s_allowance_holds_on_its_machines_for_the_networks_they_serve() {
    // One for the clients of each network, one naming none, and one for
    // `ap` alone -- its own lookups, as a machine's own allowance was
    // before the allowances had their one home in the project.
    let entries = "  - name: lan.example.net\n    because: the printers' vendor\n    networks: \
                   [lan]\n  - name: guests.example.net\n    because: the guests' portal\n    \
                   networks: [guests]\n  - name: every.example.net\n    because: the \
                   office's calendar\n  - name: own.example.net\n    because: the access \
                   point's firmware\n    machines: [ap]\n";
    let machines =
        routers_allowing(entries).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pair = |name: &str, networks: &[&str]| {
        (
            name.to_owned(),
            networks
                .iter()
                .map(|&network| network.to_owned())
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        allowed_on(named(&machines, "gw")),
        [
            pair("lan.example.net", &["lan"]),
            pair("every.example.net", &[])
        ]
    );
    assert_eq!(
        allowed_on(named(&machines, "ap")),
        [
            pair("guests.example.net", &["guests"]),
            pair("every.example.net", &[]),
            pair("own.example.net", &[]),
        ]
    );
    // Let through on `ap`, and claimed on `gw` as let through by none of
    // its zones: the narrowing, by the field that narrows it.
    let claimed = |machine: &str| -> Vec<(String, String)> {
        derive(named(&machines, machine))
            .into_iter()
            .filter(|claim| claim.id.starts_with("dns:threats/allows/own.example.net"))
            .map(|claim| (claim.id, claim.origin.to_string()))
            .collect()
    };
    // Said at the machine the list names first, in the project's file.
    let project = two_routers(entries);
    let (line, written) = project
        .lines()
        .enumerate()
        .find(|(_, line)| line.ends_with("machines: [ap]"))
        .expect("the narrowing");
    let column = written.find("ap]").expect("its machine") + 1;
    assert_eq!(
        claimed("gw"),
        [(
            "dns:threats/allows/own.example.net/not-here".to_owned(),
            format!(
                "atomos.project.yaml: allowances.machines:{}:{column}",
                line + 1
            )
        )]
    );
    assert!(
        claimed("ap")
            .iter()
            .all(|(id, _)| !id.ends_with("/not-here"))
            && claimed("ap").len() >= 2,
        "{:?}",
        claimed("ap")
    );
}

/// An allowance narrowed to a machine that asks nobody upstream lets
/// nothing through there: refused at the machine's name, whether the
/// machine runs no resolver of its own or is a class of clients.
///
/// Verifies: S-REF-3. Technique: partition. Oracle: specification.
#[test]
fn an_allowance_narrowed_to_a_machine_that_asks_nobody_upstream_is_refused() {
    // A class's machines are handed their addresses: `lan` hands them out
    // for it, a line more before the allowance.
    for (instances, file, handed, line) in [
        (
            "one",
            "networks:\n  - network: lan\n    address: 192.168.10.5\n",
            "",
            14,
        ),
        (
            "many",
            "networks:\n  - network: lan\n",
            "    dhcp: 192.168.10.100-192.168.10.250\n",
            15,
        ),
    ] {
        let project = two_routers(
            "  - name: a.example.net\n    because: one\n    machines: [desk]\n",
        )
        .replace("    vlan: 10\n", &format!("    vlan: 10\n{handed}"))
        .replace(
            "  - name: ap\n    instances: one\n",
            &format!(
                "  - name: ap\n    instances: one\n  - name: desk\n    instances: {instances}\n"
            ),
        );
        let read = atomos_config::recommended::by_name(
            &project,
            &[
                ("gw", &router_serving("lan")),
                ("ap", &router_serving("guests")),
                ("desk", file),
            ],
        );
        let Err(Error::Invalid(invalid)) = read else {
            panic!("{instances}: {read:?}");
        };
        assert_eq!(invalid.field, "allowances.machines", "{instances}");
        assert_eq!(invalid.location.line, line, "{instances}");
        assert!(
            invalid
                .problem
                .starts_with("a machine whose resolver asks no resolver upstream"),
            "{instances}: {}",
            invalid.problem
        );
    }
}

/// Verifies: S-REF-3. Technique: partition. Oracle: specification.
#[test]
fn an_allowance_no_machine_of_it_serves_the_clients_of_is_refused_at_its_line() {
    let refused = |entries: &str| match routers_allowing(entries) {
        Err(Error::Invalid(invalid)) => invalid,
        other => panic!("{entries}: {other:?}"),
    };
    // `wan`'s clients ask a resolver of somebody else's; `lan`'s, `gw`'s,
    // which the allowance does not hold on; `dmz` and `branch` are not the
    // project's. Each at line 14, the allowance's third.
    for (entries, field, line, problem) in [
        (
            "  - name: a.example.net\n    because: one\n    networks: [wan]\n",
            "allowances.networks",
            14,
            "a network no machine the allowance holds on serves",
        ),
        (
            "  - name: a.example.net\n    because: one\n    networks: [lan]\n    machines: \
             [ap]\n",
            "allowances.networks",
            14,
            "a network no machine the allowance holds on serves",
        ),
        (
            "  - name: a.example.net\n    because: one\n    networks: [dmz]\n",
            "allowances.networks",
            14,
            "dmz is no network of the project",
        ),
        (
            "  - name: a.example.net\n    because: one\n    machines: [branch]\n",
            "allowances.machines",
            14,
            "branch is no machine of the project",
        ),
        (
            "  - name: a.example.net\n    because: one\n    machines: [ap, ap]\n",
            "allowances.machines",
            14,
            "ap is named twice",
        ),
    ] {
        let invalid = refused(entries);
        assert_eq!(invalid.field, field, "{entries}");
        assert_eq!(invalid.location.line, line, "{entries}");
        assert!(
            invalid.problem.starts_with(problem),
            "{entries}: {}",
            invalid.problem
        );
    }
}

#[test]
fn a_feed_is_named_once_by_its_word_and_with_a_key_where_it_needs_one() {
    let refused = |threats: &str| match of_the_club(threats, "passphrase", "") {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("{threats}: {other:?}"),
    };
    for (threats, field, line, says) in [
        (
            "threats:\n  - feed: spamhaus\n",
            "threats.feed",
            4,
            "catalogue",
        ),
        (
            "threats:\n  - feed: countries\n",
            "threats.feed",
            4,
            "catalogue",
        ),
        (
            "threats:\n  - feed: feodo\n  - feed: feodo\n",
            "threats.feed",
            5,
            "taken already",
        ),
        (
            "threats:\n  - feed: urlhaus\n",
            "threats.key",
            4,
            "account's key",
        ),
        (
            "threats:\n  - feed: feodo\n    key: vault:feeds-key\n",
            "threats.key",
            5,
            "fetched without one",
        ),
    ] {
        let invalid = refused(threats);
        assert_eq!(
            (invalid.field.as_str(), invalid.location.line),
            (field, line),
            "{threats}: {invalid:?}"
        );
        assert!(
            invalid.to_string().contains(says),
            "{threats}: {says:?} not in {invalid}"
        );
    }
}

#[test]
fn every_feed_is_commented_with_its_publisher_its_terms_and_what_it_lists() {
    // The comment a feed is written with -- who publishes it, under which
    // terms, what it lists -- and those recommended: every free threat
    // feed, never one needing an account, never the countries.
    for (feed, terms) in [
        (Feed::Feodo, "CC0"),
        (Feed::Drop, "free of charge, credit to Spamhaus"),
        (Feed::Urlhaus, "not-for-profit use, or Spamhaus's licence"),
        (Feed::Threatfox, "not-for-profit use, or Spamhaus's licence"),
        (Feed::Countries, "CC BY 4.0"),
    ] {
        assert_eq!(
            atomos_config::schema::threats::comment(feed),
            format!("{}, {terms}: {}", feed.provider(), feed.lists())
        );
    }
    let recommended: Vec<Feed> = atomos_config::schema::threats::recommended()
        .into_iter()
        .map(|(feed, comment)| {
            assert_eq!(comment, atomos_config::schema::threats::comment(feed));
            feed
        })
        .collect();
    assert_eq!(recommended, [Feed::Feodo, Feed::Drop]);
}

#[test]
fn the_feeds_and_the_names_never_refused_are_said_as_decisions() {
    let decided = |config: &atomos_config::schema::Config| {
        atomos_config::decisions::derive(config)
            .into_iter()
            .filter(|decision| ["threats", "exempt"].contains(&decision.about))
            .map(|decision| (decision.about, decision.decided, decision.because))
            .collect::<Vec<_>>()
    };
    let company = decided(&machine_read(ROUTER));
    assert_eq!(company[0].0, "threats");
    assert_eq!(
        company[0].1,
        "refused as the feeds list them: abuse.ch Feodo Tracker (CC0 1.0, for any use)"
    );
    assert!(
        company[0]
            .2
            .contains("the project takes them (`threats`, line 0 of its file)"),
        "{}",
        company[0].2
    );
    assert_eq!(company[1].0, "exempt");
    assert!(
        company[1].1.contains("office.example.com"),
        "{}",
        company[1].1
    );
    let club = decided(&of_the_club(KEYED, "passphrase", "").expect("assembled"));
    assert!(
        club[0]
            .2
            .ends_with("the project takes them (`threats`, line 4 of its file)"),
        "{}",
        club[0].2
    );
    let sealed = decided(&of_the_club(KEYED, "tpm", "").expect("assembled"));
    assert_eq!(sealed[0].2, club[0].2, "a TPM's vault gives the key alike");
    assert_eq!(decided(&bare()), Vec::new());
}

#[test]
fn each_feed_s_canary_is_claimed_refused_and_each_allowance_written() {
    let claims = derive(&router_allowing(
        "  - name: files.example.net\n    because: the firmware\n",
    ));
    let ids: Vec<&str> = claims
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("dns:threats/"))
        .collect();
    assert_eq!(
        ids,
        [
            "dns:threats/feodo",
            "dns:threats/feodo/version",
            "dns:threats/fetched/feodo",
            "dns:threats/allows/files.example.net",
            "dns:threats/allows/files.example.net/because",
            "dns:threats/request_taken",
            "dns:threats/retried",
        ]
    );
    // The fetcher's request taken: none left once the machine settled;
    // broken by one made while the path unit sees nothing, and mended by
    // starting it again, which starts the loader for a request already
    // there.
    let taken = claims
        .iter()
        .find(|claim| claim.id == "dns:threats/request_taken")
        .expect("claimed");
    assert_eq!(
        taken.check,
        Check::CommandSucceeds {
            argv: Argv::new(["test", "!", "-e", "/run/atomos-feeds/changed"]),
        }
    );
    assert_eq!(
        taken.breaker,
        Breaker::Stopped(
            Stopped::units(["atomos-feeds-load.path"], Outcome::Otherwise)
                .then(": > '/run/atomos-feeds/changed'")
        )
    );
    assert_eq!(taken.origin.field(), "dns");
    // The fetcher's backoff, as systemd loaded its unit, and broken by a
    // drop-in that takes its status away.
    let retried = claims
        .iter()
        .find(|claim| claim.id == "dns:threats/retried")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &retried.check else {
        panic!("{:?}", retried.check);
    };
    assert!(
        argv[2].contains("systemctl show -P \"$property\" atomos-feeds.service")
            && argv[2].ends_with("= '75\n1min\n3\n8min\n.'"),
        "{}",
        argv[2]
    );
    let Breaker::Commands {
        breaks, outcome, ..
    } = &retried.breaker
    else {
        panic!("{:?}", retried.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("atomos-feeds.service.d") && breaks.contains("RestartForceExitStatus="),
        "{breaks}"
    );
    let canary = claims
        .iter()
        .find(|claim| claim.id == "dns:threats/feodo")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &canary.check else {
        panic!("{:?}", canary.check);
    };
    for said in [
        "dig +time=3 +tries=1 canary.feodo.threats.atomos.ts13.de",
        "status: NXDOMAIN",
        "flags: qr aa rd;",
        "rpz: applied [feodo] canary.feodo.threats.atomos.ts13.de. rpz-nxdomain",
    ] {
        assert!(argv[2].contains(said), "{said} in {}", argv[2]);
    }
    assert_eq!(canary.origin.field(), "threats");
    let allowed = claims
        .iter()
        .find(|claim| claim.id == "dns:threats/allows/files.example.net")
        .expect("claimed");
    assert_eq!(
        allowed.check,
        Check::FileContains {
            path: "/etc/unbound/policies/allow-1.atomos.ts13.de.rpz".to_owned(),
            needle: "\nfiles.example.net CNAME rpz-passthru.\n".to_owned(),
        }
    );
}

#[test]
fn each_allowance_is_claimed_written_with_its_reason_and_for_its_clients() {
    let claims = derive(&router_allowing(
        "  - name: files.example.net\n    because: the firmware\n",
    ));
    let because = claims
        .iter()
        .find(|claim| claim.id == "dns:threats/allows/files.example.net/because")
        .expect("claimed");
    assert_eq!(because.origin.field(), "allowances.because");
    // Said at its line of the project's file, the allowances' one home.
    assert!(because.origin.in_project(), "{because:?}");
    // Scoped: the zone held to its clients' tags.
    let scoped = derive(&router_allowing(
        "  - name: files.example.net\n    because: the   firmware\n    networks: [lan]\n",
    ));
    let held = scoped
        .iter()
        .find(|claim| claim.id == "dns:threats/allows/files.example.net/for")
        .expect("claimed");
    assert_eq!(held.origin.field(), "allowances.networks");
    assert_eq!(
        held.check,
        Check::FileContains {
            path: "/etc/unbound/atomos.d/20-threats.conf".to_owned(),
            needle: "    zonefile: \"/etc/unbound/policies/allow-1.atomos.ts13.de.rpz\"\n    \
                     tags: \"network-lan\"\n"
                .to_owned(),
        }
    );
}

#[test]
fn abuse_ch_s_feeds_are_claimed_where_the_project_names_them() {
    let club = derive(&of_the_club(KEYED, "passphrase", "").expect("assembled"));
    let keyed = club
        .iter()
        .find(|claim| claim.id == "dns:threats/urlhaus")
        .expect("claimed");
    assert_eq!(
        (keyed.origin.field(), keyed.origin.line()),
        ("threats", Some(4))
    );
    // Told the fetcher from its entry in the project's `threats`: a keyed
    // feed from its key's line, a free one from its own.
    let told = club
        .iter()
        .find(|claim| claim.id == "dns:threats/fetched/threatfox")
        .expect("claimed");
    assert_eq!(
        (told.origin.field(), told.origin.line()),
        ("threats.key", Some(9))
    );
    let free = club
        .iter()
        .find(|claim| claim.id == "dns:threats/fetched/feodo")
        .expect("claimed");
    assert_eq!(
        (free.origin.field(), free.origin.line()),
        ("threats.feed", Some(4))
    );
    assert_eq!(
        told.check,
        Check::FileContains {
            path: "/etc/atomos/feeds".to_owned(),
            needle: "feed threatfox\n".to_owned(),
        }
    );
    assert!(
        !derive(&bare())
            .iter()
            .any(|claim| claim.id.starts_with("dns:threats/"))
    );
}

/// The club's project with its `allowances`, whose entries are `entries`,
/// its feeds `threats`, and an acknowledgement of a feed left out where
/// `acknowledged`.
fn club_with(entries: &str, threats: &str, acknowledged: bool) -> String {
    let mut project = format!("{}allowances:\n{entries}", club_project(threats));
    if acknowledged {
        let _ = write!(
            project,
            "acknowledge:\n  - warning: threat-feed-left-out\n    digest: {}\n    because: the \
             plant filters names upstream\n",
            common::threats_left_out("club", threats)
        );
    }
    project
}

/// `gw` of the project `project`.
fn gw_of(project: &str) -> Result<atomos_config::schema::Config, Error> {
    machine(
        project,
        "gw",
        "networks:\n  - network: lan\n    role: provider\n  - network: wan\n    role: \
         consumer\n    address: dhcp\nvault:\n  unlock: passphrase\ndns:\n  upstream: \
         [9.9.9.9, 149.112.112.112]\n",
    )
}

#[test]
fn a_project_s_allowances_hold_on_every_machine_whose_clients_they_name() {
    let config = gw_of(&club_with(
        "  - name: shared.example.net\n    because: the club's calendar\n  - name: \
         lan.example.net\n    because: the printers' vendor\n    networks: [lan]\n",
        KEYED,
        false,
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let allowed = of(&config).expect("protected").allowed;
    let said: Vec<(&str, &[String])> = allowed
        .iter()
        .map(|allowed| (allowed.name.as_str(), allowed.networks.as_slice()))
        .collect();
    // Those that hold here, in the project's order.
    assert_eq!(
        said,
        [
            ("shared.example.net", &[][..]),
            ("lan.example.net", &["lan".to_owned()][..]),
        ]
    );
    let decided = atomos_config::decisions::derive(&config)
        .into_iter()
        .find(|decision| decision.about == "allowed")
        .expect("said");
    assert_eq!(
        decided.decided,
        "shared.example.net, lan.example.net (for lan)"
    );
    assert!(decided.because.contains("the project's allowances"));
    // Each at its line of the project's file, in the project's order.
    let project = club_with(
        "  - name: shared.example.net\n    because: the club's calendar\n  - name: \
         lan.example.net\n    because: the printers' vendor\n    networks: [lan]\n",
        KEYED,
        false,
    );
    let line_of = |name: &str| {
        project
            .lines()
            .position(|line| line == format!("  - name: {name}"))
            .map(|index| index + 1)
            .expect("written")
    };
    assert!(
        decided.because.contains(&format!(
            "at line {}, {} of its file",
            line_of("shared.example.net"),
            line_of("lan.example.net")
        )),
        "{}",
        decided.because
    );
    // Claimed of the running machine, each in its zone.
    assert!(
        derive(&config)
            .iter()
            .any(|claim| claim.id == "dns:threats/allows/shared.example.net")
    );
}

#[test]
fn a_project_s_allowances_are_held_to_the_project() {
    let refused = |entries: &str| match gw_of(&club_with(entries, KEYED, false)) {
        Err(Error::Invalid(invalid)) => invalid,
        other => panic!("{other:?}"),
    };
    let network = refused("  - name: a.example.net\n    because: one\n    networks: [dmz]\n");
    assert_eq!(network.field, "allowances.networks");
    assert_eq!(network.problem, "dmz is no network of the project");
    let name = refused("  - name: com\n    because: one\n");
    assert_eq!(name.field, "allowances.name");
}

/// Verifies: REQ-CONFIG-727. Technique: example, the organisation's
/// collection beside a feed, a free feed left out. Oracle: the brief
/// foundaddress -- a line names a URL as atomos-uri shows one a person
/// wrote.
#[test]
fn a_free_feed_left_out_beside_the_collection_names_it_by_its_url() {
    let fed = "  - name: x.example.net\n    because: one\n";
    let collecting = "threats:\n  - feed: drop\n  - collection: \
                      https://CTI.partner.example.net/taxii2/api1/collections/\
                      91a7b528-80eb-42ed-a74d-c6fbd5a26116/\n    key: vault:cti\n";
    let config = gw_of(&club_with(fed, collecting, false))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let left = atomos_config::caveats::derive(&config)
        .into_iter()
        .find(|warning| warning.id() == "threat-feed-left-out")
        .expect("the free feed left out");
    let facts = left.facts.as_deref().unwrap_or_default();
    assert!(
        facts.starts_with(
            "threats: drop, https://cti.partner.example.net/taxii2/api1/collections/\
             91a7b528-80eb-42ed-a74d-c6fbd5a26116/"
        ),
        "{facts}"
    );
}

#[test]
fn a_free_feed_left_out_is_a_risk_the_project_acknowledges() {
    // Unacknowledged, a build error at the project's line: Feodo Tracker,
    // free, left out where the resolver would take it.
    let fed = "  - name: x.example.net\n    because: one\n";
    let drop_alone = "threats:\n  - feed: drop\n";
    let config = gw_of(&club_with(fed, drop_alone, false))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(atomos_config::threats::left_out(&config), [Feed::Feodo]);
    let Err(Error::Unacknowledged(refused)) =
        atomos_config::warnings::acknowledged("gw.atomos.yaml", &config.clone().into())
    else {
        panic!("refused until it is acknowledged");
    };
    let (_, left) = refused
        .stops()
        .find(|(_, stop)| stop.warning.id() == "threat-feed-left-out")
        .expect("held at the project's line");
    assert!(left.in_the_project);
    assert_eq!(
        left.warning.at.as_ref().map(|(field, _)| field.as_str()),
        Some("threats")
    );
    // Acknowledged by the project: nothing of names is fetched, and it is
    // said at every build, with the reason.
    let config = gw_of(&club_with(fed, drop_alone, true))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = atomos_config::warnings::said(
        &config,
        atomos_config::warnings::of_the_configuration(&config.clone().into()),
        None,
    );
    assert!(
        said.iter()
            .filter(|said| said.warning.id() == "threat-feed-left-out")
            .all(|said| !atomos_config::warnings::stops(said)),
        "{said:?}"
    );
    assert_eq!(of(&config).expect("asks upstream").feeds, []);
    let said = atomos_config::warnings::said(
        &config,
        atomos_config::caveats::derive(&config),
        Some(atomos_catalogue::Known::Configuration),
    );
    let off = said
        .iter()
        .find(|said| said.warning.id() == "threat-feed-left-out")
        .expect("said");
    assert_eq!(
        off.because.as_deref(),
        Some("the plant filters names upstream")
    );
    assert!(
        off.warning.text.contains("line 4 of its file"),
        "{}",
        off.warning.text
    );
    let decided = atomos_config::decisions::derive(&config)
        .into_iter()
        .find(|decision| decision.about == "threats")
        .expect("said");
    assert_eq!(
        decided.decided,
        "nothing: the project takes no feed of names or addresses"
    );
    // Claimed of the machine, from the project's line: no zone of a
    // policy's given to its resolver, and nothing else of the protection.
    let claims: Vec<_> = derive(&config)
        .into_iter()
        .filter(|claim| claim.id.starts_with("dns:threats/"))
        .collect();
    assert_eq!(
        claims
            .iter()
            .map(|claim| claim.id.as_str())
            .collect::<Vec<_>>(),
        ["dns:threats/off"]
    );
    assert_eq!(claims[0].origin.field(), "threats");
    assert_eq!(claims[0].origin.line(), Some(4));
    let Check::CommandSucceeds { argv } = &claims[0].check else {
        panic!("{:?}", claims[0].check);
    };
    assert_eq!(argv[2], "grep -rqx 'rpz:' /etc/unbound; test $? -eq 1");
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &claims[0].breaker
    else {
        panic!("{:?}", claims[0].breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(breaks.contains("'rpz:'"), "{breaks}");
    assert!(mends.starts_with("rm "), "{mends}");
    // Every free feed taken, nothing is left out and the claim is not made.
    let on = gw_of(&club_with(fed, KEYED, false))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(atomos_config::threats::left_out(&on), []);
    assert!(
        !derive(&on)
            .iter()
            .any(|claim| claim.id == "dns:threats/off")
    );
}

/// The hosts atomos's own code asks over HTTPS, each program's as its
/// policy names them: the register of the one client's policies, which no
/// crate but atomos-https makes, so that a fetch a program adds is in it
/// (`atomos_http_agent::policy::ALL`) -- but a name of one label, a link's
/// `localhost`, which no feed lists, and a policy's whose hosts are passed
/// only where its program's unit runs.
fn registered() -> Vec<&'static str> {
    atomos_http_agent::policy::ALL
        .iter()
        .filter(|policy| policy.passed() == atomos_http_agent::policy::Passed::Everywhere)
        .filter_map(|policy| match policy.reach() {
            atomos_http_agent::policy::Reach::Named(hosts) => Some(hosts),
            atomos_http_agent::policy::Reach::Any(_) => None,
        })
        .flatten()
        .copied()
        .filter(|host| atomos_feeds::name::read(host).is_ok())
        .collect()
}

// Requirement: M5.53 -- the names the machine and atomos need are never
// refused, whatever a feed lists: each feed's host, the clock's servers,
// every host the register of atomos's own policies names, every base the
// build's own code fetches below, and the hosts the build and the
// certificate checks reach by their data. Technique: the whole of each
// source (every feed, server, policy, base and row). Oracle:
// specification.
#[test]
fn every_host_atomos_reaches_is_never_refused() {
    // A machine of a project that takes every feed, abuse.ch's key in its
    // vault.
    let config = taking_every_feed("");
    let passed: Vec<atomos_feeds::name::Name> = of(&config)
        .expect("protected")
        .passed
        .iter()
        .map(|passed| atomos_feeds::name::read(&passed.name).expect("a name"))
        .collect();
    let never_refused = |host: &str| {
        atomos_feeds::name::read(host)
            .is_ok_and(|host| passed.iter().any(|name| host.is_within(name)))
    };
    // Each feed's host it fetches and the clock's defaults.
    let fetched = atomos_config::threats::fetched(&config).expect("fetched");
    for feed in fetched.feeds {
        assert!(
            never_refused(feed.host().expect("a feed of the catalogue")),
            "{feed}"
        );
    }
    for server in atomos_config::choices::TIME_SERVERS {
        assert!(never_refused(server), "{server}");
    }
    // Every host a program's own code asks, by the register; every base the
    // build's own code fetches below, by the one table of them; and every
    // host the build and the certificate checks reach by their data.
    let registered = registered();
    for host in ["api.met.no", "www.ecb.europa.eu", "nvd.nist.gov"] {
        assert!(registered.contains(&host), "{host}: {registered:?}");
    }
    let bases: Vec<String> = atomos_oci::bases::ALL
        .iter()
        .map(|(base, _)| {
            atomos_http_agent::Address::read(base)
                .expect("a base with a host")
                .host()
                .to_owned()
        })
        .collect();
    for host in ["deb.debian.org", "snapshot.debian.org", "static.crates.io"] {
        assert!(bases.iter().any(|base| base == host), "{host}: {bases:?}");
    }
    for host in registered
        .into_iter()
        .chain(bases.iter().map(String::as_str))
        .chain(
            atomos_config::threats::REACHED
                .iter()
                .map(|(host, _)| *host),
        )
    {
        assert!(never_refused(host), "reached and refusable: {host}");
    }
    // A policy whose hosts are passed only where its program's unit runs
    // -- the browser's lists' publishers -- adds none here: no unit of it
    // runs on this machine (the coordinator's ruling, 2026-12-28).
    let with_their_units = atomos_http_agent::policy::ALL
        .iter()
        .filter(|policy| policy.passed() != atomos_http_agent::policy::Passed::Everywhere);
    assert_eq!(with_their_units.clone().count(), 1);
    for policy in with_their_units {
        if let atomos_http_agent::policy::Reach::Named(hosts) = policy.reach() {
            for host in hosts {
                assert!(!never_refused(host), "passed without its unit: {host}");
            }
        }
    }
}

#[test]
fn the_lookup_the_project_chose_is_never_refused_and_no_other() {
    // `gw` of a project whose desktop is another machine's, `desk`'s.
    let gw_of = |location: &str| {
        let project = format!(
            "{}  - name: desk\n    instances: one\n",
            club_project(&format!("{KEYED}{location}"))
        );
        let gw = "networks:\n  - network: lan\n    role: provider\n  - network: wan\n    role: \
                  consumer\n    address: dhcp\nvault:\n  unlock: passphrase\ndns:\n  upstream: \
                  [9.9.9.9, 149.112.112.112]\n";
        // The desk opens its vault where its lookup takes the key from it.
        let desk = format!(
            "networks:\n  - network: lan\n    role: consumer\nusers:\n  - name: ada\n    \
             service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n{}",
            if location.contains("key:") {
                "vault:\n  unlock: tpm\n"
            } else {
                ""
            }
        );
        let mut every = atomos_config::recommended::every(&project, &[gw, &desk])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        of(&every.swap_remove(0)).expect("protected").passed
    };
    let looked_up = |passed: &[atomos_config::threats::Passed]| -> Vec<(String, String)> {
        passed
            .iter()
            .filter(|passed| {
                ["api.beacondb.net", "www.googleapis.com"].contains(&passed.name.as_str())
            })
            .map(|passed| (passed.name.clone(), passed.why.clone()))
            .collect()
    };
    let why = "where the project's desktops look their position up".to_owned();
    assert_eq!(
        looked_up(&gw_of("location:\n  lookup: beacondb\n")),
        [("api.beacondb.net".to_owned(), why.clone())]
    );
    assert_eq!(
        looked_up(&gw_of(
            "location:\n  lookup: google\n  key: vault:google-geolocation\n"
        )),
        [("www.googleapis.com".to_owned(), why.clone())]
    );
    // No block, written as recommended: beaconDB's.
    assert_eq!(
        looked_up(&gw_of("")),
        [("api.beacondb.net".to_owned(), why)]
    );
}

/// Every `.md` and `.yaml` file below `directory`, its subdirectories
/// included.
fn shown_under(directory: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("readable").flatten() {
        let path = entry.path();
        if path.is_dir() {
            shown_under(&path, found);
        } else if path
            .extension()
            .is_some_and(|ending| ending == "md" || ending == "yaml")
        {
            found.push(path);
        }
    }
}

/// What a shown line `- feed: <word>  # <comment>` says is wrong, against
/// the comment the refusal proposes for the feed: none where it is that.
fn feed_line_disagreement(line: &str) -> Option<String> {
    let rest = line.trim_start().strip_prefix("- feed: ")?;
    let (word, comment) = rest.split_once("  # ").unwrap_or((rest, ""));
    let Ok(feed) = word.trim().parse::<Feed>() else {
        return Some(format!("{word:?} is no feed of the catalogue"));
    };
    let proposed = atomos_config::schema::threats::comment(feed);
    (comment != proposed).then(|| format!("says {comment:?}, the refusal {proposed:?}"))
}

/// Requirement: a document that shows a project's `threats` writes each
/// feed as `atomos validate` proposes it -- its word, two spaces, and its
/// terms as its comment (Q-518, decision 0100) -- so that a line copied
/// from a page, an example or a fixture is the refusal's, and no copy
/// drifts from it. Technique: specification-based conformance of every
/// shown line, with a breaker for each way a line departs. Oracle:
/// `schema::threats::comment`, the text the refusal proposes.
#[test]
fn every_shown_feed_line_is_the_one_validate_proposes() {
    // The breakers: a comment of its own words, none, and no feed.
    assert_eq!(
        feed_line_disagreement(&format!(
            "  - feed: feodo  # {}",
            atomos_config::schema::threats::comment(Feed::Feodo)
        )),
        None
    );
    assert!(feed_line_disagreement("  - feed: feodo  # botnet controllers").is_some());
    assert!(feed_line_disagreement("  - feed: drop").is_some());
    assert!(feed_line_disagreement("  - feed: adverts  # x").is_some());
    assert_eq!(feed_line_disagreement("  key: vault:feeds-key"), None);
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for directory in [
        "../../docs",
        "../../examples",
        "../../manual/src",
        "../../manual/listings",
        "../../crates/atomos-cli/data/machines",
    ] {
        shown_under(&here.join(directory), &mut files);
    }
    files.sort();
    let mut shown = 0;
    let mut wrong = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("readable");
        for (number, line) in text.lines().enumerate() {
            if !line.trim_start().starts_with("- feed: ") {
                continue;
            }
            shown += 1;
            if let Some(why) = feed_line_disagreement(line) {
                wrong.push(format!("{}:{}: {why}", file.display(), number + 1));
            }
        }
    }
    // The page's example, the reference, the examples and the fixtures.
    assert!(shown >= 20, "the shown lines are read: {shown}");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The project's `threats` with Feodo Tracker and the organisation's own
/// TAXII 2.1 collection, its credentials in the vault (roadmap M5.175).
const COLLECTING: &str = "threats:\n  - feed: feodo\n  - collection: \
                          https://cti.partner.example.net/taxii2/api1/collections/\
                          91a7b528-80eb-42ed-a74d-c6fbd5a26116/\n    key: vault:cti\n";

#[test]
fn the_organisation_s_collection_is_taken_where_the_project_declares_it() {
    let club = of_the_club(COLLECTING, "passphrase", "").expect("assembled");
    // Refused by the resolver after the catalogue's feeds, and dropped by
    // the firewall of a machine that forwards.
    assert_eq!(
        of(&club).expect("protected").feeds,
        [Feed::Feodo, Feed::Collection]
    );
    let fetched = atomos_config::threats::fetched(&club).expect("fetched");
    assert_eq!(
        fetched
            .collection
            .as_ref()
            .map(atomos_feeds::collection::Collection::id),
        Some("91a7b528-80eb-42ed-a74d-c6fbd5a26116")
    );
    // Its server's name never refused, whatever a feed lists.
    assert!(
        fetched
            .passed
            .iter()
            .any(|passed| passed.name == "cti.partner.example.net"
                && passed.why == "where the project's TAXII 2.1 collection is fetched from"),
        "{:?}",
        fetched.passed
    );
    // Its credentials a vault reference, given the fetcher.
    assert_eq!(
        atomos_config::threats::key_of(&club, Feed::Collection).map(|key| key.value.entry()),
        Some("cti")
    );
    assert_eq!(
        atomos_config::schema::threats::comment(Feed::Collection),
        "the project's TAXII 2.1 collection, the organisation's own: the addresses, networks, \
         domains and URLs' hosts of the indicators its organisation shares"
    );
    // Off where the project does not declare it: no project has it by
    // default.
    let free = of_the_club("threats:\n  - feed: feodo\n", "passphrase", "").expect("assembled");
    assert_eq!(atomos_config::threats::collection(&free), None);
    assert_eq!(of(&free).expect("protected").feeds, [Feed::Feodo]);
    // Its credentials in a vault a TPM opens, which opens at boot as every
    // vault does (decision 0258): taken alike, as abuse.ch's keyed feeds are.
    let sealed = of_the_club(COLLECTING, "tpm", "").expect("assembled");
    assert_eq!(
        of(&sealed).expect("protected").feeds,
        [Feed::Feodo, Feed::Collection]
    );
    // A server named by its address: never dropped by any feed's list.
    let addressed = of_the_club(
        &COLLECTING.replace("cti.partner.example.net", "203.0.113.20:8443"),
        "passphrase",
        "",
    )
    .expect("assembled");
    assert!(
        atomos_config::threats::needed(&addressed)
            .iter()
            .any(|needed| needed.address.to_string() == "203.0.113.20"
                && needed.what == "the server of the project's collection")
    );
    // The world serves it at its URL: its line names the URL, every other
    // feed's a `-` there.
    let world = atomos_config::expectations::wire::world(&club);
    assert!(world.contains("\nfeed\tfeodo\t-\t-\n"), "{world}");
    assert!(
        world.contains(
            "\nfeed\tcollection\tcti\thttps://cti.partner.example.net/taxii2/api1/collections/\
             91a7b528-80eb-42ed-a74d-c6fbd5a26116/\n"
        ),
        "{world}"
    );
    // Claimed of the running machine as every feed: its canary refused,
    // its version said, and the fetcher told of it at its entry's key.
    let claims = derive(&club);
    for id in ["dns:threats/collection", "dns:threats/collection/version"] {
        assert!(claims.iter().any(|claim| claim.id == id), "{id}");
    }
    let told = claims
        .iter()
        .find(|claim| claim.id == "dns:threats/fetched/collection")
        .expect("claimed");
    // At the collection's URL, where the project names it.
    assert_eq!(
        (
            told.origin.field(),
            told.origin.place(),
            told.origin.in_project()
        ),
        (
            "threats.collection",
            Some(written(
                &club_project(COLLECTING),
                "collection:",
                "https://"
            )),
            true
        )
    );
}

#[test]
fn a_collection_is_one_its_url_names_with_its_credentials_and_one_kind_an_entry() {
    let refused = |threats: &str| match of_the_club(threats, "passphrase", "") {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("{threats}: {other:?}"),
    };
    let url = "https://cti.example.org/taxii2/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/";
    for (threats, field, line, says) in [
        (
            format!("threats:\n  - collection: {url}\n"),
            "threats.key",
            4,
            "credentials, and none are named",
        ),
        (
            "threats:\n  - collection: http://cti.example.org/collections/x/\n    key: vault:cti\n"
                .to_owned(),
            "threats.collection",
            4,
            "it is not of HTTPS",
        ),
        (
            format!(
                "threats:\n  - collection: {url}\n    key: vault:cti\n  - collection: {url}\n    \
                 key: vault:cti\n"
            ),
            "threats.collection",
            6,
            "a second collection, the first at line 4",
        ),
        (
            format!("threats:\n  - feed: feodo\n    collection: {url}\n"),
            "threats.collection",
            5,
            "a feed and a collection in one entry, the feed at line 4",
        ),
        (
            "threats:\n  - key: vault:cti\n".to_owned(),
            "threats.feed",
            4,
            "an entry that names no feed",
        ),
        (
            "threats:\n  - key: vault:cti\n".to_owned(),
            "threats.feed",
            4,
            "a key alone",
        ),
        (
            "threats:\n  - {}\n".to_owned(),
            "threats.feed",
            4,
            "an empty entry",
        ),
        (
            "threats:\n  - feed: collection\n".to_owned(),
            "threats.feed",
            4,
            "the organisation's own TAXII 2.1 collection is a `collection`, by its URL",
        ),
    ] {
        let invalid = refused(&threats);
        assert_eq!(
            (invalid.field.as_str(), invalid.location.line),
            (field, line),
            "{threats}: {invalid:?}"
        );
        assert!(
            invalid.to_string().contains(says),
            "{threats}: {says:?} not in {invalid}"
        );
    }
}

/// Verifies: decision 0089. Technique: partition, differential -- over
/// every configuration there is (each example, the reference, the
/// acceptance tests' fixtures, the manual's listings and the modules'
/// pages) and two built beside them, by whether the machine is protected,
/// its resolver refuses by a feed, its firewall drops by one, a service is
/// narrowed to countries and the project's collection is fetched, each
/// part met. Oracle: the derivation -- what
/// [`of`] and [`fetched`] derive, the names never refused with it.
///
/// A question of whether there is a protection, which feeds it refuses
/// by, what the fetcher fetches, which collection with them and whether
/// the firewall's sets are filled is answered as the whole derivation
/// answers it. That none of them derives the names never refused is held
/// by the count of `validate-instructions-reference` (`ci/budgets.tsv`,
/// measurement 0557), which a question answered by the derivation again
/// goes past.
#[test]
fn each_question_of_the_feeds_is_answered_as_the_whole_derivation_answers_it() {
    use atomos_config::threats::{
        feeds, fetched, fetched_collection, fetches, fills_sets, protected, resolved,
    };
    // Whether a machine -- protected, its resolver refusing by a feed, its
    // firewall dropping by one, a service narrowed -- is of a part.
    type Of = fn((bool, bool, bool, bool)) -> bool;
    // Beside them, the two parts no configuration there is meets: a
    // resolver that asks upstream and whose project takes no feed, and a
    // router between two networks of its own, with no way out, whose
    // resolver asks nobody.
    let unfed = gw_of(&club_project("threats: []\n"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let dropping = machine(
        "name: club\ndomain: club.example.org\nthreats:\n  - feed: feodo\n  - feed: drop\nsites:\n  \
         - name: here\n    timezone: UTC\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
         vlan: 10\n  - name: lab\n    range: 192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: \
         gw\n    instances: one\n",
        "gw",
        "networks:\n  - network: lan\n    role: provider\n  - network: lab\n    role: \
         provider\nvault:\n  unlock: passphrase\nfirewall:\n  routes:\n    - from: lan\n      to: \
         lab\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut met = BTreeSet::new();
    let mut collected = false;
    for (name, config) in common::configurations().into_iter().chain([
        ("a resolver whose project takes no feed".to_owned(), unfed),
        (
            "a router that asks no resolver upstream".to_owned(),
            dropping,
        ),
    ]) {
        let protection = of(&config);
        let whole = fetched(&config);
        assert_eq!(protected(&config), protection.is_some(), "{name}");
        assert_eq!(
            resolved(&config),
            protection.map_or_else(Vec::new, |protection| protection.feeds),
            "{name}"
        );
        assert_eq!(fetches(&config), whole.is_some(), "{name}");
        assert_eq!(
            feeds(&config),
            whole
                .as_ref()
                .map_or_else(Vec::new, |whole| whole.feeds.clone()),
            "{name}"
        );
        assert_eq!(
            fetched_collection(&config, &feeds(&config)),
            whole.as_ref().and_then(|whole| whole.collection.clone()),
            "{name}"
        );
        collected |= whole
            .as_ref()
            .is_some_and(|whole| whole.collection.is_some());
        let filled = whole
            .as_ref()
            .is_some_and(|whole| !whole.blocked.is_empty() || !whole.countries.is_empty());
        assert_eq!(fills_sets(&config), filled, "{name}");
        met.insert((
            protected(&config),
            !resolved(&config).is_empty(),
            whole
                .as_ref()
                .is_some_and(|whole| !whole.blocked.is_empty()),
            whole
                .as_ref()
                .is_some_and(|whole| !whole.countries.is_empty()),
        ));
    }
    // Each part: fetching nothing, protected with no feed or not at all;
    // the resolver's feeds alone; the firewall's alone; both; and a
    // service's countries.
    let parts: [Of; 6] = [
        |(upstream, resolving, blocking, narrowing)| {
            !upstream && !resolving && !blocking && !narrowing
        },
        |(upstream, resolving, blocking, narrowing)| {
            upstream && !resolving && !blocking && !narrowing
        },
        |(_, resolving, blocking, _)| resolving && !blocking,
        |(_, resolving, blocking, _)| !resolving && blocking,
        |(_, resolving, blocking, _)| resolving && blocking,
        |(_, _, _, narrowing)| narrowing,
    ];
    for (index, part) in parts.iter().enumerate() {
        assert!(
            met.iter().any(|seen| part(*seen)),
            "no configuration meets part {index}: {met:?}"
        );
    }
    // And one whose fetcher fetches the project's collection.
    assert!(collected, "no configuration fetches a collection");
}
