// SPDX-License-Identifier: Apache-2.0

//! The firewall's threat feeds and countries, as a machine's file and its
//! project write them (decision 0092): the feeds a machine that forwards
//! for others drops by, the project's switch that turns them off, a
//! service's countries -- refused where they contradict the rest, said as
//! decisions, and claimed of the running machine.

mod common;

use std::fmt::Write as _;

use atomos_config::error::Error;
use atomos_config::expectations::{Breaker, Check, Level, Stopped, derive};
use atomos_config::threats::{blocking, country_set, fetched, left_out, narrowings};
use atomos_feeds::feed::Feed;
use atomos_test_world::answer::Outcome;

use common::projects::{machine, on};
use common::refusals::{expect_contradiction_on, expect_invalid_on};

/// The project of [`GATEWAY`]: the network it serves and the one the
/// internet reaches into.
const OFFICE: &str = "\
domain: office.example.com
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
  - name: wan
    internet: exposed
";

/// A gateway of [`OFFICE`] that forwards for `lan`, and whose page the
/// internet reaches.
const GATEWAY: &str = "\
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
firewall:
  routes:
    - from: lan
      to: wan
services:
  - name: page
    package: nginx
    command: [/usr/sbin/nginx]
    speaks: [http/8080]
    reachable_from: [lan, wan]
";

/// A machine of [`OFFICE`] whose file is `source`, read.
fn forwarding(source: &str) -> atomos_config::schema::Config {
    on(OFFICE, source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The project of a club, whose feeds are `threats`, its `threats` block
/// as written, and which, where `acknowledged`, acknowledges a free feed
/// left out.
fn club(threats: &str, acknowledged: bool) -> String {
    let mut project = format!(
        "name: club\ndomain: club.example.org\n{threats}sites:\n  - name: here\n    timezone: \
         UTC\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n  - name: \
         wan\n    internet: exposed\nmachines:\n  - name: gw\n    instances: one\n"
    );
    if acknowledged {
        let _ = write!(
            project,
            "acknowledge:\n  - warning: threat-feed-left-out\n    digest: {}\n    because: the \
             provider's own firewall drops what the feeds list\n",
            common::threats_left_out("club", threats)
        );
    }
    project
}

/// `gw` of `project`, which forwards where `routed`.
fn club_gateway(project: &str, routed: bool) -> Result<atomos_config::schema::Config, Error> {
    let firewall = if routed {
        "firewall:\n  routes:\n    - from: lan\n      to: wan\n"
    } else {
        ""
    };
    machine(
        project,
        "gw",
        &format!(
            "networks:\n  - network: lan\n    role: provider\n  - network: wan\n    role: \
             consumer\n    address: dhcp\nvault:\n  unlock: passphrase\ndns:\n  upstream: \
             [9.9.9.9, 149.112.112.112]\n{firewall}"
        ),
    )
}

/// Verifies: REQ-FIREWALL-99. Technique: partition.
/// Oracle: specification (dropped by every feed of addresses where a route crosses the machine).
#[test]
fn a_machine_that_forwards_drops_by_both_free_feeds_its_project_takes() {
    // The project takes both free feeds of addresses.
    let config = forwarding(GATEWAY);
    assert_eq!(blocking(&config), [Feed::Feodo, Feed::Drop]);
    assert_eq!(left_out(&config), []);
    let fetched = fetched(&config).expect("fetched");
    assert_eq!(fetched.feeds, [Feed::Feodo, Feed::Drop]);
    assert_eq!(fetched.blocked, [Feed::Feodo, Feed::Drop]);
    assert_eq!(fetched.countries, Vec::<Vec<String>>::new());
    assert!(
        fetched
            .passed
            .iter()
            .any(|passed| passed.name == "www.spamhaus.org")
    );
    // One that forwards for nobody drops by none, and fetches what its
    // resolver refuses by alone.
    let unrouted =
        forwarding(&GATEWAY.replace("firewall:\n  routes:\n    - from: lan\n      to: wan\n", ""));
    assert_eq!(blocking(&unrouted), []);
    assert_eq!(
        atomos_config::threats::fetched(&unrouted)
            .expect("fetched")
            .feeds,
        [Feed::Feodo]
    );
}

/// Verifies: REQ-FIREWALL-101. Technique: decision-table.
/// Oracle: specification (`threats` written empty or short of a free feed held until
/// acknowledged with a reason).
#[test]
fn a_feed_of_addresses_left_out_is_a_risk_the_project_acknowledges() {
    // Unacknowledged, a build error at the project's line.
    let config = club_gateway(&club("threats: []\n", false), true).expect("assembled");
    assert_eq!(left_out(&config), [Feed::Feodo, Feed::Drop]);
    let Err(Error::Unacknowledged(refused)) =
        atomos_config::warnings::acknowledged("gw.atomos.yaml", &config)
    else {
        panic!("refused until it is acknowledged");
    };
    let left = refused
        .findings
        .iter()
        .find(|stopped| stopped.warning.id() == "threat-feed-left-out")
        .expect("held at the project's line");
    assert!(left.in_the_project);
    assert_eq!(
        left.warning.at.as_ref().map(|(field, _)| field.as_str()),
        Some("threats")
    );
    // Acknowledged: nothing dropped, and said at every build with why.
    let config = club_gateway(&club("threats: []\n", true), true).expect("assembled");
    let said = atomos_config::warnings::said(
        &config,
        atomos_config::warnings::of_the_configuration(&config),
        None,
    );
    assert!(
        said.iter()
            .filter(|said| said.warning.id() == "threat-feed-left-out")
            .all(|said| !atomos_config::warnings::stops(said)),
        "{said:?}"
    );
    assert_eq!(blocking(&config), []);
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
        Some("the provider's own firewall drops what the feeds list")
    );
    assert!(
        off.warning.text.contains("(line 3 of its file)"),
        "{}",
        off.warning.text
    );
    // No decision says a feed dropped by.
    assert!(
        !atomos_config::decisions::derive(&config)
            .iter()
            .any(|decision| decision.about == "blocked")
    );
    // Claimed from the project's line: no feed's set in the ruleset.
    let claims: Vec<_> = derive(&config)
        .into_iter()
        .filter(|claim| claim.id.starts_with("firewall:blocked/"))
        .collect();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].id, "firewall:blocked/off");
    assert_eq!(claims[0].level, Level::Two);
    assert_eq!(claims[0].origin.field(), "threats");
    assert_eq!(claims[0].origin.line(), Some(3));
    let Check::CommandSucceeds { argv } = &claims[0].check else {
        panic!("{:?}", claims[0].check);
    };
    assert!(argv[2].contains("grep -qF '@blocked.'"), "{}", argv[2]);
    let (breaks, mends, outcome) = common::claims::commands(&claims[0].breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(breaks.contains("@blocked.broken drop"), "{breaks}");
    assert!(
        mends.starts_with("{ echo 'add table inet atomos'; echo 'delete table inet atomos';"),
        "{mends}"
    );
    // One feed of addresses taken: dropped by, the other left out, and
    // nothing claimed off.
    let one = club_gateway(&club("threats:\n  - feed: feodo\n", true), true).expect("assembled");
    assert_eq!(blocking(&one), [Feed::Feodo]);
    assert_eq!(left_out(&one), [Feed::Drop]);
    assert!(
        !derive(&one)
            .iter()
            .any(|claim| claim.id == "firewall:blocked/off")
    );
    // On a machine that forwards for nobody, a feed of addresses is never
    // left out, as it would drop nothing.
    let quiet =
        club_gateway(&club("threats:\n  - feed: feodo\n", false), false).expect("assembled");
    assert_eq!(left_out(&quiet), []);
    assert!(
        !atomos_config::caveats::derive(&quiet)
            .iter()
            .any(|warning| warning.id() == "threat-feed-left-out")
    );
}

/// Verifies: REQ-FIREWALL-99, REQ-FIREWALL-109. Technique: partition.
/// Oracle: specification (each feed's set, its canary in 192.0.2.0/24 and its named counter).
#[test]
fn each_feed_s_set_is_claimed_holding_its_canary_and_dropped_by() {
    let claims = derive(&forwarding(GATEWAY));
    let ids: Vec<&str> = claims
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("firewall:blocked/"))
        .collect();
    assert_eq!(
        ids,
        [
            "firewall:blocked/feodo",
            "firewall:blocked/feodo/dropped",
            "firewall:blocked/drop",
            "firewall:blocked/drop/dropped",
        ]
    );
    let canary = claims
        .iter()
        .find(|claim| claim.id == "firewall:blocked/drop")
        .expect("claimed");
    assert_eq!(canary.level, Level::Four);
    assert_eq!(canary.origin.field(), "firewall.routes");
    assert_eq!(
        canary.check,
        Check::CommandSucceeds {
            argv: [
                "nft",
                "get",
                "element",
                "inet",
                "atomos",
                "blocked.drop",
                "{ 192.0.2.4 }"
            ]
            .map(str::to_owned)
            .to_vec(),
        }
    );
    let (breaks, mends, outcome) = common::claims::commands(&canary.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert_eq!(breaks, "nft flush set inet atomos blocked.drop");
    assert_eq!(mends, "systemctl start atomos-feeds-sets.service");
    let dropped = claims
        .iter()
        .find(|claim| claim.id == "firewall:blocked/feodo/dropped")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &dropped.check else {
        panic!("{:?}", dropped.check);
    };
    // The rule that drops, by its counter -- never the log rule before it,
    // whose prefix says " drop" too -- and its breaker takes that one out
    // alone.
    assert!(
        argv[2]
            .ends_with("grep -qF -- 'ip daddr @blocked.feodo counter name \"dropped.feodo\" drop'"),
        "{}",
        argv[2]
    );
    let (breaks, _, outcome) = common::claims::commands(&dropped.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("grep -F -- 'counter name \"dropped.feodo\"'"),
        "{breaks}"
    );
}

#[test]
fn the_feeds_a_forwarding_machine_drops_by_are_said_as_decisions() {
    let decided = |config: &atomos_config::schema::Config| {
        atomos_config::decisions::derive(config)
            .into_iter()
            .filter(|decision| ["blocked", "exempt", "countries"].contains(&decision.about))
            .map(|decision| (decision.about, decision.decided, decision.because))
            .collect::<Vec<_>>()
    };
    let said = decided(&forwarding(GATEWAY));
    let blocked = said
        .iter()
        .find(|(about, ..)| *about == "blocked")
        .expect("said");
    assert_eq!(
        blocked.1,
        "dropped and logged as the feeds list them, to and from every network it forwards \
         for: abuse.ch Feodo Tracker (CC0 1.0, for any use), Spamhaus DROP (Spamhaus's DROP \
         Fair Use Policy, free of charge and revocable, credit to The Spamhaus Project)"
    );
    assert!(blocked.2.contains("firewall.routes"), "{}", blocked.2);
    // The resolver's decisions say the names never refused already.
    assert_eq!(
        said.iter().filter(|(about, ..)| *about == "exempt").count(),
        1
    );
    // A machine with no resolver of its own to protect says them here.
    let mut unprotected = forwarding(GATEWAY);
    unprotected.dns = None;
    let exempt: Vec<_> = decided(&unprotected)
        .into_iter()
        .filter(|(about, ..)| *about == "exempt")
        .collect();
    assert_eq!(exempt.len(), 1);
    assert!(exempt[0].1.contains("www.spamhaus.org"), "{}", exempt[0].1);
}

/// Verifies: REQ-FIREWALL-113, REQ-FIREWALL-115. Technique: partition.
/// Oracle: specification (the early chain's drop counted as `narrowed.<service>`, the set
/// filled from the image's floor by the ruleset itself).
#[test]
fn a_service_s_countries_narrow_what_the_internet_reaches_it_from() {
    let source = format!("{GATEWAY}    countries: [DE, CH, AT]\n");
    let config = forwarding(&source);
    assert_eq!(narrowings(&config), [["AT", "CH", "DE"]]);
    assert_eq!(
        country_set(&["AT".to_owned(), "CH".to_owned(), "DE".to_owned()]),
        "countries.at.ch.de"
    );
    let fetched = fetched(&config).expect("fetched");
    assert_eq!(fetched.feeds, [Feed::Feodo, Feed::Drop, Feed::Countries]);
    assert!(
        fetched
            .passed
            .iter()
            .any(|passed| passed.name == "download.db-ip.com")
    );
    let decided = atomos_config::decisions::derive(&config)
        .into_iter()
        .find(|decision| decision.about == "countries")
        .expect("said");
    assert_eq!(
        decided.decided,
        "page is reached over wan from AT, CH, DE alone"
    );
    assert!(decided.because.contains("line 21"), "{}", decided.because);
    assert!(decided.because.contains("CC BY 4.0"), "{}", decided.because);
    // Claimed: loaded from a database believed, narrower than the
    // internet.
    let claims = derive(&config);
    let narrowed = claims
        .iter()
        .find(|claim| claim.id == "firewall:countries/page")
        .expect("claimed");
    assert_eq!(narrowed.level, Level::Four);
    assert_eq!(narrowed.origin.field(), "services.countries");
    let Check::CommandSucceeds { argv } = &narrowed.check else {
        panic!("{:?}", narrowed.check);
    };
    assert!(
        argv[2].starts_with("nft list set inet atomos countries.at.ch.de | grep -q 'elements = '"),
        "{}",
        argv[2]
    );
    let (breaks, _, outcome) = common::claims::commands(&narrowed.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(breaks.ends_with("'{ 0.0.0.0/0 }'"), "{breaks}");
    // The ruleset fills it from the image's floor by itself, at a start or
    // a reload: loaded alone in a network namespace of the claim's own, the
    // set holds elements and not an address no country has -- which the
    // declaration before the floor, the whole internet, held.
    let floor = claims
        .iter()
        .find(|claim| claim.id == "firewall:countries/page/floor")
        .expect("claimed");
    assert_eq!(floor.level, Level::Three);
    assert_eq!(floor.origin.field(), "services.countries");
    let Check::CommandSucceeds { argv } = &floor.check else {
        panic!("{:?}", floor.check);
    };
    assert_eq!(argv[..4], ["unshare", "--net", "sh", "-c"]);
    assert_eq!(
        argv[4],
        "nft -f /etc/nftables.conf && nft list set inet atomos countries.at.ch.de | grep -q \
         'elements = ' && ! nft get element inet atomos countries.at.ch.de '{ 255.255.255.254 }' \
         2>/dev/null"
    );
    let (breaks, mends, outcome) = common::claims::commands(&floor.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert_eq!(
        breaks,
        "printf 'add element inet atomos countries.at.ch.de { 0.0.0.0/0 }\\n' > \
         /run/atomos-broken-countries.nft && mount --bind /run/atomos-broken-countries.nft \
         /usr/share/atomos-feeds/countries.nft"
    );
    assert_eq!(
        mends,
        "umount /usr/share/atomos-feeds/countries.nft && rm /run/atomos-broken-countries.nft"
    );
    // And the early chain's rule that drops what comes from outside them.
    let rule = claims
        .iter()
        .find(|claim| claim.id == "firewall:countries/page/narrowed")
        .expect("claimed");
    assert_eq!(rule.level, Level::Two);
    assert_eq!(rule.origin.field(), "services.countries");
    let Check::CommandSucceeds { argv } = &rule.check else {
        panic!("{:?}", rule.check);
    };
    assert!(
        argv[2].ends_with(
            "grep -qF -- 'ip saddr != @countries.at.ch.de counter name \"narrowed.page\" drop'"
        ),
        "{}",
        argv[2]
    );
    let (breaks, _, outcome) = common::claims::commands(&rule.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(
        breaks.contains(
            "nft -a list chain inet atomos early | grep -F -- 'counter name \"narrowed.page\"'"
        ),
        "{breaks}"
    );
    // Without countries, none of it.
    assert_eq!(narrowings(&forwarding(GATEWAY)), Vec::<Vec<String>>::new());
}

/// Verifies: REQ-FIREWALL-113. Technique: partition.
/// Oracle: specification (dropped over the internet before the tracker and the SYN proxy).
#[test]
fn a_narrowed_port_is_asked_refused_to_the_prober_and_nothing_before_it() {
    let claims = derive(&forwarding(&format!(
        "{GATEWAY}    countries: [DE, CH, AT]\n"
    )));
    // The prober, at an address no country holds, refused over the
    // internet and answered over the LAN -- the narrowing undone by the set
    // made the whole internet's -- and asked for nothing the narrowing
    // drops before it is heard: no SYN proxy, no window, no bogon.
    let refused = claims
        .iter()
        .find(|claim| claim.id == "services:narrowed/page/wan/tcp/8080")
        .expect("claimed");
    assert_eq!(refused.origin.field(), "services.countries");
    assert!(matches!(
        &refused.check,
        Check::PortNotReachableFrom { network, .. } if network == "wan"
    ));
    let (breaks, mends, outcome) = common::claims::commands(&refused.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert_eq!(
        breaks,
        "nft flush set inet atomos countries.at.ch.de && nft add element inet atomos \
         countries.at.ch.de '{ 0.0.0.0/0 }'"
    );
    assert_eq!(mends, "systemctl start atomos-feeds-sets.service");
    let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    assert!(
        ids.contains(&"services:reachable/page/lan/tcp/8080"),
        "{ids:?}"
    );
    assert!(
        !ids.iter()
            .any(|id| id.starts_with("services:reachable/page/wan")
                || id.starts_with("firewall:synproxy/wan")
                || id.starts_with("firewall:window_scale/wan")
                || id.starts_with("firewall:bogons/wan")
                || id.starts_with("firewall:unspoofed/wan")),
        "{ids:?}"
    );
    // Nor is it among the ports the scan of the internet's side finds.
    let scanned = claims
        .iter()
        .find(|claim| claim.id == "firewall:answers/wan")
        .expect("scanned");
    let Check::Exposed { ports, .. } = &scanned.check else {
        panic!("{:?}", scanned.check);
    };
    assert!(!ports.iter().any(|port| port.number == 8080), "{ports:?}");
    // Not narrowed, the same port is asked answered over the internet.
    let ids: Vec<String> = derive(&forwarding(GATEWAY))
        .into_iter()
        .map(|claim| claim.id)
        .collect();
    assert!(
        ids.iter()
            .any(|id| id == "services:reachable/page/wan/tcp/8080"),
        "{ids:?}"
    );
    assert!(
        ids.iter().any(|id| id == "firewall:unspoofed/wan"),
        "{ids:?}"
    );
}

#[test]
fn countries_that_are_no_codes_said_twice_or_narrow_nothing_are_refused() {
    let invalid = expect_invalid_on(OFFICE, &format!("{GATEWAY}    countries: [de]\n"));
    assert_eq!(invalid.field, "services.countries");
    assert_eq!(invalid.problem, "not a country code");
    let invalid = expect_invalid_on(OFFICE, &format!("{GATEWAY}    countries: [XY]\n"));
    assert_eq!(invalid.problem, "not a country code");
    let twice = expect_invalid_on(OFFICE, &format!("{GATEWAY}    countries: [DE, DE]\n"));
    assert_eq!(twice.field, "services.countries");
    // A service nothing reaches -- no port, no network -- is reached from
    // no country.
    let unreached = expect_invalid_on(
        OFFICE,
        &format!("{GATEWAY}    countries: [DE]\n").replace(
            "    speaks: [http/8080]\n    reachable_from: [lan, wan]\n",
            "",
        ),
    );
    assert_eq!(unreached.problem, "a narrowing of nothing");
    // Reached from the company's own network alone: nothing to narrow.
    let contradiction = expect_contradiction_on(
        OFFICE,
        &format!("{GATEWAY}    countries: [DE]\n")
            .replace("reachable_from: [lan, wan]", "reachable_from: [lan]"),
    );
    assert!(
        contradiction
            .problem
            .contains("no network it is reached from is one the internet reaches into"),
        "{}",
        contradiction.problem
    );
    assert_eq!(contradiction.primary.field, "services.countries");
    assert_eq!(contradiction.related.len(), 1);
}

#[test]
fn a_forwarding_machine_with_no_resolver_to_protect_holds_its_fetcher_and_sets_loader() {
    // Its `dns` block taken away: the resolver's loader is not held, the
    // fetcher and the firewall's loader are.
    let mut config = forwarding(GATEWAY);
    config.dns = None;
    let confined: Vec<String> = derive(&config)
        .into_iter()
        .map(|claim| claim.id)
        .filter(|id| id.starts_with("hardening:confined/atomos-feeds"))
        .collect();
    assert_eq!(
        confined,
        [
            "hardening:confined/atomos-feeds.service",
            "hardening:confined/atomos-feeds-sets.service",
        ]
    );
}

#[test]
fn the_fetcher_s_retries_are_claimed_wherever_it_runs_from_what_runs_it() {
    // The fetcher is started again where it could not reach a publisher
    // (decision 0089), whichever of the resolver, the firewall's sets and a
    // service's countries it fetches for: claimed once, from the first.
    let retried = |config: &atomos_config::schema::Config| {
        derive(config)
            .into_iter()
            .filter(|claim| claim.id == "dns:threats/retried")
            .map(|claim| (claim.origin.field().to_owned(), claim.origin.line()))
            .collect::<Vec<_>>()
    };
    let narrowed = format!("{GATEWAY}    countries: [DE]\n");
    let mut config = forwarding(&narrowed);
    assert_eq!(retried(&config), [("dns".to_owned(), None)]);
    // No resolver to protect: the firewall's sets.
    config.dns = None;
    assert_eq!(retried(&config), [("firewall.routes".to_owned(), None)]);
    // Nothing forwarded either: the service's countries alone.
    config.firewall.routes.clear();
    assert_eq!(retried(&config), [("services.countries".to_owned(), None)]);
    // Nothing fetched: no fetcher, and nothing claimed of it.
    let mut config = forwarding(GATEWAY);
    config.dns = None;
    config.firewall.routes.clear();
    assert!(fetched(&config).is_none());
    assert_eq!(retried(&config), []);
}

/// Verifies: REQ-FIREWALL-110. Technique: partition.
/// Oracle: specification (no request `/run/atomos-feeds/listed` left once the path unit ran).
#[test]
fn the_fetcher_s_request_to_fill_the_sets_is_claimed_taken_wherever_they_are_filled() {
    // Wherever a unit fills the firewall's sets -- for a feed a route drops
    // by, or a service's countries -- no request of the fetcher's is left
    // once the machine settled (decision 0092).
    let taken = |config: &atomos_config::schema::Config| {
        derive(config)
            .into_iter()
            .filter(|claim| claim.id == "firewall:sets/request_taken")
            .collect::<Vec<_>>()
    };
    let narrowed = format!("{GATEWAY}    countries: [DE]\n");
    let mut config = forwarding(&narrowed);
    let claimed = taken(&config);
    assert_eq!(claimed.len(), 1, "{claimed:?}");
    assert_eq!(claimed[0].origin.field(), "firewall.routes");
    assert_eq!(claimed[0].level, Level::Three);
    assert_eq!(
        claimed[0].check,
        Check::CommandSucceeds {
            argv: ["test", "!", "-e", "/run/atomos-feeds/listed"]
                .map(str::to_owned)
                .to_vec(),
        }
    );
    // Broken by a request made while the path unit sees nothing; mended by
    // starting it, which starts the loader for a request already there.
    assert_eq!(
        claimed[0].breaker,
        Breaker::Stopped(
            Stopped::units(["atomos-feeds-sets.path"], Outcome::Otherwise)
                .then(": > '/run/atomos-feeds/listed'")
        )
    );
    // Nothing forwarded: the service's countries alone.
    config.firewall.routes.clear();
    let claimed = taken(&config);
    assert_eq!(claimed.len(), 1, "{claimed:?}");
    assert_eq!(claimed[0].origin.field(), "services.countries");
    // The resolver's feeds alone fill no set, and nothing is claimed of one.
    let mut config = forwarding(GATEWAY);
    config.firewall.routes.clear();
    assert!(fetched(&config).is_some());
    assert_eq!(taken(&config), []);
    assert!(
        derive(&config)
            .iter()
            .any(|claim| claim.id == "dns:threats/request_taken")
    );
}

#[test]
fn countries_on_a_port_the_machine_sends_from_are_refused() {
    // A WireGuard access answers on 51820 and begins handshakes from it as
    // its keys age: a service narrowed there would drop a peer's answers.
    let project = OFFICE.replace(
        "    vlan: 10\n",
        "    vlan: 10\n    wireguard:\n      peers:\n        - name: sensor\n          \
             address: 192.168.10.50\n          key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
    );
    let source = format!("{GATEWAY}    countries: [DE]\n")
        .replace("speaks: [http/8080]", "speaks: [udp/51820]");
    let contradiction = expect_contradiction_on(&project, &source);
    assert_eq!(
        contradiction.problem,
        "the service page is narrowed to countries on udp/51820, which this machine's WireGuard \
         into lan sends from itself: the narrowing is asked before the connection tracker, and \
         would drop the answers of a peer outside the countries"
    );
    assert_eq!(contradiction.primary.field, "services.countries");
    let fields: Vec<String> = contradiction
        .related
        .iter()
        .map(atomos_config::error::Anchor::qualified_field)
        .collect();
    assert_eq!(
        fields,
        ["services.speaks", "atomos.project.yaml: networks.name"]
    );
    assert!(
        contradiction.remedy.contains("a port of its own"),
        "{}",
        contradiction.remedy
    );
    // Without countries, the port is another thing's all the same.
    let taken = expect_contradiction_on(&project, &source.replace("    countries: [DE]\n", ""));
    assert!(
        taken.problem.contains("answers on already"),
        "{}",
        taken.problem
    );
}

/// Verifies: REQ-FIREWALL-105. Technique: partition.
/// Oracle: specification (its resolvers and its clock's servers named by address).
#[test]
fn every_address_the_machine_reaches_by_its_address_is_needed() {
    let config = on(
        &format!("{OFFICE}time:\n  servers: [192.53.103.108, ptbtime1.ptb.de]\n"),
        GATEWAY,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let needed: Vec<(String, String)> = atomos_config::threats::needed(&config)
        .into_iter()
        .map(|needed| (needed.address.to_string(), needed.what))
        .collect();
    assert_eq!(
        needed,
        [
            (
                "9.9.9.9".to_owned(),
                "a resolver the machine asks upstream".to_owned()
            ),
            (
                "149.112.112.112".to_owned(),
                "a resolver the machine asks upstream".to_owned()
            ),
            (
                "192.53.103.108".to_owned(),
                "a server the clock is kept from".to_owned()
            ),
        ]
    );
    assert_eq!(fetched(&config).expect("fetched").needed.len(), 3);
}

/// Each machine of the project `source`, its file the text `files` holds
/// under its name, assembled.
fn machines_of(source: &str, files: &[(&str, &str)]) -> Vec<atomos_config::schema::Config> {
    let read_project =
        atomos_config::project::read(atomos_config::project::FILE, source).expect("the project");
    let paths: Vec<(String, String)> = read_project
        .machines
        .iter()
        .map(|entry| (entry.name.value.to_string(), entry.file()))
        .collect();
    let machines: Vec<(&str, &str, &str)> = paths
        .iter()
        .map(|(name, path)| {
            let text = files
                .iter()
                .find_map(|(named, text)| (*named == name.as_str()).then_some(*text))
                .unwrap_or("");
            (name.as_str(), path.as_str(), text)
        })
        .collect();
    atomos_config::recommended::assembled(atomos_config::project::FILE, source, &machines)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What `config` needs, as address and what it is.
fn needs(config: &atomos_config::schema::Config) -> Vec<(String, String)> {
    atomos_config::threats::needed(config)
        .into_iter()
        .map(|needed| (needed.address.to_string(), needed.what))
        .collect()
}

/// Verifies: REQ-FIREWALL-105. Technique: partition.
/// Oracle: specification (a site link's other end).
#[test]
fn the_other_end_of_a_site_link_is_needed() {
    // Two gateways at addresses of their own, linked: each needs the
    // other's.
    let source = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                  timezone: Europe/Berlin\nnetworks:\n  - name: uplink-ber\n    internet: \
                  exposed\n  - name: uplink-ham\n    internet: exposed\n  - name: lan-ber\n    \
                  range: 192.168.10.0/24\n    vlan: 10\n  - name: lan-ham\n    range: \
                  192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: gw-berlin\n    instances: \
                  one\n  - name: gw-hamburg\n    instances: one\nlinks:\n  - name: ber-ham\n    \
                  between: [gw-berlin, gw-hamburg]\n";
    let router = |lan: &str, uplink: &str, address: &str| {
        format!(
            "networks:\n  - network: {lan}\n    role: provider\n  - network: {uplink}\n    role: \
             consumer\n    address: {address}/24\n    gateway: {}.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
             vault:\n  unlock: passphrase\n",
            address.rsplit_once('.').expect("four parts").0
        )
    };
    let berlin = router("lan-ber", "uplink-ber", "198.51.100.10");
    let hamburg = router("lan-ham", "uplink-ham", "203.0.113.20");
    let machines = machines_of(source, &[("gw-berlin", &berlin), ("gw-hamburg", &hamburg)]);
    let berlin = machines
        .iter()
        .find(|config| config.name.value == "gw-berlin")
        .expect("berlin");
    assert!(
        needs(berlin).contains(&(
            "203.0.113.20".to_owned(),
            "the other end of the site link ber-ham".to_owned()
        )),
        "{:?}",
        needs(berlin)
    );
}

/// Verifies: REQ-FIREWALL-105. Technique: partition.
/// Oracle: specification (the backup hub and the machines it pulls).
#[test]
fn a_backup_hub_needs_the_machines_it_pulls_and_they_it() {
    let source = "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n\
                  networks:\n  - name: lan\n    range: 192.168.10.0/24\n    internet: none\n\
                  machines:\n  - name: keeper\n    instances: one\n  - name: files\n    \
                  instances: one\n";
    let file = |address: &str, extra: &str| {
        format!(
            "networks:\n  - network: lan\n    address: {address}\nvault:\n  unlock: passphrase\n\
             pools:\n  - name: data\n    disks: 1\n    encrypted: true\n    \
             datasets:\n      - name: srv\n        path: /srv\n{extra}"
        )
    };
    let keeper = file("192.168.10.2", "    holds: [backups]\n");
    let files = file("192.168.10.20", "");
    let machines = machines_of(source, &[("keeper", &keeper), ("files", &files)]);
    let named = |name: &str| {
        machines
            .iter()
            .find(|config| config.name.value == name)
            .expect("there")
    };
    assert_eq!(
        needs(named("keeper")),
        [(
            "192.168.10.20".to_owned(),
            "files, a machine this backup hub pulls".to_owned()
        )]
    );
    assert_eq!(
        needs(named("files")),
        [(
            "192.168.10.2".to_owned(),
            "the backup hub keeper".to_owned()
        )]
    );
}

/// Verifies: REQ-FIREWALL-105. Technique: partition.
/// Oracle: specification (the server that keeps its domain, where named by address).
#[test]
fn the_server_that_keeps_the_domain_is_needed_where_it_is_an_address() {
    // Each protocol's server by its address: a dyndns2 provider's update
    // URL, and a zone's primary, whose certificate names the address.
    for keeper in [
        "dyndns2: https://192.0.2.53/nic/update\n  username: gw\n  password: vault:dyndns-key",
        "rfc2136: 192.0.2.53:8853\n  key_name: gw\n  key: vault:dyndns-key",
    ] {
        let mut config = forwarding(&format!("{GATEWAY}dyndns:\n  {keeper}\n"));
        assert!(
            needs(&config).contains(&(
                "192.0.2.53".to_owned(),
                "the server that keeps the instance's domain".to_owned()
            )),
            "{keeper}: {:?}",
            needs(&config)
        );
        // A server that names no host -- which reading refuses -- adds
        // nothing.
        if let Some(dyndns) = config.dyndns.as_mut() {
            dyndns.server.value = String::new();
        }
        assert!(
            !needs(&config)
                .iter()
                .any(|(_, what)| what.contains("keeps the instance's domain")),
            "{keeper}"
        );
    }
}
