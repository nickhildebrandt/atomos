// SPDX-License-Identifier: Apache-2.0

//! A machine's DNS threat protection, as its file and its project write it
//! (decision 0089): the feeds the project's use allows, the names never
//! refused, the names let through for whom and why -- refused where they
//! contradict the rest, said as decisions, and claimed of the running
//! machine.

mod common;

use atomos_config::error::Error;
use atomos_config::expectations::{Breaker, Check, derive};
use atomos_config::threats::{Allowed, of};
use atomos_feeds::feed::Feed;

use common::projects::{alone, machine, on};
use common::refusals::{expect_contradiction_on, expect_invalid_on};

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

/// A router of [`OFFICE`] that asks upstream, whose firewall knows the
/// printers.
const ROUTER: &str = "\
vault:
  unlock: passphrase
networks:
  - network: lan
    role: provider
  - network: wan
    role: consumer
    address: dhcp
firewall:
  client_groups:
    - name: printers
      network: lan
      clients:
        - address: 192.168.10.50
dns:
  upstream: [9.9.9.9, 149.112.112.112]
";

/// The project of [`ROUTER`]'s machine, `gw`, whose use is said with
/// `usage`, or not said where that is empty.
fn club_project(usage: &str) -> String {
    format!(
        "name: club\ndomain: club.example.org\n{usage}sites:\n  - name: here\n    \
         timezone: UTC\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
         10\n  - name: wan\n    internet: exposed\nmachines:\n  - name: gw\n    instances: one\n"
    )
}

/// `gw` of [`club_project`], its own file `vault` and `dns` as written.
fn of_the_club(
    usage: &str,
    unlock: &str,
    dns: &str,
) -> Result<atomos_config::schema::Config, Error> {
    machine(
        &club_project(usage),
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
    on(OFFICE, source).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// `gw`, the one machine of a project that says nothing else, and its file
/// nothing at all.
fn bare() -> atomos_config::schema::Config {
    alone("").unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

#[test]
fn a_commercial_machine_fetches_feodo_tracker_alone_and_one_that_is_not_more_with_the_key() {
    // A file that says nothing is commercial: the feeds free for any use.
    let protection = of(&machine_read(ROUTER)).expect("protected");
    assert_eq!(protection.feeds, [Feed::Feodo]);
    // Not commercial, with abuse.ch's key: URLhaus and ThreatFox beside it.
    let club = of_the_club(
        "use: not_for_profit\n",
        "passphrase",
        "  feeds_key: vault:feeds-key\n",
    )
    .expect("assembled");
    assert_eq!(club.usage(), atomos_feeds::feed::Use::NotForProfit);
    assert_eq!(
        of(&club).expect("protected").feeds,
        [Feed::Feodo, Feed::Urlhaus, Feed::Threatfox]
    );
    // Not commercial without the key: the key's feeds cannot be fetched.
    let keyless = of_the_club("use: not_for_profit\n", "passphrase", "").expect("assembled");
    assert_eq!(of(&keyless).expect("protected").feeds, [Feed::Feodo]);
    // The key in a vault a TPM opens, which nothing opens at boot yet.
    let sealed = of_the_club(
        "use: not_for_profit\n",
        "tpm",
        "  feeds_key: vault:feeds-key\n",
    )
    .expect("assembled");
    assert!(!atomos_config::threats::key_at_boot(&sealed));
    assert_eq!(of(&sealed).expect("protected").feeds, [Feed::Feodo]);
    // A project that says it is commercial in so many words is; one that
    // holds Spamhaus's licence fetches what a club does.
    let said = of_the_club("use: commercial\n", "passphrase", "").expect("assembled");
    assert_eq!(said.usage(), atomos_feeds::feed::Use::Commercial);
    let licensed = of_the_club(
        "use: licensed\n",
        "passphrase",
        "  feeds_key: vault:feeds-key\n",
    )
    .expect("assembled");
    assert_eq!(
        of(&licensed).expect("protected").feeds,
        [Feed::Feodo, Feed::Urlhaus, Feed::Threatfox]
    );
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
            "[192.168.10.53, 192.168.10.54]",
        );
    // Its resolvers on its own network: asked upstream all the same.
    assert!(of(&machine_read(&alone)).is_some());
}

/// `gw` of [`club_project`], not commercial, taking its updates from `from`, as
/// a project with an administrator to sign them says -- set as the project
/// assembles it.
fn updated_from(from: &str, dns: &str) -> atomos_config::schema::Config {
    let mut config = of_the_club("use: not_for_profit\n", "passphrase", dns)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    config.published = Some(atomos_config::schema::update::Published {
        project: "club".to_owned(),
        from: from.to_owned(),
        at: atomos_config::error::Location { line: 9, column: 9 },
        administrators: Vec::new(),
    });
    config
}

#[test]
fn the_names_never_refused_are_what_the_machine_needs_each_once() {
    let config = updated_from(
        "https://images.example.net/club/",
        "  tls_name: dns.quad9.net\n",
    );
    let passed = of(&config).expect("protected").passed;
    let names: Vec<&str> = passed.iter().map(|passed| passed.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "club.example.org",
            "deb.debian.org",
            "digicert.com",
            "dns.quad9.net",
            "epss.empiricalsecurity.com",
            "feodotracker.abuse.ch",
            "github.com",
            "globalsign.com",
            "images.example.net",
            "lencr.org",
            "letsencrypt.org",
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
            "sth1.nts.netnod.se",
            "sth2.nts.netnod.se",
            "usertrust.com",
            "www.cisa.gov",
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
    assert_eq!(
        why("images.example.net"),
        Some("the address the machine takes its updates from")
    );
    // A clock of the machine's own: the default servers are not reached.
    let timed = of(&machine_read(&format!(
        "{ROUTER}time:\n  servers: [ntp.example.net]\n"
    )))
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
    // "Secrets"), and the refusal does not quote it.
    let written = expect_invalid_on(
        OFFICE,
        &format!("{ROUTER}  feeds_key: the-key-itself-written-here\n"),
    );
    assert_eq!(written.field, "dns.feeds_key");
    assert!(
        !written.found.contains("the-key-itself"),
        "{}",
        written.found
    );
}

#[test]
fn a_name_below_another_never_refused_is_passed_by_it() {
    // The update address under the instance's domain is the domain's.
    let passed = of(&updated_from("https://images.club.example.org/", ""))
        .expect("protected")
        .passed;
    assert!(
        passed
            .iter()
            .any(|passed| passed.name == "club.example.org")
    );
    assert!(
        !passed
            .iter()
            .any(|passed| passed.name == "images.club.example.org")
    );
}

#[test]
fn a_name_of_one_label_is_never_a_feed_s_and_is_not_passed() {
    // A test's own address: a name of one label, which no feed lists, and
    // which no zone of a policy's could name below the root.
    let passed = of(&updated_from("https://mirror:8443/club/", ""))
        .expect("protected")
        .passed;
    assert!(
        !passed.iter().any(|passed| passed.name == "mirror"),
        "{passed:?}"
    );
    assert!(
        passed
            .iter()
            .any(|passed| passed.name == "club.example.org"),
        "{passed:?}"
    );
}

#[test]
fn an_allowance_is_read_with_its_reason_and_its_clients() {
    let allowed = of(&machine_read(&format!(
        "{ROUTER}  allowances:\n    - name: Files.Example.NET.\n      because: the firmware\n      \
         networks: [lan]\n      client_groups: [printers]\n    - name: shared.example.net\n      \
         because: the calendar\n"
    )))
    .expect("protected")
    .allowed;
    assert_eq!(allowed.len(), 2);
    let Allowed {
        name,
        because,
        networks,
        client_groups,
        ..
    } = &allowed[0];
    assert_eq!(
        (name.as_str(), because.as_str()),
        ("files.example.net", "the firmware")
    );
    assert_eq!(
        (networks.as_slice(), client_groups.as_slice()),
        (&["lan".to_owned()][..], &["printers".to_owned()][..])
    );
    assert!(!allowed[0].everywhere());
    assert!(allowed[1].everywhere());
    assert_eq!(allowed[0].at.line, 18);
}

#[test]
fn an_allowance_that_is_no_name_twice_or_without_a_reason_is_refused() {
    let refused =
        |allow: &str| expect_invalid_on(OFFICE, &format!("{ROUTER}  allowances:\n{allow}"));
    let invalid = refused("    - name: com\n      because: a whole top-level domain\n");
    assert_eq!(invalid.field, "dns.allowances.name");
    assert!(
        invalid.problem.contains("not a name a feed can list"),
        "{}",
        invalid.problem
    );
    let twice = refused(
        "    - name: a.example.net\n      because: one\n    - name: A.example.net.\n      \
         because: two\n",
    );
    assert!(
        twice.problem.contains("allowed already, at line"),
        "{}",
        twice.problem
    );
    let silent = refused("    - name: a.example.net\n      because: \"  \"\n");
    assert_eq!(silent.field, "dns.allowances.because");
    let networks =
        refused("    - name: a.example.net\n      because: one\n      networks: [lan, lan]\n");
    assert_eq!(networks.field, "dns.allowances.networks");
    let groups = refused(
        "    - name: a.example.net\n      because: one\n      client_groups: [printers, printers]\n",
    );
    assert_eq!(groups.field, "dns.allowances.client_groups");
}

#[test]
fn an_allowance_names_networks_the_machine_serves_and_groups_its_firewall_declares() {
    let unserved = expect_contradiction_on(
        OFFICE,
        &format!(
            "{ROUTER}  allowances:\n    - name: a.example.net\n      because: one\n      networks: [wan]\n"
        ),
    );
    assert_eq!(unserved.primary.field, "dns.allowances.networks");
    assert!(
        unserved.problem.contains("does not serve"),
        "{}",
        unserved.problem
    );
    let undeclared = expect_contradiction_on(
        OFFICE,
        &format!(
            "{ROUTER}  allowances:\n    - name: a.example.net\n      because: one\n      client_groups: [cameras]\n"
        ),
    );
    assert_eq!(undeclared.primary.field, "dns.allowances.client_groups");
    assert!(
        undeclared.remedy.contains("firewall.client_groups"),
        "{}",
        undeclared.remedy
    );
}

#[test]
fn abuse_ch_s_key_is_refused_where_the_project_is_commercial() {
    // A machine of no project says nothing of its use: commercial.
    let alone = expect_contradiction_on(OFFICE, &format!("{ROUTER}  feeds_key: vault:feeds-key\n"));
    assert_eq!(alone.primary.field, "dns.feeds_key");
    assert_eq!(alone.related.len(), 0);
    assert!(
        alone.remedy.contains("use: not_for_profit") && alone.remedy.contains("use: licensed"),
        "{}",
        alone.remedy
    );
    // A project that says so.
    let Err(Error::Contradiction(said)) = of_the_club(
        "use: commercial\n",
        "passphrase",
        "  feeds_key: vault:feeds-key\n",
    ) else {
        panic!("a commercial project's key is refused");
    };
    assert_eq!(said.related[0].field, "use");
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
        company[0].2.contains("taken to be commercial"),
        "{}",
        company[0].2
    );
    assert_eq!(company[1].0, "exempt");
    assert!(
        company[1].1.contains("office.example.com"),
        "{}",
        company[1].1
    );
    let club = decided(
        &of_the_club(
            "use: not_for_profit\n",
            "passphrase",
            "  feeds_key: vault:feeds-key\n",
        )
        .expect("assembled"),
    );
    assert!(
        club[0]
            .2
            .starts_with("the project's use is not_for_profit, at line 3, and abuse.ch's key"),
        "{}",
        club[0].2
    );
    let keyless =
        decided(&of_the_club("use: not_for_profit\n", "passphrase", "").expect("assembled"));
    assert!(keyless[0].2.contains("does not give"), "{}", keyless[0].2);
    let sealed = decided(
        &of_the_club(
            "use: not_for_profit\n",
            "tpm",
            "  feeds_key: vault:feeds-key\n",
        )
        .expect("assembled"),
    );
    assert!(sealed[0].2.contains("which a TPM opens"), "{}", sealed[0].2);
    assert_eq!(decided(&bare()), Vec::new());
}

#[test]
fn each_feed_s_canary_is_claimed_refused_and_each_allowance_written() {
    let claims = derive(&machine_read(&format!(
        "{ROUTER}  allowances:\n    - name: files.example.net\n      because: the firmware\n"
    )));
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
            "dns:threats/retried",
        ]
    );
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
    let Breaker::Commands { breaks, .. } = &retried.breaker else {
        panic!("{:?}", retried.breaker);
    };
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
    assert_eq!(canary.origin.field, "dns");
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
    let claims = derive(&machine_read(&format!(
        "{ROUTER}  allowances:\n    - name: files.example.net\n      because: the firmware\n"
    )));
    let because = claims
        .iter()
        .find(|claim| claim.id == "dns:threats/allows/files.example.net/because")
        .expect("claimed");
    assert_eq!(because.origin.field, "dns.allowances.because");
    // Scoped: the zone held to its clients' tags.
    let scoped = derive(&machine_read(&format!(
        "{ROUTER}  allowances:\n    - name: files.example.net\n      because: the   firmware\n      \
         client_groups: [printers]\n      networks: [lan]\n"
    )));
    let held = scoped
        .iter()
        .find(|claim| claim.id == "dns:threats/allows/files.example.net/for")
        .expect("claimed");
    assert_eq!(held.origin.field, "dns.allowances.networks");
    assert_eq!(
        held.check,
        Check::FileContains {
            path: "/etc/unbound/atomos.d/20-threats.conf".to_owned(),
            needle: "    zonefile: \"/etc/unbound/policies/allow-1.atomos.ts13.de.rpz\"\n    \
                     tags: \"network-lan group-printers\"\n"
                .to_owned(),
        }
    );
    let grouped = derive(&machine_read(&format!(
        "{ROUTER}  allowances:\n    - name: files.example.net\n      because: the firmware\n      \
         client_groups: [printers]\n"
    )));
    assert!(grouped.iter().any(|claim| {
        claim.id == "dns:threats/allows/files.example.net/for"
            && claim.origin.field == "dns.allowances.client_groups"
    }));
}

#[test]
fn abuse_ch_s_feeds_are_claimed_where_the_project_s_use_allows_them() {
    let club = derive(
        &of_the_club(
            "use: not_for_profit\n",
            "passphrase",
            "  feeds_key: vault:feeds-key\n",
        )
        .expect("assembled"),
    );
    let keyed = club
        .iter()
        .find(|claim| claim.id == "dns:threats/urlhaus")
        .expect("claimed");
    assert_eq!(keyed.origin.field, "dns.feeds_key");
    let told = club
        .iter()
        .find(|claim| claim.id == "dns:threats/fetched/threatfox")
        .expect("claimed");
    assert_eq!(
        (told.origin.field.as_str(), told.origin.line),
        ("use", Some(3))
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

/// The club's project with its `dns` block, and an acknowledgement where
/// `acknowledged`.
fn club_with(dns: &str, acknowledged: bool) -> String {
    let mut project = format!("{}dns:\n{dns}", club_project("use: not_for_profit\n"));
    if acknowledged {
        project.push_str(
            "acknowledge:\n  - warning: threat-protection-off\n    because: the plant filters \
             names upstream\n",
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
         [9.9.9.9, 149.112.112.112]\n  allowances:\n    - name: own.example.net\n      \
         because: the machine's own\n",
    )
}

#[test]
fn a_project_s_allowances_hold_on_every_machine_whose_clients_they_name() {
    let config = gw_of(&club_with(
        "  allowances:\n    - name: shared.example.net\n      because: the club's calendar\n    \
         - name: lan.example.net\n      because: the printers' vendor\n      networks: [lan]\n    \
         - name: wan.example.net\n      because: nobody here\n      networks: [wan]\n",
        false,
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let allowed = of(&config).expect("protected").allowed;
    let said: Vec<(&str, bool, &[String])> = allowed
        .iter()
        .map(|allowed| {
            (
                allowed.name.as_str(),
                allowed.project,
                allowed.networks.as_slice(),
            )
        })
        .collect();
    // The machine's own first; the project's that hold here -- wan is no
    // network the machine serves.
    assert_eq!(
        said,
        [
            ("own.example.net", false, &[][..]),
            ("shared.example.net", true, &[][..]),
            ("lan.example.net", true, &["lan".to_owned()][..]),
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
    assert!(decided.because.contains("the project's dns.allowances"));
    // Claimed of the running machine, each in its zone.
    assert!(
        derive(&config)
            .iter()
            .any(|claim| claim.id == "dns:threats/allows/shared.example.net")
    );
}

#[test]
fn a_project_s_dns_block_is_held_to_the_project() {
    let refused = |dns: &str| match gw_of(&club_with(dns, false)) {
        Err(Error::Invalid(invalid)) => invalid,
        other => panic!("{other:?}"),
    };
    // A group is one machine's firewall's: the project's allowance has no
    // field for one, and its block refuses the key.
    match gw_of(&club_with(
        "  allowances:\n    - name: a.example.net\n      because: one\n      client_groups: \
         [printers]\n",
        false,
    )) {
        Err(Error::Parse { message, .. }) => assert!(
            message.contains("unknown field `client_groups`"),
            "{message}"
        ),
        other => panic!("{other:?}"),
    }
    let network = refused(
        "  allowances:\n    - name: a.example.net\n      because: one\n      networks: [dmz]\n",
    );
    assert_eq!(network.field, "dns.allowances.networks");
    assert_eq!(network.problem, "dmz is no network of the project");
    let name = refused("  allowances:\n    - name: com\n      because: one\n");
    assert_eq!(name.field, "dns.allowances.name");
    // Said in so many words, it is on.
    let on = gw_of(&club_with("  threat_protection: true\n", false))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(of(&on).is_some());
}

#[test]
fn the_protection_turned_off_is_a_risk_the_project_acknowledges() {
    // Unacknowledged, a build error at the project's line.
    let config = gw_of(&club_with("  threat_protection: false\n", false))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let Err(Error::Invalid(refused)) =
        atomos_config::warnings::weakening("gw.atomos.yaml", &config)
    else {
        panic!("refused until it is acknowledged");
    };
    assert_eq!(refused.field, "dns.threat_protection");
    assert!(
        refused.expected.contains("threat-protection-off"),
        "{}",
        refused.expected
    );
    // Acknowledged by the project: nothing is fetched, and it is said at
    // every build, with the reason.
    let config = gw_of(&club_with("  threat_protection: false\n", true))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    atomos_config::warnings::weakening("gw.atomos.yaml", &config)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(of(&config), None);
    assert_eq!(
        atomos_config::threats::turned_off(&config).map(|off| off.defined.line()),
        Some(17)
    );
    let said =
        atomos_config::warnings::said(&config, atomos_config::caveats::derive(&config), true);
    let off = said
        .iter()
        .find(|said| said.warning.id() == "threat-protection-off")
        .expect("said");
    assert_eq!(
        off.because.as_deref(),
        Some("the plant filters names upstream")
    );
    assert!(
        off.warning.text.contains("line 17 of its file"),
        "{}",
        off.warning.text
    );
    let decided = atomos_config::decisions::derive(&config)
        .into_iter()
        .find(|decision| decision.about == "threats")
        .expect("said");
    assert_eq!(
        decided.decided,
        "nothing is refused as a threat: no feed is fetched"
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
    assert_eq!(claims[0].origin.field, "dns.threat_protection");
    assert_eq!(claims[0].origin.line, Some(17));
    let Check::CommandSucceeds { argv } = &claims[0].check else {
        panic!("{:?}", claims[0].check);
    };
    assert_eq!(argv[2], "grep -rqx 'rpz:' /etc/unbound; test $? -eq 1");
    let atomos_config::expectations::Breaker::Commands { breaks, mends } = &claims[0].breaker
    else {
        panic!("{:?}", claims[0].breaker);
    };
    assert!(breaks.contains("'rpz:'"), "{breaks}");
    assert!(mends.starts_with("rm "), "{mends}");
    // Protection on, the claim is not made.
    let on = gw_of(&club_with("  threat_protection: true\n", true))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(
        !derive(&on)
            .iter()
            .any(|claim| claim.id == "dns:threats/off")
    );
    // A machine that asks nobody upstream is not turned off: it never was on.
    let quiet = machine(
        &club_with("  threat_protection: false\n", true),
        "gw",
        "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(atomos_config::threats::turned_off(&quiet), None);
}

/// Hosts the code base names in an address that no machine reaches: names
/// RFC 2606 and 6761 keep for examples and tests, the loopback, the feeds'
/// terms and DB-IP's own page, which a message names and nothing fetches
/// -- and a feed's host, which the machines that fetch it pass, as the
/// test above says of those its machine fetches.
fn reached_by_nobody(host: &str) -> bool {
    let reserved = ["example", "invalid", "test", "localhost", "local"];
    !host.contains('.')
        || ["abuse.ch", "creativecommons.org", "db-ip.com"].contains(&host)
        || Feed::ALL.iter().any(|feed| feed.host() == host)
        || ["example.com", "example.net", "example.org"]
            .iter()
            .any(|example| host == *example || host.ends_with(&format!(".{example}")))
        || reserved
            .iter()
            .any(|top| host.ends_with(&format!(".{top}")))
}

/// Every host the code base names in an `http` or `https` address outside
/// its tests and comments, each with the file it is in.
fn hosts_in_the_code_base() -> Vec<(String, String)> {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let mut found = Vec::new();
    let mut directories = vec![crates];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                // A crate's tests, benches and examples are no tool's.
                if !["tests", "benches", "examples", "target"]
                    .iter()
                    .any(|skipped| path.ends_with(skipped))
                {
                    directories.push(path);
                }
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source");
            for line in text
                .lines()
                .take_while(|line| !line.starts_with("#[cfg(test)]"))
            {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                for (index, _) in line.match_indices("://") {
                    if !line[..index].ends_with("http") && !line[..index].ends_with("https") {
                        continue;
                    }
                    let host: String = line[index + 3..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                        .collect::<String>()
                        .to_ascii_lowercase();
                    if !host.is_empty() {
                        found.push((host, path.display().to_string()));
                    }
                }
            }
        }
    }
    found
}

#[test]
fn every_host_atomos_reaches_is_never_refused() {
    // A machine of a not-for-profit project with abuse.ch's key: every feed.
    let config = updated_from(
        "https://images.example.net/club/",
        "  feeds_key: vault:feeds-key\n",
    );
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
    // Each feed's host it fetches, the clock's defaults and the update
    // address.
    let fetched = atomos_config::threats::fetched(&config).expect("fetched");
    for feed in fetched.feeds {
        assert!(never_refused(feed.host()), "{feed}");
    }
    for server in atomos_config::schema::time::SERVERS {
        assert!(never_refused(server), "{server}");
    }
    assert!(never_refused("images.example.net"));
    // And every host a tool of atomos's names: an address added to the code
    // base is added to `REACHED`, or the test says where it is.
    let found = hosts_in_the_code_base();
    assert!(
        found.iter().any(|(host, _)| host == "deb.debian.org"),
        "{found:?}"
    );
    let unpassed: Vec<&(String, String)> = found
        .iter()
        .filter(|(host, _)| !reached_by_nobody(host) && !never_refused(host))
        .collect();
    assert!(unpassed.is_empty(), "reached and refusable: {unpassed:?}");
    assert!(reached_by_nobody("www.example.com"));
    assert!(reached_by_nobody("mirror"));
    assert!(reached_by_nobody("router.local"));
    assert!(!reached_by_nobody("deb.debian.org"));
}
