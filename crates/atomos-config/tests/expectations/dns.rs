// SPDX-License-Identifier: Apache-2.0

//! The resolvers a machine asks and the answers it passes on.

use std::collections::BTreeSet;

use atomos_config::expectations::Check;
use indoc::indoc;

use super::common::claims::claims_on;
use super::common::projects::on;
use super::{COHERENT, HOME, check_of};

#[test]
fn the_world_s_resolvers_are_asked_only_where_the_machine_has_a_way_to_them() {
    // A machine that serves a network and has no way out reaches a resolver
    // on its own network, and the world only through it: one on the
    // internet it could not reach is refused (Q-268), and one it reaches
    // through its way out is the world's.
    let blocks = indoc! {"
        domain: home.arpa
        networks:
          - name: lan
            vlan: 10
            range: 192.168.10.0/24
          - name: wan
            internet: exposed
    "};
    let source = indoc! {"
        vault:
          unlock: passphrase
        networks:
          - network: lan
            role: provider
        dns:
          upstream: [192.168.10.53, 192.168.10.54]
          tls_name: none
    "};
    let ids = |source: &str| -> Vec<String> {
        claims_on(blocks, source)
            .into_iter()
            .map(|claim| claim.id)
            .filter(|id| id.starts_with("dns:"))
            .collect()
    };
    let asked = ids(source);
    // Over plain DNS, no certificate is checked by the clock: asked at once.
    assert!(
        matches!(
            check_of(&claims_on(blocks, source), "dns:reaches/192.168.10.53"),
            Check::CommandOutputContains { .. }
        ),
        "asked at once"
    );
    for written in [
        "dns:upstream/192.168.10.53",
        "dns:reaches/192.168.10.53",
        "dns:reaches/192.168.10.54",
        "dns:asks_nowhere_else",
        // What it answers for the world, it answers through them.
        "dns:answers_for_the_world",
    ] {
        assert!(asked.iter().any(|id| id == written), "{written}: {asked:?}");
    }
    // One on the internet, with no way to it, is no resolver of its.
    assert!(on(blocks, &source.replace("192.168.10.54", "9.9.9.9")).is_err());
    // Through the network it marks public, the world is reached.
    let public = ids(&source
        .replace("192.168.10.53, 192.168.10.54", "9.9.9.9, 149.112.112.112")
        .replace("networks:\n", "networks:\n  - network: wan\n"));
    for world in [
        "dns:reaches/9.9.9.9",
        "dns:answers_for_the_world",
        "dns:validates",
    ] {
        assert!(public.iter().any(|id| id == world), "{world}: {public:?}");
    }
}

#[test]
fn a_resolver_that_asks_only_the_internet_is_claimed_to_pass_on_no_private_address() {
    // The world the prober stands for answers rebinding.example with a
    // private address; the machine's resolver must give nothing of it.
    // An answer, and not a resolver that reached nothing, whose empty answer
    // has no address in it either -- asked unchecked, since a validating
    // resolver says the stripped answer as SERVFAIL, as it says nothing
    // reached; and what dig said shown where it fails.
    let gateway = claims_on(HOME, COHERENT);
    // Asked once the boot's wait for the clock is over: the resolver
    // forwards over TLS and validates by the clock.
    let refusing = check_of(&gateway, "dns:refuses_rebinding");
    let Check::CommandSucceeds { argv: asked } =
        super::once_started(&refusing, &["atomos-time-wait.service"])
    else {
        panic!("a command that succeeds");
    };
    let script = &asked[2];
    assert!(
        script.contains("said=$(dig +cd +time=3 +tries=1 rebinding.example); "),
        "{script}"
    );
    assert!(
        script.contains("printf '%s\\n' \"$said\" >&2; "),
        "{script}"
    );
    assert!(
        script.contains("grep -qE 'status: (NOERROR|NXDOMAIN)'"),
        "{script}"
    );
    assert!(
        script.contains("! printf '%s\\n' \"$said\" | grep -qF '192.168.1.5'"),
        "{script}"
    );
    // An office's own resolver answers with private addresses as a matter of
    // course: no such claim where one is asked.
    let office = claims_on(
        HOME,
        &COHERENT.replace(
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "  upstream: [10.0.0.53, 149.112.112.112]\n  tls_name: none\n",
        ),
    );
    assert!(
        !office
            .iter()
            .any(|claim| claim.id == "dns:refuses_rebinding"),
        "{:?}",
        office.iter().map(|claim| &claim.id).collect::<Vec<_>>()
    );
}

#[test]
fn what_the_resolver_passes_on_is_checked_unless_the_configuration_says_not() {
    // Q-151: every answer checked, and claimed so -- that one checked is
    // marked so, and the world's forged one refused.
    let checked = claims_on(HOME, COHERENT);
    let validates = checked
        .iter()
        .find(|claim| claim.id == "dns:validates")
        .expect("claimed");
    assert_eq!(validates.origin.field(), "dns.upstream");
    assert!(
        checked
            .iter()
            .any(|claim| claim.id == "dns:refuses_forgeries")
    );
    assert!(
        !checked
            .iter()
            .any(|claim| claim.id == "dns:passes_answers_unchecked")
    );
    // Off: what is claimed is that the resolver runs no validator, at the
    // line that says so; nothing of the signatures; the warning says the
    // rest.
    let file = COHERENT.replace(
        "  upstream: [9.9.9.9, 149.112.112.112]\n",
        "  upstream: [9.9.9.9, 149.112.112.112]\n  dnssec: false\n",
    );
    let unchecked = claims_on(HOME, &file);
    assert!(
        !unchecked.iter().any(|claim| claim.id == "dns:validates"
            || claim.id == "dns:refuses_forgeries"
            || claim.id == "dns:explains_refusals"),
        "{:?}",
        unchecked.iter().map(|claim| &claim.id).collect::<Vec<_>>()
    );
    assert!(
        unchecked
            .iter()
            .any(|claim| claim.id == "dns:answers_for_the_world")
    );
    let passed = unchecked
        .iter()
        .find(|claim| claim.id == "dns:passes_answers_unchecked")
        .expect("claimed");
    assert_eq!(
        (passed.origin.field(), passed.origin.line()),
        (
            "dns.dnssec",
            file.lines()
                .position(|line| line == "  dnssec: false")
                .and_then(|index| u64::try_from(index + 1).ok())
        )
    );
}

#[test]
fn a_refused_forgery_is_explained_to_the_client_in_its_answer() {
    // Roadmap M5.199, RFC 8914: the validating resolver's refusal of the
    // world's forged name carries its reason, Extended DNS Error 6, asked as
    // a client asks it; broken by the resolver told to say no reason, its
    // validation kept.
    use atomos_config::expectations::Breaker;
    use atomos_test_world::answer::Outcome;
    let claims = claims_on(HOME, COHERENT);
    let explained = claims
        .iter()
        .find(|claim| claim.id == "dns:explains_refusals")
        .expect("claimed");
    assert_eq!(
        explained.check,
        Check::CommandOutputContains {
            argv: ["dig", "+time=3", "+tries=1", "bogus.example"]
                .map(str::to_owned)
                .to_vec(),
            needle: "\n; EDE: 6 (DNSSEC Bogus)\n".to_owned(),
        }
    );
    assert_eq!(explained.origin.field(), "dns.upstream");
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
        ..
    } = &explained.breaker
    else {
        panic!("a breaker of commands")
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(breaks.contains("'    ede: no'"), "{breaks}");
    assert!(
        breaks.ends_with("systemctl reload unbound.service"),
        "{breaks}"
    );
    assert!(
        mends.ends_with("systemctl reload unbound.service"),
        "{mends}"
    );
}

#[test]
fn a_forgery_is_refused_only_where_it_reached_the_resolver_and_its_signature_alone_failed() {
    // Stage 3 at 0ee0371e: a resolver that reached no world said SERVFAIL
    // for the forged name as well, and the claim held -- broken as well as
    // whole. Now the forgery must come through with checking disabled (the
    // CD bit, RFC 4035 section 3.2.2), and be refused without it.
    let Check::CommandSucceeds { argv } =
        check_of(&claims_on(HOME, COHERENT), "dns:refuses_forgeries")
    else {
        panic!("a yes or no")
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-dig-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let stand_in = temporary.path();
    let forged = atomos_config::expectations::world::FORGED;
    let address = std::net::Ipv4Addr::from(forged.1).to_string();
    let answer = |status: &str, with: bool| {
        format!(
            ";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 1\\n{}",
            if with {
                format!("{}.\\t30\\tIN\\tA\\t{address}\\n", forged.0)
            } else {
                String::new()
            }
        )
    };
    // What `dig` says, with checking disabled and without: `+short` prints
    // the addresses alone.
    for (short, checked, holds, what) in [
        (
            address.clone(),
            answer("SERVFAIL", false),
            true,
            "a validating resolver",
        ),
        (
            String::new(),
            answer("SERVFAIL", false),
            false,
            "a resolver that reaches no world",
        ),
        (
            address.clone(),
            answer("NOERROR", true),
            false,
            "a resolver that does not validate",
        ),
        (
            "192.0.2.1".to_owned(),
            answer("SERVFAIL", false),
            false,
            "a resolver passing on another address",
        ),
    ] {
        atomos_testkit::executable::write(
            stand_in.join("dig"),
            format!(
                "#!/bin/sh\ncase \"$*\" in\n  '+cd +short +time=3 +tries=1 {name}') printf \
                 '%s\\n' '{short}' ;;\n  '+time=3 +tries=1 {name}') printf '{checked}' ;;\n  *) \
                 exit 9 ;;\nesac\n",
                name = forged.0
            ),
            0o755,
        );
        let ran = atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .env("PATH", format!("{}:/usr/bin:/bin", stand_in.display()))
            .status()
            .expect("sh runs");
        assert_eq!(ran.success(), holds, "{what}");
    }
}

#[test]
fn the_resolver_follows_the_matrix_in_both_directions() {
    // Unbound is one process on several addresses, and Linux answers for all
    // its addresses on every interface -- so the ruleset drops a packet for
    // this machine's address on one network arriving on another network's
    // interface. A route forwards between two networks; it does not open the
    // resolver on the private network's address to the guests, and the claim
    // says closed whatever the routes are.
    let expectations = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                vlan: 100
                range: 192.168.10.0/24
              - name: guest
                internet: none
              - name: external
                internet: exposed
        "},
        indoc! {"
            networks:
              - network: private
                role: provider
              - network: guest
              - network: external
                pppoe:
                  username: ISP-user
                  password: vault:pppoe-isp
            firewall:
              routes:
                - from: guest
                  to: private
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            vault:
              unlock: passphrase
        "},
    );
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();

    assert!(
        ids.contains(&"services:resolver/private"),
        "it answers where it serves"
    );
    assert!(
        ids.contains(&"services:resolver_closed/private/from/guest"),
        "a route from guest does not open the resolver on private's address"
    );
    assert!(
        !ids.iter()
            .any(|id| id.starts_with("services:resolver_reachable")),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"services:resolver_closed/private/from/external"),
        "external may not, so it must not"
    );
}

#[test]
fn how_the_machine_itself_resolves_follows_from_its_roles() {
    // Q-053: a machine that runs a network asks its own resolver; one that
    // only joins asks whoever the network it joined told it of -- decided by
    // the first network it runs, whichever is written first.
    let ids = |blocks: &str, source: &str| -> BTreeSet<String> {
        claims_on(blocks, source)
            .into_iter()
            .map(|claim| claim.id)
            .filter(|id| id.starts_with("dns:"))
            .collect()
    };
    let asks_itself = ["dns:the_machine_asks_itself", "dns:answers_on_the_loopback"];
    let told = [
        "dns:the_machine_is_told_where_to_ask",
        "dns:everybody_may_read_where_to_ask",
    ];
    let networks = "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: none\n  \
                    - name: lan\n    vlan: 10\n    range: 192.168.10.0/24\n  - name: wan\n    \
                    internet: exposed\n";
    let both = "vault:\n  unlock: passphrase\nnetworks:\n  - network: uplink\n  - network: \
                lan\n    role: provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, \
                149.112.112.112]\n";
    let serving = ids(networks, both);
    for id in asks_itself {
        assert!(serving.contains(id), "{id}: {serving:?}");
    }
    for id in told {
        assert!(!serving.contains(id), "{id}: {serving:?}");
    }

    let joining = ids(
        "networks:\n  - name: uplink\n    internet: none\n",
        "networks:\n  - network: uplink\n",
    );
    for id in told {
        assert!(joining.contains(id), "{id}: {joining:?}");
    }
    for id in asks_itself {
        assert!(!joining.contains(id), "{id}: {joining:?}");
    }

    // A fixed address on a network nobody runs, which is no way out, and no
    // `dns` block: told nothing, it asks nobody, and that alone is claimed;
    // given resolvers of its own, it asks them through its own resolver
    // (`Config::resolution`), as a machine that runs a network does.
    let lab = "networks:\n  - name: lab\n    range: 10.9.0.0/24\n    internet: none\n";
    let fixed = "networks:\n  - network: lab\n    address: 10.9.0.20\n";
    let untold = ids(lab, fixed);
    assert_eq!(
        untold,
        BTreeSet::from(["dns:the_machine_asks_nobody".to_owned()])
    );
    let upstream = ids(
        lab,
        &format!("{fixed}dns:\n  upstream: [10.9.0.1, 10.9.0.2]\n  tls_name: none\n"),
    );
    for id in asks_itself {
        assert!(upstream.contains(id), "{id}: {upstream:?}");
    }
    assert!(!upstream.contains("dns:the_machine_asks_nobody"));
    assert!(!joining.contains("dns:the_machine_asks_nobody"));

    // On no network, nothing to say of either.
    let alone = ids("", "");
    for id in asks_itself.iter().chain(&told) {
        assert!(!alone.contains(*id), "{id}: {alone:?}");
    }
}

/// Verifies: REQ-UNBOUND-6. Technique: partition. Oracle: specification.
///
/// A machine that asks its resolvers over TLS claims that, with them out
/// of reach, nothing it asks leaves for port 53 -- every zone its resolver
/// holds asked, and a name of the world's, each answered -- broken by a
/// zone of a policy's told it without the zone forwarded at its name that
/// keeps Unbound from the root's servers. Partitioned by resolvers over
/// TLS, and in the clear, where port 53 is where they are asked. The
/// command's parts are held here; what Unbound does under the same cut,
/// `unbound_asks_nothing_in_the_clear_while_its_resolvers_over_tls_are_out_of_reach`
/// holds, and the command itself the QEMU test of a router's threat feeds.
#[test]
fn a_machine_that_asks_over_tls_claims_nothing_leaves_in_the_clear_while_they_are_out_of_reach() {
    use atomos_config::expectations::{Breaker, Level};
    use atomos_test_world::answer::Outcome;
    let claims = claims_on(HOME, COHERENT);
    let claim = claims
        .iter()
        .find(|claim| claim.id == "dns:nothing_in_the_clear")
        .expect("claimed");
    assert_eq!(claim.level, Level::Four);
    assert_eq!(claim.origin.field(), "dns.upstream");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    // Bounded as a whole, which the daemon reads its patience from.
    assert_eq!(
        argv[..5],
        ["timeout", "--kill-after=10", "120", "sh", "-c"].map(str::to_owned)
    );
    let command = &argv[5];
    assert!(!command.contains("unbound-control"), "{command}");
    for part in [
        // Taken away on every way out, the end `timeout` makes too, and
        // the resolvers it found out of reach forgotten by the test daemon,
        // over atomos's own client (no image carries Debian's), its `TERM`
        // held off while it is (ESC-23).
        "trap 'trap \"\" TERM; nft delete table inet atomos_claimed; systemctl reload \
         unbound.service; /usr/lib/atomos/atomos-testd flush-infra all' EXIT; \
         trap 'exit 1' TERM; nft add table inet atomos_claimed",
        "nft add rule inet atomos_claimed out oifname != lo meta l4proto '{ tcp, udp }' th dport \
         53 counter name clear drop",
        "nft add rule inet atomos_claimed out oifname != lo tcp dport 853 reject with tcp reset",
        // Across the resolver's start: started again, its time said.
        "began=$(date +%s%N) && systemctl restart unbound.service && started=$(( ($(date \
         +%s%N) - began) / 1000000 )) && zones=$(/usr/lib/atomos/atomos-testd list-auth-zones) \
         && asked=all",
        // Its zones a name a line, each one word of the shell's.
        "for zone in $zones a.root-servers.net.; do dig +time=5 +tries=1 \
         \"unheld-by-any-zone.$zone\" > /dev/null || asked=some; done",
        "[ \"$asked\" = all ] && printf '%s\\n' \"$said\" | grep -q 'packets 0 bytes'",
        "printf 'started again in %s ms; %s\\n' \"$started\" \"$said\" >&2",
    ] {
        assert!(command.contains(part), "{part}\nin {command}");
    }
    assert_eq!(
        claim.breaker,
        Breaker::Commands {
            breaks: "printf '%s\\n' 'rpz:' '    name: \"uncovered.atomos.ts13.de.\"' '    \
                     zonefile: \"/run/atomos-broken.rpz\"' > \
                     /etc/unbound/atomos.d/zz-atomos-broken.conf && chmod 0644 \
                     /etc/unbound/atomos.d/zz-atomos-broken.conf && systemctl reload \
                     unbound.service"
                .to_owned(),
            mends: "rm /etc/unbound/atomos.d/zz-atomos-broken.conf && systemctl reload \
                    unbound.service"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    // In the clear, port 53 is where the resolvers are asked: no claim of
    // it -- but that its questions are ones a forger cannot guess
    // (`dns:unpredictable`), which only a question in the clear needs.
    let plain = claims_on(
        HOME,
        &COHERENT.replace(
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n  tls_name: none\n",
        ),
    );
    let only_in_the_clear: Vec<&str> = plain
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("dns:") && claims.iter().all(|other| other.id != *id))
        .collect();
    assert_eq!(only_in_the_clear, ["dns:unpredictable"]);
    let gone: Vec<&str> = claims
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("dns:") && plain.iter().all(|other| other.id != *id))
        .collect();
    assert_eq!(gone, ["dns:over_tls", "dns:nothing_in_the_clear"]);
}

#[test]
fn resolvers_asked_over_tls_are_claimed_asked_so_and_reached_so() {
    // Resolvers atomos knows, with the port and the name each proves (M3.55:
    // no `dns.tls_name` written), asked over TLS, and reached the
    // way the resolver asks them -- on port 853, the certificate checked for
    // the name -- broken by dropping that.
    use atomos_config::expectations::Breaker;
    use atomos_test_world::answer::Outcome;
    let claims = claims_on(HOME, COHERENT);
    assert_eq!(
        check_of(&claims, "dns:upstream/9.9.9.9"),
        Check::FileContains {
            path: "/etc/unbound/unbound.conf".to_owned(),
            needle: "forward-addr: 9.9.9.9@853#dns.quad9.net\n".to_owned(),
        }
    );
    let over_tls = claims
        .iter()
        .find(|claim| claim.id == "dns:over_tls")
        .expect("dns:over_tls");
    assert_eq!(
        over_tls.check,
        Check::FileContains {
            path: "/etc/unbound/unbound.conf".to_owned(),
            needle: "forward-tls-upstream: yes\n".to_owned(),
        }
    );
    assert_eq!(over_tls.origin.field(), "dns.upstream");
    let reached = claims
        .iter()
        .find(|claim| claim.id == "dns:reaches/149.112.112.112")
        .expect("reached");
    // Over TLS, asked once the boot's wait for the clock is over, which a
    // certificate is checked by.
    let Check::CommandOutputContains { argv, .. } =
        super::once_started(&reached.check, &["atomos-time-wait.service"])
    else {
        panic!("{:?}", reached.check);
    };
    assert_eq!(
        argv[4..],
        [
            "+tls",
            "+tls-ca",
            "+tls-hostname=dns.quad9.net",
            "@149.112.112.112",
            "a.root-servers.net"
        ]
        .map(str::to_owned)
    );
    let Breaker::Commands {
        breaks, outcome, ..
    } = &reached.breaker
    else {
        panic!("{:?}", reached.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("ip daddr 149.112.112.112 tcp dport 853 drop"),
        "{breaks}"
    );
    // Where nothing sets the clock there is no wait for it, and no waiter
    // to wait for: asked over TLS at once.
    let lab = "networks:\n  - name: lab\n    range: 10.9.0.0/24\n    internet: none\n";
    let fixed = "networks:\n  - network: lab\n    address: 10.9.0.20\ndns:\n  upstream: \
                 [10.9.0.1, 10.9.0.2]\n  tls_name: dns.lab.example\n";
    let config = atomos_config::recommended::on(lab, fixed).expect("it reads");
    assert!(!atomos_config::schema::time::settable(&config));
    assert!(
        matches!(
            check_of(&claims_on(lab, fixed), "dns:reaches/10.9.0.1"),
            Check::CommandOutputContains { argv, .. } if argv.contains(&"+tls".to_owned())
        ),
        "asked over TLS at once"
    );

    // In the clear, as the file says in so many words: none of it.
    let plain = claims_on(
        HOME,
        &COHERENT.replace(
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n  tls_name: none\n",
        ),
    );
    assert!(!plain.iter().any(|claim| claim.id == "dns:over_tls"));
    assert_eq!(
        check_of(&plain, "dns:upstream/9.9.9.9"),
        Check::FileContains {
            path: "/etc/unbound/unbound.conf".to_owned(),
            needle: "forward-addr: 9.9.9.9\n".to_owned(),
        }
    );
}

#[test]
fn the_resolver_served_over_tls_is_audited_as_a_client_of_dns_over_tls_meets_it() {
    // Q-634, Q-249: a router that runs `lan` under the instance's domain
    // serves DNS over TLS on port 853 there, and what it shows a client is
    // held as every TLS server of the machine's is, met with `dot` offered
    // by ALPN -- broken by the port refused on its way in.
    let router = claims_on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: 192.168.10.0/24\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
    );
    let audited = router
        .iter()
        .find(|claim| claim.id == "dns:served_over_tls_audited/lan")
        .expect("claimed");
    assert_eq!(audited.level, atomos_config::expectations::Level::Four);
    assert_eq!(
        audited.breaker,
        atomos_config::expectations::Breaker::OfItsKind
    );
    assert_eq!(
        audited.check,
        Check::TlsAudited(atomos_config::expectations::TlsFrom {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            name: "gw.home.arpa".to_owned(),
            port: 853,
            speaks: atomos_config::expectations::Speaks::Dot,
            excepted: false,
        })
    );
    assert!(
        router
            .iter()
            .any(|claim| claim.id == "dns:served_over_tls/lan"),
        "and its certificate"
    );
}

#[test]
fn the_resolver_s_port_of_the_front_is_claimed_reached_by_the_front_alone() {
    // Q-634 and the coordinator's ruling of 2026-12-28: Unbound believes
    // the header a connection to its port of the front begins with of
    // whoever connects, so a router that serves DNS over TLS claims that
    // another account's connection to it is refused, the front's account's
    // is not, and a name asked over TLS through the front is answered --
    // broken by the firewall's rule for the port's connections taken away,
    // and mended by atomos's table put back; and that another account's
    // datagram there is not answered, the front's account's is (measured
    // 2026-12-29: Unbound believes a datagram's header too). A machine that serves no network claims
    // nothing of it. Technique: equivalence partitioning, a router and a
    // machine of its network that serves it nothing.
    use atomos_config::expectations::{Breaker, Level};
    let router = claims_on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: 192.168.10.0/24\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
    );
    let reserved = router
        .iter()
        .find(|claim| claim.id == "dns:proxied_for_the_front_alone")
        .expect("claimed");
    assert_eq!(reserved.level, Level::Three);
    let Check::CommandSucceeds { argv } = &reserved.check else {
        panic!("a command: {:?}", reserved.check);
    };
    let asked = argv.last().expect("its script");
    for said in [
        "setpriv --reuid=nobody --regid=nogroup --clear-groups dig +tcp +tries=1 +time=3 -p 8853 \
         @127.0.0.1 localhost A",
        "case \"$other\" in *'connection refused'*) ;;",
        "setpriv --reuid=atomos-resolver-tls --regid=atomos-resolver-tls --clear-groups dig +tcp \
         +tries=1 +time=3 -p 8853 @127.0.0.1 localhost A",
        "case \"$front\" in *'connection refused'*) echo",
        "dig +tls +tries=1 +time=5 +short @192.168.10.1 localhost A | grep -qxF 127.0.0.1",
    ] {
        assert!(asked.contains(said), "{said:?} in {asked}");
    }
    let Breaker::Commands { breaks, mends, .. } = &reserved.breaker else {
        panic!("broken by commands: {:?}", reserved.breaker);
    };
    assert!(
        breaks.contains("nft -a list chain inet atomos output | grep -F -- 'tcp dport 8853'"),
        "{breaks}"
    );
    assert!(mends.contains("nft -f -"), "{mends}");
    // Its datagrams: another account's, with a header that names a client,
    // unanswered, the front's account's answered -- broken by the
    // firewall's rule for them taken away.
    let datagrams = router
        .iter()
        .find(|claim| claim.id == "dns:proxied_datagrams_for_the_front_alone")
        .expect("claimed");
    assert_eq!(datagrams.level, Level::Three);
    let Check::CommandSucceeds { argv } = &datagrams.check else {
        panic!("a command: {:?}", datagrams.check);
    };
    let asked = argv.last().expect("its script");
    for said in [
        "setpriv --reuid=nobody --regid=nogroup --clear-groups dig +notcp +tries=1 +time=3 \
         +proxy=192.168.10.1#4000-127.0.0.1#8853 -p 8853 @127.0.0.1 localhost A",
        "case \"$other\" in *'status:'*) echo",
        "setpriv --reuid=atomos-resolver-tls --regid=atomos-resolver-tls --clear-groups dig \
         +notcp +tries=1 +time=3 +proxy=192.168.10.1#4000-127.0.0.1#8853 -p 8853 @127.0.0.1 \
         localhost A",
        "case \"$front\" in *'status:'*) ;;",
    ] {
        assert!(asked.contains(said), "{said:?} in {asked}");
    }
    let Breaker::Commands { breaks, .. } = &datagrams.breaker else {
        panic!("broken by commands: {:?}", datagrams.breaker);
    };
    assert!(
        breaks.contains("nft -a list chain inet atomos output | grep -F -- 'udp dport 8853'"),
        "{breaks}"
    );
    let alone = claims_on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: 192.168.10.0/24\n    \
         internet: none\n",
        "networks:\n  - network: lan\n    address: 192.168.10.5\n",
    );
    assert!(!alone.iter().any(|claim| {
        claim.id == "dns:proxied_for_the_front_alone"
            || claim.id == "dns:proxied_datagrams_for_the_front_alone"
    }));
}

#[test]
fn what_leaves_the_front_s_port_and_what_a_frame_reaches_are_claimed_of_a_router_alone() {
    // The coordinator's rulings of 2026-12-29 on the clientdns review: what
    // leaves Unbound's port of the front is Unbound's alone -- with
    // Unbound stopped and `nobody` answering on the port, the front's
    // account connecting there is given nothing, broken by the firewall's
    // rules for the port's answers taken away; the front sends nothing on
    // a connection whose other end is not Unbound's account's -- with
    // `nobody` answering and SYN cookies for every handshake, a query over
    // TLS through the front is given back nothing, with no breaker of its
    // own, the question being the front's program's -- and a frame a
    // packet socket writes to the loopback is a martian, `accept_local`
    // and `route_localnet` 0 on every interface, broken by both set on the
    // loopback. A machine that serves no network claims none of them.
    // Technique: equivalence partitioning, a router and a machine of its
    // network that serves it nothing.
    use atomos_config::expectations::{Breaker, Level};
    let router = claims_on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: 192.168.10.0/24\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
    );
    let answers = router
        .iter()
        .find(|claim| claim.id == "dns:answered_by_unbound_alone")
        .expect("claimed");
    assert_eq!(answers.level, Level::Three);
    let Check::CommandSucceeds { argv } = &answers.check else {
        panic!("a command: {:?}", answers.check);
    };
    let asked = argv.last().expect("its script");
    for said in [
        "systemctl stop unbound.service || exit 1;",
        "-p User=nobody -p Group=nogroup systemd-socket-activate --listen=127.0.0.1:8853 \
         --accept --inetd printf",
        "setpriv --reuid=atomos-resolver-tls --regid=atomos-resolver-tls --clear-groups \
         timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8853 && head -c 14 <&3'",
        "systemctl start unbound.service;",
        "[ \"$given\" = 0 ] ||",
        "dig +tls +tries=1 +time=3 +short @192.168.10.1 localhost A | grep -qxF 127.0.0.1",
    ] {
        assert!(asked.contains(said), "{said:?} in {asked}");
    }
    assert!(!asked.contains("s_client"), "{asked}");
    let Breaker::Commands { breaks, mends, .. } = &answers.breaker else {
        panic!("broken by commands: {:?}", answers.breaker);
    };
    assert!(
        breaks.contains("nft -a list chain inet atomos output | grep -F -- 'sport 8853'"),
        "{breaks}"
    );
    assert!(mends.contains("nft -f -"), "{mends}");
    let proxied = router
        .iter()
        .find(|claim| claim.id == "dns:proxied_to_unbound_alone")
        .expect("claimed");
    assert_eq!(proxied.level, Level::Three);
    let Check::CommandSucceeds { argv } = &proxied.check else {
        panic!("a command: {:?}", proxied.check);
    };
    let asked = argv.last().expect("its script");
    for said in [
        "was=$(cat /proc/sys/net/ipv4/tcp_syncookies) || exit 1;",
        "systemctl stop unbound.service || exit 1;",
        "-p User=nobody -p Group=nogroup systemd-socket-activate --listen=127.0.0.1:8853 \
         --accept --inetd printf",
        "echo 2 > /proc/sys/net/ipv4/tcp_syncookies;",
        "openssl s_client -quiet -ign_eof -connect 192.168.10.1:853",
        "echo \"$was\" > /proc/sys/net/ipv4/tcp_syncookies;",
        "systemctl start unbound.service;",
        "[ \"$given\" = 0 ] ||",
    ] {
        assert!(asked.contains(said), "{said:?} in {asked}");
    }
    assert!(
        matches!(proxied.breaker, Breaker::Unbreakable(..)),
        "{:?}",
        proxied.breaker
    );
    let martian = router
        .iter()
        .find(|claim| claim.id == "dns:proxied_frames_martian")
        .expect("claimed");
    assert_eq!(martian.level, Level::Two);
    let Check::CommandSucceeds { argv } = &martian.check else {
        panic!("a command: {:?}", martian.check);
    };
    let asked = argv.last().expect("its script");
    assert!(
        asked.contains(
            "for setting in accept_local route_localnet; do for file in \
             /proc/sys/net/ipv4/conf/*/$setting;"
        ),
        "{asked}"
    );
    assert_eq!(
        martian.breaker,
        Breaker::Commands {
            breaks: "echo '1' > '/proc/sys/net/ipv4/conf/lo/accept_local' && echo '1' > \
                     '/proc/sys/net/ipv4/conf/lo/route_localnet'"
                .to_owned(),
            mends: "echo '0' > '/proc/sys/net/ipv4/conf/lo/accept_local' && echo '0' > \
                    '/proc/sys/net/ipv4/conf/lo/route_localnet'"
                .to_owned(),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        }
    );
    let alone = claims_on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: 192.168.10.0/24\n    \
         internet: none\n",
        "networks:\n  - network: lan\n    address: 192.168.10.5\n",
    );
    assert!(!alone.iter().any(|claim| {
        claim.id == "dns:answered_by_unbound_alone"
            || claim.id == "dns:proxied_to_unbound_alone"
            || claim.id == "dns:proxied_frames_martian"
    }));
}

/// Verifies: M3.384. Technique: partition. Oracle: specification.
#[test]
fn a_client_of_each_network_served_is_given_a_signed_address_and_dane_authenticated() {
    // Technique: equivalence partitions of the resolver -- validating, and
    // told to pass every answer on unchecked. Oracle: TR-03148-P's
    // procedures TP.G.4.1 and TP.G.5.1, asked of each network the
    // resolver serves.
    use atomos_config::expectations::{Breaker, RecordKind, world};
    let validating = claims_on(HOME, COHERENT);
    let authenticated: Vec<&atomos_config::expectations::Expectation> = validating
        .iter()
        .filter(|claim| claim.id.starts_with("dns:authenticated/"))
        .collect();
    assert_eq!(
        authenticated
            .iter()
            .map(|claim| claim.id.as_str())
            .collect::<Vec<_>>(),
        [
            "dns:authenticated/private/A",
            "dns:authenticated/private/TLSA"
        ]
    );
    for (claim, (name, kind)) in authenticated.iter().zip([
        (world::DANE.0, RecordKind::A),
        (world::CERTIFIED, RecordKind::Tlsa),
    ]) {
        assert_eq!(
            claim.check,
            Check::Authenticated {
                network: "private".to_owned(),
                on: "private".to_owned(),
                name: name.to_owned(),
                kind,
            }
        );
        // Broken as `dns:validates` is: the validator left out.
        let Breaker::Commands { breaks, .. } = &claim.breaker else {
            panic!("broken by commands: {:?}", claim.breaker);
        };
        assert!(
            breaks.contains("module-config: \"respip iterator\""),
            "{breaks}"
        );
    }
    let unchecked = claims_on(
        HOME,
        &COHERENT.replace(
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n  dnssec: false\n",
        ),
    );
    assert!(
        !unchecked
            .iter()
            .any(|claim| claim.id.starts_with("dns:authenticated/")),
        "nothing is authenticated where nothing is checked"
    );
}

/// Verifies: M3.384. Technique: partition. Oracle: specification.
#[test]
fn questions_asked_in_the_clear_are_claimed_unpredictable_and_those_over_tls_are_not() {
    // Technique: equivalence partitions of how the resolver asks -- over
    // TLS, where nobody off the path sees a question, and in the clear.
    // Oracle: RFC 5452's bounds, which TR-03148-P's procedure TP.G.3.1
    // asks of a question in the clear alone.
    use atomos_config::expectations::{Breaker, world};
    let over_tls = claims_on(HOME, COHERENT);
    assert!(
        !over_tls.iter().any(|claim| claim.id == "dns:unpredictable"),
        "a question over TLS is no forger's to guess"
    );
    let clear = claims_on(
        HOME,
        &COHERENT.replace(
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n  tls_name: none\n",
        ),
    );
    let claim = clear
        .iter()
        .find(|claim| claim.id == "dns:unpredictable")
        .expect("claimed in the clear");
    assert_eq!(
        claim.check,
        Check::Unpredictable {
            network: "private".to_owned(),
            on: "private".to_owned(),
            zone: world::UNSIGNED.0.to_owned(),
            asked: 200,
            ports: atomos_config::schema::dns::QUESTION_PORTS,
        }
    );
    assert_eq!(claim.origin.field(), "dns.tls_name");
    // Broken by one source port alone, which the module's range starts at.
    let Breaker::Commands { breaks, .. } = &claim.breaker else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
    assert!(
        breaks.contains("outgoing-port-avoid: 0-65535")
            && breaks.contains("outgoing-port-permit: 1025"),
        "{breaks}"
    );
    // And the module's own line leaves out every port below the range the
    // claim holds the ports to, and no other.
    assert_eq!(
        atomos_config::schema::dns::question_ports(),
        "    outgoing-port-avoid: 0-1024"
    );
}
