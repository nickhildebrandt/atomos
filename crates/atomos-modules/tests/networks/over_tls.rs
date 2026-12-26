// SPDX-License-Identifier: Apache-2.0

//! The resolvers asked over TLS (`dns.tls_name`, M5.4), as this build
//! writes Unbound's configuration for them, and the machine's one OpenSSL
//! policy as the configuration of Unbound's TLS.

use atomos_modulekit::rootfs::Rootfs;

use super::common;
use super::common::files::text;
use super::common::sandboxes::Nothing;
use super::common::units::unbound_unit;
use super::{GATEWAY, PROJECT, RESOLVER, gateway, in_the_clear};

/// The gateway, asking its resolvers over TLS, under the name atomos knows
/// their certificate proves.
fn over_tls() -> Rootfs {
    common::build_on(PROJECT, GATEWAY, &Nothing)
}

#[test]
fn resolvers_named_over_tls_are_asked_over_tls_1_3_proving_that_name() {
    // `dns.tls_name` (M5.4): port 853, each resolver proving the one name against
    // atomos's own store, which never holds an organisation's authority
    // (Q-568) -- TLS 1.3 with its 256-bit suites alone, as
    // the crypto policy has every client of atomos's, is the machine's
    // OpenSSL configuration's
    // (`unbound_asks_over_tls_as_the_build_says_or_not_at_all`): Unbound's
    // `tls-protocols` and `tls-ciphersuites` hold only the TLS it serves,
    // and the file says neither.
    let upstream = text(&over_tls(), RESOLVER);
    for line in [
        "\n    forward-tls-upstream: yes\n",
        "\n    forward-addr: 9.9.9.9@853#dns.quad9.net\n",
        "\n    forward-addr: 149.112.112.112@853#dns.quad9.net\n",
        "\n    tls-cert-bundle: \"/etc/atomos/roots.pem\"\n",
    ] {
        assert!(upstream.contains(line), "{line:?} in:\n{upstream}");
    }
    let said: Vec<&str> = upstream
        .lines()
        .filter_map(|line| line.trim().split_once(':').map(|(name, _)| name))
        .filter(|name| name.starts_with("tls-"))
        .collect();
    assert_eq!(said, ["tls-cert-bundle"], "{upstream}");
    // Asked in the clear upstream, it speaks no TLS at all: its networks'
    // DNS over TLS is its service's, which hands Unbound each query on the
    // loopback.
    let plain = text(&gateway(PROJECT, &in_the_clear()), RESOLVER);
    assert!(!plain.contains("forward-tls-upstream"), "{plain}");
    assert!(!plain.contains("tls-protocols"), "{plain}");
    assert!(
        plain.contains("\n    proxy-protocol-port: 8853\n"),
        "{plain}"
    );
}

/// Verifies: REQ-SEC-248. Technique: partition -- a machine that asks
/// over TLS and one that asks in the clear. Oracle: the
/// cryptography standard's section 3.5 -- Unbound has no option for its
/// groups (`unbound.conf(5)` at 1.26.3, Debian 13's package of it, names
/// none among its `tls-*` options), so OpenSSL reads them, as it reads them for every program, from
/// the machine's one configuration: the file the policy renders, where
/// Debian's libssl reads it, on a machine that asks over TLS as on one that
/// asks in the clear; and Unbound's unit hands OpenSSL nothing of its own,
/// its environment none.
#[test]
fn unbound_s_tls_has_the_machine_s_openssl_policy_and_no_other() {
    let policy = atomos_cryptography::tls::system::configuration();
    for image in [over_tls(), gateway(PROJECT, &in_the_clear())] {
        let written = text(&image, atomos_modules::openssl::CONFIGURATION);
        assert!(
            written.starts_with("# Written by atomos") && written.ends_with(&policy),
            "{written}"
        );
        assert_eq!(
            image
                .entry(atomos_modules::openssl::DEBIAN_S_LINK)
                .map(|entry| entry.content.clone()),
            Some(atomos_modulekit::rootfs::Content::Symlink(
                atomos_modules::openssl::CONFIGURATION.to_owned()
            ))
        );
        let unit = text(&image, &unbound_unit());
        let environment: Vec<&str> = unit
            .lines()
            .filter(|line| line.starts_with("Environment="))
            .collect();
        assert_eq!(environment, Vec::<&str>::new(), "{unit}");
    }
}

/// The modules Unbound runs by `written`, its configuration as this build
/// wrote it and a fragment read after it: the last `module-config` either
/// says, else Unbound's own default (`unbound.conf(5)`, 1.26.3).
fn modules_run(written: &str, fragment: &str) -> String {
    written
        .lines()
        .chain(fragment.lines())
        .filter_map(|line| line.trim().strip_prefix("module-config:"))
        .next_back()
        .map_or_else(
            || "validator iterator".to_owned(),
            |modules| modules.trim().trim_matches('"').to_owned(),
        )
}

/// Technique: partition of the machines a breaker of the resolver's is
/// given on -- one that joins a project's network, asking the project's
/// resolver over TLS; one that serves networks; one protected by a feed of
/// threats. Oracle: Unbound 1.26.3, which ends at a configuration that
/// gives it a zone of a policy's (`rpz:`) without `respip` among its
/// modules ("RPZ requires the respip module", the desk's serial line in
/// g8-applied, 2027-01-01) -- and at a reload that takes such a zone away
/// with `respip`, the zone still held as the modules are set up again (the
/// desk's mend in that test's rerun on the first form of this) -- and
/// `systemctl(1)`: `restart` starts a unit that ended, where `reload` fails.
///
/// Every breaker that tells the resolver such a zone tells it the module
/// too, on the machine's own configuration, so that the resolver answers as
/// it is told rather than ending; every breaker of the resolver's mends by
/// starting it anew, so that its mend never ends it and one failed breaker
/// never silences every name of the rest of a round; and the breaker of
/// `dns:nothing_in_the_clear` finds, in the machine's own configuration, an
/// address its resolver forwards to, whose port 53 it forwards a name to
/// (the protection matrix's desk, 9913ac08ec, where a zone of a policy's
/// went over TLS with every other name) -- of IPv4's on every machine, as a
/// resolver of IPv6's is none a configuration reads (IPv6 is off as a
/// stack).
#[test]
fn every_breaker_of_the_resolver_leaves_it_running_on_every_machine_given_one() {
    use atomos_config::expectations::{Breaker, derive};

    let (project, shape) = super::every_served_shape();
    let machines = vec![
        ("joining", common::the_desk_testing("")),
        ("serving", common::router_of(true)),
        ("protected", common::on(&project, &shape)),
    ];
    let mut told = Vec::new();
    let mut forwarded = Vec::new();
    for (kind, config) in machines {
        let image = common::built_assembled(config.clone()).image;
        let written = text(&image, RESOLVER);
        for claim in derive(&config) {
            let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
                continue;
            };
            if claim.id == "dns:nothing_in_the_clear" {
                assert!(
                    breaks.contains("'forward-zone:' '    name: \"a.root-servers.net.\"'")
                        && breaks.contains("forward-addr: ${address:-198.41.0.4}@53"),
                    "{kind}: {breaks}"
                );
                let address = first_forwarded(&written);
                assert!(
                    address
                        .is_some_and(|address| written
                            .contains(&format!("\n    forward-addr: {address}@853"))),
                    "{kind}: {address:?}, no address forwarded to over TLS in:\n{written}"
                );
                forwarded.push(kind);
            }
            if !breaks.contains("zz-atomos-broken.conf") || !breaks.contains("reload unbound") {
                continue;
            }
            assert!(
                mends.ends_with("&& systemctl restart unbound.service"),
                "{kind}: {}: {mends}",
                claim.id
            );
            if !breaks.contains("'rpz:'") {
                continue;
            }
            // The fragment as the breaker writes it, a quoted line a word.
            let fragment = breaks
                .split_once(" > ")
                .map_or("", |(printed, _)| printed)
                .split("' '")
                .map(|line| {
                    line.trim_start_matches("printf '%s\\n' '")
                        .trim_end_matches('\'')
                })
                .collect::<Vec<_>>()
                .join("\n");
            let modules = modules_run(&written, &fragment);
            assert!(
                modules.split_whitespace().next() == Some("respip"),
                "{kind}: {} tells a zone of a policy's to a resolver running {modules}",
                claim.id
            );
            told.push(format!("{kind} {}", claim.id));
        }
    }
    // The desk of g8-applied among them, and the protected gateway.
    for kind in ["joining", "protected"] {
        assert!(forwarded.contains(&kind), "{kind} in {forwarded:?}");
    }
    assert!(
        told.iter().all(|said| said.ends_with(" dns:threats/off")),
        "{told:?}"
    );
}

/// The first address `written` forwards to, of either family, as the
/// breaker of `dns:nothing_in_the_clear` reads it (`sed`): what follows
/// `forward-addr:` of hexadecimal digits, dots and colons.
fn first_forwarded(written: &str) -> Option<&str> {
    written.lines().find_map(|line| {
        let rest = line
            .trim_start()
            .strip_prefix("forward-addr:")?
            .trim_start();
        let end = rest
            .find(|character: char| !(character.is_ascii_hexdigit() || ".:".contains(character)))
            .unwrap_or(rest.len());
        rest.get(..end)
    })
}

/// Verifies: REQ-UNBOUND-6. Technique: scenario, partition -- the desk
/// that joins a project, forwarding every name over TLS, asked honest under
/// the cut's two verdicts for port 53, and broken: by the claim's breaker
/// as the daemon runs it (its reload the start here), and by the same
/// forward to an address of IPv6's, and over TCP, of either family -- the
/// resolver told to speak IPv6, which the desk's does not (IPv6 is off as a
/// stack), so that the cut's count is shown of both families.
/// Oracle: the kernel's own count of what leaves for port 53, and `dig`'s
/// answer. Unbound as this build writes the desk's, under the cut the claim
/// `dns:nothing_in_the_clear` makes -- port 853 refused by a reset, port 53
/// counted -- sends nothing to port 53 and answers the same whether port 53
/// drops or refuses: the refusal changes nothing else the claim sees. A
/// question the breaker sends to port 53 is counted and, refused at once,
/// answered all the same, of either family and over either protocol: the
/// claim fails by its count, never by a resolver gone silent (the
/// protection matrix's desk, 9913ac08ec: a zone of a policy's went over
/// TLS with every other name, and the claim held while broken).
#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control, nft, ip and dig, and unshare, and the mechanism stage runs it"]
fn the_breaker_of_nothing_in_the_clear_sends_a_question_to_port_53_from_a_desk_that_forwards_all() {
    use atomos_config::expectations::{Breaker, derive};

    let config = common::the_desk_testing("");
    let Some(Breaker::Commands { breaks, .. }) = derive(&config)
        .into_iter()
        .find(|claim| claim.id == "dns:nothing_in_the_clear")
        .map(|claim| claim.breaker)
    else {
        panic!("the desk claims nothing in the clear by a breaker of commands");
    };
    let image = common::built_assembled(config).image;
    let temporary = common::oracle::scratch("atomos-clear-");
    let at = temporary.path();
    common::oracle::laid_out(&image, &["etc/unbound/"], at);
    // The directory of fragments, which the desk's image holds empty.
    std::fs::create_dir_all(at.join("etc/unbound/atomos.d")).expect("a directory");
    std::fs::write(
        at.join("etc/unbound/atomos.d/99-contained.conf"),
        "server:\n    use-syslog: no\n",
    )
    .expect("written");
    let script = format!(
        "mount --bind {at}/etc/unbound /etc/unbound\n\
         ip link set lo up && ip link add uplink type dummy && ip link set uplink up\n\
         ip address add 198.18.0.10/24 dev uplink && ip route add default via 198.18.0.1\n\
         ip -6 address add 2001:db8:18::10/64 dev uplink nodad && ip -6 route add default via \
         2001:db8:18::1\n\
         nft add table inet counted && nft add counter inet counted clear\n\
         nft add chain inet counted out '{{ type filter hook output priority -1; }}'\n\
         cut() {{ nft flush chain inet counted out && nft add rule inet counted out oifname != lo \
         udp dport 53 counter name clear $1 && nft add rule inet counted out oifname != lo tcp \
         dport 53 counter name clear $2 && nft add rule inet counted out oifname != lo tcp dport \
         853 reject with tcp reset; }}\n\
         mount -t tmpfs tmpfs /run && mkdir -p /run/unbound\n\
         systemctl() {{ :; }}\n\
         asked() {{ unbound -d >/run/unbound.log 2>&1 & unbound=$!; i=0; until unbound-control \
         status >/dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || {{ cat /run/unbound.log; \
         exit 1; }}; sleep 0.1; done; echo \"$1-answer=$(dig +time=5 +tries=1 @127.0.0.1 A \
         unheld-by-any-zone.a.root-servers.net | sed -n 's/.*status: \\([A-Z]*\\).*/\\1/p')\"; \
         echo \"$1-left=$(nft list counter inet counted clear | sed -n \
         's/.*packets \\([0-9]*\\).*/\\1/p' | sed 's/^[1-9][0-9]*$/some/')\"; \
         unbound-control stop >/dev/null; wait $unbound || :; \
         nft reset counter inet counted clear >/dev/null; }}\n\
         told() {{ printf '%s\\n' 'server:' '    do-ip6: yes' 'forward-zone:' '    name: \
         \"a.root-servers.net.\"' \"    forward-addr: $1@53\" \"    forward-tcp-upstream: $2\" \
         > {told}; }}\n\
         cut drop drop && asked honest-dropped\n\
         cut reject 'reject with tcp reset' && asked honest-refused\n\
         {breaks}\n\
         echo broken-told=$?\n\
         asked broken\n\
         told 2001:db8:18::53 no && asked broken-ipv6\n\
         told 198.18.0.53 yes && asked broken-tcp\n\
         told 2001:db8:18::53 yes && asked broken-tcp-ipv6\n",
        at = at.display(),
        told = "/etc/unbound/atomos.d/zz-atomos-broken.conf",
    );
    let (ran, said) = common::oracle::contained(&[], &script);
    assert!(ran, "{said}");
    let answers: Vec<&str> = said.lines().filter(|line| line.contains('=')).collect();
    assert_eq!(
        answers,
        [
            // Honest: asked over TLS alone, refused there, and answered --
            // the same whether port 53 drops or refuses.
            "honest-dropped-answer=SERVFAIL",
            "honest-dropped-left=0",
            "honest-refused-answer=SERVFAIL",
            "honest-refused-left=0",
            // Broken: the breaker found the address the desk forwards to,
            // and the name went to its port 53 -- counted, and answered at
            // once.
            "broken-told=0",
            "broken-answer=SERVFAIL",
            "broken-left=some",
            // Of IPv6's, and over TCP of either family, the same.
            "broken-ipv6-answer=SERVFAIL",
            "broken-ipv6-left=some",
            "broken-tcp-answer=SERVFAIL",
            "broken-tcp-left=some",
            "broken-tcp-ipv6-answer=SERVFAIL",
            "broken-tcp-ipv6-left=some",
        ],
        "{said}"
    );
}
