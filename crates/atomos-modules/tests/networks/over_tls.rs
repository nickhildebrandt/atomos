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
/// it is told rather than ending; and every breaker of the resolver's
/// mends by starting it anew, so that its mend never ends it and one failed
/// breaker never silences every name of the rest of a round.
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
    for (kind, config) in machines {
        let image = common::built_assembled(config.clone()).image;
        let written = text(&image, RESOLVER);
        for claim in derive(&config) {
            let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
                continue;
            };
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
    for asked in [
        "joining dns:nothing_in_the_clear",
        "protected dns:nothing_in_the_clear",
    ] {
        assert!(told.iter().any(|said| said == asked), "{asked} in {told:?}");
    }
}
