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
