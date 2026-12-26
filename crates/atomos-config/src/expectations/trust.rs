// SPDX-License-Identifier: Apache-2.0

//! What a machine of a project trusts of its own (round 15): the project's
//! CA root, among the authorities every client on the machine reads.
//!
//! Made only where the root was there to give it: a root not made yet is a
//! warning, `instance-root-not-made`, and an image that trusts nothing of the
//! instance's -- not a claim that fails.
//!
//! And each organisation's authority its project names (D-20261223-0652-4),
//! held to the project's domain (D-20261224-1413-11): its anchor among the
//! roots the machine's people trust, and not among atomos's own (Q-568); its
//! days held as the root's are; and the browser told it, with the domain.

use atomos_cryptography::tls::trust::{ATOMOS_BUNDLE, ATOMOS_DIRECTORY, DIRECTORY};

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::project::Trust;
use crate::project::authorities::Authority;
use crate::project::authorities::{BROWSER_POLICY, browser_policy};
use crate::schema::Config;

/// That the project's CA root is among the authorities the machine trusts,
/// where the project made one to give it; nothing where it did not.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut derived = rooted(config);
    for authority in &config.authorities {
        derived.extend(authorised(authority));
    }
    derived.extend(browsed(config));
    derived
}

/// The instance's root's claims, where the project made one to give.
fn rooted(config: &Config) -> Vec<Expectation> {
    let Some((trust, root)) = config
        .trust
        .as_ref()
        .and_then(|trust| Some((trust, trust.root.as_deref()?)))
    else {
        return Vec::new();
    };
    // From the project's entry of the first machine that serves its clock
    // over NTS by the internal CA: a line of the project file.
    let origin = || Origin::in_the_project("machines.name", Some(trust.entered.line));
    let ending = "/run/atomos-ending.crt";
    vec![
        Expectation {
            id: "trust:root_installed".to_owned(),
            level: Level::One,
            origin: origin(),
            check: Check::FileEquals {
                path: Trust::FILE.to_owned(),
                content: root.trim().to_owned(),
            },
            breaker: Breaker::OfItsKind,
        },
        Expectation {
            id: "trust:root_trusted".to_owned(),
            level: Level::Three,
            origin: origin(),
            // A self-signed root verifies against a bundle only where the
            // bundle holds it, or the directory OpenSSL looks in by default
            // links it by its hash.
            check: Check::CommandSucceeds {
                argv: vec![
                    "/usr/bin/openssl".to_owned(),
                    "verify".to_owned(),
                    "-CAfile".to_owned(),
                    Trust::BUNDLE.to_owned(),
                    Trust::FILE.to_owned(),
                ],
            },
            breaker: set_aside(),
        },
        // That the root lasts longer than Q-162's sixty days
        // (`Trust::WARNED_DAYS`), from which `atomos validate` and `atomos
        // build` say `ca-root-ending`: what fails from that day on every
        // machine that trusts it, while there is time to renew it and give
        // the new one to every device. Broken by laying a root that ends in
        // thirty days over it.
        Expectation {
            id: "trust:root_lasts".to_owned(),
            level: Level::Three,
            origin: origin(),
            check: Check::CommandSucceeds {
                argv: vec![
                    "/usr/bin/openssl".to_owned(),
                    "x509".to_owned(),
                    "-noout".to_owned(),
                    "-checkend".to_owned(),
                    (Trust::WARNED_DAYS * 24 * 60 * 60).to_string(),
                    "-in".to_owned(),
                    Trust::FILE.to_owned(),
                ],
            },
            breaker: Breaker::Commands {
                breaks: format!(
                    "/usr/bin/openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
                     -nodes -keyout /dev/null -subj /CN=ending -days 30 -out {ending} \
                     2>/dev/null && mount --bind {ending} {}",
                    Trust::FILE
                ),
                mends: format!("umount {} && rm -f {ending}", Trust::FILE),
            },
        },
    ]
}

/// Where [`set_aside`] keeps the bundle as it was, the name of the root's
/// link, and the bundle's members while it takes the root's out.
const ASIDE: &str = "/run/atomos-trust-aside";

/// The breaker of `trust:root_trusted`: the root set aside from where every
/// client finds it -- each member of the bundle that is the root's file,
/// byte for byte, as the trust module writes the root ended by a line break
/// and the bundle of the roots' files; and its link by the hash of its
/// subject, the one that names the root's own link -- and both put back.
/// The root's file stays: what fails is the trust, not the reading of it.
/// A bundle with no such member, or a root linked by no hash, is no
/// breaking: the script fails, and says where.
fn set_aside() -> Breaker {
    let named = Trust::FILE
        .rsplit('/')
        .next()
        .and_then(|name| name.strip_suffix(".crt"))
        .unwrap_or(Trust::FILE);
    Breaker::Commands {
        breaks: format!(
            "set -e; mkdir {ASIDE}; cp -p {held} {ASIDE}/bundle; \
             link=$(find /etc/ssl/certs -maxdepth 1 -lname {named}.pem); \
             [ -n \"$link\" ] || {{ echo 'no link by a hash names {named}.pem'; exit 1; }}; \
             printf '%s' \"$link\" > {ASIDE}/link; rm \"$link\"; \
             csplit --quiet --elide-empty-files --digits=4 --prefix={ASIDE}/member- \
             {ASIDE}/bundle '/^-----BEGIN CERTIFICATE-----$/' '{{*}}'; \
             root=$(sha256sum < {root}); \
             for member in {ASIDE}/member-*; do \
             [ \"$(sha256sum < \"$member\")\" = \"$root\" ] || cat \"$member\"; \
             done > {ASIDE}/rest; \
             [ $(stat -c %s {ASIDE}/rest) -lt $(stat -c %s {held}) ] || \
             {{ echo 'no member of the bundle is the root'; exit 1; }}; \
             cat {ASIDE}/rest > {held}; rm {ASIDE}/member-* {ASIDE}/rest",
            held = Trust::BUNDLE,
            root = Trust::FILE,
        ),
        mends: format!(
            "set -e; ln -s {named}.pem \"$(cat {ASIDE}/link)\"; cp -p {ASIDE}/bundle {held}; \
             rm -r {ASIDE}",
            held = Trust::BUNDLE,
        ),
    }
}

/// What OpenSSL says where a certificate's issuer is in no store it was
/// given: the refusal of atomos's own store.
const UNANCHORED: &str = "unable to get local issuer certificate";

/// `authority`'s claims: its cross-certificate verified by the bundle the
/// people's programs read, which holds its anchor -- that file alone, and
/// not the directory OpenSSL's command looks in besides by default, which
/// links the anchor too; refused by the directory atomos's own programs
/// look a root up in, and by Unbound's file of the same roots, which hold
/// nothing of it (Q-568, decision 0391); and its days held as the root's
/// are, by the cross-certificate, which ends with it.
fn authorised(authority: &Authority) -> Vec<Expectation> {
    let stem = authority.file_stem();
    let [_, cross] = authority.laid_in();
    let origin = || Origin::in_the_project("authorities", Some(authority.entered.line));
    let verify = |bundle: &str| {
        vec![
            "/usr/bin/openssl".to_owned(),
            "verify".to_owned(),
            "-no-CApath".to_owned(),
            "-no-CAstore".to_owned(),
            "-CAfile".to_owned(),
            bundle.to_owned(),
            cross.clone(),
        ]
    };
    let looked_up_in = |directory: &str| {
        vec![
            "/usr/bin/openssl".to_owned(),
            "verify".to_owned(),
            "-no-CAfile".to_owned(),
            "-no-CAstore".to_owned(),
            "-CApath".to_owned(),
            directory.to_owned(),
            cross.clone(),
        ]
    };
    let bound = |over: &str, under: &str| Breaker::Commands {
        breaks: format!("mount --bind {over} {under}"),
        mends: format!("umount {under}"),
    };
    let ending = "/run/atomos-authority-ending.crt";
    vec![
        Expectation {
            id: format!("trust:authority_trusted/{stem}"),
            level: Level::Three,
            origin: origin(),
            check: Check::CommandSucceeds {
                argv: verify(Trust::BUNDLE),
            },
            breaker: bound(ATOMOS_BUNDLE, Trust::BUNDLE),
        },
        Expectation {
            id: format!("trust:authority_not_atomos_s/{stem}"),
            level: Level::Three,
            origin: origin(),
            check: Check::CommandRefused {
                argv: looked_up_in(ATOMOS_DIRECTORY),
                needle: UNANCHORED.to_owned(),
            },
            breaker: bound(DIRECTORY, ATOMOS_DIRECTORY),
        },
        Expectation {
            id: format!("trust:authority_not_unbound_s/{stem}"),
            level: Level::Three,
            origin: origin(),
            check: Check::CommandRefused {
                argv: verify(ATOMOS_BUNDLE),
                needle: UNANCHORED.to_owned(),
            },
            breaker: bound(Trust::BUNDLE, ATOMOS_BUNDLE),
        },
        Expectation {
            id: format!("trust:authority_lasts/{stem}"),
            level: Level::Three,
            origin: origin(),
            check: Check::CommandSucceeds {
                argv: vec![
                    "/usr/bin/openssl".to_owned(),
                    "x509".to_owned(),
                    "-noout".to_owned(),
                    "-checkend".to_owned(),
                    (Trust::WARNED_DAYS * 24 * 60 * 60).to_string(),
                    "-in".to_owned(),
                    cross.clone(),
                ],
            },
            breaker: Breaker::Commands {
                breaks: format!(
                    "/usr/bin/openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
                     -nodes -keyout /dev/null -subj /CN=ending -days 30 -out {ending} \
                     2>/dev/null && mount --bind {ending} {cross}"
                ),
                mends: format!("umount {cross} && rm -f {ending}"),
            },
        },
    ]
}

/// That the browser is told the instance's root and every organisation's
/// authority, for the project's domain alone, where the image carries it:
/// its managed policy as the trust module writes it.
fn browsed(config: &Config) -> Option<Expectation> {
    // A certificate that does not read refuses the build in the trust
    // module, saying it, before any claim is asked: no claim to make.
    let policy = browser_policy(config).ok()??;
    let line = config
        .authorities
        .first()
        .map(|authority| authority.entered.line);
    Some(Expectation {
        id: "trust:browser_told".to_owned(),
        level: Level::One,
        origin: Origin::in_the_project("authorities", line),
        check: Check::FileEquals {
            path: BROWSER_POLICY.to_owned(),
            content: policy.trim().to_owned(),
        },
        breaker: Breaker::OfItsKind,
    })
}
