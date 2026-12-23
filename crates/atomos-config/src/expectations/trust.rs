// SPDX-License-Identifier: Apache-2.0

//! What a machine of a project trusts of its own (round 15): the project's
//! CA root, among the authorities every client on the machine reads.
//!
//! Made only where the root was there to give it: a root not made yet is a
//! warning, `instance-root-not-made`, and an image that trusts nothing of the
//! instance's -- not a claim that fails.

use atomos_test_world::claim::Argv;

use super::{Breaker, Check, Expectation, Level, Origin, Outcome};
use crate::project::Trust;
use crate::schema::Config;

/// That the project's CA root is among the authorities the machine trusts,
/// where the project made one to give it; nothing where it did not.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some((trust, root)) = config
        .trust
        .as_ref()
        .and_then(|trust| Some((trust, trust.root.as_deref()?)))
    else {
        return Vec::new();
    };
    // From the project's entry of the first machine that serves its clock
    // over NTS by the internal CA: a line of the project file.
    let origin = || Origin::in_the_project("machines.name", Some(trust.entered));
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
                argv: Argv::new(
                    "/usr/bin/openssl".to_owned(),
                    vec![
                        "verify".to_owned(),
                        "-CAfile".to_owned(),
                        Trust::BUNDLE.to_owned(),
                        Trust::FILE.to_owned(),
                    ],
                ),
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
                argv: Argv::new(
                    "/usr/bin/openssl".to_owned(),
                    vec![
                        "x509".to_owned(),
                        "-noout".to_owned(),
                        "-checkend".to_owned(),
                        (Trust::WARNED_DAYS * 24 * 60 * 60).to_string(),
                        "-in".to_owned(),
                        Trust::FILE.to_owned(),
                    ],
                ),
            },
            breaker: Breaker::Commands {
                breaks: format!(
                    "/usr/bin/openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
                     -nodes -keyout /dev/null -subj /CN=ending -days 30 -out {ending} \
                     2>/dev/null && mount --bind {ending} {}",
                    Trust::FILE
                ),
                mends: format!("umount {} && rm -f {ending}", Trust::FILE),
                outcome: Outcome::Otherwise,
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
/// breaking: the script fails, and says where. The claim meets another
/// answer: `openssl verify` failing.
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
        outcome: Outcome::Otherwise,
    }
}
