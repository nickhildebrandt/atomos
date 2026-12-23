// SPDX-License-Identifier: Apache-2.0

//! What a machine of a project trusts of its own (round 15): the internal
//! CA's root, among the authorities every client on the machine reads.
//!
//! Made only where the root was there to give it: a root not made yet is a
//! warning, `instance-root-not-made`, and an image that trusts nothing of the
//! instance's -- not a claim that fails.

use atomos_test_world::claim::Argv;

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::project::Trust;
use crate::schema::Config;

/// That the internal CA's root is among the authorities the machine trusts,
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
    let origin = || Origin::in_the_project("machines.name", Some(trust.entered.line));
    let aside = "/run/atomos-instance.crt";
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
            // bundle holds it.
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
            breaker: Breaker::Commands {
                breaks: format!(
                    "mv {} {aside} && /usr/sbin/update-ca-certificates --fresh",
                    Trust::FILE
                ),
                mends: format!(
                    "mv {aside} {} && /usr/sbin/update-ca-certificates --fresh",
                    Trust::FILE
                ),
            },
        },
        // That the root lasts longer than the issuing machine's keyring
        // begins to say it ends (Q-162): what fails from that day on every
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
            },
        },
    ]
}
