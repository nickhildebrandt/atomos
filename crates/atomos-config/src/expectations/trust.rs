// SPDX-License-Identifier: Apache-2.0

//! What a machine of a project trusts of its own (round 15): the internal
//! CA's root, among the authorities every client on the machine reads.
//!
//! Made only where the root was there to give it: a root not made yet is a
//! warning, `instance-root-not-made`, and an image that trusts nothing of the
//! instance's -- not a claim that fails.

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::project::Trust;
use crate::schema::Config;

pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some((trust, root)) = config
        .trust
        .as_ref()
        .and_then(|trust| Some((trust, trust.root.as_deref()?)))
    else {
        return Vec::new();
    };
    // From the project's entry of the first machine that serves a site of
    // the internal CA: a line of the project file.
    let origin = || {
        let mut origin = Origin::declared("machines.name", trust.entered.line);
        origin.in_project = true;
        origin
    };
    let aside = "/run/atomos-instance.crt";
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
                argv: vec![
                    "/usr/bin/openssl".to_owned(),
                    "verify".to_owned(),
                    "-CAfile".to_owned(),
                    Trust::BUNDLE.to_owned(),
                    Trust::FILE.to_owned(),
                ],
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
    ]
}
