// SPDX-License-Identifier: Apache-2.0

//! What a machine of a project applies of the project's declared
//! cryptographic exceptions (decision 0066 as amended,
//! D-20261227-2253-12): each one a line of the machine's file of them, which
//! every client of the machine's reads -- the server or the site it names,
//! and what it allows there. Nothing where the project declares none.

use atomos_cryptography::tls::EXCEPTIONS;

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::expectations::subjects::Id;
use crate::schema::Config;

/// For each declared exception, that the machine's file names it, and
/// what it allows.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for (exception, (name, server)) in config
        .cryptographic_exceptions
        .iter()
        .filter_map(|exception| Some((exception, exception.named()?)))
    {
        // The project's field, and the word of the machine's file.
        let (field, kind) = if server {
            ("cryptographic_exceptions.server", "server")
        } else {
            ("cryptographic_exceptions.served", "site")
        };
        let named = format!("{kind} {} ", name.value);
        out.push(Expectation {
            id: Id::of(format!("cryptography:excepted/{kind}/{}", name.value)),
            level: Level::One,
            origin: Origin::in_the_project(field, Some(crate::schema::at(name))),
            check: Check::FileContains {
                path: EXCEPTIONS.to_owned(),
                needle: format!("\n{named}"),
            },
            breaker: Breaker::OfItsKind,
        });
        out.push(Expectation {
            id: Id::of(format!("cryptography:allows/{kind}/{}", name.value)),
            level: Level::One,
            origin: Origin::in_the_project(
                "cryptographic_exceptions.allows",
                Some(crate::schema::at(&exception.allows)),
            ),
            check: Check::FileContains {
                path: EXCEPTIONS.to_owned(),
                needle: format!("\n{named}{}\n", exception.allows.value.allowance().word()),
            },
            breaker: Breaker::OfItsKind,
        });
    }
    out
}
