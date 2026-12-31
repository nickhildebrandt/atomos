// SPDX-License-Identifier: Apache-2.0

//! What a machine of a project applies of the project's declared
//! cryptographic exceptions over TLS (decision 0066 as amended,
//! D-20261227-2253-12): each one a line of the machine's file of them, which
//! every client of TLS of the machine's reads -- the server or the site it
//! names, and what it allows there. Nothing where the project declares
//! none; an exception over SSH is the SSH client's (`ssh:client`).

use atomos_cryptography::tls::EXCEPTIONS;

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::Config;
use crate::schema::cryptography::Over;

/// For each declared exception over TLS, that the machine's file names its
/// host, and what it allows.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for (exception, (name, server), host) in config
        .cryptographic_exceptions
        .iter()
        .filter(|exception| exception.over() == Some(Over::Tls))
        .filter_map(|exception| Some((exception, exception.named()?, exception.host()?)))
    {
        // The project's field, and the word of the machine's file.
        let (field, kind) = if server {
            ("cryptographic_exceptions.server", "server")
        } else {
            ("cryptographic_exceptions.served", "site")
        };
        let named = format!("{kind} {host} ");
        out.push(Expectation {
            id: format!("cryptography:excepted/{kind}/{host}"),
            level: Level::One,
            origin: Origin::in_the_project(field, Some(crate::schema::at(name))),
            check: Check::FileContains {
                path: EXCEPTIONS.to_owned(),
                needle: format!("\n{named}"),
            },
            breaker: Breaker::OfItsKind,
        });
        out.push(Expectation {
            id: format!("cryptography:allows/{kind}/{host}"),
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
