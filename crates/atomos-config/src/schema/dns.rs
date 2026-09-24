// SPDX-License-Identifier: Apache-2.0

//! Where this machine asks about names it does not serve.
//!
//! A machine that only *joins* networks needs nothing here: it is told where
//! to ask by whoever runs the network it joined. A machine that **serves** one
//! answers for the names on it and has to ask somebody about everything else,
//! and who that is belongs to the operator rather than to this project — it is
//! their network, their contract and, often, their regulator.
//!
//! So this is a field, deliberately, where the assignment of hardware in
//! [Q-034](../../../../docs/QUESTIONS.md) is not: one is the operator's
//! business and the other is the machine's.
//!
//! **Two of them, never one.** A resolver is a single point of failure that
//! takes every name with it when it goes, and the failure looks like "the
//! internet is broken" rather than like a resolver being down. Two is not a
//! recommendation here; a list with one entry is refused.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// How many resolvers a machine that serves DNS needs.
///
/// Not a minimum that could be raised by configuration: it is the number below
/// which the answer stops being an answer.
pub const RESILIENT: usize = 2;

/// Where queries go that this machine cannot answer itself.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    /// The resolvers to forward to, in the order they are asked. At least
    /// [`RESILIENT`] of them.
    pub upstream: Vec<Spanned<String>>,
}

/// Check the block on its own terms.
///
/// Whether a machine needs one at all is coherence, and lives in
/// [`crate::coherence`].
///
/// # Errors
///
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, dns: &Dns) -> Result<(), ConfigError> {
    if dns.upstream.len() < RESILIENT {
        // An empty list has no line of its own, so the error points at the
        // block's own first line where there is one.
        let location = dns
            .upstream
            .first()
            .map_or(crate::error::Location { line: 0, column: 0 }, |first| {
                at(first)
            });
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: "dns.upstream".to_owned(),
            problem: format!(
                "{} resolver(s), which is not resilience",
                dns.upstream.len()
            ),
            expected: format!("at least {RESILIENT}"),
            found: format!("{}", dns.upstream.len()),
            remedy: "one resolver is a single point of failure that takes every name with it, \
                     and the failure looks like the internet being broken rather than like a \
                     resolver being down"
                .to_owned(),
        }
        .at());
    }

    for resolver in &dns.upstream {
        validate_one(path, resolver)?;
    }
    Ok(())
}

/// An address, and one a query could actually go to.
fn validate_one(path: &str, resolver: &Spanned<String>) -> Result<(), ConfigError> {
    let refuse = |problem: &str, remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(resolver),
            field: "dns.upstream".to_owned(),
            problem: problem.to_owned(),
            expected: "an IPv4 address a query can be sent to, such as 9.9.9.9".to_owned(),
            found: format!("{:?}", resolver.value),
            remedy: remedy.to_owned(),
        }
        .at())
    };

    let Some(octets) = super::networks::parse_octets(&resolver.value) else {
        return refuse(
            "not an IPv4 address",
            "a name would need a resolver to look up, which is what this is for. IPv6 is off \
             as a stack, so this is an IPv4 address",
        );
    };

    match octets {
        // Asking ourselves is a loop, and the symptom is a machine where every
        // query times out rather than fails.
        [127, ..] => refuse(
            "the loopback address, which is this machine",
            "a machine that forwards to itself answers nothing; name the resolver the queries \
             should actually reach",
        ),
        [0, ..] => refuse(
            "not an address a query can be sent to",
            "0.0.0.0 means \"this host\" or \"any\", depending on who is asked, and neither is a \
             resolver",
        ),
        // 224/4 upwards: multicast and the reserved range above it, plus the
        // broadcast address itself.
        [first, ..] if first >= 224 => refuse(
            "a multicast or reserved address",
            "a resolver is one machine; an address that means \"many\" or \"none\" is not one",
        ),
        _ => Ok(()),
    }
}
