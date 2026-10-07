// SPDX-License-Identifier: Apache-2.0

//! The clock, claimed where it is kept and where it is served.
//!
//! Time has no field: every machine keeps it with chrony, and serves it on the
//! networks it runs, so what is claimed follows from the roles. The clock is
//! **kept** on every machine -- chrony runs under the drop-in that confines it
//! and answers the program that drives it, over the socket it makes for that
//! -- and it **answers** a time request on its address on every network this
//! machine serves (Q-091). Whether it answers *from* that network is the port
//! claims' question, asked from there.

use super::{Check, Expectation, Level, Origin};
use crate::schema::networks::parse_cidr;
use crate::schema::{Config, Role};

/// That the clock is kept, and answers where it is served.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let kept = Expectation {
        id: "time:kept".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("time"),
        check: Check::CommandSucceeds {
            argv: vec!["chronyc".to_owned(), "-n".to_owned(), "tracking".to_owned()],
        },
    };
    // A network this machine runs has an address with a prefix; validation
    // refuses one that has not, so there is always one to ask.
    let served = config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .filter_map(|network| {
            parse_cidr(&network.address.value).map(|(octets, _)| Expectation {
                id: format!("time:answers/{}", network.name.value),
                level: Level::Three,
                origin: Origin::declared("networks.role", network.role.defined.line()),
                check: Check::ClockAnswers {
                    address: std::net::Ipv4Addr::from(octets).to_string(),
                },
            })
        });
    std::iter::once(kept).chain(served).collect()
}
