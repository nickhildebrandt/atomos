// SPDX-License-Identifier: Apache-2.0

//! The clock, claimed where it is kept and where it is served.
//!
//! Time has no field: every machine keeps it with chrony, and serves it on the
//! networks it runs, so what is claimed follows from the roles. The clock is
//! **kept** on every machine -- chrony runs under the drop-in that confines it
//! and answers the program that drives it, over the socket it makes for that
//! -- and it **answers** a time request on its address on every network this
//! machine serves (Q-091). Whether it answers *from* that network is the port
//! claims' question, asked from there. And no account but root drives it:
//! nothing on the machine holds chrony's command port, which every account
//! could reach (§12e, the time module's page).

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::networks::parse_cidr;
use crate::schema::{Config, Role};

/// That the clock is kept, and answers where it is served.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let kept = Expectation {
        breaker: Breaker::Commands {
            breaks: "systemctl stop chrony.service".to_owned(),
            mends: "systemctl start chrony.service".to_owned(),
        },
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
                // Every client refused, and the configuration read again.
                breaker: Breaker::Commands {
                    breaks: "chronyc deny all".to_owned(),
                    mends: "systemctl restart chrony.service".to_owned(),
                },
                id: format!("time:answers/{}", network.name.value),
                level: Level::Three,
                origin: Origin::declared("networks.role", network.role.defined.line()),
                check: Check::ClockAnswers {
                    address: std::net::Ipv4Addr::from(octets).to_string(),
                },
            })
        });
    // UDP 323, as the kernel lists every socket bound to it -- in hex, after
    // the address -- for IPv4 and IPv6: there is none.
    let closed = Expectation {
        // A socket on the port after all: the test daemon's own listener, in
        // a unit of its own.
        breaker: Breaker::Commands {
            breaks: "systemd-run --quiet --unit=atomos-broken-cmdport \
                     /usr/lib/atomos/atomos-testd listen 127.0.0.1 udp/323"
                .to_owned(),
            mends: "systemctl stop atomos-broken-cmdport.service".to_owned(),
        },
        id: "time:command_closed".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("time"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "! grep -q ':0143 ' /proc/net/udp /proc/net/udp6".to_owned(),
            ],
        },
    };
    [kept, closed].into_iter().chain(served).collect()
}
