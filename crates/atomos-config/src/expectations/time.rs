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
//!
//! What the clock follows is asked of chrony too (Q-150). On a machine whose
//! servers speak NTS, no source that has not proven who it is may set the
//! clock: chrony's own list of what it may select from, read for a source it
//! holds unauthenticated and would select anyway. And a machine with a way to
//! its servers -- a network it joins, or servers its configuration names --
//! follows one that proved who it is: the source chrony selected, and that it
//! is authenticated. Over plain NTP, which the configuration has to say, only
//! that it follows one.

use super::{Breaker, CertFrom, Check, Expectation, Level, Origin, Speaks, TlsFrom};
use crate::schema::networks::parse_cidr;
use crate::schema::{Config, Role};

/// What chrony says it may select from, a source a line, comma-separated:
/// its state (`*` for the one the clock follows), its address, whether it is
/// authenticated (`Y` or `N`), the options configured and those in effect,
/// five each -- the first of them `N`, noselect. What it says when it cannot
/// say that is what a failure says.
const SELECTDATA: &str = "said=$(chronyc -c -n selectdata 2>&1) || { printf '%s\\n' \"$said\"; exit 1; }; \
     printf '%s\\n' \"$said\"";

/// Where a configuration file of chrony's is read last, and so what it says
/// stands: the directory the machine's own file names at its end.
const LAST_WORD: &str = "/etc/chrony/conf.d/99-atomos-broken.conf";

/// That the clock is kept, and answers where it is served.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let kept = Expectation {
        breaker: Breaker::Commands {
            breaks: "systemctl stop chrony.service".to_owned(),
            mends: super::started("chrony.service"),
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
        .hosts_networks()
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
    [kept, closed]
        .into_iter()
        .chain([authenticated(config), dated(config)])
        .chain(synchronised(config))
        .chain(over_nts(config))
        .chain(asked_first(config))
        .chain(served)
        .collect()
}

/// Where this machine serves NTS (Q-263): on each network it runs, the port
/// its keys are agreed on serves a certificate for its name there that the
/// instance's root vouches for -- asked from that network, as a client there
/// asks -- and chrony is told to serve with what the keyring issues it.
fn over_nts(config: &Config) -> Vec<Expectation> {
    use crate::schema::time::{NTS_KE, served_name, served_names};
    if served_names(config).is_none() {
        return Vec::new();
    }
    let runs: Vec<&crate::schema::Network> = config
        .hosts_networks()
        .filter(|network| network.role.value == Role::Provider)
        .collect();
    let mut out: Vec<Expectation> = runs
        .iter()
        .filter_map(|network| {
            let name = served_name(config, network)?;
            let (on, origin) = (
                &network.name.value,
                Origin::declared("networks.role", network.role.defined.line()),
            );
            Some([
                Expectation {
                    breaker: Breaker::OfItsKind,
                    id: format!("time:nts/{on}"),
                    level: Level::Four,
                    origin: origin.clone(),
                    check: Check::Certified(CertFrom {
                        network: on.clone(),
                        on: on.clone(),
                        name: name.clone(),
                        port: NTS_KE,
                        answered: true,
                    }),
                },
                // And what it shows a client there, held as every TLS server
                // of the machine's is (Q-249).
                Expectation {
                    breaker: Breaker::OfItsKind,
                    id: format!("time:nts_audited/{on}"),
                    level: Level::Four,
                    origin,
                    check: Check::TlsAudited(TlsFrom {
                        network: on.clone(),
                        on: on.clone(),
                        name,
                        port: NTS_KE,
                        public: false,
                        speaks: Speaks::Bare,
                    }),
                },
            ])
        })
        .flatten()
        .collect();
    // Served on a network it runs, as served_names says: one at least.
    out.extend(runs.first().map(|first| Expectation {
        breaker: Breaker::OfItsKind,
        id: "time:nts_given".to_owned(),
        level: Level::One,
        origin: Origin::declared("networks.role", first.role.defined.line()),
        check: Check::FileContains {
            path: "/etc/chrony/chrony.conf".to_owned(),
            needle: "\nntsservercert /run/credentials/chrony.service/nts.pem\n".to_owned(),
        },
    }));
    out
}

/// The clock of each machine of its project that runs a network this one is
/// on, where it serves NTS (Q-243): asked first, over NTS, by its name there
/// -- from the project's entry of that machine. That the clock follows a
/// source that proved who it is is `time:synchronised`'s.
fn asked_first(config: &Config) -> Vec<Expectation> {
    let mut out: Vec<Expectation> = Vec::new();
    for network in &config.networks {
        let Some(runs) = network.named_by.as_ref() else {
            continue;
        };
        // Each provider names the machine on one network alone, and by
        // its own name: no clock is asked for twice.
        let Some(clock) = runs.clock.as_deref() else {
            continue;
        };
        let mut origin = Origin::declared("machines.name", runs.entered.line);
        origin.in_project = true;
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("time:router/{}", network.name.value),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: "/etc/chrony/chrony.conf".to_owned(),
                needle: format!("\nserver {clock} iburst nts prefer minpoll 4\n"),
            },
        });
        // And chrony has reached it over NTS: a synchronised clock that
        // answered one of the last eight requests, which only an
        // authenticated answer counts for -- whether chrony selects it at
        // a moment is its own to weigh, and a router booted beside it is
        // disturbed while it is tested.
        out.push(Expectation {
            // The source taken away, by the address its name comes to, and
            // given back as chrony reads its file again.
            breaker: Breaker::Commands {
                breaks: format!(
                    "chronyc delete \"$(getent ahostsv4 {} | head -n 1 | cut -d ' ' -f 1)\"",
                    super::quoted(clock)
                ),
                mends: "systemctl restart chrony.service".to_owned(),
            },
            id: format!("time:router_reached/{}", network.name.value),
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    // What chrony said of every source, where it is not
                    // so: the state it gives the router is the answer.
                    "said=$(chronyc -c -N sources; chronyc -c -N authdata) && printf '%s\\n' \
                     \"$said\" | grep -qE \"^\\^,[^,]*,$0,[1-9][0-9]*,-?[0-9]+,[0-7]*[1-7][0-7]*,\" \
                     || { printf '%s\\n' \"$said\"; exit 1; }"
                        .to_owned(),
                    clock.to_owned(),
                ],
            },
        });
    }
    out
}

/// The time servers this machine keeps time from, where it has a way to
/// them: for atomos's own, on the internet, the network it marks public; for
/// those its configuration names, an address on any network it has, and a
/// name through the network it marks public too -- a name is asked of the
/// world's resolvers, which only that network reaches. None on a machine with
/// a way to none: a network it joins but does not mark public carries no
/// default route.
pub(crate) fn reached(config: &Config) -> Option<Vec<&str>> {
    let public = config
        .networks
        .iter()
        .any(|network| network.marked_public().is_some());
    // The clock of the machine that runs a network it is on, on that
    // network, whatever else it reaches (Q-243).
    let routers = crate::schema::time::routers(config);
    let others: Vec<&str> = match &config.time {
        None if public => crate::schema::time::SERVERS.to_vec(),
        None => Vec::new(),
        Some(time) => time
            .value
            .servers
            .iter()
            .map(|server| server.value.as_str())
            .filter(|server| {
                if crate::schema::networks::parse_octets(server).is_some() {
                    !config.networks.is_empty()
                } else {
                    public
                }
            })
            .collect(),
    };
    let reached: Vec<&str> = routers.into_iter().chain(others).collect();
    (!reached.is_empty()).then_some(reached)
}

/// Where the clock comes from: the servers the block names, or atomos's own.
fn source(config: &Config) -> Origin {
    let Some(time) = config.time.as_ref() else {
        return Origin::defaulted("time.servers");
    };
    // The block's own line where it names none, which level one refuses.
    let line = time
        .value
        .servers
        .first()
        .map_or(time.defined.line(), |server| server.defined.line());
    Origin::declared("time.servers", line)
}

/// No source that has not proven who it is may set the clock, where the
/// servers speak NTS: one chrony holds unauthenticated is one it may not
/// select. Broken by a word read after the machine's own, which lets chrony
/// select what it likes, and a server that proves nothing.
fn authenticated(config: &Config) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "printf 'authselectmode ignore\\nserver 192.0.2.1 iburst\\n' > {LAST_WORD} && \
                 systemctl reset-failed chrony.service && systemctl restart chrony.service"
            ),
            mends: format!(
                "rm {LAST_WORD} && systemctl reset-failed chrony.service && systemctl restart \
                 chrony.service"
            ),
        },
        id: "time:authenticated".to_owned(),
        level: Level::Three,
        origin: source(config),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                // Each source it would select unproven, said.
                format!(
                    "{SELECTDATA} | awk -F, 'NF > 9 && $3 != \"Y\" && $9 != \"N\" {{ print \
                     \"selectable, and proves nothing: \" $0; found = 1 }} END {{ exit found }}'"
                ),
            ],
        },
    }
}

/// Over NTS, the first update -- and only the first -- checks a server's
/// certificate in full but its dates (Q-244): a clock far behind at boot is
/// set, and every update after it checks the dates again. Written, as chrony
/// says nothing of it once it has read it.
fn dated(config: &Config) -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id: "time:dates_after_the_first".to_owned(),
        level: Level::One,
        origin: source(config),
        check: Check::FileContains {
            path: "/etc/chrony/chrony.conf".to_owned(),
            needle: "\nnocerttimecheck 1\n".to_owned(),
        },
    }
}

/// The clock follows a server, on a machine with a way to one (`reached`).
/// One that proved who it is,
/// where they speak NTS. Broken by taking every source offline, which leaves
/// chrony nothing to follow.
fn synchronised(config: &Config) -> Option<Expectation> {
    reached(config)?;
    let followed = "'^\\*,[^,]*,Y,'";
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: "chronyc offline && chronyc reselect".to_owned(),
            mends: "chronyc online".to_owned(),
        },
        id: "time:synchronised".to_owned(),
        level: Level::Four,
        origin: source(config),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                // And, where it follows none, what each source is to
                // chrony -- its state, `?` unreachable and `M` too few
                // answers among them -- and its reach, which answers came,
                // in octal: short enough to be read whole in a report.
                format!(
                    "{SELECTDATA} | grep -q {followed} || {{ printf 'follows none: states %s, \
                     reach %s\\n' \"$(printf '%s\\n' \"$said\" | cut -d, -f1 | tr -d '\\n')\" \
                     \"$(chronyc -c -n sources | cut -d, -f6 | tr '\\n' ' ')\"; exit 1; }}"
                ),
            ],
        },
    })
}
