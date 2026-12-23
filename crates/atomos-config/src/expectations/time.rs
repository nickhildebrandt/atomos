// SPDX-License-Identifier: Apache-2.0

//! The clock, claimed where it is kept and where it is served.
//!
//! Time has no field: a machine that runs a network keeps it with chrony and
//! serves it there, every other machine keeps it with the time service,
//! `atomos-time` (decision 0207) -- never both, as two clients disciplining
//! one clock fight over it -- so what is claimed follows from the roles.
//!
//! Where the time service keeps it, the clock is **kept**: the service
//! says what it knows (`atomos-time status`), and chrony is no unit of the
//! machine's. The steerer holds `CAP_SYS_TIME` and nothing else, the
//! synchronising process no capability at all, each read from the kernel's
//! account of the running process. Where anything can set the clock, it is
//! **synchronised** -- from sources that met the quorum, as the service
//! says -- and `time-sync.target` was reached once the kernel said so, by
//! the waiter. A router of its networks is asked first, by name, and has
//! answered; a virtual machine on KVM reads its hypervisor's clock.
//!
//! Where chrony keeps it, the clock is **kept** -- chrony runs under the drop-in that confines it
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
//!
//! A virtual machine reads its hypervisor's clock, where that is KVM (round
//! 16, M5.7): chrony reads it, and answers for it, and the two claims above
//! let it be the source the clock follows -- it, by the name chrony gives
//! it, where the unit handed it to chrony, and nothing else unproven.

use super::{
    Breaker, CertFrom, Check, Expectation, Level, Origin, Section, Speaks, TlsFrom,
    dropped_in_sections,
};
use crate::schema::Config;
use crate::schema::networks::{Fixed, Role};
use crate::schema::time::{
    CONFIGURATION, HYPERVISOR_CLOCK, HYPERVISOR_CLOCK_REFID, HYPERVISOR_CLOCK_UNIT, PROGRAM,
    STATUS, STEERER_UNIT, SYNCHRONISER_UNIT, WAITER_UNIT,
};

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
    if !crate::schema::time::serves(config) {
        return kept_by_the_time_service(config);
    }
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
            network
                .address
                .value
                .fixed()
                .map(Fixed::host)
                .map(|address| Expectation {
                    // Every client refused, and the configuration read again.
                    breaker: Breaker::Commands {
                        breaks: "chronyc deny all".to_owned(),
                        mends: "systemctl restart chrony.service".to_owned(),
                    },
                    id: format!("time:answers/{}", network.name.value),
                    level: Level::Three,
                    origin: Origin::declared("networks.role", network.role.defined.line()),
                    check: Check::ClockAnswers {
                        address: address.to_string(),
                    },
                })
        });
    // UDP 323, as the kernel lists every socket bound to it -- in hex, after
    // the address -- for IPv4 and IPv6: there is none.
    let closed = Expectation {
        // A socket on the port after all: the test daemon's own listener, in
        // a unit of its own.
        breaker: Breaker::Commands {
            breaks: format!(
                "systemd-run --quiet --unit=atomos-broken-cmdport {} listen 127.0.0.1 udp/323",
                super::reading::TESTD
            ),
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
    [kept, closed, one_keeper(SYNCHRONISER_UNIT)]
        .into_iter()
        .chain([authenticated(config), dated(config)])
        .chain(synchronised(config))
        .chain(hypervisor_clock(config))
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
    use crate::schema::time::{NTS_KE, certified_names, served_name};
    if certified_names(config).is_none() {
        return Vec::new();
    }
    let runs: Vec<&crate::schema::networks::Network> = config
        .networks
        .iter()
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
                        valid_for: None,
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
                        speaks: Speaks::Nts,
                    }),
                },
            ])
        })
        .flatten()
        .collect();
    // Served on a network it runs, as certified_names says: one at least.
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
        let origin = Origin::in_the_project("machines.name", Some(runs.entered.line));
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

/// Where the clock comes from: the servers the project's block names, or atomos's own.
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
    Origin::in_the_project("time.servers", Some(line))
}

/// No source that has not proven who it is may set the clock, where the
/// servers speak NTS: one chrony holds unauthenticated is one it may not
/// select. Broken by a word read after the machine's own, which lets chrony
/// select what it likes, and a server that proves nothing.
fn authenticated(config: &Config) -> Expectation {
    // Each source it would select unproven, said -- but the hypervisor's
    // clock, on a virtual machine where the unit handed it to chrony: a
    // reference clock is no NTP source, proves nothing over NTS, and
    // `authselectmode require` leaves it selectable (chrony.conf(5)). It
    // alone, by the name chrony gives it; an NTP server unproven still fails.
    let (exempt, unless, spared) = if guest(config).is_some() {
        (
            format!("exempt=; [ -e {HYPERVISOR_CLOCK} ] && exempt={HYPERVISOR_CLOCK_REFID}; "),
            " -v exempt=\"$exempt\"",
            " && $2 != exempt",
        )
    } else {
        (String::new(), "", "")
    };
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "printf 'authselectmode ignore\\nserver 192.0.2.1 iburst\\n' > {LAST_WORD} && \
                 systemctl restart chrony.service"
            ),
            mends: format!("rm {LAST_WORD} && systemctl restart chrony.service"),
        },
        id: "time:authenticated".to_owned(),
        level: Level::Three,
        origin: source(config),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "{exempt}{SELECTDATA} | awk -F,{unless} 'NF > 9 && $3 != \"Y\" && $9 != \"N\"\
                     {spared} {{ print \"selectable, and proves nothing: \" $0; found = 1 }} END \
                     {{ exit found }}'"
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
    crate::schema::time::reached(config)?;
    // On a virtual machine where the unit handed chrony the hypervisor's
    // clock, that clock may be the one followed: preferred, it is, once the
    // servers' votes agree with it. It alone, by the name chrony gives it;
    // and broken with the servers, taken out of the selection beside them.
    let (chosen, followed, breaker) = if guest(config).is_some() {
        let handed = format!("[ ! -e {HYPERVISOR_CLOCK} ] ||");
        (
            format!(
                "followed='^\\*,[^,]*,Y,'; [ -e {HYPERVISOR_CLOCK} ] && \
                 followed='^\\*,([^,]*,Y|{HYPERVISOR_CLOCK_REFID},N),'; "
            ),
            "-E \"$followed\"",
            Breaker::Commands {
                breaks: format!(
                    "chronyc offline && {{ {handed} chronyc selectopts {HYPERVISOR_CLOCK_REFID} \
                     +noselect; }} && chronyc reselect"
                ),
                mends: format!(
                    "{{ {handed} chronyc selectopts {HYPERVISOR_CLOCK_REFID} -noselect; }} && \
                     chronyc online"
                ),
            },
        )
    } else {
        (
            String::new(),
            "'^\\*,[^,]*,Y,'",
            Breaker::Commands {
                breaks: "chronyc offline && chronyc reselect".to_owned(),
                mends: "chronyc online".to_owned(),
            },
        )
    };
    Some(Expectation {
        breaker,
        id: "time:synchronised".to_owned(),
        level: Level::Four,
        origin: source(config),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                // And, where it follows none, what each source is to
                // chrony, in the order it lists them -- its state, `?`
                // unreachable, `M` too few answers, `x` a falseticker and
                // `d` too far among them; its reach, which answers came, in
                // octal; the interval its offset lies in, in seconds; and
                // the frequency and skew of its samples, in parts per
                // million, where a source whose clock moved under it shows
                // as one far from every other: why none agree, on one line.
                format!(
                    "{chosen}{SELECTDATA} | grep -q {followed} || {{ printf 'follows none: states %s, \
                     reach %s, intervals %s, frequencies %s, skews %s\\n' \
                     \"$(printf '%s\\n' \"$said\" | cut -d, -f1 | tr -d '\\n')\" \
                     \"$(chronyc -c -n sources | cut -d, -f6 | paste -s -d ' ')\" \
                     \"$(printf '%s\\n' \"$said\" | cut -d, -f8,9 | tr , : | paste -s -d ' ')\" \
                     \"$(chronyc -c -n sourcestats | cut -d, -f5 | paste -s -d ' ')\" \
                     \"$(chronyc -c -n sourcestats | cut -d, -f6 | paste -s -d ' ')\"; exit 1; }}"
                ),
            ],
        },
    })
}

/// Where the machine is built to read its hypervisor's clock -- a virtual
/// machine, which reads it where the hypervisor is KVM -- the line of
/// `target` that says so.
fn guest(config: &Config) -> Option<Origin> {
    let target = &config.target;
    crate::schema::time::reads_the_hypervisor_clock(config)
        .then(|| Origin::declared("target", target.defined.line()))
}

/// chrony reads the hypervisor's clock, on a virtual machine whose
/// hypervisor is KVM (round 16, M5.7): a reference clock by the name chrony
/// gives it, which answered one of its last eight readings. Anywhere else --
/// the same image on another hypervisor, or a machine systemd takes for
/// hardware -- the unit that hands it to chrony is skipped by its condition.
/// Broken by that unit started where it would not have been, and failing: on
/// KVM and anywhere else alike its claim no longer holds, as chrony, started
/// again, has no clock of the hypervisor's to read.
fn hypervisor_clock(config: &Config) -> Option<Expectation> {
    let origin = guest(config)?;
    let unit = HYPERVISOR_CLOCK_UNIT;
    let chrony = "systemctl restart chrony.service";
    Some(Expectation {
        breaker: dropped_in_sections(
            unit,
            &[
                (Section::Unit, "ConditionVirtualization=\n"),
                (Section::Service, "ExecStart=\nExecStart=/bin/false\n"),
            ],
            Some((
                &format!("{{ systemctl restart {unit} || true; }} && {chrony}"),
                &format!("systemctl restart {unit} && {chrony}"),
            )),
        ),
        id: "time:hypervisor_clock".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                // The reference clock, `#`, its state, its name, its
                // stratum, how often it is polled, and its reach, in octal:
                // one reading of the last eight at least. What chrony said
                // of every source where it is not so.
                format!(
                    "[ \"$(systemd-detect-virt --vm)\" != kvm ] && [ \"$(systemctl show \
                     --property=ConditionResult --value {unit})\" = no ] && exit 0; \
                     said=$(chronyc -c -n sources) && printf '%s\\n' \"$said\" | grep -qE \
                     '^#,[^,]*,{HYPERVISOR_CLOCK_REFID},[0-9]+,-?[0-9]+,[0-7]*[1-7][0-7]*,' || \
                     {{ printf 'reads no clock of the hypervisor:\\n%s\\n' \"$said\"; exit 1; }}"
                ),
            ],
        },
    })
}

/// What the time service says it knows, in `$said` -- and, where it cannot
/// say, why, and the claim failed.
fn status() -> String {
    format!("said=$({PROGRAM} status 2>&1) || {{ printf '%s\\n' \"$said\"; exit 1; }}; ")
}

/// The capability sets of `unit`'s main process, as the kernel keeps them,
/// each held to `held` -- the one that is not printed -- or the claim
/// failed where the unit runs no process.
fn capabilities(unit: &str, held: &str) -> String {
    format!(
        "pid=$(systemctl show -P MainPID {unit}); [ \"${{pid:-0}}\" -gt 0 ] || \
         {{ echo '{unit} runs no process'; exit 1; }}; awk '/^Cap(Inh|Prm|Eff|Bnd|Amb):/ && \
         $2 != \"{held}\" {{ print; found = 1 }} END {{ exit found }}' /proc/$pid/status"
    )
}

/// `CAP_SYS_TIME` alone, as `/proc/<pid>/status` writes a capability set:
/// bit 25.
const SET_CLOCK_ALONE: &str = "0000000002000000";

/// No capability at all.
const NONE_AT_ALL: &str = "0000000000000000";

/// The steerer started again over a drop-in of a breaker's, or without it:
/// it starts once a boot (decision 0207), which `reset-failed` forgets --
/// and the synchronising process with it, whose connection to the steerer
/// that ends.
const STEERER_AGAIN: &str = "systemctl reset-failed atomos-time-steer.service && systemctl \
                             restart atomos-time-steer.service atomos-time.service";

/// The synchronising process started again, over a drop-in or without.
const SYNCHRONISER_AGAIN: &str = "systemctl restart atomos-time.service";

/// The claims of a machine whose clock the time service keeps (decision
/// 0207): what it says, its two processes' privileges, the one keeper, and
/// -- where anything can set the clock -- the clock synchronised and
/// `time-sync.target` reached by the waiter; a router of its networks asked
/// first and answering, and a virtual machine's hypervisor clock read.
fn kept_by_the_time_service(config: &Config) -> Vec<Expectation> {
    let mut out = vec![
        Expectation {
            // Stopped, and its record taken away with it: the directory
            // outlives the process, as the steerer's socket is in it.
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {SYNCHRONISER_UNIT} && rm -f {STATUS}"),
                mends: format!("systemctl start {SYNCHRONISER_UNIT}"),
            },
            id: "time:kept".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("time"),
            check: sh(format!("{}printf '%s\\n' \"$said\"", status())),
        },
        one_keeper("chrony.service"),
        Expectation {
            breaker: dropped_in_sections(
                STEERER_UNIT,
                &[(
                    Section::Service,
                    "CapabilityBoundingSet=CAP_NET_RAW\nAmbientCapabilities=CAP_NET_RAW\n",
                )],
                Some((STEERER_AGAIN, STEERER_AGAIN)),
            ),
            id: "time:steerer_alone".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("time"),
            check: sh(capabilities(STEERER_UNIT, SET_CLOCK_ALONE)),
        },
        Expectation {
            breaker: dropped_in_sections(
                SYNCHRONISER_UNIT,
                &[(Section::Service, "CapabilityBoundingSet=CAP_NET_RAW\n")],
                Some((SYNCHRONISER_AGAIN, SYNCHRONISER_AGAIN)),
            ),
            id: "time:synchroniser_unprivileged".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("time"),
            check: sh(capabilities(SYNCHRONISER_UNIT, NONE_AT_ALL)),
        },
    ];
    out.extend(synchronised_by_the_time_service(config));
    out.extend(hypervisor_read_by_the_time_service(config));
    out.extend(routers_asked_first(config));
    out
}

/// Never two keepers of one clock (decision 0207): the other keeper's
/// unit, `absent`, is no unit of the machine's -- chrony's where the time
/// service keeps the clock, the time service's synchronising process where
/// chrony does. Broken by a unit of that name laid under `/run`, which the
/// image never carries.
fn one_keeper(absent: &str) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "printf '[Service]\\nExecStart=/bin/true\\n' > /run/systemd/system/{absent} && \
                 systemctl daemon-reload"
            ),
            mends: format!("rm /run/systemd/system/{absent} && systemctl daemon-reload"),
        },
        id: "time:one_keeper".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("time"),
        check: sh(format!(
            "state=$(systemctl show -P LoadState {absent}) && [ \"$state\" = not-found ] || \
             {{ echo \"{absent} is $state\"; exit 1; }}"
        )),
    }
}

/// A script `sh -c` runs.
fn sh(script: String) -> Check {
    Check::CommandSucceeds {
        argv: vec!["sh".to_owned(), "-c".to_owned(), script],
    }
}

/// Where anything can set the clock (`settable`): the time service says it
/// is synchronised, and the waiter reached `time-sync.target` -- nothing
/// elsewhere.
fn synchronised_by_the_time_service(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    if !crate::schema::time::settable(config) {
        return out;
    }
    // Every source out of its reach: no network, and on a virtual
    // machine no device -- the hypervisor's clock among them.
    let cut = if guest(config).is_some() {
        "IPAddressDeny=any\nDeviceAllow=\n"
    } else {
        "IPAddressDeny=any\n"
    };
    out.push(Expectation {
        breaker: dropped_in_sections(
            SYNCHRONISER_UNIT,
            &[(Section::Service, cut)],
            Some((SYNCHRONISER_AGAIN, SYNCHRONISER_AGAIN)),
        ),
        id: "time:synchronised".to_owned(),
        level: Level::Four,
        origin: source(config),
        check: sh(format!(
            "{}printf '%s\\n' \"$said\" | grep -qx 'synchronised yes' || \
             {{ printf '%s\\n' \"$said\"; exit 1; }}",
            status()
        )),
    });
    out.push(Expectation {
        breaker: dropped_in_sections(
            WAITER_UNIT,
            &[(Section::Service, "ExecStart=\nExecStart=/bin/false\n")],
            Some((
                &format!("{{ systemctl restart {WAITER_UNIT} || true; }}"),
                &format!("systemctl restart {WAITER_UNIT}"),
            )),
        ),
        id: "time:sync_target".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("time"),
        check: sh(format!(
            "for property in 'ActiveState time-sync.target active' \
             'ActiveState {WAITER_UNIT} active' 'Result {WAITER_UNIT} success'; do \
             set -- $property; said=$(systemctl show -P \"$1\" \"$2\"); [ \"$said\" = \"$3\" ] || \
             {{ echo \"$1 of $2 is $said\"; exit 1; }}; done; systemctl show -P Before \
             {WAITER_UNIT} | tr ' ' '\\n' | grep -qx time-sync.target || \
             {{ echo '{WAITER_UNIT} is not before time-sync.target'; exit 1; }}"
        )),
    });
    out
}

/// On a virtual machine (from `target`), the time service reads the
/// hypervisor's clock where that is KVM.
fn hypervisor_read_by_the_time_service(config: &Config) -> Option<Expectation> {
    let origin = guest(config)?;
    Some(Expectation {
        breaker: dropped_in_sections(
            SYNCHRONISER_UNIT,
            &[(Section::Service, "DeviceAllow=\n")],
            Some((SYNCHRONISER_AGAIN, SYNCHRONISER_AGAIN)),
        ),
        id: "time:hypervisor_clock".to_owned(),
        level: Level::Three,
        origin,
        // On KVM alone: elsewhere there is no clock of it to read.
        check: sh(format!(
            "[ \"$(systemd-detect-virt --vm)\" != kvm ] && exit 0; {}printf '%s\\n' \
             \"$said\" | grep -qE '^source hypervisor kvm (agreeing|outvoted|unsynchronised) ' \
             || {{ printf 'reads no clock of the hypervisor:\\n%s\\n' \"$said\"; exit 1; }}",
            status()
        )),
    })
}

/// The clock of each machine of its project that runs a network this one
/// is on, where it serves NTS (Q-243), as the time service asks it: first,
/// by its name there -- and answering, synchronised or not, a router booted
/// beside it being disturbed while it is tested.
fn routers_asked_first(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for network in &config.networks {
        let Some(runs) = network.named_by.as_ref() else {
            continue;
        };
        let Some(clock) = runs.clock.as_deref() else {
            continue;
        };
        let origin = Origin::in_the_project("machines.name", Some(runs.entered.line));
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("time:router/{}", network.name.value),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: CONFIGURATION.to_owned(),
                needle: format!("\n  - name: {clock}\n    nearby: true\n"),
            },
        });
        let quoted_clock = super::quoted(clock);
        let denied = "/run/systemd/system.control/atomos-time.service.d/50-IPAddressDeny.conf";
        out.push(Expectation {
            // Its address refused to the synchronising process, by the
            // addresses its name comes to, each of them -- a name nothing
            // answers breaks nothing, and says so -- and allowed again.
            breaker: Breaker::Commands {
                breaks: format!(
                    "at=$(getent ahosts {quoted_clock} | cut -d ' ' -f 1 | sort -u | \
                     paste -s -d ' ') && [ -n \"$at\" ] || {{ echo 'no address answers for \
                     the router by its name'; exit 1; }}; systemctl set-property --runtime \
                     {SYNCHRONISER_UNIT} \"IPAddressDeny=$at\" && {SYNCHRONISER_AGAIN}"
                ),
                mends: format!("rm {denied} && systemctl daemon-reload && {SYNCHRONISER_AGAIN}"),
            },
            id: format!("time:router_reached/{}", network.name.value),
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    // The router by its name, `$0`, compared whole, in a
                    // state of a source that answered.
                    format!(
                        "{}printf '%s\\n' \"$said\" | awk -v name=\"$0\" '$1 == \"source\" && \
                         $2 == name && ($4 == \"agreeing\" || $4 == \"outvoted\" || $4 == \
                         \"unsynchronised\") {{ found = 1 }} END {{ exit !found }}' || \
                         {{ printf '%s\\n' \"$said\"; exit 1; }}",
                        status()
                    ),
                    clock.to_owned(),
                ],
            },
        });
    }
    out
}
