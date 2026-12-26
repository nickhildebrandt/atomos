// SPDX-License-Identifier: Apache-2.0

//! The clock, claimed where it is kept and where it is served.
//!
//! Time has no field: every machine keeps its clock with the time service,
//! `atomos-time` (decision 0207), and a machine that runs a network serves
//! it there with `atomos-time serve` (roadmap M5.155) -- so what is claimed
//! follows from the roles.
//!
//! Everywhere the clock is **kept**: the service says what it knows
//! (`atomos-time status`). The steerer holds `CAP_SYS_TIME` and nothing
//! else, the synchronising process no capability at all, each read from the
//! kernel's account of the running process. Where anything can set the
//! clock, it is **synchronised** -- from sources that met the quorum, as the
//! service says -- and `time-sync.target` was reached once the kernel said
//! so, by the waiter. A router of its networks is asked first, by name, and
//! has answered; a virtual machine on KVM reads its hypervisor's clock.
//!
//! Where the machine serves time, the clock **answers** a time request on
//! its address on every network this machine serves (Q-091) -- whether it
//! answers *from* that network is the port claims' question, asked from
//! there -- and the server holds no capability at all. Where it serves NTS
//! (Q-263), the port its keys are agreed on serves a certificate for its
//! name there that the instance's root vouches for, held as every TLS
//! server of the machine's is (Q-249), and the keyring's table issues it;
//! and the clock a client there is served over NTS is authenticated and
//! true, the alarm where the clock keeps no time (RFC 8915, RFC 5905).

use super::{
    Breaker, CertFrom, Check, Expectation, Level, Origin, Section, Speaks, TlsFrom,
    dropped_in_sections,
};
use crate::schema::Config;
use crate::schema::networks::{Fixed, Role};
use crate::schema::time::{
    CONFIGURATION, PROGRAM, SERVER_SOCKET, SERVER_TABLE, SERVER_UNIT, STEERER_ACCOUNT,
    STEERER_UNIT, SYNCHRONISED_TARGET, SYNCHRONISED_WAITER_UNIT, SYNCHRONISER_SOCKET,
    SYNCHRONISER_UNIT, WAITER_UNIT,
};

/// That the clock is kept, and answers where it is served.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = kept_by_the_time_service(config);
    if crate::schema::time::serves(config) {
        out.extend(served(config));
        out.extend(over_nts(config));
    }
    out
}

/// The server and its sockets started again, over a drop-in of a
/// breaker's or without it.
const SERVER_AGAIN: &str = "systemctl restart atomos-time-serve.socket atomos-time-serve.service";

/// Where the machine serves time: on every network it runs, its clock
/// answers a time request on its address there; and the server holds no
/// capability at all, every set of its process empty.
fn served(config: &Config) -> Vec<Expectation> {
    // A network this machine runs has an address with a prefix; validation
    // refuses one that has not, so there is always one to ask.
    let mut out: Vec<Expectation> = config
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
                    // Its sockets and the server stopped: nothing is bound to the
                    // port, and nothing answers there.
                    breaker: Breaker::Commands {
                        breaks: format!("systemctl stop {SERVER_SOCKET} {SERVER_UNIT}"),
                        mends: format!("systemctl start {SERVER_SOCKET} {SERVER_UNIT}"),
                    },
                    id: format!("time:answers/{}", network.name.value),
                    level: Level::Three,
                    origin: Origin::declared("networks.role", network.role.defined.line()),
                    check: Check::ClockAnswers {
                        address: address.to_string(),
                    },
                })
        })
        .collect();
    out.push(Expectation {
        breaker: dropped_in_sections(
            SERVER_UNIT,
            &[(Section::Service, "CapabilityBoundingSet=CAP_NET_RAW\n")],
            Some((SERVER_AGAIN, SERVER_AGAIN)),
        ),
        id: "time:server_unprivileged".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("time"),
        check: Check::UnitCapabilities {
            unit: SERVER_UNIT.to_owned(),
            held: NONE_AT_ALL,
        },
    });
    out
}

/// Where this machine serves NTS (Q-263): on each network it runs, the port
/// its keys are agreed on serves a certificate for its name there that the
/// instance's root vouches for -- asked from that network, as a client there
/// asks -- and the clock served over it authenticated and true; and the
/// keyring's table issues the server its certificate.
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
                    origin: origin.clone(),
                    check: Check::TlsAudited(TlsFrom {
                        network: on.clone(),
                        on: on.clone(),
                        name: name.clone(),
                        port: NTS_KE,
                        speaks: Speaks::Nts,
                    }),
                },
                // And the clock itself, served over NTS to a client there:
                // authenticated and true. The synchronising process stopped
                // with its socket, the server's watch of its interface ends
                // and finds no service to ask again: it keeps no time to
                // serve and answers with the alarm.
                Expectation {
                    breaker: Breaker::Commands {
                        breaks: synchroniser_stopped(),
                        mends: synchroniser_started(),
                    },
                    id: format!("time:nts_served/{on}"),
                    level: Level::Four,
                    origin,
                    check: Check::NtsServed {
                        network: on.clone(),
                        name,
                        port: NTS_KE,
                    },
                },
            ])
        })
        .flatten()
        .collect();
    // Served on a network it runs, as certified_names says: one at least --
    // issued from the machine's own intermediate, the one its build had
    // the project's root issue it (Q-485), and from no other authority.
    out.extend(runs.first().map(|first| Expectation {
        breaker: Breaker::OfItsKind,
        id: "time:nts_given".to_owned(),
        level: Level::One,
        origin: Origin::declared("networks.role", first.role.defined.line()),
        check: Check::FileContains {
            path: SERVER_TABLE.to_owned(),
            needle: format!(
                "\nissue\t{SERVER_UNIT}\tnts.pem\tnts.key\t{}\t",
                crate::schema::vault::issuing_entry(&config.name.value)
            ),
        },
    }));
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

/// Where the machine is built to read its hypervisor's clock -- a virtual
/// machine, which reads it where the hypervisor is KVM -- the line of
/// `target` that says so.
fn guest(config: &Config) -> Option<Origin> {
    let target = &config.target;
    crate::schema::time::reads_the_hypervisor_clock(config)
        .then(|| Origin::declared("target", target.defined.line()))
}

/// The synchronising process stopped for good, with the socket its
/// interface is at: stopped alone, the next question of its interface
/// would start it again (socket activation).
fn synchroniser_stopped() -> String {
    format!("systemctl stop {SYNCHRONISER_SOCKET} {SYNCHRONISER_UNIT}")
}

/// And started again, its socket first.
fn synchroniser_started() -> String {
    format!("systemctl start {SYNCHRONISER_SOCKET} {SYNCHRONISER_UNIT}")
}

/// What the time service says it knows over its interface
/// (`de.ts13.atomos.Time`'s `Status`, printed by `atomos-time status`), in
/// `$said` -- and, where it cannot say, why, and the claim failed.
fn status() -> String {
    format!("said=$({PROGRAM} status 2>&1) || {{ printf '%s\\n' \"$said\"; exit 1; }}; ")
}

/// `CAP_SYS_TIME` alone: bit 25 (capabilities(7)).
const SET_CLOCK_ALONE: u64 = 1 << 25;

/// No capability at all.
const NONE_AT_ALL: u64 = 0;

/// The steerer started again over a drop-in of a breaker's, or without it:
/// it starts once a boot (decision 0207), which `reset-failed` forgets --
/// and the synchronising process with it, whose connection to the steerer
/// that ends.
const STEERER_AGAIN: &str = "systemctl reset-failed atomos-time-steer.service && systemctl \
                             restart atomos-time-steer.service atomos-time.service";

/// The synchronising process started again, over a drop-in or without.
const SYNCHRONISER_AGAIN: &str = "systemctl restart atomos-time.service";

/// The steerer's account, as the running machine's user database names it
/// (decision 0317) -- the number the journal's retention takes the clock's
/// records by, part of the image and asked of nobody (decision 0295): the
/// test daemon names the user ID the account's name leads to, and fails
/// where the database names nobody of it or lists another name beside
/// (`atomos-testd account`). Broken by the account's line in `/etc/passwd`
/// moved to the number beside it, the account's files put back after.
fn steerer_numbered() -> Expectation {
    let number = crate::accounts::derived(STEERER_ACCOUNT, crate::accounts::SERVICES);
    Expectation {
        // By sed, which the image carries, as the users' breakers remove
        // an account.
        breaker: super::users::accounts(&format!(
            "sed -i 's/^{STEERER_ACCOUNT}:x:{number}:/{STEERER_ACCOUNT}:x:{}:/' /etc/passwd",
            number + 1
        )),
        id: "time:steerer_numbered".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("time"),
        check: Check::CommandOutputContains {
            argv: vec![
                super::reading::TESTD.to_owned(),
                "account".to_owned(),
                number.to_string(),
            ],
            needle: format!("{STEERER_ACCOUNT} system listed\n"),
        },
    }
}

/// The claims of every machine, whose clock the time service keeps
/// (decision 0207): what it says, its two processes' privileges, the
/// steerer's account at its number, and --
/// where anything can set the clock -- the clock synchronised and
/// `time-sync.target` reached by the waiter; a router of its networks asked
/// first and answering, and a virtual machine's hypervisor clock read.
fn kept_by_the_time_service(config: &Config) -> Vec<Expectation> {
    let mut out = vec![
        Expectation {
            // Stopped with its socket, which would start it again at the
            // claim's own question: nothing answers at its interface.
            breaker: Breaker::Commands {
                breaks: synchroniser_stopped(),
                mends: synchroniser_started(),
            },
            id: "time:kept".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("time"),
            check: sh(format!("{}printf '%s\\n' \"$said\"", status())),
        },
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
            check: Check::UnitCapabilities {
                unit: STEERER_UNIT.to_owned(),
                held: SET_CLOCK_ALONE,
            },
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
            check: Check::UnitCapabilities {
                unit: SYNCHRONISER_UNIT.to_owned(),
                held: NONE_AT_ALL,
            },
        },
    ];
    out.push(steerer_numbered());
    out.extend(synchronised_by_the_time_service(config));
    out.extend(hypervisor_read_by_the_time_service(config));
    out.extend(routers_asked_first(config));
    out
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
            "{}printf '%s\\n' \"$said\" | grep -qx 'clock synchronised' || \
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
    out.push(synchronised_target());
    out
}

/// How long the mend of `time:synchronised_target` waits, in seconds, for
/// what the target it reaches again starts: the raise of the minimum, done
/// at the boot, runs again -- the TPM read, its counter at the day already
/// -- in seconds where the clock is set and the TPM answers.
const SETTLED: u32 = 60;

/// What the mend of `time:synchronised_target` waits for after its waiter
/// is started again: [`SYNCHRONISED_TARGET`] active, and none of the
/// units it wants with a job queued or still `activating` -- each second
/// asked again, [`SETTLED`] seconds at most, then the unit still starting
/// said and the mend failed. So that nothing the target starts again -- the
/// raise of the minimum and its TPM's reads among it -- still runs as the
/// next claim, or its breaker, begins.
fn settled() -> String {
    format!(
        "i=0; busy=-; while [ -n \"$busy\" ]; do busy=; \
         [ \"$(systemctl show -P ActiveState {SYNCHRONISED_TARGET})\" = active ] || \
         busy={SYNCHRONISED_TARGET}; \
         for unit in $(systemctl show -P Wants {SYNCHRONISED_TARGET}); do \
         [ -z \"$(systemctl show -P Job \"$unit\")\" ] && \
         [ \"$(systemctl show -P ActiveState \"$unit\")\" != activating ] || busy=$unit; \
         done; [ -z \"$busy\" ] || [ $i -lt {SETTLED} ] || break; \
         [ -z \"$busy\" ] || sleep 1; i=$((i + 1)); done; \
         [ -z \"$busy\" ] || {{ echo \"$busy still starting after {SETTLED} s\"; false; }}"
    )
}

/// Where anything can set the clock: the target of the clock synchronised
/// reached -- by its waiter, [`SYNCHRONISED_WAITER_UNIT`], whose success
/// starts it, as the time service said the clock synchronised -- and the
/// waiter ended well; what is to happen once the clock is set, the
/// minimum's raise among it, is started by it. Broken by the waiter
/// stopped -- killed, where it still waits, which is no success and reaches
/// nothing -- and the target stopped; mended by the waiter started again,
/// which the time service tells the clock synchronised at once: it ends
/// well and its success reaches the target -- starting again what the
/// target wants that is not active: not the raise of the minimum, which
/// stays active once it ran, but a raise its condition skipped, which then
/// reads the TPM. The mend waits until what it started settled
/// ([`settled`]), so that a breaker after it that touches the TPM never
/// races it.
fn synchronised_target() -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "systemctl stop {SYNCHRONISED_WAITER_UNIT} && systemctl stop {SYNCHRONISED_TARGET}"
            ),
            mends: format!(
                "systemctl start {SYNCHRONISED_WAITER_UNIT} && {{ {}; }}",
                settled()
            ),
        },
        id: "time:synchronised_target".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("time"),
        check: sh(format!(
            "for property in 'ActiveState {SYNCHRONISED_TARGET} active' \
             'ActiveState {SYNCHRONISED_WAITER_UNIT} inactive' \
             'Result {SYNCHRONISED_WAITER_UNIT} success'; do set -- $property; \
             said=$(systemctl show -P \"$1\" \"$2\"); [ \"$said\" = \"$3\" ] || \
             {{ echo \"$1 of $2 is $said\"; exit 1; }}; done"
        )),
    }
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
        // On KVM alone: elsewhere there is no clock of it to read, which is
        // what it says there -- not that one is read.
        check: sh(format!(
            "[ \"$(systemd-detect-virt --vm)\" != kvm ] && {{ echo 'no hypervisor clock here: \
             the machine runs on no KVM'; exit 0; }}; {}printf '%s\\n' \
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
            check: Check::TimeSourceAnswers {
                name: clock.to_owned(),
            },
        });
    }
    out
}
