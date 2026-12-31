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
    Breaker, CertFrom, Check, Expectation, Level, Origin, Outcome, Section, Stopped,
    dropped_in_sections,
};
use crate::schema::Config;
use crate::schema::networks::{Fixed, Served};
use crate::schema::time::{
    PROGRAM, SERVER_SOCKET, SERVER_UNIT, STATUS, STEERER_UNIT, SYNCHRONISED_TARGET,
    SYNCHRONISER_UNIT, WAITER_AT_MOST, WAITER_UNIT, server_table,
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
        .filter(|network| network.serves(Served::Ntp))
        .filter_map(|network| {
            network
                .address
                .value
                .fixed()
                .map(Fixed::host)
                .map(|address| Expectation {
                    // Its sockets and the server stopped: nothing is bound to the
                    // port, and the kernel turns the request away.
                    breaker: Breaker::Stopped(Stopped::units(
                        [SERVER_SOCKET, SERVER_UNIT],
                        Outcome::Refused,
                    )),
                    id: format!("time:answers/{}", network.name.value),
                    level: Level::Three,
                    origin: Origin::placed("networks.role", &network.role),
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
        check: sh(capabilities(SERVER_UNIT, NONE_AT_ALL)),
    });
    out
}

/// Whether the project declares an exception for the site `name`, which
/// lets a client of a classical key agreement in (D-20261227-2253-12).
fn excepted(config: &Config, name: &str) -> bool {
    config
        .cryptographic_exceptions
        .iter()
        .filter(|exception| exception.served.is_some())
        .filter_map(crate::schema::cryptography::CryptographicException::host)
        .any(|site| site.eq_ignore_ascii_case(name))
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
        .filter(|network| network.serves(Served::Ntp))
        .collect();
    let mut out: Vec<Expectation> = runs
        .iter()
        .filter_map(|network| {
            let name = served_name(config, network)?;
            let (on, origin) = (
                &network.name.value,
                Origin::placed("networks.role", &network.role),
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
                        excepted: excepted(config, &name),
                    }),
                },
                // And the clock itself, served over NTS to a client there:
                // authenticated and true. The synchronising process stopped
                // and its record gone, the server keeps no time to serve
                // and answers with the alarm.
                Expectation {
                    breaker: Breaker::Stopped(
                        Stopped::units([SYNCHRONISER_UNIT], Outcome::Otherwise)
                            .then(format!("rm -f {STATUS}")),
                    ),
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
        origin: Origin::placed("networks.role", &first.role),
        check: Check::FileContains {
            path: server_table(),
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
    let at = time
        .value
        .servers
        .first()
        .map_or_else(|| crate::schema::at(time), crate::schema::at);
    Origin::in_the_project("time.servers", Some(at))
}

/// Where the machine is built to read its hypervisor's clock -- a virtual
/// machine, which reads it where the hypervisor is KVM -- the line of
/// `target` that says so.
fn guest(config: &Config) -> Option<Origin> {
    let target = &config.target;
    crate::schema::time::reads_the_hypervisor_clock(config)
        .then(|| Origin::placed("target", target))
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

/// The claims of every machine, whose clock the time service keeps
/// (decision 0207): what it says, its two processes' privileges, and --
/// where anything can set the clock -- the clock synchronised and
/// `time-sync.target` reached by the waiter, each asked once the boot's
/// wait for the clock is over ([`after_the_clock`]); a router of its
/// networks asked first and answering, and a virtual machine's hypervisor
/// clock read.
fn kept_by_the_time_service(config: &Config) -> Vec<Expectation> {
    let mut out = vec![
        Expectation {
            // Stopped, and its record taken away with it: the directory
            // outlives the process, as the steerer's socket is in it.
            breaker: Breaker::Stopped(
                Stopped::units([SYNCHRONISER_UNIT], Outcome::Otherwise)
                    .then(format!("rm -f {STATUS}")),
            ),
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

/// `claim`, asked once the boot's wait for the clock ([`WAITER_UNIT`]) is
/// over, as its manager says it, [`WAITER_AT_MOST`] seconds at most: a
/// machine whose uplink is leased after its claims are first asked sets its
/// clock only then, and what the clock holds back -- a certificate checked
/// by it, a timer on the calendar -- is judged once, on the event it needs,
/// never held only as the settling asked it again (QA's protection matrix
/// on 1e482aeb1c7). Where nothing can set the clock ([`settable`]) there
/// is no wait, and no waiter: `claim` alone, asked at once.
///
/// [`settable`]: crate::schema::time::settable
pub(super) fn after_the_clock(config: &Config, claim: Check) -> Check {
    if !crate::schema::time::settable(config) {
        return claim;
    }
    Check::OnceStarted {
        unit: WAITER_UNIT.to_owned(),
        within: WAITER_AT_MOST,
        claim: Box::new(claim),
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
        check: after_the_clock(
            config,
            sh(format!(
                "{}printf '%s\\n' \"$said\" | grep -qx 'synchronised yes' || \
             {{ printf '%s\\n' \"$said\"; exit 1; }}",
                status()
            )),
        ),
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
        check: after_the_clock(
            config,
            sh(format!(
                "for property in 'ActiveState time-sync.target active' \
             'ActiveState {WAITER_UNIT} active' 'Result {WAITER_UNIT} success'; do \
             set -- $property; said=$(systemctl show -P \"$1\" \"$2\"); [ \"$said\" = \"$3\" ] || \
             {{ echo \"$1 of $2 is $said\"; exit 1; }}; done; systemctl show -P Before \
             {WAITER_UNIT} | tr ' ' '\\n' | grep -qx time-sync.target || \
             {{ echo '{WAITER_UNIT} is not before time-sync.target'; exit 1; }}"
            )),
        ),
    });
    out.push(synchronised_target(config));
    out
}

/// The path unit that reaches [`SYNCHRONISED_TARGET`] as the time service
/// marks the clock synchronised.
const SYNCHRONISED_PATH: &str = "atomos-time-synchronised.path";

/// How long the mend of `time:synchronised_target` waits, in seconds, for
/// what the target it reaches again starts: the raise of the minimum, done
/// at the boot, runs again -- the TPM read, its counter at the day already
/// -- in seconds where the clock is set and the TPM answers.
const SETTLED: u32 = 60;

/// What the mend of `time:synchronised_target` waits for after the path
/// unit is started again: [`SYNCHRONISED_TARGET`] active, and none of the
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
/// reached -- by its path unit, as the time service marked the clock
/// synchronised -- and its path unit done with its watch; what is to happen
/// once the clock is set, the minimum's raise among it, is started by it.
/// Broken by the path unit watching a file nobody makes, the target stopped
/// and the path unit started again; mended by the drop-in taken away and the
/// path unit started again, which finds the mark there and reaches the
/// target at once -- starting again what it wants that is not active: not
/// the raise of the minimum, which stays active once it ran, but a raise
/// its condition skipped, which then reads the TPM. The mend waits until
/// what it started settled ([`settled`]), so that a breaker after it that
/// touches the TPM never races it. Asked once the boot's wait for the clock
/// is over, and the target's own start where the mark queued it.
fn synchronised_target(config: &Config) -> Expectation {
    let restarted =
        format!("systemctl stop {SYNCHRONISED_TARGET} && systemctl restart {SYNCHRONISED_PATH}");
    Expectation {
        breaker: dropped_in_sections(
            SYNCHRONISED_PATH,
            &[(
                Section::Path,
                "PathExists=\nPathExists=/run/atomos-time/never-made\n",
            )],
            Some((
                &restarted,
                &format!(
                    "systemctl restart {SYNCHRONISED_PATH} && {{ {}; }}",
                    settled()
                ),
            )),
        ),
        id: "time:synchronised_target".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("time"),
        // The target asked once its own start, where the mark queued it,
        // is over too.
        check: after_the_clock(
            config,
            Check::OnceStarted {
                unit: SYNCHRONISED_TARGET.to_owned(),
                within: WAITER_AT_MOST,
                claim: Box::new(sh(format!(
                    "for property in 'ActiveState {SYNCHRONISED_TARGET} active' \
                 'SubState {SYNCHRONISED_PATH} running'; do set -- $property; \
                 said=$(systemctl show -P \"$1\" \"$2\"); [ \"$said\" = \"$3\" ] || \
                 {{ echo \"$1 of $2 is $said\"; exit 1; }}; done"
                ))),
            },
        ),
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
        let origin = Origin::in_the_project("machines.name", Some(runs.entered));
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("time:router/{}", network.name.value),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: atomos_time_interface::CONFIGURATION.to_owned(),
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
                outcome: Outcome::Otherwise,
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

/// A TLS server, asked from a network as a client meets it: what
/// [`Check::TlsAudited`] asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFrom {
    /// The logical network to ask from.
    pub network: String,
    /// The network whose address of this machine is asked.
    pub on: String,
    /// The name its certificate is to be for, which the client names.
    pub name: String,
    /// The port it is asked on.
    pub port: u16,
    /// What it speaks once the handshake is made.
    pub speaks: Speaks,
    /// Whether the project declares an exception for the name
    /// (`cryptographic_exceptions`, `served:`), which lets a client of a
    /// classical key agreement in (D-20261227-2253-12): the server reads it
    /// from its machine's file, and the auditor, on a machine of its own, is
    /// told it here.
    pub excepted: bool,
}

/// What a TLS server speaks once its handshake is made, which decides how a
/// client meets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speaks {
    /// The keys of a clock: the NTS key exchange of `atomos-time serve`
    /// (RFC 8915), met by its handshake alone -- ALPN `ntske/1`, without
    /// which it answers no client -- its key agreed as every TLS server's of
    /// the machine's, in the hybrid where the client offers it (decision
    /// 0066).
    Nts,
    /// The router's resolver over TLS on port 853 (Q-634, RFC 7858), served
    /// by `atomos-resolver-tls`: met as its clients meet it, `dot` offered by
    /// ALPN, its key agreed as every TLS server's of the machine's.
    Dot,
}

impl Speaks {
    /// How the wire writes it: `nts`, `dot`.
    #[must_use]
    pub fn written(self) -> &'static str {
        match self {
            Self::Nts => "nts",
            Self::Dot => "dot",
        }
    }
}

#[cfg(test)]
mod tests {
    /// Verifies: REQ-ARG-17. Technique: partition (the one command line
    /// the claims run the service with). Oracle: specification (the words
    /// the claims write; atomos-time's own tests read the golden by its
    /// tree as its `status`).
    #[test]
    fn the_status_the_claims_ask_is_held_for_the_time_service_s_tree() {
        let script = super::status();
        let (line, _) = script
            .split_once("$(")
            .and_then(|(_, rest)| rest.split_once(" 2>&1)"))
            .unwrap_or_else(|| panic!("no command in {script}"));
        let words: Vec<&str> = line.split(' ').collect();
        assert_eq!(words.first(), Some(&super::PROGRAM), "{script}");
        assert_eq!(words.get(1), Some(&"status"), "{script}");
        atomos_testkit::command_line::held_starts(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
            atomos_programs::TIME.name,
            "status",
            &[words[1..]
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<String>>()],
        );
    }
}
