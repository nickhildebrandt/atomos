// SPDX-License-Identifier: Apache-2.0

//! The clock: the servers a machine follows and the one it serves -- the
//! time service's claims on every machine (decision 0207), and its
//! server's where the machine serves time (roadmap M5.155).

use std::fmt::Write as _;

use atomos_config::expectations::{Breaker, Check, Level, Stopped};
use atomos_config::schema::time::PROGRAM;
use atomos_test_world::answer::Outcome;

use super::common::claims::{claims, claims_on};
use super::common::places::written;
use super::{COHERENT, HOME, check_of};

/// The project blocks of a router that provides `lan` and nothing else.
const LAN: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: \
                   192.168.10.0/24\n";

/// A router of [`LAN`]'s, alone on it.
const LAN_ROUTER: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                          provider\n";

/// A project of one network, on which the internet is.
const OUTSIDE: &str = "networks:\n  - name: external\n    internet: exposed\n";

/// A machine of [`OUTSIDE`]'s, on that network alone, which serves no time:
/// the time service keeps its clock, from atomos's servers.
const OUT_THERE: &str = "networks:\n  - network: external\n";

#[test]
fn a_router_whose_instance_has_no_domain_is_claimed_to_serve_no_nts() {
    // Equivalence class of the serving machine with no domain, which
    // coherence refuses (a provider names its instance's domain) and the
    // derivation holds on its own all the same: no CA vouches for a name of
    // its (Q-278), so it is claimed to answer its network and never to serve
    // NTS there.
    let mut config = super::common::projects::on(LAN, LAN_ROUTER)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    let served: Vec<String> = atomos_config::expectations::derive(&config)
        .into_iter()
        .map(|expectation| expectation.id)
        .collect();
    assert!(served.contains(&"time:nts/lan".to_owned()), "{served:?}");
    config.domain = None;
    let ids: Vec<String> = atomos_config::expectations::derive(&config)
        .into_iter()
        .map(|expectation| expectation.id)
        .collect();
    assert!(ids.contains(&"time:answers/lan".to_owned()), "{ids:?}");
    assert!(!ids.iter().any(|id| id.starts_with("time:nts")), "{ids:?}");
}

#[test]
fn the_clock_is_kept_everywhere_and_answers_where_it_is_served() {
    // Every machine keeps time; a machine that runs a network serves it, and
    // is asked for it on its own address there -- without the prefix, which
    // is how a client addresses it (Q-091).
    let minimal = claims("");
    let ids: Vec<&str> = minimal
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert!(ids.contains(&"time:kept"), "{ids:?}");
    assert!(
        !ids.iter()
            .any(|id| id.starts_with("time:answers") || *id == "time:server_unprivileged"),
        "{ids:?}"
    );

    let gateway = claims_on(HOME, COHERENT);
    let answers: Vec<_> = gateway
        .iter()
        .filter(|expectation| expectation.id.starts_with("time:answers/"))
        .collect();
    assert_eq!(
        answers.len(),
        1,
        "one served network, one claim: {answers:?}"
    );
    assert_eq!(answers[0].id, "time:answers/private");
    assert_eq!(answers[0].level, Level::Three);
    assert_eq!(
        answers[0].check,
        Check::ClockAnswers {
            address: "192.168.10.1".to_owned()
        }
    );
    // From the role that serves, at its value.
    assert_eq!(
        (answers[0].origin.field(), answers[0].origin.place()),
        (
            "networks.role",
            Some(written(COHERENT, "role:", "provider"))
        )
    );
    // Broken by the server's sockets and the server stopped: nothing is
    // bound to the port, and the kernel turns the request away; mended by
    // both started again.
    assert_eq!(
        answers[0].breaker,
        Breaker::Stopped(Stopped::units(
            ["atomos-time-serve.socket", "atomos-time-serve.service"],
            Outcome::Refused
        ))
    );
    // And the time service keeps the router's clock as every machine's.
    let ids: Vec<&str> = gateway.iter().map(|claim| claim.id.as_str()).collect();
    for id in [
        "time:kept",
        "time:steerer_alone",
        "time:synchroniser_unprivileged",
        "time:server_unprivileged",
    ] {
        assert!(ids.contains(&id), "{id}: {ids:?}");
    }
}

#[test]
fn the_clock_s_audit_is_told_whether_the_project_excepts_its_name() {
    // D-20261227-2253-12: the auditor stands on a machine of its own, so the
    // claim tells it whether the project's declared exception for the
    // server's name lets a client of a classical key agreement in. An
    // exception for a server of the world's of that name, or for another
    // site, does not.
    let audited = |exceptions: &str| {
        let config = super::common::projects::on(&format!("{LAN}{exceptions}"), LAN_ROUTER)
            .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
        match check_of(
            &atomos_config::expectations::derive(&config),
            "time:nts_audited/lan",
        ) {
            Check::TlsAudited(server) => server.excepted,
            other => panic!("{other:?}"),
        }
    };
    assert!(!audited(""));
    assert!(audited(
        "cryptographic_exceptions:\n  - served: gw.home.arpa\n    allows: classical_key_agreement\n"
    ));
    assert!(!audited(
        "cryptographic_exceptions:\n  - server: gw.home.arpa\n    allows: \
         classical_key_agreement\n  - served: time.home.arpa\n    allows: \
         classical_key_agreement\n"
    ));
}

#[test]
fn the_server_is_issued_its_certificate_where_it_serves_nts() {
    // Q-263: on a network it runs, under the instance's domain, the port its
    // keys are agreed on serves a certificate for its name there, and the
    // keyring's table issues the server that certificate and its key, from
    // the machine's own intermediate (Q-485).
    let router = claims_on(LAN, LAN_ROUTER);
    assert_eq!(
        check_of(&router, "time:nts_given"),
        Check::FileContains {
            path: "/etc/atomos/credentials.d/atomos-time-serve".to_owned(),
            needle: "\nissue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw\t"
                .to_owned(),
        }
    );
    let ids: Vec<&str> = router.iter().map(|claim| claim.id.as_str()).collect();
    for id in ["time:nts/lan", "time:nts_audited/lan"] {
        assert!(ids.contains(&id), "{id}: {ids:?}");
    }
    // Each of the role that serves NTS on the network, at its value.
    let role = Some(written(LAN_ROUTER, "role:", "provider"));
    for id in ["time:nts_given", "time:nts/lan", "time:nts_audited/lan"] {
        let origin = &router
            .iter()
            .find(|claim| claim.id == id)
            .expect("claimed")
            .origin;
        assert_eq!(
            (origin.field(), origin.place()),
            ("networks.role", role),
            "{id}"
        );
    }
    let Check::Certified(certified) = check_of(&router, "time:nts/lan") else {
        panic!("a certificate asked for");
    };
    assert_eq!(
        (certified.name.as_str(), certified.port),
        ("gw.home.arpa", 4460)
    );
    // And the clock served over NTS to a client there, broken by the
    // synchronising process stopped with its socket: the server's watch of
    // its interface ends, it keeps no time, and answers with the alarm.
    let served = router
        .iter()
        .find(|claim| claim.id == "time:nts_served/lan")
        .expect("claimed");
    assert_eq!(served.level, Level::Four);
    assert_eq!(
        served.check,
        Check::NtsServed {
            network: "lan".to_owned(),
            name: "gw.home.arpa".to_owned(),
            port: 4460,
        }
    );
    assert_eq!(
        served.breaker,
        Breaker::Stopped(Stopped::units(
            ["atomos-time.socket", "atomos-time.service"],
            Outcome::Otherwise
        ))
    );
    // A router whose vault the TPM opens serves NTS all the same: every
    // vault opens at boot (decision 0258), so the keyring issues the
    // server its certificate there too.
    let sealed = claims_on(
        LAN,
        &LAN_ROUTER.replace("unlock: passphrase", "unlock: tpm"),
    );
    assert!(
        sealed.iter().any(|claim| claim.id == "time:nts_served/lan"),
        "{:?}",
        sealed.iter().map(|claim| &claim.id).collect::<Vec<_>>()
    );
}

#[test]
fn the_clock_can_be_set_where_a_server_is_reached_or_a_hypervisor_reads_it() {
    // What the updater waits for the clock by, and what the claims of the
    // minimum hold a machine to (decisions 0078 and 0098): a time server
    // it has a way to, or on a virtual machine its hypervisor's clock.
    let settable = |blocks: &str, source: &str| {
        let config = atomos_config::recommended::on(blocks, source).expect("it reads");
        (
            atomos_config::schema::time::settable(&config),
            atomos_config::schema::time::reached(&config).is_some(),
        )
    };
    // An installation that runs its network alone, or names a server by a
    // name the world's resolvers alone answer: nothing sets its clock.
    assert_eq!(settable(LAN, LAN_ROUTER), (false, false));
    assert_eq!(
        settable(
            &format!("{LAN}time:\n  servers: [clock.example.net]\n"),
            LAN_ROUTER
        ),
        (false, false)
    );
    // A server at an address on a network it has, or a way out to the
    // world's: set.
    assert_eq!(
        settable(
            &format!("{LAN}time:\n  servers: [192.168.10.5]\n"),
            LAN_ROUTER
        ),
        (true, true)
    );
    assert_eq!(settable(HOME, COHERENT), (true, true));
    // A virtual machine with no server: its hypervisor's clock may.
    assert_eq!(
        settable(LAN, &format!("{LAN_ROUTER}target: vm\n")),
        (true, false)
    );
}

/// Verifies: REQ-UPDATE-103. Technique: decision table over whether
/// anything can set the clock and whether versions are pushed. Oracle:
/// decisions 0160 and 0207 -- only authenticated time takes an entry of the
/// velocity brake's ledger away.
///
/// A machine pushed to whose clock nothing sets is told, as a finding held
/// until acknowledged, that its brake's evidence is kept without end; one
/// whose hypervisor's clock may set it, or that takes no pushes, is not.
#[test]
fn a_pushed_machine_whose_clock_nothing_sets_is_told_its_brake_s_evidence_is_kept_without_end() {
    let warned = |source: &str, pushed: bool| {
        let mut config = atomos_config::recommended::on(LAN, source).expect("it reads");
        if pushed {
            config.published = Some(atomos_config::schema::update::Published {
                project: "office".to_owned(),
                at: atomos_config::error::Location { line: 1, column: 1 },
                administrators: Vec::new(),
                brake: atomos_brake::limits::Limits::default(),
                entries: atomos_brake::kept::Kept::default(),
            });
            config.updates = atomos_config::project::image(
                "gw.atomos.yaml",
                "updates: { reachable_from: [lan] }\n",
            )
            .expect("it reads")
            .updates;
        }
        assert_eq!(config.receives_pushes(), pushed);
        atomos_config::caveats::derive(&config)
            .into_iter()
            .find(|warning| warning.id() == "brake-evidence-without-end")
    };
    let held = warned(LAN_ROUTER, true).expect("said");
    assert!(
        format!("{held:?}").contains("the ESP keeps every one of them without end"),
        "{held:?}"
    );
    assert!(warned(&format!("{LAN_ROUTER}target: vm\n"), true).is_none());
    assert!(warned(LAN_ROUTER, false).is_none());
}

/// `argv` with the time service, the kernel's account of a process and
/// what `systemctl` and `systemd-detect-virt` say each stood in for:
/// `atomos-time status` printing `status`, or failing where it is `None`;
/// `systemctl show -P <property> <unit>` printing what `shown` has for
/// the pair, `1` for a main PID; `/proc/<pid>/status` holding `process`.
/// Whether it succeeded, and what it printed.
fn with_the_time_service(
    argv: &[String],
    status: Option<&str>,
    shown: &[(&str, &str, &str)],
    process: &str,
    virtualisation: &str,
) -> (bool, String) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-time-claims-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    let program = at.join("atomos-time");
    let printed = at.join("status.said");
    std::fs::write(&printed, status.unwrap_or_default()).expect("written");
    atomos_testkit::executable::write(
        &program,
        match status {
            Some(_) => format!(
                "#!/bin/sh\n[ \"$1\" = status ] || exit 2\ncat '{}'\n",
                printed.display()
            ),
            None => "#!/bin/sh\necho 'no status of the time service' >&2\nexit 1\n".to_owned(),
        },
        0o755,
    );
    let mut answers =
        String::from("#!/bin/sh\n[ \"$1 $2\" = 'show -P' ] || exit 2\ncase \"$3 $4\" in\n");
    for (property, unit, value) in shown {
        let _ = writeln!(answers, "'{property} {unit}') echo '{value}';;");
    }
    answers.push_str("'MainPID '*) echo 1;;\n*) exit 3;;\nesac\n");
    atomos_testkit::executable::write(at.join("systemctl"), answers, 0o755);
    atomos_testkit::executable::write(
        at.join("systemd-detect-virt"),
        format!("#!/bin/sh\necho {virtualisation}\n"),
        0o755,
    );
    let kept = at.join("process");
    std::fs::write(&kept, process).expect("written");
    let argv: Vec<String> = argv
        .iter()
        .map(|word| {
            word.replace(PROGRAM, &program.display().to_string())
                .replace("/proc/$pid/status", &kept.display().to_string())
        })
        .collect();
    let ran = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
        .output()
        .expect("sh runs");
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
    )
}

/// What the time service says of a clock it set, from two operators, as
/// `atomos-time status` prints its interface's answer
/// (`atomos_time_interface::Synchronisation::written`).
const SYNCHRONISED: &str = "\
# atomos-time status (decision 0207)
clock synchronised
offset -1200
uncertainty 300000
quorum 2
stratum 2
reference c0a80a01
root-delay 4000000
root-dispersion 2000000
updated 1797163200000000000
leap none
trusted 1797163200000000000 61000000000
jumped no
source ptbtime1.ptb.de ptb.de agreeing 12000 300000
source sth1.nts.netnod.se netnod.se agreeing 15000 310000
";

/// A process's capability sets, each `set`, as `/proc/<pid>/status` writes them.
fn capability_sets(set: &str) -> String {
    let mut out = String::new();
    for name in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let _ = writeln!(out, "{name}:\t{set}");
    }
    out.push_str("NoNewPrivs:\t1\n");
    out
}

#[test]
fn every_machine_claims_the_time_service_s_own() {
    // Decision 0207: the time service keeps the clock of every machine --
    // one that serves time as one that does not -- and its claims are made.
    for machine in [
        claims(""),
        claims("target: vm\n"),
        claims_on(OUTSIDE, OUT_THERE),
        claims_on(LAN, LAN_ROUTER),
    ] {
        let ids: Vec<&str> = machine.iter().map(|claim| claim.id.as_str()).collect();
        for id in [
            "time:kept",
            "time:steerer_alone",
            "time:synchroniser_unprivileged",
        ] {
            assert!(ids.contains(&id), "{id}: {ids:?}");
        }
    }
}

#[test]
fn the_time_service_is_kept_where_it_says_what_it_knows() {
    let machine = claims("");
    let kept = machine
        .iter()
        .find(|claim| claim.id == "time:kept")
        .expect("claimed");
    assert_eq!(kept.level, Level::Three);
    let Check::CommandSucceeds { argv } = &kept.check else {
        panic!("a script");
    };
    let (passed, said) = with_the_time_service(argv, Some(SYNCHRONISED), &[], "", "none");
    assert!(passed);
    assert_eq!(said, SYNCHRONISED, "the status, printed for the reader");
    // No answer of the time service: why, printed, and the claim failed.
    let (passed, said) = with_the_time_service(argv, None, &[], "", "none");
    assert!(!passed);
    assert_eq!(said, "no status of the time service\n");
    // Broken by the service stopped with its socket, which would start it
    // again at the claim's own question: nothing answers at its interface.
    assert_eq!(
        kept.breaker,
        Breaker::Stopped(Stopped::units(
            ["atomos-time.socket", "atomos-time.service"],
            Outcome::Otherwise
        ))
    );
}

#[test]
fn the_steerer_holds_the_clock_alone_and_the_synchronising_process_nothing() {
    // Decision 0207: CAP_SYS_TIME, bit 25, in every set of the steerer's,
    // and nothing else; no capability in any set of the synchronising
    // process's -- as the kernel keeps them for the running process.
    let machine = claims("");
    for (id, held, unit) in [
        (
            "time:steerer_alone",
            "0000000002000000",
            "atomos-time-steer.service",
        ),
        (
            "time:synchroniser_unprivileged",
            "0000000000000000",
            "atomos-time.service",
        ),
    ] {
        let claim = machine
            .iter()
            .find(|claim| claim.id == id)
            .expect("claimed");
        assert_eq!(claim.level, Level::Three, "{id}");
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a script");
        };
        assert!(
            argv[2].contains(&format!("systemctl show -P MainPID {unit}")),
            "{id}"
        );
        let run = |process: &str| with_the_time_service(argv, None, &[], process, "none");
        assert!(run(&capability_sets(held)).0, "{id}");
        // A capability more in one set: that line, printed.
        let wider =
            capability_sets(held).replace(&format!("CapBnd:\t{held}"), "CapBnd:\t0000000002002000");
        let (passed, said) = run(&wider);
        assert!(!passed, "{id}");
        assert_eq!(said, "CapBnd:\t0000000002002000\n", "{id}");
        // Broken by a drop-in that gives the unit CAP_NET_RAW besides, the
        // unit started again over it.
        let Breaker::Commands {
            breaks,
            mends,
            outcome,
        } = &claim.breaker
        else {
            panic!("commands");
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert!(
            breaks.contains("CapabilityBoundingSet=CAP_NET_RAW"),
            "{id}: {breaks}"
        );
        assert!(breaks.contains(&format!("{unit}.d")), "{id}: {breaks}");
        assert!(mends.contains("systemctl daemon-reload"), "{id}: {mends}");
    }
    // The steerer, started once a boot, is started again by forgetting it
    // was: and the synchronising process with it.
    let steerer = machine
        .iter()
        .find(|claim| claim.id == "time:steerer_alone")
        .expect("claimed");
    let Breaker::Commands {
        breaks, outcome, ..
    } = &steerer.breaker
    else {
        panic!("commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.ends_with(
            "systemctl reset-failed atomos-time-steer.service && systemctl restart \
             atomos-time-steer.service atomos-time.service"
        ),
        "{breaks}"
    );
}

#[test]
fn a_process_that_is_not_running_holds_no_claim_of_its_privileges() {
    let machine = claims("");
    let Check::CommandSucceeds { argv } = check_of(&machine, "time:steerer_alone") else {
        panic!("a script");
    };
    let stopped: Vec<String> = argv
        .iter()
        .map(|word| word.replace("MainPID", "Stopped"))
        .collect();
    let (passed, said) = with_the_time_service(
        &stopped,
        None,
        &[("Stopped", "atomos-time-steer.service", "0")],
        "",
        "none",
    );
    assert!(!passed);
    assert_eq!(said, "atomos-time-steer.service runs no process\n");
}

#[test]
fn the_time_service_synchronises_the_clock_where_anything_can_set_it() {
    // Nothing can set the clock of a machine with no way to a server and
    // no hypervisor: nothing claimed of it.
    for id in ["time:synchronised", "time:sync_target"] {
        assert!(!claims("").iter().any(|claim| claim.id == id), "{id}");
    }
    let out_there = claims_on(OUTSIDE, OUT_THERE);
    let synchronised = out_there
        .iter()
        .find(|claim| claim.id == "time:synchronised")
        .expect("claimed");
    assert_eq!(synchronised.level, Level::Four);
    assert_eq!(
        synchronised.origin.field(),
        "time.servers",
        "where the clock comes from"
    );
    // Asked once the boot's wait for the clock is over.
    let Check::CommandSucceeds { argv } =
        super::once_started(&synchronised.check, &["atomos-time-wait.service"])
    else {
        panic!("a script");
    };
    assert!(with_the_time_service(argv, Some(SYNCHRONISED), &[], "", "none").0);
    // Not synchronised: the status printed, which says why -- not yet, in
    // holdover, or unsettable with its reason.
    for standing in [
        "clock unset",
        "clock holdover",
        "clock unsettable no source configured",
    ] {
        let unset = SYNCHRONISED.replace("clock synchronised", standing);
        let (passed, said) = with_the_time_service(argv, Some(&unset), &[], "", "none");
        assert!(!passed, "{standing}");
        assert_eq!(said, unset);
    }
    let unset = SYNCHRONISED.replace("clock synchronised", "clock unset");
    let (passed, said) = with_the_time_service(argv, Some(&unset), &[], "", "none");
    assert!(!passed);
    assert_eq!(said, unset);
    assert!(!with_the_time_service(argv, None, &[], "", "none").0);
    // Broken by every source out of its reach: no network -- and on a
    // virtual machine no device, its hypervisor's clock among them.
    let Breaker::Commands {
        breaks, outcome, ..
    } = &synchronised.breaker
    else {
        panic!("commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(breaks.contains("IPAddressDeny=any\n"), "{breaks}");
    assert!(!breaks.contains("DeviceAllow="), "{breaks}");
    let guest = claims("target: vm\n");
    let Breaker::Commands {
        breaks, outcome, ..
    } = &guest
        .iter()
        .find(|claim| claim.id == "time:synchronised")
        .expect("a hypervisor's clock may set it")
        .breaker
    else {
        panic!("commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("IPAddressDeny=any\nDeviceAllow=\n"),
        "{breaks}"
    );
}

#[test]
fn time_sync_target_is_reached_by_the_waiter_once_the_clock_is_set() {
    let out_there = claims_on(OUTSIDE, OUT_THERE);
    let target = out_there
        .iter()
        .find(|claim| claim.id == "time:sync_target")
        .expect("claimed");
    assert_eq!(target.level, Level::Three);
    // Asked once the boot's wait for the clock is over.
    let Check::CommandSucceeds { argv } =
        super::once_started(&target.check, &["atomos-time-wait.service"])
    else {
        panic!("a script");
    };
    let reached = [
        ("ActiveState", "time-sync.target", "active"),
        ("ActiveState", "atomos-time-wait.service", "active"),
        ("Result", "atomos-time-wait.service", "success"),
        (
            "Before",
            "atomos-time-wait.service",
            "time-sync.target shutdown.target",
        ),
    ];
    let run = |shown: &[(&str, &str, &str)]| with_the_time_service(argv, None, shown, "", "none");
    assert!(run(&reached).0);
    // The waiter failed -- the breaker's state, its command /bin/false.
    let mut failed = reached;
    failed[2].2 = "exit-code";
    assert_eq!(
        run(&failed),
        (
            false,
            "Result of atomos-time-wait.service is exit-code\n".to_owned()
        )
    );
    // Or not what reaches the target.
    let mut after = reached;
    after[3].2 = "shutdown.target";
    assert_eq!(
        run(&after),
        (
            false,
            "atomos-time-wait.service is not before time-sync.target\n".to_owned()
        )
    );
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &target.breaker
    else {
        panic!("commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("ExecStart=\nExecStart=/bin/false\n"),
        "{breaks}"
    );
    assert!(
        breaks.ends_with("{ systemctl restart atomos-time-wait.service || true; }"),
        "{breaks}"
    );
    assert!(
        mends.ends_with("systemctl restart atomos-time-wait.service"),
        "{mends}"
    );
}

#[test]
fn the_target_of_the_clock_synchronised_is_reached_by_its_waiter_where_anything_can_set_it() {
    // Requirement: the brief raiseunsaid -- what is to happen once the
    // clock is set, whenever it is set, is started by a target the time
    // service's word that the clock is synchronised reaches, through its
    // waiter's success, asked over its interface (no mark file); claimed
    // where anything can set the clock, and nowhere else. Technique:
    // equivalence classes of the machine, and of each property the script
    // reads. Oracle: systemd.unit(5) -- `OnSuccess=` starts its units as
    // this one enters the inactive state, its result a success -- and
    // systemd.target(5). And the review of 2026-12-26 (4): its mend waits,
    // bounded, until what the target starts again has settled, so that no
    // TPM-touching breaker after it races the raise it starts; boundary
    // values of the target's, the job's and the run's ends, and the bound.
    assert!(
        !claims("")
            .iter()
            .any(|claim| claim.id == "time:synchronised_target")
    );
    let out_there = claims_on(OUTSIDE, OUT_THERE);
    let target = out_there
        .iter()
        .find(|claim| claim.id == "time:synchronised_target")
        .expect("claimed");
    assert_eq!(target.level, Level::Three);
    // Asked once the boot's wait for the clock is over, and the target's
    // own start, where the mark queued it.
    let Check::CommandSucceeds { argv } = super::once_started(
        &target.check,
        &[
            "atomos-time-wait.service",
            "atomos-time-synchronised.target",
        ],
    ) else {
        panic!("a script");
    };
    let reached = [
        ("ActiveState", "atomos-time-synchronised.target", "active"),
        (
            "ActiveState",
            "atomos-time-synchronised.service",
            "inactive",
        ),
        ("Result", "atomos-time-synchronised.service", "success"),
    ];
    let run = |shown: &[(&str, &str, &str)]| with_the_time_service(argv, None, shown, "", "none");
    assert!(run(&reached).0);
    // The breaker's state: the waiter killed while it waited, the target
    // stopped.
    let mut unreached = reached;
    unreached[0].2 = "inactive";
    unreached[1].2 = "failed";
    unreached[2].2 = "signal";
    assert_eq!(
        run(&unreached),
        (
            false,
            "ActiveState of atomos-time-synchronised.target is inactive\n".to_owned()
        )
    );
    // Still waiting -- a clock not synchronised yet.
    let mut waiting = reached;
    waiting[0].2 = "inactive";
    waiting[1].2 = "active";
    assert_eq!(
        run(&waiting),
        (
            false,
            "ActiveState of atomos-time-synchronised.target is inactive\n".to_owned()
        )
    );
    // The target reached by anything but its waiter's good end.
    let mut stopped = reached;
    stopped[2].2 = "signal";
    assert_eq!(
        run(&stopped),
        (
            false,
            "Result of atomos-time-synchronised.service is signal\n".to_owned()
        )
    );
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &target.breaker
    else {
        panic!("commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert_eq!(
        breaks,
        "systemctl stop atomos-time-synchronised.service && systemctl stop \
         atomos-time-synchronised.target"
    );
    let (_, waited) = mends
        .split_once("systemctl start atomos-time-synchronised.service && ")
        .expect("the waiter started again, then the wait");
    // Mended and waited for: what the target wants started again, settled.
    let settled = mended_after(waited, (0, 3, 3));
    assert_eq!(settled, (true, String::new(), 3), "{waited}");
    // The target reached a second late, and the raise's job queued a
    // second longer than it runs: waited for each.
    assert_eq!(mended_after(waited, (1, 4, 2)).2, 4);
    // A raise that never ends: the mend fails at its bound, said.
    assert_eq!(
        mended_after(waited, (0, u32::MAX, u32::MAX)),
        (
            false,
            "atomos-update-raise.service still starting after 60 s\n".to_owned(),
            60
        )
    );
}

/// The wait of `time:synchronised_target`'s mend, `waited`, run against a
/// stand-in `systemctl` and `sleep`: the target active from the
/// `reached`th second, the raise it wants with a job queued until the
/// `queued`th and `activating` until the `ran`th, another unit it wants
/// active throughout; each `sleep` a second passed, counted. Whether it
/// ended well, what it said, and how many seconds it waited.
fn mended_after(waited: &str, (reached, queued, ran): (u32, u32, u32)) -> (bool, String, u32) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-time-mend-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    let seconds = at.join("seconds");
    std::fs::write(&seconds, "0").expect("written");
    let now = format!("t=$(cat '{}')", seconds.display());
    atomos_testkit::executable::write(
        at.join("systemctl"),
        format!(
            "#!/bin/sh\n{now}\n[ \"$1 $2\" = 'show -P' ] || exit 2\ncase \"$3 $4\" in\n\
             'ActiveState atomos-time-synchronised.target') \
             [ \"$t\" -ge {reached} ] && echo active || echo inactive;;\n\
             'Wants atomos-time-synchronised.target') \
             echo atomos-update-raise.service atomos-other.service;;\n\
             'Job atomos-update-raise.service') [ \"$t\" -ge {queued} ] || echo 7;;\n\
             'ActiveState atomos-update-raise.service') \
             [ \"$t\" -ge {ran} ] && echo inactive || echo activating;;\n\
             'Job atomos-other.service') ;;\n\
             'ActiveState atomos-other.service') echo active;;\n\
             *) exit 3;;\nesac\n"
        ),
        0o755,
    );
    atomos_testkit::executable::write(
        at.join("sleep"),
        format!(
            "#!/bin/sh\n{now}\necho $((t + 1)) > '{}'\n",
            seconds.display()
        ),
        0o755,
    );
    let ran = atomos_testkit::run::command("sh")
        .args(["-c", waited])
        .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
        .output()
        .expect("sh runs");
    let counted = std::fs::read_to_string(&seconds)
        .expect("read")
        .trim()
        .parse()
        .expect("a count");
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
        counted,
    )
}

#[test]
fn the_time_service_of_a_virtual_machine_reads_its_hypervisor_s_clock_on_kvm() {
    assert!(
        !claims("")
            .iter()
            .any(|claim| claim.id == "time:hypervisor_clock")
    );
    let guest = claims("target: vm\n");
    let claim = guest
        .iter()
        .find(|claim| claim.id == "time:hypervisor_clock")
        .expect("claimed");
    assert_eq!(claim.origin.line(), Some(1), "the target's line");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script");
    };
    let read = format!("{SYNCHRONISED}source hypervisor kvm agreeing 1000 2000\n");
    assert!(with_the_time_service(argv, Some(&read), &[], "", "kvm").0);
    let unread = read.replace("kvm agreeing 1000 2000", "kvm unreached - - no device");
    let (passed, said) = with_the_time_service(argv, Some(&unread), &[], "", "kvm");
    assert!(!passed);
    assert_eq!(said, format!("reads no clock of the hypervisor:\n{unread}"));
    // On another hypervisor there is no clock of it to read, and it says
    // so, not that one is read.
    assert_eq!(
        with_the_time_service(argv, Some(SYNCHRONISED), &[], "", "vmware"),
        (
            true,
            "no hypervisor clock here: the machine runs on no KVM\n".to_owned()
        )
    );
    let Breaker::Commands {
        breaks, outcome, ..
    } = &claim.breaker
    else {
        panic!("commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(breaks.contains("DeviceAllow=\n"), "{breaks}");
    assert!(
        breaks.ends_with("systemctl restart atomos-time.service"),
        "{breaks}"
    );
}

#[test]
fn the_time_service_asks_its_router_first_and_is_answered_by_it() {
    // Q-243: the clock of the machine that runs a network this one is on,
    // by its name there, first in the service's file and answering.
    let mut config = atomos_config::recommended::on(OUTSIDE, OUT_THERE).expect("it reads");
    config.networks[0].named_by = Some(atomos_config::project::NamedBy {
        address: "192.168.10.1".to_owned(),
        resolver: Some("192.168.10.1".to_owned()),
        name: "gw.home.arpa".to_owned(),
        entered: atomos_config::error::Location { line: 7, column: 5 },
        also: Vec::new(),

        hardware: None,
        domain: None,
        clock: Some("gw.home.arpa".to_owned()),
    });
    let claims = atomos_config::expectations::derive(&config);
    let file = claims
        .iter()
        .find(|claim| claim.id == "time:router/external")
        .expect("claimed");
    assert_eq!(file.level, Level::One);
    assert_eq!(
        file.check,
        Check::FileContains {
            path: "/etc/atomos/time.yaml".to_owned(),
            needle: "\n  - name: gw.home.arpa\n    nearby: true\n".to_owned(),
        }
    );
    let reached = claims
        .iter()
        .find(|claim| claim.id == "time:router_reached/external")
        .expect("claimed");
    assert_eq!(
        reached.origin.line(),
        Some(7),
        "the project's entry of the router"
    );
    let Check::CommandSucceeds { argv } = &reached.check else {
        panic!("a script");
    };
    assert_eq!(argv[3], "gw.home.arpa", "the router's name, $0");
    let answering = format!("{SYNCHRONISED}source gw.home.arpa gw.home.arpa unsynchronised - -\n");
    assert!(with_the_time_service(argv, Some(&answering), &[], "", "none").0);
    let silent = answering.replace("unsynchronised - -", "unreached - - no answer");
    let (passed, said) = with_the_time_service(argv, Some(&silent), &[], "", "none");
    assert!(!passed);
    assert_eq!(said, silent);
    // Another router's line is not its, nor one whose name differs where
    // a pattern's dot would match anything.
    for other in ["source gw2.home.arpa", "source gwXhome.arpa"] {
        let other = answering.replace("source gw.home.arpa", other);
        assert!(!with_the_time_service(argv, Some(&other), &[], "", "none").0);
    }
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &reached.breaker
    else {
        panic!("commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.starts_with(
            "at=$(getent ahosts 'gw.home.arpa' | cut -d ' ' -f 1 | sort -u | paste -s -d ' ') \
             && [ -n \"$at\" ] || { echo 'no address answers for the router by its name'; exit \
             1; }; "
        ),
        "{breaks}"
    );
    assert!(
        breaks.contains("systemctl set-property --runtime atomos-time.service"),
        "{breaks}"
    );
    assert!(
        mends.starts_with("rm /run/systemd/system.control/atomos-time.service.d/"),
        "{mends}"
    );
}

#[test]
fn the_server_holds_no_capability_at_all() {
    // Roadmap M5.155: atomos-time serve holds the key its certificate is
    // for and answers the networks; every capability set of its process is
    // empty, as the kernel keeps them.
    let router = claims_on(LAN, LAN_ROUTER);
    let claim = router
        .iter()
        .find(|claim| claim.id == "time:server_unprivileged")
        .expect("claimed");
    assert_eq!(claim.level, Level::Three);
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script");
    };
    assert!(
        argv[2].contains("systemctl show -P MainPID atomos-time-serve.service"),
        "{}",
        argv[2]
    );
    let run = |process: &str| with_the_time_service(argv, None, &[], process, "none");
    assert!(run(&capability_sets("0000000000000000")).0);
    let (passed, said) = run(&capability_sets("0000000000000000")
        .replace("CapPrm:\t0000000000000000", "CapPrm:\t0000000000000400"));
    assert!(!passed);
    assert_eq!(said, "CapPrm:\t0000000000000400\n");
    // Broken by a drop-in that gives it CAP_NET_RAW in its bounding set,
    // its sockets and itself started again over it.
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &claim.breaker
    else {
        panic!("commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("atomos-time-serve.service.d")
            && breaks.contains("CapabilityBoundingSet=CAP_NET_RAW"),
        "{breaks}"
    );
    assert!(
        breaks.ends_with("systemctl restart atomos-time-serve.socket atomos-time-serve.service"),
        "{breaks}"
    );
    assert!(
        mends.ends_with("systemctl restart atomos-time-serve.socket atomos-time-serve.service"),
        "{mends}"
    );
}

#[test]
fn a_router_that_serves_time_asks_the_router_of_its_own_way_out_first() {
    // A router behind another router keeps its clock with the time service
    // as every machine does: the clock of the machine that runs a network
    // it is on is the first in its file, nearby, and answers it.
    let mut config = atomos_config::recommended::on(LAN, LAN_ROUTER).expect("it reads");
    config.networks[0].named_by = Some(atomos_config::project::NamedBy {
        address: "192.168.10.254".to_owned(),
        resolver: Some("192.168.10.254".to_owned()),
        name: "up.home.arpa".to_owned(),
        entered: atomos_config::error::Location { line: 9, column: 5 },
        also: Vec::new(),

        hardware: None,
        domain: None,
        clock: Some("up.home.arpa".to_owned()),
    });
    let claims = atomos_config::expectations::derive(&config);
    assert_eq!(
        check_of(&claims, "time:router/lan"),
        Check::FileContains {
            path: "/etc/atomos/time.yaml".to_owned(),
            needle: "\n  - name: up.home.arpa\n    nearby: true\n".to_owned(),
        }
    );
    let reached = claims
        .iter()
        .find(|claim| claim.id == "time:router_reached/lan")
        .expect("claimed");
    assert_eq!(reached.level, Level::Three);
    assert_eq!(
        reached.origin.line(),
        Some(9),
        "the project's entry of the router"
    );
    let Check::CommandSucceeds { argv } = &reached.check else {
        panic!("a script");
    };
    assert_eq!(argv[3], "up.home.arpa", "the router's name, $0");
    // A network the router is on that no machine of the project runs, or
    // whose runner names no clock, asks nothing first.
    config.networks[0].named_by.as_mut().expect("named").clock = None;
    let claims = atomos_config::expectations::derive(&config);
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id.starts_with("time:router"))
    );
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Technique: partition -- no
/// pool, never sleeping. Oracle: specification (D-20261230-0038-3).
///
/// Such a machine enforces what every machine does alone -- the clock's
/// waiter, atomos's own authority (decision 0297 point 4) and the status
/// agent (decision 0302) -- and claims their
/// profiles, their order and the parser's runners alone.
#[test]
fn a_machine_without_a_pool_claims_the_profiles_every_machine_runs_alone() {
    use atomos_config::expectations::PARSER_RUN_BY_THE_LOADER_ALONE;
    let unpooled = claims("sleep: never\n");
    let mut asked: Vec<&str> = unpooled
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| {
            id.starts_with("hardening:apparmor/enforced/")
                || id.starts_with("hardening:apparmor/loaded_before/")
                || *id == PARSER_RUN_BY_THE_LOADER_ALONE
        })
        .collect();
    asked.sort_unstable();
    assert_eq!(
        asked,
        [
            "hardening:apparmor/enforced/atomos-authority",
            "hardening:apparmor/enforced/atomos-node-status",
            "hardening:apparmor/enforced/atomos-time-synchronised",
            "hardening:apparmor/loaded_before/atomos-authority.service",
            "hardening:apparmor/loaded_before/atomos-node-status.service",
            "hardening:apparmor/loaded_before/atomos-time-synchronised.service",
            PARSER_RUN_BY_THE_LOADER_ALONE,
        ]
    );
}
