// SPDX-License-Identifier: Apache-2.0

//! The clock: the servers a machine follows and the one it serves --
//! chrony's claims on a machine that serves time, the time service's on
//! every other (decision 0207).

use std::fmt::Write as _;

use atomos_config::expectations::{Breaker, Check, Level};
use atomos_config::schema::time::{HYPERVISOR_CLOCK, PROGRAM};

use super::common::claims::{claims, claims_on};
use super::{COHERENT, HOME, argv, check_of};

/// The project blocks of a router that provides `lan` and nothing else.
const LAN: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: \
                   192.168.10.0/24\n";

/// A router of [`LAN`]'s, alone on it.
const LAN_ROUTER: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                          provider\n";

/// [`LAN_ROUTER`], a virtual machine: chrony keeps and serves its clock,
/// and reads its hypervisor's.
const LAN_ROUTER_GUEST: &str = "target: vm\nvault:\n  unlock: passphrase\nnetworks:\n  - network: \
                                lan\n    role: provider\n";

/// A project of one network, on which the internet is.
const OUTSIDE: &str = "networks:\n  - name: external\n    internet: exposed\n";

/// A machine of [`OUTSIDE`]'s, on that network alone, which serves no time:
/// the time service keeps its clock, from atomos's servers.
const OUT_THERE: &str = "networks:\n  - network: external\n";

/// chrony's list of what it may select from, as chronyd 4.6.1 printed it
/// with four NTS sources, one a network named that could not prove its
/// address, and a plain one added by hand that `authselectmode require` made
/// noselect: following the first network's.
const SELECTED: &str = "\
P,192.53.103.108,Y,-,-,-,-,-,-,-,-,-,-,18,1.0,-0.000125033,0.000132894,Normal
P,194.94.95.123,Y,-,-,-,-,-,-,-,-,-,-,18,1.0,-0.000241504,0.000229135,Normal
*,192.0.2.123,Y,-,P,-,-,-,-,P,-,-,-,18,1.0,-0.000111252,0.000111528,Normal
M,192.0.2.124,Y,-,P,-,-,-,-,P,-,-,-,0,1.0,0.000000000,0.000000000,Not synchronised
N,192.0.2.125,N,-,-,-,-,-,N,-,-,-,-,0,1.0,0.000000000,0.000000000,Not synchronised
";

/// chrony's list on a virtual machine whose hypervisor is KVM, as chronyd
/// 4.6.1 prints it: its hypervisor's clock followed, a reference clock that
/// proves nothing over NTS and is preferred, beside a server that proved who
/// it is.
const FOLLOWS_THE_HYPERVISOR: &str = "\
*,PHC0,N,-,P,-,-,-,-,P,-,-,-,0,1.0,-0.000000012,0.000000015,Normal
+,192.53.103.108,Y,-,-,-,-,-,-,-,-,-,-,18,1.0,-0.000125033,0.000132894,Normal
";

/// What `chronyc -c -n sources` prints of the hypervisor's clock: the
/// reference clock, selected, stratum nought, polled every four seconds,
/// every one of its last eight readings come.
const READ: &str = "#,*,PHC0,0,2,377,1,-0.000000012,-0.000000013,0.000000020\n\
                    ^,+,192.53.103.108,1,6,377,40,0.000125033,0.000124120,0.021434211\n";

/// Whether `argv` succeeds with a `chronyc` that prints `said` -- or, where
/// it is `None`, cannot talk to the daemon.
fn with_chronyc(argv: &[String], said: Option<&str>) -> bool {
    with_programs(argv, &[("chronyc", said)])
}

/// Whether `argv` succeeds with each of `programs` standing in for the one
/// of its name, printing what it is given -- or, where that is `None`,
/// failing as `chronyc` does when it cannot talk to the daemon.
fn with_programs(argv: &[String], programs: &[(&str, Option<&str>)]) -> bool {
    // A directory of each call's own: the tests that ask run side by side.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-chronyc-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let stand_in = temporary.path();
    for (name, said) in programs {
        let printed = stand_in.join(format!("{name}.said"));
        std::fs::write(&printed, said.unwrap_or_default()).expect("written");
        atomos_testkit::executable::write(
            stand_in.join(name),
            match said {
                Some(_) => format!("#!/bin/sh\ncat '{}'\n", printed.display()),
                None => "#!/bin/sh\necho 506 Cannot talk to daemon >&2\nexit 1\n".to_owned(),
            },
            0o755,
        );
    }
    let ran = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .env("PATH", format!("{}:/usr/bin:/bin", stand_in.display()))
        .status()
        .expect("sh runs");
    ran.success()
}

/// `argv`, asking for the line the unit hands chrony at `at` in place of
/// where the machine has it: a test cannot write under `/run`.
fn handed_at(argv: &[String], at: &std::path::Path) -> Vec<String> {
    argv.iter()
        .map(|word| word.replace(HYPERVISOR_CLOCK, &at.display().to_string()))
        .collect()
}

/// A file where the unit's link would be, in a directory of the test's own.
fn handed() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-hypervisor-clock-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let link = directory.path().join("refclock.conf");
    std::fs::write(&link, "refclock PHC /dev/ptp_kvm\n").expect("written");
    (directory, link)
}

#[test]
fn the_clock_follows_only_what_proved_who_it_is() {
    // Q-150: every machine's servers speak NTS, and none that has not proven
    // who it is may set the clock -- chrony's, on a machine that serves time.
    let minimal = claims_on(LAN, LAN_ROUTER);
    let Check::CommandSucceeds { argv } = check_of(&minimal, "time:authenticated") else {
        panic!("a script");
    };
    assert!(
        with_chronyc(&argv, Some(SELECTED)),
        "noselect where unproven"
    );
    // A plain source chrony would select: the line the breaker makes.
    let selectable = SELECTED.replace(
        "N,192.0.2.125,N,-,-,-,-,-,N,",
        "?,192.0.2.125,N,-,-,-,-,-,-,",
    );
    assert!(!with_chronyc(&argv, Some(&selectable)));
    // Nothing chrony says is not an answer.
    assert!(!with_chronyc(&argv, None));
    // And with no source at all there is nothing unproven to select.
    assert!(with_chronyc(&argv, Some("")));
    let authenticated = minimal
        .iter()
        .find(|claim| claim.id == "time:authenticated")
        .expect("claimed");
    assert_eq!(authenticated.origin.line, None, "atomos's own servers");
    let Breaker::Commands { breaks, mends } = &authenticated.breaker else {
        panic!("commands");
    };
    assert!(breaks.contains("authselectmode ignore"), "{breaks}");
    assert!(
        breaks.ends_with(" && systemctl restart chrony.service"),
        "{breaks}"
    );
    assert!(mends.starts_with("rm /etc/chrony/conf.d/"), "{mends}");
}

#[test]
fn a_machine_with_a_way_to_its_servers_follows_one() {
    // Nothing to follow without a network: the prober, a machine with no
    // network of its own, keeps its clock and claims no more.
    let minimal = claims("");
    assert!(!minimal.iter().any(|claim| claim.id == "time:synchronised"));
    // Nor where it only runs networks and names no server: its way out is
    // nobody's here.
    let served = claims_on(LAN, LAN_ROUTER);
    assert!(!served.iter().any(|claim| claim.id == "time:synchronised"));
    // Nor where it joins a network it does not mark public: no default
    // route is on it, and the internet is nowhere -- nor its resolvers.
    let inward = claims_on(
        &HOME.replace("    internet: exposed\n", "    internet: none\n"),
        &COHERENT.replace("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n", ""),
    );
    assert!(!inward.iter().any(|claim| claim.id == "time:synchronised"));
    // The network it marks public is its way out; servers it names are on
    // any network it has.
    let joined = claims_on(HOME, COHERENT);
    let Check::CommandSucceeds { argv } = check_of(&joined, "time:synchronised") else {
        panic!("a script");
    };
    let synchronised = joined
        .iter()
        .find(|claim| claim.id == "time:synchronised")
        .expect("claimed");
    assert_eq!(synchronised.level, Level::Four);
    assert!(with_chronyc(&argv, Some(SELECTED)));
    // Following a source that proved nothing is not following one that did.
    let unproven = SELECTED.replace("*,192.0.2.123,Y,", "*,192.0.2.123,N,");
    assert!(!with_chronyc(&argv, Some(&unproven)));
    // Every source offline: the breaker's state, nothing selected.
    let offline = SELECTED.replace("*,192.0.2.123", "S,192.0.2.123");
    assert!(!with_chronyc(&argv, Some(&offline)));
    assert!(!with_chronyc(&argv, None));

    let named = claims_on(
        &format!("{LAN}  - name: wan\n    internet: exposed\ntime:\n  servers: [192.168.10.5]\n"),
        &format!("{LAN_ROUTER}  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"),
    );
    let synchronised = named
        .iter()
        .find(|claim| claim.id == "time:synchronised")
        .expect("servers the project names are on a network it has");
    assert_eq!(
        (synchronised.origin.file(), synchronised.origin.line),
        ("atomos.project.yaml: ".to_owned(), Some(9))
    );
    // A name, though, is asked of the world's resolvers, which only the
    // network marked public reaches: on a machine with none, the clock its
    // project names is claimed of nobody.
    let by_name = claims_on(
        &format!("{LAN}time:\n  servers: [clock.example.net]\n"),
        LAN_ROUTER,
    );
    assert!(!by_name.iter().any(|claim| claim.id == "time:synchronised"));
}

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
        !ids.iter().any(|id| id.starts_with("time:answers")),
        "{ids:?}"
    );
    // And where chrony keeps it, nothing holds its command port, which any
    // account could reach: the kernel's own list of UDP sockets, read for
    // port 323 in hex, after the address and before the next column.
    let closed = check_of(&claims_on(LAN, LAN_ROUTER), "time:command_closed");
    assert_eq!(
        closed,
        Check::CommandSucceeds {
            argv: argv(&[
                "sh",
                "-c",
                "! grep -q ':0143 ' /proc/net/udp /proc/net/udp6"
            ])
        }
    );
    assert_eq!(format!("{:04X}", 323), "0143");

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
    assert!(
        answers[0].origin.line.is_some(),
        "from the role that serves"
    );
}

#[test]
fn a_virtual_machine_may_follow_its_hypervisor_s_clock_and_nothing_else_unproven() {
    // Round 16, M5.7: the hypervisor's clock is a reference clock, which
    // proves nothing over NTS and stays selectable under `authselectmode
    // require`; where the unit handed it to chrony, it alone is spared.
    let guest = claims_on(LAN, LAN_ROUTER_GUEST);
    let Check::CommandSucceeds { argv } = check_of(&guest, "time:authenticated") else {
        panic!("a script");
    };
    let (_directory, link) = handed();
    let asked = handed_at(&argv, &link);
    assert!(with_chronyc(&asked, Some(FOLLOWS_THE_HYPERVISOR)));
    assert!(with_chronyc(&asked, Some(SELECTED)));
    // A plain server chrony would select is not spared beside it: the line
    // the breaker makes.
    let unproven = format!(
        "{FOLLOWS_THE_HYPERVISOR}?,192.0.2.1,N,-,-,-,-,-,-,-,-,-,-,0,1.0,0.0,0.0,Not synchronised\n"
    );
    assert!(!with_chronyc(&asked, Some(&unproven)));
    // Where the unit handed chrony nothing, nothing is spared.
    let missing = handed_at(&argv, &link.with_file_name("none.conf"));
    assert!(!with_chronyc(&missing, Some(FOLLOWS_THE_HYPERVISOR)));
    // Nor on a machine that is not a virtual one, whatever it has under /run.
    let Check::CommandSucceeds { argv } =
        check_of(&claims_on(LAN, LAN_ROUTER), "time:authenticated")
    else {
        panic!("a script");
    };
    assert!(!with_chronyc(
        &handed_at(&argv, &link),
        Some(FOLLOWS_THE_HYPERVISOR)
    ));

    // The clock it follows may be the hypervisor's, where it was handed it.
    let joined = claims_on(HOME, &format!("{COHERENT}target: vm\n"));
    let synchronised = joined
        .iter()
        .find(|claim| claim.id == "time:synchronised")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &synchronised.check else {
        panic!("a script");
    };
    let asked = handed_at(argv, &link);
    assert!(with_chronyc(&asked, Some(FOLLOWS_THE_HYPERVISOR)));
    assert!(with_chronyc(&asked, Some(SELECTED)));
    let missing = handed_at(argv, &link.with_file_name("none.conf"));
    assert!(!with_chronyc(&missing, Some(FOLLOWS_THE_HYPERVISOR)));
    assert!(with_chronyc(&missing, Some(SELECTED)));
    // Another reference clock that proves nothing is not it.
    let another = FOLLOWS_THE_HYPERVISOR.replace("*,PHC0,", "*,GPS0,");
    assert!(!with_chronyc(&asked, Some(&another)));
    // Broken with the servers, the hypervisor's clock taken out of the
    // selection beside them, where it was handed to chrony; mended in
    // reverse.
    let Breaker::Commands { breaks, mends } = &synchronised.breaker else {
        panic!("commands");
    };
    assert_eq!(
        breaks,
        &format!(
            "chronyc offline && {{ [ ! -e {HYPERVISOR_CLOCK} ] || chronyc selectopts PHC0 \
             +noselect; }} && chronyc reselect"
        )
    );
    assert_eq!(
        mends,
        &format!(
            "{{ [ ! -e {HYPERVISOR_CLOCK} ] || chronyc selectopts PHC0 -noselect; }} && \
             chronyc online"
        )
    );
}

#[test]
fn a_virtual_machine_reads_its_hypervisor_s_clock_where_that_is_kvm() {
    // Round 16, M5.7: claimed of a virtual machine alone, from its target --
    // here one whose clock chrony keeps, as it serves time.
    assert!(
        !claims_on(LAN, LAN_ROUTER)
            .iter()
            .any(|claim| claim.id == "time:hypervisor_clock")
    );
    let guest = claims_on(LAN, LAN_ROUTER_GUEST);
    let claim = guest
        .iter()
        .find(|claim| claim.id == "time:hypervisor_clock")
        .expect("claimed");
    assert_eq!(claim.level, Level::Three);
    assert_eq!(claim.origin.line, Some(1), "the target's line");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script");
    };
    let on_kvm = |sources: Option<&str>| {
        with_programs(
            argv,
            &[
                ("systemd-detect-virt", Some("kvm")),
                ("systemctl", Some("yes")),
                ("chronyc", sources),
            ],
        )
    };
    assert!(on_kvm(Some(READ)));
    // Not one of its last eight readings come.
    assert!(!on_kvm(Some(&READ.replace("PHC0,0,2,377,", "PHC0,0,2,0,"))));
    // No clock of the hypervisor's at all, or nothing chrony says.
    assert!(!on_kvm(Some(&READ.replace("PHC0", "GPS0"))));
    assert!(!on_kvm(None));
    // Elsewhere, the unit skipped by its condition -- and the same unit
    // started where it would not have been, the breaker's state, reads none.
    let elsewhere = |condition: &str| {
        with_programs(
            argv,
            &[
                ("systemd-detect-virt", Some("vmware")),
                ("systemctl", Some(condition)),
                ("chronyc", Some("")),
            ],
        )
    };
    assert!(elsewhere("no"));
    assert!(!elsewhere("yes"));
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("commands");
    };
    assert!(breaks.contains("ConditionVirtualization=\n"), "{breaks}");
    assert!(breaks.contains("ExecStart=/bin/false"), "{breaks}");
    assert!(
        breaks.ends_with(
            "{ systemctl restart atomos-ptp-kvm.service || true; } && systemctl restart \
             chrony.service"
        ),
        "{breaks}"
    );
    assert!(
        mends.ends_with(
            "systemctl restart atomos-ptp-kvm.service && systemctl restart chrony.service"
        ),
        "{mends}"
    );
}

#[test]
fn the_clock_can_be_set_where_a_server_is_reached_or_a_hypervisor_reads_it() {
    // What the updater waits for chrony by, and what the claims of the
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

/// What the time service says of a clock it set, from two operators.
const SYNCHRONISED: &str = "\
# atomos-time status (decision 0207)
synchronised yes
offset -1200
uncertainty 300000
quorum 2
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
fn a_machine_that_serves_no_time_claims_the_time_service_and_no_chrony() {
    // Decision 0207: no claim asks chrony anything where the time service
    // keeps the clock -- it is not there -- and the service's own are made.
    for machine in [
        claims(""),
        claims("target: vm\n"),
        claims_on(OUTSIDE, OUT_THERE),
    ] {
        let ids: Vec<&str> = machine.iter().map(|claim| claim.id.as_str()).collect();
        for id in [
            "time:kept",
            "time:one_keeper",
            "time:steerer_alone",
            "time:synchroniser_unprivileged",
        ] {
            assert!(ids.contains(&id), "{id}: {ids:?}");
        }
        for id in [
            "time:command_closed",
            "time:authenticated",
            "time:dates_after_the_first",
        ] {
            assert!(!ids.contains(&id), "{id}: {ids:?}");
        }
        for claim in machine.iter().filter(|claim| claim.id.starts_with("time:")) {
            let (Check::CommandSucceeds { argv } | Check::CommandOutputContains { argv, .. }) =
                &claim.check
            else {
                continue;
            };
            assert!(
                !argv.join(" ").contains("chronyc"),
                "{}: {argv:?}",
                claim.id
            );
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
    assert_eq!(said, SYNCHRONISED, "the record, printed for the reader");
    // No record: why, printed, and the claim failed.
    let (passed, said) = with_the_time_service(argv, None, &[], "", "none");
    assert!(!passed);
    assert_eq!(said, "no status of the time service\n");
    // Broken by the service stopped and its record taken away -- the
    // directory outlives the process, as the steerer's socket is in it.
    assert_eq!(
        kept.breaker,
        Breaker::Commands {
            breaks: "systemctl stop atomos-time.service && rm -f /run/atomos-time/status"
                .to_owned(),
            mends: "systemctl start atomos-time.service".to_owned(),
        }
    );
}

#[test]
fn chrony_is_no_unit_where_the_time_service_keeps_the_clock() {
    // Two clients disciplining one clock would fight over it.
    let machine = claims("");
    let one = machine
        .iter()
        .find(|claim| claim.id == "time:one_keeper")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &one.check else {
        panic!("a script");
    };
    let with = |state: &str| {
        with_the_time_service(
            argv,
            None,
            &[("LoadState", "chrony.service", state)],
            "",
            "none",
        )
    };
    assert!(with("not-found").0);
    let (passed, said) = with("loaded");
    assert!(!passed);
    assert_eq!(said, "chrony.service is loaded\n");
    let Breaker::Commands { breaks, mends } = &one.breaker else {
        panic!("commands");
    };
    assert!(breaks.ends_with("> /run/systemd/system/chrony.service && systemctl daemon-reload"));
    assert_eq!(
        mends,
        "rm /run/systemd/system/chrony.service && systemctl daemon-reload"
    );
    // And the mirror on a machine that serves time: chrony keeps it, and
    // the time service's synchronising process is no unit there.
    let gateway = claims_on(LAN, LAN_ROUTER);
    let Check::CommandSucceeds { argv } = check_of(&gateway, "time:one_keeper") else {
        panic!("a script");
    };
    let with = |state: &str| {
        with_the_time_service(
            &argv,
            None,
            &[("LoadState", "atomos-time.service", state)],
            "",
            "none",
        )
    };
    assert!(with("not-found").0);
    assert_eq!(
        with("loaded"),
        (false, "atomos-time.service is loaded\n".to_owned())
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
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("commands");
        };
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
    let Breaker::Commands { breaks, .. } = &steerer.breaker else {
        panic!("commands");
    };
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
        synchronised.origin.field, "time.servers",
        "where the clock comes from"
    );
    let Check::CommandSucceeds { argv } = &synchronised.check else {
        panic!("a script");
    };
    assert!(with_the_time_service(argv, Some(SYNCHRONISED), &[], "", "none").0);
    // Not synchronised: the record printed, which says why.
    let unset = SYNCHRONISED.replace("synchronised yes", "synchronised no");
    let (passed, said) = with_the_time_service(argv, Some(&unset), &[], "", "none");
    assert!(!passed);
    assert_eq!(said, unset);
    assert!(!with_the_time_service(argv, None, &[], "", "none").0);
    // Broken by every source out of its reach: no network -- and on a
    // virtual machine no device, its hypervisor's clock among them.
    let Breaker::Commands { breaks, .. } = &synchronised.breaker else {
        panic!("commands");
    };
    assert!(breaks.contains("IPAddressDeny=any\n"), "{breaks}");
    assert!(!breaks.contains("DeviceAllow="), "{breaks}");
    let guest = claims("target: vm\n");
    let Breaker::Commands { breaks, .. } = &guest
        .iter()
        .find(|claim| claim.id == "time:synchronised")
        .expect("a hypervisor's clock may set it")
        .breaker
    else {
        panic!("commands");
    };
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
    let Check::CommandSucceeds { argv } = &target.check else {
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
    let Breaker::Commands { breaks, mends } = &target.breaker else {
        panic!("commands");
    };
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
    assert_eq!(claim.origin.line, Some(1), "the target's line");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script");
    };
    let read = format!("{SYNCHRONISED}source hypervisor kvm agreeing 1000 2000\n");
    assert!(with_the_time_service(argv, Some(&read), &[], "", "kvm").0);
    let unread = read.replace("kvm agreeing 1000 2000", "kvm unreached - - no device");
    let (passed, said) = with_the_time_service(argv, Some(&unread), &[], "", "kvm");
    assert!(!passed);
    assert_eq!(said, format!("reads no clock of the hypervisor:\n{unread}"));
    // On another hypervisor there is no clock of it to read.
    assert!(with_the_time_service(argv, Some(SYNCHRONISED), &[], "", "vmware").0);
    let Breaker::Commands { breaks, .. } = &claim.breaker else {
        panic!("commands");
    };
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
        resolver: "192.168.10.1".to_owned(),
        entered: atomos_config::error::Location { line: 7, column: 5 },
        also: Vec::new(),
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
        reached.origin.line,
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
    let Breaker::Commands { breaks, mends } = &reached.breaker else {
        panic!("commands");
    };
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
fn a_router_that_serves_time_asks_the_router_of_its_own_way_out_first_through_chrony() {
    // A router behind another router keeps chrony, as it serves time
    // (decision 0207, amended 2026-12-22): the clock of the machine that
    // runs a network it is on is chrony's first source, by its name there,
    // and reached over NTS.
    let mut config = atomos_config::recommended::on(LAN, LAN_ROUTER).expect("it reads");
    config.networks[0].named_by = Some(atomos_config::project::NamedBy {
        resolver: "192.168.10.254".to_owned(),
        entered: atomos_config::error::Location { line: 9, column: 5 },
        also: Vec::new(),
        domain: None,
        clock: Some("up.home.arpa".to_owned()),
    });
    let claims = atomos_config::expectations::derive(&config);
    let file = claims
        .iter()
        .find(|claim| claim.id == "time:router/lan")
        .expect("claimed");
    assert_eq!(file.level, Level::One);
    assert_eq!(
        file.check,
        Check::FileContains {
            path: "/etc/chrony/chrony.conf".to_owned(),
            needle: "\nserver up.home.arpa iburst nts prefer minpoll 4\n".to_owned(),
        }
    );
    let reached = claims
        .iter()
        .find(|claim| claim.id == "time:router_reached/lan")
        .expect("claimed");
    assert_eq!(reached.level, Level::Three);
    assert_eq!(
        reached.origin.line,
        Some(9),
        "the project's entry of the router"
    );
    let Check::CommandSucceeds { argv } = &reached.check else {
        panic!("a script");
    };
    assert_eq!(argv[3], "up.home.arpa", "the router's name, $0");
    assert!(argv[2].contains("chronyc -c -N sources"), "{}", argv[2]);
    let Breaker::Commands { breaks, mends } = &reached.breaker else {
        panic!("commands");
    };
    assert!(
        breaks.starts_with("chronyc delete \"$(getent ahostsv4 'up.home.arpa'"),
        "{breaks}"
    );
    assert_eq!(mends, "systemctl restart chrony.service");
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
