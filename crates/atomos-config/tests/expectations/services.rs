// SPDX-License-Identifier: Apache-2.0

//! The daemons a machine runs: measured, confined, and broken by stopping
//! them.

use atomos_config::expectations::{Breaker, Check, Stopped};
use atomos_test_world::answer::Outcome;

use super::common::claims::{claims, claims_on};
use super::{COHERENT, HOME};

#[test]
fn a_service_that_runs_once_and_ends_is_measured_and_not_claimed_running() {
    // The fetcher of the DNS threat feeds and its loader (decision 0089).
    let claims = claims_on(HOME, COHERENT);
    for unit in ["atomos-feeds.service", "atomos-feeds-load.service"] {
        assert!(
            claims
                .iter()
                .any(|claim| claim.id == format!("hardening:confined/{unit}"))
        );
        assert!(
            !claims
                .iter()
                .any(|claim| claim.id == format!("hardening:running/{unit}"))
        );
    }
}

#[test]
fn every_daemon_is_measured_where_it_runs() {
    // The clock's keeper, smartd, the power service, the status agent, the
    // self-tests of the disks atomos holds whole and the one loader of its
    // enforced profile on every machine -- the time service's three units
    // (decision 0207), and its server where the machine serves time
    // (roadmap M5.155), the agent (decision 0302), the self-tests (roadmap
    // M7.92) and the loader (roadmap M4.9) --, the keyring where the vault opens
    // at boot, NetworkManager where there are networks, Unbound where one is
    // served, and the resolver's front over TLS where the machine serves DNS
    // over TLS (Q-634), and Kea and the service naming its leases where one
    // is handed addresses, and the fetcher of the DNS threat feeds and its
    // loader where the resolver asks upstream, and the unit that sizes the
    // connection table where the machine carries other machines'
    // connections, and the one loader of the enforced profiles where any
    // of those runs under its profile enforced -- the front's here
    // (D-20270101-0213; roadmap M4.9): each held under its ceiling, and
    // running -- smartd where it runs, real hardware, which its own claim
    // knows, and the two that run once and end not at all.
    let confined = |blocks: &str, source: &str| -> Vec<String> {
        claims_on(blocks, source)
            .into_iter()
            .filter_map(|expectation| {
                expectation
                    .id
                    .strip_prefix("hardening:confined/")
                    .map(str::to_owned)
            })
            .collect()
    };
    assert_eq!(
        confined(HOME, COHERENT),
        [
            "atomos-time-steer.service",
            "atomos-time.service",
            "atomos-time-retain-journal.service",
            "atomos-time-wait.service",
            "atomos-time-serve.service",
            "smartmontools.service",
            "atomos-power.service",
            "atomos-disk-self-test-short.service",
            "atomos-disk-self-test-extended.service",
            "atomos-keyring.service",
            "atomos-feeds.service",
            "atomos-feeds-load.service",
            "atomos-ingress.service",
            "atomos-ingress@private.service",
            "atomos-node-status.service",
            "NetworkManager.service",
            "unbound.service",
            "atomos-resolver-tls.service",
            "atomos-connection-table.service",
            "atomos-apparmor-profiles.service"
        ]
    );
    let pooled = HOME.replace(
        "    range: 192.168.10.0/24\n",
        "    range: 192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n",
    );
    assert_eq!(
        confined(&pooled, COHERENT),
        [
            "atomos-time-steer.service",
            "atomos-time.service",
            "atomos-time-retain-journal.service",
            "atomos-time-wait.service",
            "atomos-time-serve.service",
            "smartmontools.service",
            "atomos-power.service",
            "atomos-disk-self-test-short.service",
            "atomos-disk-self-test-extended.service",
            "atomos-keyring.service",
            "atomos-feeds.service",
            "atomos-feeds-load.service",
            "atomos-ingress.service",
            "atomos-ingress@private.service",
            "atomos-ingress-clients.service",
            "atomos-node-status.service",
            "NetworkManager.service",
            "unbound.service",
            "atomos-resolver-tls.service",
            "atomos-kea@private.service",
            "atomos-lease-names.service",
            "atomos-connection-table.service",
            "atomos-apparmor-profiles.service"
        ]
    );
    let pooled_claims = claims_on(&pooled, COHERENT);
    let running = |unit: &str| {
        pooled_claims
            .iter()
            .any(|expectation| expectation.id == format!("hardening:running/{unit}"))
    };
    assert!(running("atomos-kea@private.service"), "and running");
    // The table's sizing stays active once it wrote its two files.
    assert!(running("atomos-connection-table.service"));
    // The clients' teller runs; the ingress program's oneshots are done.
    assert!(running("atomos-ingress-clients.service"));
    assert!(!running("atomos-ingress.service"));
    assert!(!running("atomos-ingress@private.service"));
}

#[test]
fn a_machine_of_no_network_measures_the_daemons_it_runs() {
    // [`every_daemon_is_measured_where_it_runs`]'s machine of one network
    // that provides nothing and reaches nothing: no wait for a clock, no
    // server, the way to sleep held; and Unbound running where it serves.
    let confined = |blocks: &str, source: &str| -> Vec<String> {
        claims_on(blocks, source)
            .into_iter()
            .filter_map(|expectation| {
                expectation
                    .id
                    .strip_prefix("hardening:confined/")
                    .map(str::to_owned)
            })
            .collect()
    };
    assert_eq!(
        confined(
            "networks:\n  - name: lan\n    internet: none\n",
            "networks:\n  - network: lan\n"
        ),
        // No wait for a clock nothing can set (decision 0207): no server
        // it reaches, no hypervisor's clock. A client of the network that
        // provides nothing may sleep, and holds its way (decision 0400).
        [
            "atomos-time-steer.service",
            "atomos-time.service",
            "atomos-time-retain-journal.service",
            "smartmontools.service",
            "atomos-power.service",
            "atomos-disk-self-test-short.service",
            "atomos-disk-self-test-extended.service",
            "atomos-ingress.service",
            "atomos-ingress@lan.service",
            "atomos-resident.service",
            "atomos-node-status.service",
            "NetworkManager.service",
            "atomos-apparmor-profiles.service"
        ]
    );
    assert!(
        claims_on(HOME, COHERENT)
            .iter()
            .any(|expectation| expectation.id == "hardening:running/unbound.service"),
        "and running"
    );
}

#[test]
fn the_time_server_is_measured_under_its_ceiling_and_running_where_it_serves() {
    // Roadmap M5.155: where the machine serves time, `atomos-time serve`
    // under the ceiling its unit was measured to, and running -- systemd
    // starts it with its sockets.
    let gateway = claims_on(HOME, COHERENT);
    let measured = gateway
        .iter()
        .find(|expectation| expectation.id == "hardening:confined/atomos-time-serve.service")
        .expect("measured");
    assert_eq!(
        measured.check,
        atomos_config::expectations::under_its_ceiling("atomos-time-serve.service")
    );
    assert!(
        gateway
            .iter()
            .any(|expectation| expectation.id == "hardening:running/atomos-time-serve.service"),
        "and running"
    );
}

#[test]
fn the_time_service_s_units_are_measured_and_its_steerer_not_stopped() {
    // Decision 0207, where the time service keeps the clock: each of its
    // units under its ceiling, and running -- but the steerer, which
    // starts once a boot by its socket: stopped, nothing starts it again,
    // and whether it runs is `time:steerer_alone`'s. The wait for the
    // clock where anything can set it (a virtual machine reads its
    // hypervisor's): on a real machine that reaches no server, none. The
    // journal's retention, which runs once a boot, under its own ceiling.
    let confined = |blocks: &str, source: &str| -> Vec<String> {
        claims_on(blocks, source)
            .into_iter()
            .filter_map(|expectation| {
                expectation
                    .id
                    .strip_prefix("hardening:confined/")
                    .map(str::to_owned)
            })
            .collect()
    };
    // Hardware that may sleep -- what is recommended where the file says
    // nothing -- holds the way to sleep and back in memory (decision 0400),
    // under its own profile, loaded before it by the one loader; hardware that never sleeps
    // holds none, nor does a virtual machine: it has no lid, and its disk is
    // its hypervisor's (decision 0400, item 12).
    assert_eq!(
        confined("", ""),
        [
            "atomos-time-steer.service",
            "atomos-time.service",
            "atomos-time-retain-journal.service",
            "smartmontools.service",
            "atomos-power.service",
            "atomos-disk-self-test-short.service",
            "atomos-disk-self-test-extended.service",
            "atomos-resident.service",
            "atomos-node-status.service",
            "atomos-apparmor-profiles.service"
        ]
    );
    assert_eq!(
        confined("", "sleep: never\n"),
        [
            "atomos-time-steer.service",
            "atomos-time.service",
            "atomos-time-retain-journal.service",
            "smartmontools.service",
            "atomos-power.service",
            "atomos-disk-self-test-short.service",
            "atomos-disk-self-test-extended.service",
            "atomos-node-status.service",
            "atomos-apparmor-profiles.service"
        ]
    );
    assert_eq!(
        confined("", "sleep: allowed\ntarget: vm\n"),
        [
            "atomos-time-steer.service",
            "atomos-time.service",
            "atomos-time-retain-journal.service",
            "atomos-time-wait.service",
            "smartmontools.service",
            "atomos-power.service",
            "atomos-disk-self-test-short.service",
            "atomos-disk-self-test-extended.service",
            "atomos-node-status.service",
            "atomos-apparmor-profiles.service",
        ]
    );
    let minimal = claims("target: vm\n");
    let running_on = |unit: &str| {
        minimal
            .iter()
            .any(|expectation| expectation.id == format!("hardening:running/{unit}"))
    };
    assert!(running_on("atomos-time.service"));
    assert!(running_on("atomos-time-wait.service"));
    assert!(!running_on("atomos-time-steer.service"));
    for unit in [
        "atomos-time-steer.service",
        "atomos-time.service",
        "atomos-time-wait.service",
    ] {
        let measured = minimal
            .iter()
            .find(|expectation| expectation.id == format!("hardening:confined/{unit}"))
            .unwrap_or_else(|| panic!("{unit} measured"));
        assert_eq!(
            measured.check,
            atomos_config::expectations::under_its_ceiling(unit),
            "{unit}"
        );
    }
}

/// What the running machine says of each unit, for the claim that every
/// unit is held ([`every_unit_against`]).
struct Machine<'a> {
    /// The services `systemctl` lists as running.
    running: &'a [&'a str],
    /// The units atomos wrote, files in the directory the claim reads.
    ours: &'a [&'a str],
    /// What `systemd-analyze security` scores each unit at; a unit not
    /// here, nothing it says.
    scores: &'a [(&'a str, &'a str)],
    /// The ceiling each unit says, in its file or a drop-in beside it, as
    /// `systemctl cat` shows it; a unit not here, none.
    ceilings: &'a [(&'a str, &'a str)],
    /// The units in the test's own slice.
    tests: &'a [&'a str],
    /// Whether systemd answers when its units are listed.
    answers: bool,
    /// The drop-ins systemd says lie beside a unit, by unit; a unit not
    /// here, none. A unit's file is the one atomos wrote where it is one of
    /// `ours`, and the package's elsewhere.
    dropins: &'a [(&'a str, &'a str)],
}

/// The script of the claim that every unit is held under its exposure
/// ceiling, as its package ships it, or by a debt row, derived from
/// `blocks` and `source` and run against a `systemctl` and a
/// `systemd-analyze` of the test's own that say what `machine` holds, with
/// atomos's units in a directory of the test's own: whether it passed, and
/// what it said.
fn every_unit_against(blocks: &str, source: &str, machine: &Machine<'_>) -> (bool, String) {
    every_unit_of(
        &super::common::projects::on(blocks, source)
            .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error))),
        machine,
    )
}

/// A stand-in for `systemd-analyze security` on `machine`, asked once for
/// every unit as the claim asks it: each unit's table ends in its overall
/// level, the score `machine` gives it.
fn scorer(machine: &Machine<'_>) -> String {
    use std::fmt::Write as _;
    let mut scorer = String::from("#!/bin/sh\nshift 2\nfor unit; do\n  case \"$unit\" in\n");
    for (unit, score) in machine.scores {
        let _ = writeln!(
            scorer,
            "    {unit}) echo '-> Overall exposure level for {unit}: {score} MEDIUM' ;;"
        );
    }
    scorer.push_str("  esac\ndone\n");
    scorer
}

/// The script of the claim that every unit is held, derived from `config`
/// and run as [`every_unit_against`] runs it.
fn every_unit_of(config: &atomos_config::schema::Config, machine: &Machine<'_>) -> (bool, String) {
    use std::fmt::Write as _;
    let claim = atomos_config::expectations::derive(config)
        .into_iter()
        .find(|expectation| expectation.id == "hardening:exposure/every_unit_held")
        .expect("claimed on every machine");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script: {:?}", claim.check);
    };
    assert_eq!(
        argv.get(3).map(String::as_str),
        Some("/etc/systemd/system"),
        "the units atomos wrote are read where it writes them"
    );
    let temporary = tempfile::Builder::new()
        .prefix("atomos-every-unit-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    let units = at.join("units");
    std::fs::create_dir(&units).expect("a directory for the units");
    for unit in machine.ours {
        std::fs::write(units.join(unit), "[Service]\n").expect("a unit written");
    }
    // Neither a template nor a link to a unit -- an alias, to a file -- is
    // a unit of its own to ask.
    std::fs::write(units.join("atomos-template@.service"), "[Service]\n").expect("a template");
    std::fs::write(at.join("aliased.service"), "[Service]\n").expect("a unit elsewhere");
    std::os::unix::fs::symlink(at.join("aliased.service"), units.join("alias.service"))
        .expect("a link");
    let mut listed = String::new();
    for unit in machine.running {
        let _ = writeln!(listed, "{unit} loaded active running something");
    }
    // The ceiling each unit says, as `systemctl cat` shows its files.
    let mut systemctl = String::from("#!/bin/sh\ncase \"$1 $3\" in\n");
    for (unit, ceiling) in machine.ceilings {
        let _ = writeln!(
            systemctl,
            "  'cat {unit}') printf '[Service]\\n{}={ceiling}\\n'; exit 0 ;;",
            atomos_config::expectations::CEILING
        );
    }
    systemctl.push_str("  cat*) echo '[Service]'; exit 0 ;;\nesac\n");
    // Where each unit's file is, and the drop-ins beside it.
    systemctl.push_str("case \"$2 $4\" in\n");
    for unit in machine.running.iter().chain(machine.ours) {
        let fragment = if machine.ours.contains(unit) {
            units.join(unit).display().to_string()
        } else {
            format!("/usr/lib/systemd/system/{unit}")
        };
        let dropins = machine
            .dropins
            .iter()
            .find(|(of, _)| of == unit)
            .map_or("", |(_, dropins)| dropins);
        let _ = writeln!(
            systemctl,
            "  '--property=FragmentPath {unit}') echo '{fragment}'; exit 0 ;;\n  \
             '--property=DropInPaths {unit}') echo '{dropins}'; exit 0 ;;"
        );
    }
    let _ = write!(
        systemctl,
        "esac\ncase \"$1 $4\" in\n  list-units*) printf '{listed}' ;;\n"
    );
    for unit in machine.tests {
        let _ = writeln!(
            systemctl,
            "  'show {unit}') echo {} ;;",
            atomos_test_world::TEST_SLICE
        );
    }
    systemctl.push_str("esac\n");
    let systemctl = if machine.answers {
        systemctl
    } else {
        "#!/bin/sh\nexit 1\n".to_owned()
    };
    atomos_testkit::executable::write(at.join("systemctl"), systemctl, 0o755);
    atomos_testkit::executable::write(at.join("systemd-analyze"), scorer(machine), 0o755);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..3])
        .arg(&units)
        .env(
            "PATH",
            format!(
                "{}:{}",
                at.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .expect("sh runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// Verifies: STD-SEC-32, STD-SEC-34. Technique: partition -- one unit of
/// each class the claim knows, then one of none, and boundary values of a
/// score against its ceiling. Oracle: the classes' definition (`holding`'s
/// documentation) and `systemd-analyze security --threshold=`'s, which
/// takes tenths: a unit held by its own claim, one run as shipped for a
/// written reason, one scoring no more than the ceiling it says, passes;
/// one that says none, or scores above it, fails and is named, with its
/// score.
///
/// A router's units: sshd and the journal as shipped, the keyring held by
/// its own claim, a unit of atomos's own and Unbound under its drop-in,
/// each under the ceiling it says -- the score at it, below it, and below
/// it across a leading zero, which `sh` would read as octal.
#[test]
fn every_unit_is_held_by_its_claim_as_shipped_or_under_the_ceiling_it_says() {
    let router = Machine {
        running: &[
            "ssh.service",
            "systemd-journald.service",
            "unbound.service",
            "atomos-keyring.service",
            "atomos-testd.service",
        ],
        ours: &[
            "atomos-keyring.service",
            "atomos-written.service",
            "atomos-low.service",
            // And the test's own daemon, in the test's slice, which a
            // shipped image never carries.
            "atomos-testd.service",
        ],
        scores: &[
            ("unbound.service", "2.4"),
            ("atomos-written.service", "1.1"),
            ("atomos-low.service", "0.8"),
        ],
        ceilings: &[
            ("unbound.service", "2.4"),
            ("atomos-written.service", "1.2"),
            ("atomos-low.service", "0.9"),
        ],
        tests: &["atomos-testd.service"],
        answers: true,
        dropins: &[],
    };
    let (passed, said) = every_unit_against(HOME, COHERENT, &router);
    assert!(passed, "{said}");
    assert_eq!(said, "");

    // A daemon a package started that nobody confined or named, a unit of
    // atomos's own that says no ceiling, and two that score above theirs --
    // each named, with its score, or said to have none.
    let (passed, said) = every_unit_against(
        "",
        "",
        &Machine {
            running: &["ssh.service", "lighttpd.service"],
            ours: &[
                "atomos-rogue.service",
                "atomos-over.service",
                "atomos-just-over.service",
            ],
            scores: &[
                ("lighttpd.service", "9.6"),
                ("atomos-over.service", "1.3"),
                ("atomos-just-over.service", "0.9"),
            ],
            ceilings: &[
                ("atomos-over.service", "1.0"),
                ("atomos-just-over.service", "0.8"),
            ],
            tests: &[],
            answers: true,
            dropins: &[],
        },
    );
    assert!(!passed, "{said}");
    assert!(
        said.contains(
            "held by no exposure ceiling and named nowhere: atomos-rogue.service=unscored \
             lighttpd.service=9.6"
        ),
        "every one is named, sorted: {said}"
    );
    assert!(
        said.contains(
            "scored above the ceiling its unit says, score/ceiling: \
             atomos-just-over.service=0.9/0.8 atomos-over.service=1.3/1.0"
        ),
        "{said}"
    );
    // Neither the template nor the link the directory holds is asked.
    assert!(!said.contains("atomos-template@"), "{said}");
    assert!(!said.contains("alias"), "{said}");
    // A machine whose units cannot be listed is not seen to be held.
    let (passed, said) = every_unit_against(
        HOME,
        COHERENT,
        &Machine {
            answers: false,
            ..router
        },
    );
    assert!(!passed, "{said}");
}

/// A member of a site's cluster, as the acceptance tests boot it.
fn a_cluster_member() -> atomos_config::schema::Config {
    super::common::configurations()
        .into_iter()
        .map(|(_, config)| config)
        .find(|config| config.cluster.is_some())
        .expect("the acceptance tests' cluster")
}

/// Verifies: STD-SEC-32 (CONTRIBUTING §12b, §15.17). Requirement: k3s's
/// unit, whose baseline the owner's grant under Q-550 lifts whole, is let
/// through by the grant and not by a score, only as atomos wrote it -- its
/// file under `/etc/systemd/system`, nothing laid beside it -- and the
/// unit that lays the cluster's authorities down is held under its own
/// ceiling. Technique: partition -- the unit as written, with a drop-in
/// beside it, and from a file of another's. Oracle: the grant's scope as
/// CONTRIBUTING §15.17 states it.
#[test]
fn k3s_s_unit_is_held_by_its_grant_only_as_atomos_wrote_it() {
    use atomos_config::expectations::{Excepted, UnitHolding, holding};
    let member = a_cluster_member();
    assert_eq!(
        holding(&member, "k3s.service"),
        UnitHolding::Excepted(Excepted::ContainerHost)
    );
    assert_eq!(Excepted::on(&member), [Excepted::ContainerHost]);
    assert_eq!(
        holding(&member, "atomos-k3s-authorities.service"),
        UnitHolding::Claimed
    );
    // No grant where no cluster runs: k3s there is held by nothing but a
    // ceiling it would have to say.
    let home = super::common::projects::on(HOME, COHERENT).expect("accepted");
    assert_eq!(Excepted::on(&home), []);
    assert_eq!(holding(&home, "k3s.service"), UnitHolding::Written);

    let machine = |ours, dropins| Machine {
        running: &["k3s.service", "atomos-keyring.service"],
        ours,
        scores: &[
            ("k3s.service", "9.6"),
            ("atomos-k3s-authorities.service", "1.1"),
        ],
        ceilings: &[("atomos-k3s-authorities.service", "1.4")],
        tests: &[],
        answers: true,
        dropins,
    };
    let written = [
        "k3s.service",
        "atomos-k3s-authorities.service",
        "atomos-keyring.service",
    ];
    let (passed, said) = every_unit_of(&member, &machine(&written, &[]));
    assert!(passed, "{said}");
    assert!(!said.contains("k3s.service="), "not scored: {said}");

    let laid = "/run/systemd/system/k3s.service.d/90-more.conf";
    let beside = [("k3s.service", laid)];
    let (passed, said) = every_unit_of(&member, &machine(&written, &beside));
    assert!(!passed, "{said}");
    assert!(
        said.contains(
            "excepted from the baseline by a grant of CONTRIBUTING §15, but not run from the \
             file atomos wrote alone: k3s.service("
        ) && said.contains(&format!(", drop-ins {laid})")),
        "{said}"
    );

    let (passed, said) = every_unit_of(
        &member,
        &machine(
            &["atomos-k3s-authorities.service", "atomos-keyring.service"],
            &[],
        ),
    );
    assert!(!passed, "{said}");
    assert!(
        said.contains("k3s.service(/usr/lib/systemd/system/k3s.service)"),
        "{said}"
    );
}

/// Verifies: STD-SEC-32, STD-SEC-34. Technique: partition, the same classes
/// as the machine's, asked of the configuration: what the running
/// machine's script embeds is what `holding` says.
#[test]
fn a_unit_s_holding_is_its_claim_first_then_a_grant_then_its_reason_then_its_ceiling() {
    use atomos_config::expectations::{AS_SHIPPED, UnitHolding, claimed, holding};
    let config = super::common::projects::on(HOME, COHERENT)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert_eq!(holding(&config, "unbound.service"), UnitHolding::Claimed);
    assert!(
        claimed(&config)
            .iter()
            .any(|unit| unit == "atomos-keyring.service"),
        "the keyring where the vault opens at boot"
    );
    let shipped = AS_SHIPPED
        .iter()
        .find(|(pattern, _)| *pattern == "ssh.service")
        .map(|(_, why)| *why)
        .expect("sshd is run as shipped");
    assert_eq!(
        holding(&config, "ssh.service"),
        UnitHolding::AsShipped(shipped)
    );
    assert_eq!(holding(&config, "lighttpd.service"), UnitHolding::Written);
    assert_eq!(
        holding(&config, "atomos-pool-create-system.service"),
        UnitHolding::Written
    );
    // Each name is a reason: none may be said in fewer words than a sentence.
    for (pattern, why) in AS_SHIPPED {
        assert!(pattern.ends_with(".service"), "{pattern}");
        assert!(why.split(' ').count() > 5, "{pattern}: {why}");
    }
}

#[test]
fn a_running_service_is_broken_by_stopping_it_but_never_the_keyring() {
    // Q-230: stopped and started again -- but never the keyring holding the
    // vault open, which would want a passphrase nothing on the machine has.
    let expectations = claims_on(
        "domain: office.example.com\nnetworks:\n  - name: lan\n    vlan: 10\n    range: \
         192.168.10.0/24\n  - name: wan\n    internet: exposed\n",
        "networks:\n  - network: lan\n    role: provider\n  - network: wan\ndns:\n  upstream: \
         [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
    );
    let breaker = |unit: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == format!("hardening:running/{unit}"))
            .unwrap_or_else(|| panic!("{unit} is claimed running"))
            .breaker
            .clone()
    };
    assert!(
        matches!(breaker("atomos-keyring.service"), Breaker::Unbreakable(..)),
        "{:?}",
        breaker("atomos-keyring.service")
    );
    assert_eq!(
        breaker("unbound.service"),
        Breaker::Stopped(Stopped::units(["unbound.service"], Outcome::Otherwise))
    );
}

#[test]
fn a_supplicant_the_bus_would_start_again_is_held_stopped_while_broken() {
    // Technique: the unit the bus starts for its name, held as every unit a
    // breaker stops. Oracle: the WLAN test's red of 2026-12-24, where
    // NetworkManager's call on the bus started the supplicant again and
    // replaced the breaker's stop: held, the bus's start is skipped.
    let expectations = claims_on(
        "sites:\n  - name: here\n    timezone: Europe/Vienna\nnetworks:\n  - name: office\n    \
         internet: exposed\n",
        "networks:\n  - network: office\nhardware: [wifi]\n",
    );
    let breaker = expectations
        .iter()
        .find(|expectation| expectation.id == "hardening:running/wpa_supplicant.service")
        .expect("the supplicant is claimed running")
        .breaker
        .clone();
    assert_eq!(
        breaker,
        Breaker::Stopped(Stopped::units(
            ["wpa_supplicant.service"],
            Outcome::Otherwise
        ))
    );
}

/// Verifies: STD-SEC-34. Requirement: every packaged daemon atomos holds
/// under a ceiling cites its dated research. Technique: every configuration
/// a module's page shows and every example, every unit under a ceiling that
/// is not atomos's own unit or an operator's service. Oracle: `RESEARCHED`,
/// whose rows the crate's own test holds to the module pages.
#[test]
fn every_packaged_daemon_under_a_ceiling_cites_its_dated_research() {
    let configurations = super::common::configurations();
    assert!(configurations.len() > 50, "{}", configurations.len());
    let mut asked = std::collections::BTreeSet::new();
    for (name, config) in &configurations {
        let operators: Vec<String> = config
            .services
            .iter()
            .map(atomos_config::schema::services::Service::unit)
            .collect();
        for unit in atomos_config::expectations::claimed(config) {
            if operators.contains(&unit)
                || (unit.starts_with("atomos-") && !unit.starts_with("atomos-kea@"))
            {
                continue;
            }
            assert!(
                atomos_config::expectations::researched(&unit).is_some(),
                "{unit}, under a ceiling in {name}, cites no research"
            );
            asked.insert(unit);
        }
    }
    // The walk reached the packaged daemons: the disks' health, the
    // network's backend and supplicant, the resolver, Kea and ZED.
    for unit in [
        "smartmontools.service",
        "NetworkManager.service",
        "wpa_supplicant.service",
        "unbound.service",
        "zfs-zed.service",
    ] {
        assert!(
            asked.contains(unit),
            "{unit} was never under a ceiling: {asked:?}"
        );
    }
    assert!(
        asked.iter().any(|unit| unit.starts_with("atomos-kea@")),
        "{asked:?}"
    );
}

/// Verifies: STD-SEC-38 (the server half: every service a server image
/// runs unconfined is its own debt row). Technique: every configuration a
/// module's page shows and every example; every unit `holding` knows --
/// held by a claim of its own, run as shipped -- but those of a desktop's
/// or a kiosk's session, or of a person's login -- the sound stack's units,
/// which run while a person is logged in, as the same programs ran inside
/// `user@<uid>.service` before (D-20261223-0822) --, which the server half
/// does not ask. Oracle: `unprofiled_on`, what the machine's claim lets
/// through as debt.
#[test]
fn every_unit_a_server_may_run_unconfined_is_a_debt_row_of_its_own() {
    use atomos_config::expectations::{
        AS_SHIPPED, Excepted, UNPROFILED, UNPROFILED_SERVICES, claimed, enforced_on,
        profiles_loader_unit, unprofiled_on,
    };
    let session = [
        "user@*.service",
        "atomos-desktop.service",
        "atomos-wake.service",
        "atomos-kiosk.service",
        "atomos-kiosk-program.service",
        "atomos-consoles.service",
        atomos_programs::SHELL_UNITS,
        // The holder of a desktop's or a kiosk's session's console.
        "atomos-*-console.service",
        "pipewire@*.service",
        "wireplumber@*.service",
        "pipewire-pulse@*.service",
    ];
    // A pattern run as shipped is a row of its own, or split into rows of
    // the units of it a server runs: `systemd-*.service` into journald's,
    // logind's, udev's and those the claims start over the bus, so that
    // another of systemd's is named, not let through.
    for (pattern, _) in AS_SHIPPED {
        assert!(
            session.contains(pattern)
                || UNPROFILED.iter().any(|row| {
                    row.unit == *pattern
                        || atomos_config::expectations::pattern_matches(pattern, row.unit)
                }),
            "{pattern} runs as shipped and is no debt row of UNPROFILED"
        );
    }
    // A unit a grant lifts the baseline of whole runs unconfined by
    // AppArmor too, until its profile comes.
    for case in Excepted::ALL {
        assert!(
            UNPROFILED.iter().any(|debt| debt.unit == case.unit()),
            "{} is excepted by its grant and is no debt row of UNPROFILED",
            case.unit()
        );
    }
    for (name, config) in &super::common::configurations() {
        let debt = unprofiled_on(config);
        let row = |unit: &str| {
            debt.iter()
                .find(|(pattern, _)| atomos_config::expectations::pattern_matches(pattern, unit))
                .map(|(_, row)| *row)
        };
        // A unit whose profile is enforced runs under it, and the one
        // loader of the enforced profiles runs to its end before them, under
        // none: no profile can precede the policy it loads (roadmap M4.9).
        // Neither is debt.
        let enforced = enforced_on(config);
        for unit in claimed(config) {
            if session
                .iter()
                .any(|pattern| atomos_config::expectations::pattern_matches(pattern, &unit))
            {
                continue;
            }
            if enforced.contains(&unit) || unit == profiles_loader_unit() {
                assert_eq!(
                    row(&unit),
                    None,
                    "{unit} is enforced in {name}, and a debt row"
                );
                continue;
            }
            assert!(
                row(&unit).is_some(),
                "{unit}, under a ceiling in {name}, is no debt row"
            );
        }
        for service in &config.services {
            assert_eq!(row(&service.unit()), Some(&UNPROFILED_SERVICES), "{name}");
        }
    }
}

/// The script of the claim that the resolver runs under atomos's own unit,
/// run against a `systemctl` of the test's own that shows `shown` -- each
/// property's value, as `systemctl show -P` prints it -- and with the paths
/// it asks after under a root of the test's own, `present` there.
fn own_unit_against(shown: &[(&str, &str)], present: &[&str]) -> (bool, String) {
    use std::fmt::Write as _;
    let claim = claims_on(HOME, COHERENT)
        .into_iter()
        .find(|expectation| expectation.id == "hardening:own_unit/unbound.service")
        .expect("claimed where the resolver is served");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script: {:?}", claim.check);
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-own-unit-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    let root = at.join("root");
    for path in present {
        let file = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(&file, "").expect("written");
    }
    let mut fake = String::from("#!/bin/sh\ncase \"$1 $2 $3 $4\" in\n");
    for (property, value) in shown {
        let _ = writeln!(
            fake,
            "  'show -P {property} unbound.service') printf '%s\\n' '{value}' ;;"
        );
    }
    fake.push_str("  *) echo ;;\nesac\n");
    atomos_testkit::executable::write(at.join("systemctl"), fake, 0o755);
    // The paths it asks after, under the test's root rather than the
    // machine's: the build machine's own are not the image's.
    let script = argv[2].replace("test ! -e /", &format!("test ! -e {}/", root.display()));
    let out = atomos_testkit::run::command(&argv[0])
        .args([&argv[1], &script])
        .env(
            "PATH",
            format!(
                "{}:{}",
                at.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .expect("sh runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Requirement: the resolver runs under atomos's own unit and no other --
/// systemd reads it from `/etc`, as the `unbound` account, reloaded through
/// its control program, nothing run around its start -- and nothing of
/// Debian's unit, its helper or its System V script is on the machine
/// (Q-091, measurement 0225). Technique: decision table, one condition
/// broken a row. Oracle: the claim's own script against a `systemctl` of
/// the test's own, systemd 257's words for each property.
#[test]
fn the_resolver_s_own_unit_is_claimed_and_each_departure_from_it_fails() {
    use atomos_config::expectations::{RESOLVER_NOT_UNPACKED, resolver_unit_file};
    // Claimed where the resolver is served, and nowhere else.
    assert!(
        !claims("")
            .iter()
            .any(|expectation| expectation.id.starts_with("hardening:own_unit/")),
        "a machine that serves no network runs no resolver"
    );
    let claim = claims_on(HOME, COHERENT)
        .into_iter()
        .find(|expectation| expectation.id == "hardening:own_unit/unbound.service")
        .expect("claimed where the resolver is served");
    let Breaker::Commands {
        breaks, outcome, ..
    } = &claim.breaker
    else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(breaks.contains("ExecStartPre=/usr/bin/true"), "{breaks}");

    let reload = "{ path=/usr/lib/atomos/atomos-unbound-reload ; \
                  argv[]=/usr/lib/atomos/atomos-unbound-reload ; ignore_errors=no ; \
                  start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }";
    let unit_file = resolver_unit_file();
    let atomos_s = [
        ("FragmentPath", unit_file.as_str()),
        ("User", "unbound"),
        ("ExecStartPre", ""),
        ("ExecStopPost", ""),
        ("ExecReload", reload),
    ];
    let (passed, said) = own_unit_against(&atomos_s, &[]);
    assert!(passed, "atomos's own unit, nothing of Debian's: {said}");

    let helper = "{ path=/usr/libexec/unbound-helper ; argv[]=/usr/libexec/unbound-helper \
                  chroot_setup ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; \
                  code=(null) ; status=0/0 }";
    let signalled = "{ path=/usr/bin/kill ; argv[]=/usr/bin/kill -HUP $MAINPID ; ignore_errors=no ; \
                     start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }";
    // Debian's client, which no image carries (decision 0313).
    let debian_s = "{ path=/usr/sbin/unbound-control ; argv[]=/usr/sbin/unbound-control reload ; \
                    ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; \
                    status=0/0 }";
    for (property, value) in [
        ("FragmentPath", "/usr/lib/systemd/system/unbound.service"),
        ("User", ""),
        ("User", "root"),
        ("ExecStartPre", helper),
        ("ExecStopPost", helper),
        ("ExecReload", signalled),
        ("ExecReload", debian_s),
        ("ExecReload", ""),
    ] {
        let shown: Vec<(&str, &str)> = atomos_s
            .iter()
            .map(|&(name, atomos)| (name, if name == property { value } else { atomos }))
            .collect();
        let (passed, said) = own_unit_against(&shown, &[]);
        assert!(!passed, "{property}={value} passed: {said}");
    }
    for path in RESOLVER_NOT_UNPACKED {
        let (passed, said) = own_unit_against(&atomos_s, &[path]);
        assert!(!passed, "{path} on the machine passed: {said}");
    }
}

/// Verifies: REQ-UNBOUND-21. Technique: partition, decision-table. Oracle:
/// the claim's own script on a root of the test's own. The claim that
/// Debian's control program of Unbound is not on a machine that runs the
/// resolver (decision 0313): made there and nowhere else, holding where
/// none of its paths is there and failing where any one is, and broken by
/// a program put where Debian's was.
#[test]
fn debian_s_control_program_is_claimed_absent_where_the_resolver_runs() {
    use atomos_config::expectations::RESOLVER_CONTROL_NOT_UNPACKED;
    assert!(
        !claims("")
            .iter()
            .any(|expectation| expectation.id == "hardening:not_shipped/unbound_control"),
        "a machine that runs no resolver"
    );
    let claim = claims_on(HOME, COHERENT)
        .into_iter()
        .find(|expectation| expectation.id == "hardening:not_shipped/unbound_control")
        .expect("claimed where the resolver runs");
    assert_eq!(
        claim.breaker,
        Breaker::Commands {
            breaks: "ln -s /usr/bin/true /usr/sbin/unbound-control".to_owned(),
            mends: "rm /usr/sbin/unbound-control".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script: {:?}", claim.check);
    };
    let against = |present: &[&str]| {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-control-absent-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the call's own");
        let root = temporary.path().join("root");
        for path in present {
            let file = root.join(path.trim_start_matches('/'));
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(&file, "").expect("written");
        }
        // The paths it asks after, under the test's root.
        let script = argv[2].replace("test ! -e /", &format!("test ! -e {}/", root.display()));
        atomos_testkit::run::command(&argv[0])
            .args([&argv[1], &script])
            .output()
            .expect("sh runs")
            .status
            .success()
    };
    assert!(against(&[]), "nothing of Debian's client there");
    for path in RESOLVER_CONTROL_NOT_UNPACKED {
        assert!(!against(&[path]), "{path} on the machine passed");
    }
}
