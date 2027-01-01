// SPDX-License-Identifier: Apache-2.0

//! Write-xor-execute held by the act (REQ-SEC-37, roadmap M4.330): each
//! way past `MemoryDenyWriteExecute=` claimed refused on a booted machine,
//! with its control and a breaker per closure, a desktop's host spawn, and
//! every confined unit's closures -- a part of the hardening claims' tests
//! (`hardening.rs`), apart by its seam.

use atomos_config::expectations::{Breaker, Check, Level, Origin};
use atomos_test_world::answer::Outcome;

use super::common::claims::claims;

/// The command a row of `hardening:write_xor_execute` runs, by its id, and
/// its breaker's drop-in, its file and its lines. A row that asks System
/// V's way refused -- `segment`, and the host spawn's -- declares the
/// refusal its act provokes, the unit's filter answering `shmget` with an
/// error; the breaker of their controls, which refuses it, declares the
/// same.
fn write_xor_execute_row(
    expectations: &[atomos_config::expectations::Expectation],
    id: &str,
) -> (Vec<String>, String, String) {
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == id)
        .unwrap_or_else(|| panic!("every image claims {id}"));
    assert_eq!(claim.level, Level::Three, "{id}");
    assert_eq!(claim.origin, Origin::defaulted("hardening"), "{id}");
    let refused = [
        "hardening:write_xor_execute/segment",
        "hardening:write_xor_execute/spawn",
    ];
    assert_eq!(
        matches!(claim.check, Check::Provoking { .. }),
        refused.contains(&id),
        "{id}"
    );
    let check = match &claim.check {
        Check::Provoking { provoked, claim } if refused.contains(&id) => {
            assert_eq!(provoked.fields(), ["seccomp", "errno", "shmget"], "{id}");
            claim.as_ref()
        }
        check => check,
    };
    let Check::CommandSucceeds { argv } = check else {
        panic!("a command's answer: {:?}", claim.check);
    };
    let refusing = [
        "hardening:write_xor_execute/control/segment",
        "hardening:write_xor_execute/spawn/control",
    ];
    let (breaks, mends) = match &claim.breaker {
        Breaker::Refusing {
            breaks,
            mends,
            outcome,
            provoked,
        } if refusing.contains(&id) => {
            assert_eq!(provoked.fields(), ["seccomp", "errno", "shmget"], "{id}");
            assert_eq!(*outcome, Outcome::Otherwise, "{id}");
            (breaks, mends)
        }
        Breaker::Commands {
            breaks,
            mends,
            outcome,
        } if !refusing.contains(&id) => {
            assert_eq!(*outcome, Outcome::Otherwise, "{id}");
            (breaks, mends)
        }
        breaker => panic!("{id} broken by a drop-in: {breaker:?}"),
    };
    (argv.clone(), breaks.clone(), mends.clone())
}

/// The control of `way`'s row of `hardening:write_xor_execute`: the
/// directive without what holds it, every way mapped; broken by the way's
/// `closure`.
fn write_xor_execute_control(
    expectations: &[atomos_config::expectations::Expectation],
    way: &str,
    closure: &str,
) {
    let (argv, breaks, _) = write_xor_execute_row(
        expectations,
        &format!("hardening:write_xor_execute/control/{way}"),
    );
    let unit = format!("atomos-write-execute-control-{way}");
    assert_eq!(argv[5], format!("--unit={unit}.service"));
    assert_eq!(
        argv[argv.len() - 3..],
        [
            "write-xor-execute".to_owned(),
            "control".to_owned(),
            way.to_owned(),
        ]
    );
    assert!(
        argv.iter()
            .any(|word| word == "--property=MemoryDenyWriteExecute=yes"),
        "{argv:?}"
    );
    assert!(
        argv.iter()
            .any(|word| word == "--property=TemporaryFileSystem=/dev/shm:mode=1777"),
        "{argv:?}"
    );
    for closed in ["NoExecPaths=", "ExecPaths=", "SystemCallFilter=~shmat"] {
        assert!(
            !argv
                .iter()
                .any(|word| word.starts_with(&format!("--property={closed}"))),
            "{closed}: {argv:?}"
        );
    }
    assert!(
        breaks.contains(&format!("[Service]\n{closure}")),
        "{way}: {breaks}"
    );
}

/// Each way of `hardening:write_xor_execute` in the system's manager: its
/// word, what reopens it over its row, and what closes it over its control.
fn system_ways() -> Vec<(&'static str, String, &'static str)> {
    let places = "/ /dev /tmp /var/tmp /var/lib/atomos-write-execute /run/atomos-write-execute";
    vec![
        (
            "segment",
            "SystemCallFilter=shmat shmget\n".to_owned(),
            "SystemCallFilter=~shmat shmget\n",
        ),
        (
            "shared-memory",
            "ExecPaths=/dev/shm\n".to_owned(),
            "NoExecPaths=/dev/shm\n",
        ),
        (
            "temporary",
            format!(
                "NoExecPaths=\nNoExecPaths={}\n",
                places.replace(" /tmp", "")
            ),
            "NoExecPaths=/tmp\n",
        ),
        (
            "var-temporary",
            format!(
                "NoExecPaths=\nNoExecPaths={}\n",
                places.replace(" /var/tmp", "")
            ),
            "NoExecPaths=/var/tmp\n",
        ),
        (
            "state",
            format!(
                "NoExecPaths=\nNoExecPaths={}\n",
                places.replace(" /var/lib/atomos-write-execute", "")
            ),
            "NoExecPaths=/var/lib/atomos-write-execute\n",
        ),
        (
            "runtime",
            format!(
                "NoExecPaths=\nNoExecPaths={}\n",
                places.replace(" /run/atomos-write-execute", "")
            ),
            "NoExecPaths=/run/atomos-write-execute\n",
        ),
    ]
}

// Requirement: REQ-SEC-37 (amended): write-xor-execute is held by refused
// calls and places mapped executable nowhere, as the kernel answers each way
// past `MemoryDenyWriteExecute=` -- each way the walls close a row, the
// memory file said open in each, and a negative control of each in a unit
// without what holds the directive. Technique: one case each way and its
// control. Oracle: the walls the manifest compiler writes (the transient
// unit's properties) and the breakers measured on atomos-build8,
// 2026-12-31: an allow after the refusal reopens System V's calls,
// `ExecPaths=/dev/shm` the shared memory, an empty `NoExecPaths=` a place.
#[test]
fn every_image_claims_each_way_past_the_directive_refused_and_its_control_mapped() {
    let expectations = claims("");
    for (way, reopened, closure) in system_ways() {
        let (argv, breaks, mends) =
            write_xor_execute_row(&expectations, &format!("hardening:write_xor_execute/{way}"));
        let unit = format!("atomos-write-execute-{way}");
        assert_eq!(
            argv[..7],
            [
                "systemd-run".to_owned(),
                "--quiet".to_owned(),
                "--wait".to_owned(),
                "--pipe".to_owned(),
                "--collect".to_owned(),
                format!("--unit={unit}.service"),
                "--property=DynamicUser=yes".to_owned(),
            ]
        );
        assert_eq!(
            argv[argv.len() - 4..],
            [
                "/usr/lib/atomos/atomos-testd".to_owned(),
                "write-xor-execute".to_owned(),
                way.to_owned(),
                "open:memory-file".to_owned(),
            ]
        );
        // The walls, what holds the directive after every call allowed,
        // and each place granted made unexecutable.
        let filters: Vec<&str> = argv
            .iter()
            .filter_map(|word| word.strip_prefix("--property=SystemCallFilter="))
            .collect();
        assert_eq!(filters, ["@system-service memfd_secret", "~shmat shmget"]);
        let unexecutable: Vec<&str> = argv
            .iter()
            .filter_map(|word| word.strip_prefix("--property=NoExecPaths="))
            .collect();
        assert_eq!(
            unexecutable,
            [
                "/ /dev /tmp /var/tmp",
                "/var/lib/atomos-write-execute /run/atomos-write-execute"
            ]
        );
        for wall in [
            "--property=MemoryDenyWriteExecute=yes",
            "--property=ExecPaths=/usr",
            "--property=TemporaryFileSystem=/dev/shm:mode=1777,noexec",
            "--property=PrivateTmpEx=disconnected",
            "--property=StateDirectory=atomos-write-execute",
            "--property=RuntimeDirectory=atomos-write-execute",
        ] {
            assert!(argv.iter().any(|word| word == wall), "{wall}: {argv:?}");
        }
        let file = format!("'/run/systemd/system/{unit}.service.d/atomos-broken.conf'");
        assert!(breaks.contains(&file), "{breaks}");
        assert!(
            breaks.contains(&format!("[Service]\n{reopened}")),
            "{way}: {breaks}"
        );
        assert_eq!(mends, format!("rm {file} && systemctl daemon-reload"));

        write_xor_execute_control(&expectations, way, closure);
    }
}

/// A desktop's claims, whose first person is ada.
fn a_desktop_s_claims() -> Vec<atomos_config::expectations::Expectation> {
    claims(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n",
    )
}

// Requirement: REQ-SEC-37 (amended), the review of mdwewalls, findings 1
// and 2: a person's host spawn holds System V's calls refused and leaves its
// places to the login's, in their manager. Technique: example and its
// control, a machine with a desktop and one without. Oracle: the walls the
// claim names, and the drop-ins `/run/systemd/user` holds for a person's
// manager.
#[test]
fn a_desktop_s_host_spawn_holds_the_calls_refused_and_the_login_s_places() {
    let desktop = a_desktop_s_claims();
    let (argv, breaks, mends) =
        write_xor_execute_row(&desktop, "hardening:write_xor_execute/spawn");
    assert_eq!(
        argv[..8],
        [
            "systemd-run",
            "--user",
            "--machine=ada@.host",
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "--unit=atomos-write-execute-spawn.service",
        ]
    );
    for wall in atomos_config::expectations::A_PERSON_S_HOST_SPAWN {
        assert!(
            argv.contains(&format!("--property={wall}")),
            "{wall}: {argv:?}"
        );
    }
    assert!(
        !argv.iter().any(|word| word.contains("NoExecPaths=")),
        "{argv:?}"
    );
    assert_eq!(
        argv[argv.len() - 7..],
        [
            "/usr/lib/atomos/atomos-testd",
            "write-xor-execute",
            "segment",
            "shared-memory",
            "temporary",
            "var-temporary",
            "open:memory-file",
        ]
    );
    let file = "'/run/systemd/user/atomos-write-execute-spawn.service.d/atomos-broken.conf'";
    assert_eq!(
        breaks,
        format!(
            "mkdir -p '/run/systemd/user/atomos-write-execute-spawn.service.d' && printf %s \
             '[Service]\nSystemCallFilter=shmat shmget\n' > {file} && \
             systemctl --user '--machine=ada@.host' daemon-reload"
        )
    );
    assert_eq!(
        mends,
        format!("rm {file} && systemctl --user '--machine=ada@.host' daemon-reload")
    );
    let (control, breaks, _) =
        write_xor_execute_row(&desktop, "hardening:write_xor_execute/spawn/control");
    assert!(
        !control.iter().any(|word| word.contains("shmat")),
        "{control:?}"
    );
    assert_eq!(
        control[control.len() - 3..],
        ["write-xor-execute", "control", "segment"]
    );
    assert!(
        breaks.contains("'[Service]\nSystemCallFilter=~shmat shmget\n'"),
        "{breaks}"
    );
    // A person's daemons are units of the system's manager: no row of
    // write-xor-execute in a person's manager but the spawn's, and none of
    // a person's where no desktop opens a session.
    let in_a_manager_of_a_person_s: Vec<&str> = desktop
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| {
            id.starts_with("hardening:write_xor_execute/")
                && *id != "hardening:write_xor_execute/units"
                && write_xor_execute_row(&desktop, id)
                    .0
                    .iter()
                    .any(|word| word == "--user")
        })
        .collect();
    assert_eq!(
        in_a_manager_of_a_person_s,
        [
            "hardening:write_xor_execute/spawn",
            "hardening:write_xor_execute/spawn/control"
        ]
    );
    assert!(
        !claims("")
            .iter()
            .any(|claim| { claim.id.starts_with("hardening:write_xor_execute/spawn") })
    );
}

// Requirement: REQ-SEC-37 (amended), the review of mdwewalls, finding 5:
// every confined unit holding the directive holds what holds it as systemd
// shows it. Technique: example. Oracle: `systemctl show` as measured.
#[test]
fn every_confined_unit_shows_what_holds_the_directive() {
    // Every confined unit's closures, as systemd shows them, on every
    // machine: the power service's among them, whose `NoExecPaths=` taken
    // back breaks it.
    let units = claims("")
        .into_iter()
        .find(|claim| claim.id == "hardening:write_xor_execute/units")
        .expect("every image claims it");
    assert_eq!(units.level, Level::Two);
    let Check::CommandSucceeds { argv } = &units.check else {
        panic!("a command's answer: {:?}", units.check);
    };
    assert!(argv[2].starts_with("n=0; if [ \"$(systemctl show -P MemoryDenyWriteExecute "));
    assert!(
        argv[2].contains(
            "f=$(systemctl show -P SystemCallFilter 'atomos-power.service') && [ -n \"$f\" ]"
        ),
        "{}",
        argv[2]
    );
    assert!(argv[2].ends_with("; [ \"$n\" -gt 0 ]"), "{}", argv[2]);
    let Breaker::Commands { breaks, .. } = &units.breaker else {
        panic!("broken by a drop-in: {:?}", units.breaker);
    };
    assert!(breaks.contains("atomos-power.service.d"), "{breaks}");
    assert!(breaks.contains("[Service]\nNoExecPaths=\n"), "{breaks}");
}
