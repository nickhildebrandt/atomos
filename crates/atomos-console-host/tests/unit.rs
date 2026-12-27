// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's unit as the image installs it: confined by an allow list
//! of system calls and the switches made of seccomp -- the confinement a
//! user unit has without a namespace of its own -- under the exposure
//! ceiling `systemd-analyze security` holds it to.

use std::path::Path;

/// The unit file.
const UNIT: &str = include_str!("../data/atomos-console-host.service");

/// The highest exposure `systemd-analyze security` may score the unit, in
/// tenths: 5.7, which it scored on 2026-12-21 (systemd 257); 8.2 without
/// the allow list and its switches. It is scored as a system unit -- the
/// user manager's scope cannot be read below another root -- which differs
/// from a user unit's in one default alone, `KeyringMode`, which the unit
/// sets: `--user` scores the file 5.7 as well.
const EXPOSURE: u32 = 57;

/// The settings of the unit's `[Service]` section, each as written.
fn settings() -> Vec<&'static str> {
    UNIT.lines()
        .skip_while(|line| *line != "[Service]")
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// Requirement: a program lives where its role puts it, and its unit
/// starts it there (the coordinator's ruling of 2026-12-22; atomos's one
/// table of programs). Technique: an inspection of the unit. Oracle: the
/// table's place for the service, a service's: `/usr/lib/atomos`.
#[test]
fn the_unit_starts_the_service_where_its_role_puts_it() {
    assert_eq!(atomos_programs::CONSOLE_HOST.name, env!("CARGO_PKG_NAME"));
    assert_eq!(
        atomos_programs::CONSOLE_HOST.role,
        atomos_programs::Role::Service
    );
    let started: Vec<&str> = settings()
        .into_iter()
        .filter_map(|setting| setting.strip_prefix("ExecStart="))
        .collect();
    assert_eq!(started, [atomos_programs::CONSOLE_HOST.path]);
}

#[test]
fn the_service_runs_on_an_allow_list_of_system_calls() {
    let settings = settings();
    for required in [
        "NoNewPrivileges=yes",
        "SystemCallFilter=@system-service memfd_secret",
        "SystemCallFilter=~@privileged @resources",
        "SystemCallErrorNumber=EPERM",
        "SystemCallArchitectures=native",
        "RestrictNamespaces=yes",
        "RestrictSUIDSGID=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "RestrictRealtime=yes",
        "MemoryDenyWriteExecute=yes",
        "LockPersonality=yes",
        "UMask=0077",
        "UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT",
        "KeyringMode=private",
    ] {
        assert!(settings.contains(&required), "{required} is missing");
    }
    // Every namespace option of a user unit would put the service in a user
    // namespace of its own, where root's processes read as the overflow
    // user and the header would not turn red.
    for namespaced in [
        "PrivateTmp=",
        "PrivateUsers=",
        "ProtectSystem=",
        "ProtectHome=",
    ] {
        assert!(
            !settings
                .iter()
                .any(|setting| setting.starts_with(namespaced)),
            "{namespaced} needs a namespace"
        );
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_service_under_its_ceiling() {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let units = root.path().join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::write(units.join("atomos-console-host.service"), UNIT).expect("written");
    let program = root
        .path()
        .join(atomos_programs::CONSOLE_HOST.path.trim_start_matches('/'));
    std::fs::create_dir_all(program.parent().unwrap_or(Path::new("/"))).expect("made");
    // What the unit starts need only be there: the score is the unit's.
    atomos_testkit::executable::write(&program, "#!/bin/sh\n", 0o755);
    // Scored by the image's systemd-analyze, Debian's pinned (decision 0077).
    let scorer = atomos_testkit::oracle::words("systemd-analyze");
    let output = atomos_testkit::run::Run::new(&scorer[0])
        .args(&scorer[1..])
        .args([
            "security".to_owned(),
            "--offline=true".to_owned(),
            format!("--root={}", root.path().display()),
            format!("--threshold={EXPOSURE}"),
            "atomos-console-host.service".to_owned(),
        ])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "above the ceiling of {EXPOSURE}:\n{said}"
    );
    assert!(said.contains("System call allow list defined"), "{said}");
}
