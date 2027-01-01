// SPDX-License-Identifier: Apache-2.0

//! The claim that every unit of root's written for the machine runs each
//! process the first of a PID namespace of its own, or says why it needs
//! the machine's (CONTRIBUTING §12b) -- a reason of spaces alone is none --,
//! and that none both runs in a namespace of its own and says why it needs
//! the machine's, which contradicts itself.

use atomos_config::expectations::Check;
use atomos_test_world::answer::Outcome;

use super::common::claims::claims;

/// The claim that every unit of root's written for the machine runs in a
/// PID namespace of its own.
fn root_in_its_own_pids() -> atomos_config::expectations::Expectation {
    claims("")
        .into_iter()
        .find(|expectation| expectation.id == "hardening:root_in_its_own_pids")
        .expect("every image claims it")
}

/// What the claim says of a machine whose `/etc/systemd/system` holds these
/// units, each with what systemd says of its user, whether it is a user of
/// the moment and whether it has a PID namespace of its own, and these lines
/// beside: whether it holds, and what it said.
fn pids_against(units: &[(&str, &str, &str, &str, &str)]) -> (bool, String) {
    use std::fmt::Write as _;
    let Check::CommandSucceeds { argv } = root_in_its_own_pids().check else {
        panic!("a script");
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-own-pids-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    let written = at.join("units");
    std::fs::create_dir(&written).expect("made");
    let mut fake = String::from("#!/bin/sh\ncase \"$3 $4\" in\n");
    for (unit, user, dynamic, pids, lines) in units {
        std::fs::write(written.join(unit), format!("[Service]\n{lines}")).expect("written");
        for (property, value) in [
            ("User", user),
            ("DynamicUser", dynamic),
            ("PrivatePIDs", pids),
        ] {
            let _ = writeln!(fake, "  '{property} {unit}') echo '{value}' ;;");
        }
    }
    fake.push_str("  *) echo \"unasked: $*\" >&2; exit 2 ;;\nesac\n");
    atomos_testkit::executable::write(at.join("systemctl"), fake, 0o755);
    // A link -- an alias, or a unit masked -- is no unit of its own: never
    // asked of, which this `systemctl` would refuse.
    std::os::unix::fs::symlink("/dev/null", written.join("masked.service")).expect("linked");
    // Nor is a template, whose instances only systemd names.
    std::fs::write(written.join("worker@.service"), "[Service]\n").expect("written");
    let script = argv[2].replace("/etc/systemd/system/", &format!("{}/", written.display()));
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
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn every_unit_of_roots_written_for_the_machine_is_claimed_in_a_pid_namespace_of_its_own() {
    let claim = root_in_its_own_pids();
    assert!(matches!(
        claim.level,
        atomos_config::expectations::Level::Three
    ));
    let (breaks, mends, outcome) = crate::common::claims::commands(&claim.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(
        breaks.starts_with(
            "printf '%s\\n' '[Service]\nType=oneshot\nExecStart=/bin/true' > \
             '/etc/systemd/system/atomos-broken-pids.service'"
        ),
        "{breaks}"
    );
    assert_eq!(
        mends,
        "rm -f '/etc/systemd/system/atomos-broken-pids.service' && systemctl daemon-reload"
    );
    // Root in its own, root that says why it needs the machine's, a user of
    // the moment, an account of its own: it holds.
    let fine = [
        ("import.service", "root", "no", "yes", ""),
        ("pools.service", "", "no", "yes", ""),
        (
            "atomos-keyring.service",
            "",
            "no",
            "no",
            "X-AtomosMachinePIDs=it reads who asks it from /proc\n",
        ),
        ("site.service", "", "yes", "no", ""),
        ("web.service", "www-data", "no", "no", ""),
    ];
    assert_eq!(pids_against(&fine), (true, String::new()));
    // Root in the machine's, by name, by number or by no name; and a
    // declaration that says nothing, or only spaces, is none: each named.
    let mut shared = fine.to_vec();
    shared.extend([
        ("a.service", "", "no", "no", ""),
        ("b.service", "root", "no", "no", "X-AtomosMachinePIDs=\n"),
        ("c.service", "0", "no", "no", ""),
        ("d.service", "root", "no", "no", "X-AtomosMachinePIDs=   \n"),
    ]);
    assert_eq!(
        pids_against(&shared),
        (
            false,
            "root in the machine's PID namespace: a.service b.service c.service d.service\n"
                .to_owned()
        )
    );
    // A unit in a PID namespace of its own that says why it needs the
    // machine's contradicts itself, whoever it runs as: named apart, and
    // beside a unit that shares the machine's, each said (the coordinator,
    // 2027-01-01, on block tracereds).
    let mut both = fine.to_vec();
    both.extend([
        (
            "e.service",
            "root",
            "no",
            "yes",
            "X-AtomosMachinePIDs=it reads /proc\n",
        ),
        (
            "f.service",
            "www-data",
            "no",
            "yes",
            "X-AtomosMachinePIDs=it reads /proc\n",
        ),
    ]);
    let said = "in a PID namespace of its own and saying why it needs the machine's, \
                X-AtomosMachinePIDs=: e.service f.service\n";
    assert_eq!(pids_against(&both), (false, said.to_owned()));
    both.push(("a.service", "", "no", "no", ""));
    assert_eq!(
        pids_against(&both),
        (
            false,
            format!("root in the machine's PID namespace: a.service\n{said}")
        )
    );
}
