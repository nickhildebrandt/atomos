// SPDX-License-Identifier: Apache-2.0

//! The bounds of the packages' daemons an image confines or places
//! (decision 0411 item 8): each that runs beyond its start bounded in its
//! tasks and its memory, and each that holds a secret keeping none of its
//! memory from swap or a core dump -- a part of the hardening's tests,
//! apart by its subject.

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::expectations;
use atomos_modulekit::rootfs::Rootfs;

use super::{WRITTEN, debian_s_units};
use crate::common;
use crate::common::with_the_packages_groups;

/// Every service of a package's that `image` lays a drop-in of atomos's
/// over to confine it ([`expectations::HARDENING_DROP_IN`]) or to place it
/// in its layer ([`atomos_modules::systemd::PLACED`]), by its name, with
/// the text of those drop-ins: the system's services, each bounded by its
/// own unit. A person's are bounded with the person's account, by its
/// slice (Q-229).
fn confined_or_placed(image: &Rootfs) -> BTreeMap<String, String> {
    let placed = format!("{}.conf", atomos_modules::systemd::PLACED);
    let mut out = BTreeMap::<String, String>::new();
    for (path, entry) in image.entries() {
        let Some((directory, file)) = path
            .strip_prefix(&format!("{WRITTEN}/"))
            .and_then(|rest| rest.split_once('/'))
        else {
            continue;
        };
        let atomos_modulekit::rootfs::Content::File(bytes) = &entry.content else {
            continue;
        };
        if let Some(unit) = directory
            .strip_suffix(".d")
            .filter(|unit| unit.ends_with(".service"))
            .filter(|_| file == expectations::HARDENING_DROP_IN || file == placed)
        {
            out.entry(unit.to_owned())
                .or_default()
                .push_str(&String::from_utf8_lossy(bytes));
        }
    }
    out
}

/// Those of `services` -- each a service's name and the text of atomos's
/// drop-ins over it -- whose package's own unit among `fixtures` runs
/// beyond its start (a `Type=` other than `oneshot`, systemd.service(5))
/// and whose drop-ins do not say a ceiling of tasks (`TasksMax=`) and a
/// throttle of memory (`MemoryHigh=`), each with what it lacks; and those
/// whose package's text is not there, of which nothing says whether they
/// run on.
fn unbounded(services: &BTreeMap<String, String>, fixtures: &std::path::Path) -> Vec<String> {
    let says = |text: &str, key: &str| {
        text.lines().any(|line| {
            line.strip_prefix(key)
                .and_then(|rest| rest.strip_prefix('='))
                .is_some_and(|value| !matches!(value.trim(), "" | "infinity" | "max"))
        })
    };
    services
        .iter()
        .filter_map(|(unit, drop_ins)| {
            let Ok(shipped) = std::fs::read_to_string(fixtures.join(unit)) else {
                return Some(format!("{unit}: no text of its package's"));
            };
            let shipped = atomos_unit_file::UnitFile::read(&shipped)
                .unwrap_or_else(|refused| panic!("{unit}: {}", atomos_error::said(&refused)));
            if shipped.last("Service", "Type") == Some("oneshot") {
                return None;
            }
            let lacks: Vec<&str> = ["TasksMax", "MemoryHigh"]
                .into_iter()
                .filter(|key| !says(drop_ins, key))
                .collect();
            (!lacks.is_empty()).then(|| format!("{unit}: no {}", lacks.join(", no ")))
        })
        .collect()
}

/// Requirement: decision 0411 item 8 -- every daemon of a package's that
/// runs beyond its start, and that an image of the examples confines or
/// places, is bounded in its tasks and its memory in a drop-in of atomos's
/// (the unitbounds review's third finding): a flood of connections, each
/// processes of `sshd`'s, grows no further than its unit lets it.
/// Technique: every example's every machine, the services taken from their
/// images and never kept by hand, so that a daemon confined or placed anew
/// without bounds fails. Oracle: the package's own unit among the
/// fixtures, whose `Type=` says whether it runs beyond its start
/// (systemd.service(5)).
#[test]
fn every_package_service_that_runs_on_is_bounded_in_its_tasks_and_its_memory() {
    let mut seen = BTreeSet::new();
    let mut lacking = Vec::new();
    for machine in &common::every_example_machine() {
        let (_, image) = common::example_in(machine, with_the_packages_groups());
        let services = confined_or_placed(&image);
        seen.extend(services.keys().cloned());
        lacking.extend(
            unbounded(&services, &debian_s_units())
                .into_iter()
                .map(|unit| format!("{machine}: {unit}")),
        );
    }
    // Not vacuous: the two daemons the review named, each running on.
    for unit in ["ssh.service", "NetworkManager.service"] {
        assert!(seen.contains(unit), "{unit} among {seen:?}");
    }
    assert_eq!(lacking, Vec::<String>::new());
}

/// The breaker of the test above: a service that runs on whose drop-ins
/// lack a bound is named with what it lacks -- a bound of none
/// (`infinity`) is none --, one whose package's unit ends at its start is
/// not, and one whose package's text is missing is named as such.
#[test]
fn a_package_service_that_runs_on_without_a_bound_is_named() {
    let services: BTreeMap<String, String> = [
        (
            "ssh.service",
            "[Service]\nSlice=base-agent.slice\nTasksMax=243\nMemoryHigh=160M\n",
        ),
        ("NetworkManager.service", "[Service]\nTasksMax=64\n"),
        (
            "zfs-zed.service",
            "[Service]\nTasksMax=infinity\nMemoryHigh=7M\n",
        ),
        ("sshd-keygen.service", "[Service]\nProtectSystem=strict\n"),
        ("quiet.service", "[Service]\nTasksMax=4\nMemoryHigh=8M\n"),
    ]
    .map(|(unit, text)| (unit.to_owned(), text.to_owned()))
    .into();
    assert_eq!(
        unbounded(&services, &debian_s_units()),
        [
            "NetworkManager.service: no MemoryHigh",
            "quiet.service: no text of its package's",
            "zfs-zed.service: no TasksMax",
        ]
    );
}

/// The package's services that hold a secret, by what each is given: the
/// keys of `sshd`'s sessions, the host key `sshd-keygen` makes, the
/// secrets of NetworkManager's networks the keyring hands it, the key of
/// the network NetworkManager hands `wpa_supplicant` (the coordinator's
/// ruling on the unitbounds review's seventh finding), and the link keys of
/// the devices `bluetoothd` paired (the interdiff review's second finding).
const HOLDING_A_SECRET: [&str; 5] = [
    "bluetooth.service",
    "ssh.service",
    "sshd-keygen.service",
    "NetworkManager.service",
    "wpa_supplicant.service",
];

/// What keeps a service's memory where a secret it holds would outlive it
/// on a device root reads (decision 0411 item 8).
const UNSWAPPED_LINES: [&str; 3] = ["MemorySwapMax=0", "MemoryZSwapMax=0", "LimitCORE=0"];

/// Those of `services` -- each a service's name and the text of atomos's
/// drop-ins over it -- that hold a secret ([`HOLDING_A_SECRET`]) and whose
/// drop-ins do not say each of [`UNSWAPPED_LINES`], with what they lack;
/// and those that hold none whose drop-ins say one of them, with what they
/// say.
fn unkept(services: &BTreeMap<String, String>) -> Vec<String> {
    services
        .iter()
        .filter_map(|(unit, drop_ins)| {
            let (said, lacking): (Vec<&str>, Vec<&str>) = UNSWAPPED_LINES
                .into_iter()
                .partition(|line| drop_ins.lines().any(|written| written == *line));
            if HOLDING_A_SECRET.contains(&unit.as_str()) {
                (!lacking.is_empty()).then(|| format!("{unit}: no {}", lacking.join(", no ")))
            } else {
                (!said.is_empty())
                    .then(|| format!("{unit}: holds no secret and says {}", said.join(", ")))
            }
        })
        .collect()
}

/// Requirement: decision 0411 item 8 and the coordinator's ruling on the
/// unitbounds review's seventh finding -- every daemon of a package's that
/// an image of the examples confines or places and that holds a secret --
/// `sshd`, which every session's keys pass through, the unit that makes the
/// host key, NetworkManager and `wpa_supplicant`, handed the networks'
/// secrets -- lets none of its memory go, to swap or to a core dump; no
/// other says it does. Technique: every example's every machine, the
/// services taken from their images. Oracle: the services the ruling names
/// and what each is handed, systemd.resource-control(5) and systemd.exec(5).
#[test]
fn every_package_service_that_holds_a_secret_lets_none_of_its_memory_go() {
    let gateway = "office/gw01.atomos.yaml";
    let machines = common::every_example_machine();
    assert!(
        machines.iter().any(|machine| machine == gateway),
        "{machines:?}"
    );
    let (mut seen, mut unkept_by_machine) = (BTreeSet::new(), Vec::new());
    for machine in &machines {
        let (_, image) = common::example_in(machine, with_the_packages_groups());
        let services = confined_or_placed(&image);
        if machine == gateway {
            // Not vacuous: the gateway's way in, whose sessions' keys pass
            // through it.
            let ssh = services.get("ssh.service").expect("ssh.service is placed");
            for line in UNSWAPPED_LINES {
                assert!(ssh.lines().any(|said| said == line), "{line}: {ssh}");
            }
        }
        seen.extend(services.keys().cloned());
        unkept_by_machine.extend(
            unkept(&services)
                .into_iter()
                .map(|unit| format!("{machine}: {unit}")),
        );
    }
    // Not vacuous: each the ruling names is among some example's -- but
    // bluetoothd, which no example machine runs: its lines are held on an
    // image of Bluetooth's own (drivers.rs,
    // `bluetooth_s_daemon_runs_as_a_user_of_its_own_with_two_capabilities_and_its_devices`).
    for unit in HOLDING_A_SECRET {
        assert!(
            seen.contains(unit) || unit == "bluetooth.service",
            "{unit} among {seen:?}"
        );
    }
    assert_eq!(unkept_by_machine, Vec::<String>::new());
}

/// The breaker of the test above: a service that holds a secret whose
/// drop-ins lack a line is named with what it lacks, one that holds none
/// and says one is named with what it says, and the rest are not.
#[test]
fn a_package_service_that_lets_a_secret_go_is_named() {
    let services: BTreeMap<String, String> = [
        (
            "ssh.service",
            "[Service]\nMemorySwapMax=0\nMemoryZSwapMax=0\nLimitCORE=0\n",
        ),
        (
            "NetworkManager.service",
            "[Service]\nMemorySwapMax=0\nLimitCORE=0\n",
        ),
        ("wpa_supplicant.service", "[Service]\nTasksMax=4\n"),
        ("zfs-zed.service", "[Service]\nLimitCORE=0\n"),
        ("nftables.service", "[Service]\nSlice=base-network.slice\n"),
    ]
    .map(|(unit, text)| (unit.to_owned(), text.to_owned()))
    .into();
    assert_eq!(
        unkept(&services),
        [
            "NetworkManager.service: no MemoryZSwapMax=0",
            "wpa_supplicant.service: no MemorySwapMax=0, no MemoryZSwapMax=0, no LimitCORE=0",
            "zfs-zed.service: holds no secret and says LimitCORE=0",
        ]
    );
}
