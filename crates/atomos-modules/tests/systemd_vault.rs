// SPDX-License-Identifier: Apache-2.0

//! The vault's gate (Q-499, roadmap M7.34): the unit module's one rule by
//! which a unit -- written here, or a package's under a drop-in -- that
//! cannot start without a secret of the vault, or hands the keyring
//! something to keep, requires `atomos-vault-opened.service` and starts
//! after it; and nothing else does. One that hands over also requires the
//! device vault's gate and starts only where the device vault is open at
//! this start (D-20261225-0413-3).

mod common;

use atomos_config::schema::vault::GIVE;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Changed, Service};
use atomos_program_manifest::{Command, Kind, ProgramManifest};

use common::units::{plain, unit_of};

/// Requirement: Q-499 and roadmap M7.34 (the owner's rule, confirmed
/// 2026-12-23: a service that declares a secret does not start without it,
/// everything else runs) -- a unit requires the vault's gate exactly where
/// one of its credentials is read from the keyring and it cannot start
/// without it, or it hands the keyring something to keep (decision 0033),
/// which a vault that did not open refuses; one it starts without where the
/// keyring gives nothing (decision 0128) makes it want the gate and start
/// after it, never requiring it; a credential of another source, or another
/// command of the keyring's, leaves its dependencies as it declares them.
/// Technique: equivalence partitioning over a credential's source (the
/// keyring, the early unit, a file), whether it is optional, and the
/// commands it runs. Oracle: systemd.unit(5) -- `Requires=`, `Wants=`,
/// `After=`, `ConditionPathExists=` and `ConditionPathIsDirectory=` as each
/// line of the unit says them, all of them -- and decision 0033 as amended
/// 2026-12-27: one that hands over starts only where the device vault is
/// open.
#[test]
fn a_unit_given_a_secret_of_the_vault_waits_for_it_and_no_other_does() {
    use atomos_config::schema::vault::{EARLY_GIVE, KEPT, KEPT_UNIT, OPENED_UNIT, PROGRAM};
    // Required, after, and only where the keyring's socket that gives
    // secrets is there: a dependency failed where the gate fails, a
    // condition unmet where the machine's measured state keeps the vault
    // shut and the gate ends with its declared status.
    let gate = vec![
        format!("Requires={OPENED_UNIT}"),
        format!("After={OPENED_UNIT}"),
        format!("ConditionPathExists={GIVE}"),
    ];
    let edges = |unit: &str| -> Vec<String> {
        unit.lines()
            .filter(|line| {
                [
                    "Requires=",
                    "Wants=",
                    "After=",
                    "ConditionPathExists=",
                    "ConditionPathIsDirectory=",
                ]
                .iter()
                .any(|edge| line.starts_with(edge))
            })
            .map(str::to_owned)
            .collect()
    };
    let given = |credentials: &[(&str, &str)], optional: &[&str]| {
        let mut service = Service::declared(ProgramManifest {
            credentials: credentials
                .iter()
                .map(|(name, source)| ((*name).to_owned(), (*source).to_owned()))
                .collect(),
            optional_credentials: optional.iter().map(|name| (*name).to_owned()).collect(),
            ..plain()
        });
        service.requires = vec!["thing-before.service".to_owned()];
        service.after = vec!["thing-before.service".to_owned()];
        edges(&unit_of(&service))
    };
    let declared = vec![
        "Requires=thing-before.service".to_owned(),
        "After=thing-before.service".to_owned(),
    ];
    let waiting = [declared.clone(), gate.clone()].concat();
    // And one that hands the keyring something to keep, which the device
    // vault keeps: only where that is open at this start, too
    // (D-20261225-0413-3).
    let kept = vec![
        format!("Requires={KEPT_UNIT}"),
        format!("After={KEPT_UNIT}"),
        format!("ConditionPathIsDirectory={KEPT}"),
    ];
    let keeping = [waiting.clone(), kept].concat();
    // From the keyring, needed: it waits -- once, however many it is given.
    assert_eq!(given(&[("key", GIVE)], &[]), waiting);
    assert_eq!(given(&[("key", GIVE), ("cert", GIVE)], &[]), waiting);
    assert_eq!(given(&[("key", GIVE), ("cert", GIVE)], &["key"]), waiting);
    // Each it is given `NOT_GIVEN` where the keyring gives nothing: it
    // looks once the gate did, and starts whatever the gate found.
    let looked = vec![
        format!("Wants={OPENED_UNIT}"),
        format!("After={OPENED_UNIT}"),
    ];
    assert_eq!(
        given(&[("key", GIVE)], &["key"]),
        [declared.clone(), looked].concat()
    );
    // None of the keyring's: as it declares.
    assert_eq!(given(&[("key", EARLY_GIVE)], &[]), declared);
    assert_eq!(given(&[("key", "/etc/thing/key")], &[]), declared);
    assert_eq!(given(&[], &[]), declared);
    // One that hands the keyring what it made, before or after its start:
    // it waits; one that runs another of the keyring's commands does not.
    let running = |before: &[&str], after: &[&str]| {
        let mut service = Service::declared(ProgramManifest {
            start_before: vec![before.iter().map(|word| (*word).to_owned()).collect()],
            start_after: vec![after.iter().map(|word| (*word).to_owned()).collect()],
            ..plain()
        });
        service.requires = vec!["thing-before.service".to_owned()];
        service.after = vec!["thing-before.service".to_owned()];
        edges(&unit_of(&service))
    };
    let keep = [PROGRAM, "keep", "thing_key", "/run/thing/key"];
    let other = [PROGRAM, "opened"];
    assert_eq!(running(&["/bin/true"], &keep), keeping);
    assert_eq!(running(&keep, &["/bin/true"]), keeping);
    assert_eq!(running(&other, &["/bin/true"]), declared);
    // Or as one step of a start of several, or as what decides whether it
    // runs at all.
    let stepped = |steps: Vec<Command>, run_if: Vec<Command>| {
        let mut service = Service::declared(ProgramManifest {
            kind: Kind::Oneshot,
            start: Vec::new(),
            commands: steps,
            ..plain()
        });
        service.run_if = run_if;
        service.requires = vec!["thing-before.service".to_owned()];
        service.after = vec!["thing-before.service".to_owned()];
        edges(&unit_of(&service))
    };
    let at_once = || Command::of(&["/bin/true"]);
    assert_eq!(
        stepped(vec![at_once(), Command::of(&keep)], vec![]),
        keeping
    );
    assert_eq!(stepped(vec![at_once()], vec![Command::of(&keep)]), keeping);
    assert_eq!(
        stepped(vec![at_once(), Command::of(&other)], vec![]),
        declared
    );
}

/// Requirement: Q-499 and roadmap M7.34 -- a package's unit given a secret
/// of the vault, or handing one over, by a drop-in waits for the vault's
/// gate by the same rule as a unit written here. Technique:
/// equivalence partitioning as above, over a drop-in. Oracle:
/// systemd.unit(5) -- `Requires=`, `After=` and `ConditionPathExists=` as
/// each line of the drop-in says them, all of them, and
/// `ConditionPathIsDirectory=` of the device vault where it hands over.
#[test]
fn a_package_s_unit_given_a_secret_of_the_vault_by_a_drop_in_waits_by_the_same_rule() {
    use atomos_config::schema::vault::{KEPT, KEPT_UNIT, OPENED_UNIT, PROGRAM};
    // Required, after, and only where the keyring's socket that gives
    // secrets is there: a dependency failed where the gate fails, a
    // condition unmet where the machine's measured state keeps the vault
    // shut and the gate ends with its declared status.
    let gate = vec![
        format!("Requires={OPENED_UNIT}"),
        format!("After={OPENED_UNIT}"),
        format!("ConditionPathExists={GIVE}"),
    ];
    let edges = |unit: &str| -> Vec<String> {
        unit.lines()
            .filter(|line| {
                [
                    "Requires=",
                    "Wants=",
                    "After=",
                    "ConditionPathExists=",
                    "ConditionPathIsDirectory=",
                ]
                .iter()
                .any(|edge| line.starts_with(edge))
            })
            .map(str::to_owned)
            .collect()
    };
    let keep = [PROGRAM, "keep", "thing_key", "/run/thing/key"];
    let other = [PROGRAM, "opened"];
    let drop_in = |credentials: &[(&str, &str)], then: &[&[&str]]| {
        let mut rootfs = Rootfs::new();
        systemd::change(
            &mut rootfs,
            &Changed {
                out_of_memory: None,
                unit: "unbound.service",
                slice: None,
                name: "20-atomos-test",
                because: &["Given a key."],
                description: None,
                requires: &[],
                after: &[],
                bound_to: &[],
                wants: &[],
                part_of: &[],
                start_before: &[],
                start: &[],
                then,
                credentials,
                environment: &[],
                groups: &[],
                stop: &[],
                reloaded: &[],
                reload_cleared: false,
                logs: None,
            },
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let text = rootfs
            .read("/etc/systemd/system/unbound.service.d/20-atomos-test.conf")
            .expect("written");
        edges(&String::from_utf8_lossy(text))
    };
    assert_eq!(drop_in(&[("key", GIVE)], &[]), gate);
    // One that hands over also starts only where the device vault is open
    // at this start (D-20261225-0413-3).
    assert_eq!(
        drop_in(&[], &[&keep]),
        [
            gate,
            vec![
                format!("Requires={KEPT_UNIT}"),
                format!("After={KEPT_UNIT}"),
                format!("ConditionPathIsDirectory={KEPT}"),
            ]
        ]
        .concat()
    );
    assert_eq!(
        drop_in(&[("key", "/etc/thing/key")], &[&other]),
        Vec::<String>::new()
    );
}
