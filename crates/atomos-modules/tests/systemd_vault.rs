// SPDX-License-Identifier: Apache-2.0

//! The vault's gate (Q-499, roadmap M7.34): the unit module's one rule by
//! which a unit -- written here, or a package's under a drop-in -- that
//! cannot start without a secret of the vault, or hands the keyring
//! something to keep, requires `atomos-vault-opened.service` and starts
//! after it; and nothing else does.

mod common;

use atomos_config::schema::vault::GIVE;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Changed, Command, Kind, Service};

use common::units::{plain, unit_of};

/// A drop-in over chrony's unit that changes nothing but what `then` runs
/// after its start.
fn given(then: &'static [&'static [&'static str]]) -> Changed<'static> {
    Changed {
        unit: "chrony.service",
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
        credentials: &[],
        optional_credentials: &[],
        environment: &[],
        groups: &[],
        reloaded: &[],
    }
}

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
/// `After=` and `ConditionPathExists=` as each line of the unit says them,
/// all of them.
#[test]
fn a_unit_given_a_secret_of_the_vault_waits_for_it_and_no_other_does() {
    use atomos_config::schema::vault::{EARLY_GIVE, OPENED_UNIT, PROGRAM};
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
                ["Requires=", "Wants=", "After=", "ConditionPathExists="]
                    .iter()
                    .any(|edge| line.starts_with(edge))
            })
            .map(str::to_owned)
            .collect()
    };
    let given = |credentials: &[(&str, &str)], optional: &[&str]| {
        let mut service = Service {
            credentials: credentials
                .iter()
                .map(|(name, source)| ((*name).to_owned(), (*source).to_owned()))
                .collect(),
            optional_credentials: optional.iter().map(|name| (*name).to_owned()).collect(),
            ..plain()
        };
        service.requires = vec!["thing-before.service".to_owned()];
        service.after = vec!["thing-before.service".to_owned()];
        edges(&unit_of(&service))
    };
    let declared = vec![
        "Requires=thing-before.service".to_owned(),
        "After=thing-before.service".to_owned(),
    ];
    let waiting = [declared.clone(), gate.clone()].concat();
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
        let mut service = Service {
            start_before: vec![before.iter().map(|word| (*word).to_owned()).collect()],
            start_after: vec![after.iter().map(|word| (*word).to_owned()).collect()],
            ..plain()
        };
        service.requires = vec!["thing-before.service".to_owned()];
        service.after = vec!["thing-before.service".to_owned()];
        edges(&unit_of(&service))
    };
    let keep = [PROGRAM, "keep", "thing_key", "/run/thing/key"];
    let other = [PROGRAM, "opened"];
    assert_eq!(running(&["/bin/true"], &keep), waiting);
    assert_eq!(running(&keep, &["/bin/true"]), waiting);
    assert_eq!(running(&other, &["/bin/true"]), declared);
    // Or as one step of a start of several, or as what decides whether it
    // runs at all.
    let stepped = |steps: Vec<Command>, run_if: Vec<Command>| {
        let mut service = Service {
            kind: Kind::Oneshot,
            start: Vec::new(),
            commands: steps,
            run_if,
            ..plain()
        };
        service.requires = vec!["thing-before.service".to_owned()];
        service.after = vec!["thing-before.service".to_owned()];
        edges(&unit_of(&service))
    };
    let at_once = || Command::of(&["/bin/true"]);
    assert_eq!(
        stepped(vec![at_once(), Command::of(&keep)], vec![]),
        waiting
    );
    assert_eq!(stepped(vec![at_once()], vec![Command::of(&keep)]), waiting);
    assert_eq!(
        stepped(vec![at_once(), Command::of(&other)], vec![]),
        declared
    );
}

/// Requirement: Q-499 and roadmap M7.34 -- a package's unit given a secret
/// of the vault, or handing one over, by a drop-in waits for the vault's
/// gate by the same rule as a unit written here; one the keyring gives
/// that the unit starts without leaves it as it is (the coordinator's
/// ruling of 2026-12-24: chrony's NTS server's certificate). Technique:
/// equivalence partitioning as above, over a drop-in. Oracle:
/// systemd.unit(5) -- `Requires=`, `After=` and `ConditionPathExists=` as
/// each line of the drop-in says them, all of them.
#[test]
fn a_package_s_unit_given_a_secret_of_the_vault_by_a_drop_in_waits_by_the_same_rule() {
    use atomos_config::schema::vault::{OPENED_UNIT, PROGRAM};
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
                ["Requires=", "Wants=", "After=", "ConditionPathExists="]
                    .iter()
                    .any(|edge| line.starts_with(edge))
            })
            .map(str::to_owned)
            .collect()
    };
    let keep = [PROGRAM, "keep", "thing_key", "/run/thing/key"];
    let other = [PROGRAM, "opened"];
    let drop_in = |credentials: &[(&str, &str)], optional: &[&str], then: &[&[&str]]| {
        let mut rootfs = Rootfs::new();
        systemd::change(
            &mut rootfs,
            &Changed {
                unit: "chrony.service",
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
                optional_credentials: optional,
                environment: &[],
                groups: &[],
                reloaded: &[],
            },
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let text = rootfs
            .read("/etc/systemd/system/chrony.service.d/20-atomos-test.conf")
            .expect("written");
        edges(&String::from_utf8_lossy(text))
    };
    assert_eq!(drop_in(&[("key", GIVE)], &[], &[]), gate);
    assert_eq!(drop_in(&[], &[], &[&keep]), gate);
    assert_eq!(
        drop_in(&[("key", "/etc/thing/key")], &[], &[&other]),
        Vec::<String>::new()
    );
    // One the keyring gives that the unit starts without, as chrony's
    // certificate (the coordinator's ruling of 2026-12-24): it wants the
    // gate and starts after it, never requiring it.
    assert_eq!(
        drop_in(&[("key", GIVE)], &["key"], &[]),
        [
            format!("Wants={OPENED_UNIT}"),
            format!("After={OPENED_UNIT}")
        ]
    );
}

/// Requirement: Q-499 -- a credential a drop-in's unit starts without is
/// one it loads: an optional one it does not load would say nothing to
/// systemd. Technique: error guessing. Oracle: systemd.exec(5),
/// `SetCredential=` is the default of a `LoadCredential=` of its name.
#[test]
fn an_optional_credential_the_drop_in_does_not_load_is_refused() {
    let mut rootfs = Rootfs::new();
    let changed = Changed {
        credentials: &[("other", GIVE)],
        optional_credentials: &["key"],
        ..given(&[])
    };
    let said = systemd::change(&mut rootfs, &changed)
        .expect_err("refused")
        .to_string();
    assert!(
        said.contains(
            "the credential \"key\" is said to be optional, and the drop-in loads none of that name"
        ) && said.contains(changed.unit),
        "{said}"
    );
    assert!(rootfs.entries().is_empty(), "{said}");
}
