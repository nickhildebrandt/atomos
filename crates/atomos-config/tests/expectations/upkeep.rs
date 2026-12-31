// SPDX-License-Identifier: Apache-2.0

//! A pool's upkeep -- its reserve, its scrub, its trim, the check of its
//! devices and the watch of its room -- enforced by the kind of each unit,
//! never by a pool's name, and its profiles loaded at the machine's start
//! (roadmap M4.9, M19.76; the block enforcedonly).

use atomos_config::expectations::{AUTHORITY_UNIT, Breaker};
use atomos_test_world::answer::Outcome;
use indoc::indoc;

use super::common::claims::{claim, claims};
use super::common::projects::alone;

/// Verifies: STD-SEC-77, M4.9, M19.76 (attack-r35-1; the block
/// enforcedonly, after devzfsroot). Technique: partition over the units a
/// kind names -- a pool's of each kind, of no pool, of another kind, a
/// timer -- and over the pools of a machine: one and two, with and without
/// the file cache's share. Oracle: specification (the storage module's
/// units, `Upkeep::unit`).
///
/// Each pool's five units of its upkeep are enforced by their kind, never
/// by a pool's name: the reserve of the first pool where the file cache has
/// its share, and every pool's four its timers start. Each is claimed
/// loaded and after the one loader; a timer's unit is mended by the loader
/// alone, never started by the claim, and the boot's reserve started
/// again.
#[test]
fn each_pool_s_upkeep_is_enforced_by_its_kind_never_by_the_pool_s_name() {
    use atomos_config::expectations::{ENFORCED, Enforced, UNPROFILED, enforced_on, is_enforced};
    use atomos_config::schema::storage::Upkeep;
    for (unit, enforced) in [
        ("atomos-scrub-data.service", true),
        ("atomos-scrub-tank-2.service", true),
        ("atomos-pool-reserve-tank.service", true),
        ("atomos-pool-room-data.service", true),
        ("atomos-device-errors-data.service", true),
        ("atomos-trim-data.service", true),
        ("atomos-zfs-arc.service", true),
        ("atomos-scrub-.service", false),
        ("atomos-scrub-data.timer", false),
        ("atomos-pool-import-data.service", false),
        ("atomos-pool-lost-data.service", false),
        ("atomos-scrubbed-data.service", false),
    ] {
        assert_eq!(is_enforced(unit), enforced, "{unit}");
    }
    for kind in Upkeep::ALL {
        assert!(ENFORCED.contains(&Enforced::EachPool(kind)), "{kind:?}");
        assert_eq!(Upkeep::of_unit(&kind.unit("data")), Some(kind));
    }
    // No enforced unit is debt: a pool's upkeep by its unit of a pool.
    for enforced in ENFORCED {
        let unit = enforced.unit("data");
        assert!(enforced.names(&unit), "{enforced:?} names {unit}");
        assert!(
            UNPROFILED.iter().all(|row| row.unit != unit),
            "{unit} is enforced and a debt row"
        );
    }
    let two = indoc! {"
        pools:
          - name: data
            disks: 2
            datasets:
              - name: srv
                path: /srv
          - name: tank
            disks: 1
            datasets:
              - name: archive
                path: /archive
        file_cache: 50%
    "};
    let config =
        alone(two).unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    // Beside the clock's waiter, atomos's own authority and the status agent
    // every machine runs (decisions 0297 and 0302), the holder of the way to
    // sleep, as the machine may sleep (decision 0400), and the ARC's sizing
    // and the host ID's writer: the pools' upkeep after them.
    let mut expected = vec![
        atomos_config::schema::time::SYNCHRONISED_WAITER_UNIT.to_owned(),
        AUTHORITY_UNIT.to_owned(),
        "atomos-resident.service".to_owned(),
        "atomos-node-status.service".to_owned(),
        "atomos-zfs-arc.service".to_owned(),
        "atomos-zfs-hostid.service".to_owned(),
    ];
    expected.push(Upkeep::Reserve.unit("data"));
    for pool in ["data", "tank"] {
        expected.extend(Upkeep::LOOKED_AFTER.map(|kind| kind.unit(pool)));
    }
    assert_eq!(enforced_on(&config), expected);
    let expectations = claims(two);
    let timed = claim(
        &expectations,
        "hardening:apparmor/enforced/atomos-scrub-tank",
    );
    assert_eq!(
        timed.breaker,
        Breaker::Commands {
            breaks: "printf %s atomos-scrub-tank > /sys/kernel/security/apparmor/.remove && \
                     systemctl stop atomos-scrub-tank.service"
                .to_owned(),
            mends: "systemctl restart atomos-apparmor-profiles.service && systemctl \
                    reset-failed atomos-scrub-tank.service"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    let at_boot = claim(
        &expectations,
        "hardening:apparmor/enforced/atomos-pool-reserve-data",
    );
    let Breaker::Commands { mends, .. } = &at_boot.breaker else {
        panic!("broken by commands: {:?}", at_boot.breaker);
    };
    assert!(
        mends.ends_with("&& systemctl restart atomos-pool-reserve-data.service"),
        "{mends}"
    );
    claim(
        &expectations,
        "hardening:apparmor/loaded_before/atomos-device-errors-tank.service",
    );
}

/// Verifies: STD-SEC-77, M4.9 (the block enforcedonly; devzfsroot's
/// ruling 1 under (c)). Technique: property over every configuration the
/// repository holds. Oracle: specification (the one loader is started by
/// the enforced units that want it, and loads every enforced profile of
/// the machine in one run).
///
/// Wherever a unit a timer starts is enforced -- a pool's upkeep --, the
/// ARC's sizing unit, which starts at every boot, is enforced too, so that
/// the one loader runs at the machine's start and loads the timer's unit's
/// profile before its time: `hardening:apparmor/enforced/<profile>` holds
/// from the start, not from the timer's first run.
#[test]
fn wherever_a_timer_s_unit_is_enforced_a_unit_of_the_boot_loads_its_profile() {
    use atomos_config::expectations::enforced_on;
    use atomos_config::schema::storage::{ARC_UNIT, Upkeep};
    let mut timed_somewhere = false;
    for (name, config) in &super::common::configurations() {
        let enforced = enforced_on(config);
        let timed = enforced
            .iter()
            .any(|unit| Upkeep::of_unit(unit).is_some_and(Upkeep::timed));
        timed_somewhere |= timed;
        assert!(
            !timed || enforced.iter().any(|unit| unit == ARC_UNIT),
            "{name}: a timer's unit is enforced, and no unit of the boot: {enforced:?}"
        );
    }
    assert!(timed_somewhere, "no configuration enforces a timer's unit");
}
