// SPDX-License-Identifier: Apache-2.0

//! What the machine's hardware lets the profiles change, found under its
//! sysfs, and the rows written for it (decision 0202): against the tree of
//! this repository's development host, an AMD desktop under
//! `amd-pstate-epp`; the test laptop's, an `HP EliteBook 650 G10`, taken by
//! the hardware harness's `capture power`; an Intel laptop's and an older
//! desktop's, made after the kernel's ABI; and the build VM's, which offers
//! nothing.

mod common;

use std::path::Path;

use atomos_power::machine::{Driver, Machine, Policy};
use atomos_power::row::{Applied, Outcome, Setting, apply, followed, offered, own, row};
use atomos_power_interface::profile::Profile;
use atomos_power_interface::state::Degraded;
use proptest::prelude::*;

/// The values of `row` at the files whose place ends in `name`.
fn values(row: &[Setting], name: &str) -> Vec<String> {
    row.iter()
        .filter(|setting| setting.place.ends_with(name))
        .map(|setting| setting.value.clone())
        .collect()
}

#[test]
fn the_development_host_is_found_as_sixteen_amd_policies_with_a_floor() {
    let root = common::directory();
    common::copied("ryzen-8700g", root.path());
    let machine = Machine::found(root.path());
    assert_eq!(machine.policies.len(), 16);
    let numbers: Vec<u32> = machine
        .policies
        .iter()
        .map(|policy| policy.number)
        .collect();
    assert_eq!(numbers, (0..16).collect::<Vec<_>>());
    for policy in &machine.policies {
        assert_eq!(policy.driver, Driver::AmdPstateEpp);
        assert!(policy.preference);
        assert!(policy.boost);
        assert_eq!(policy.floor, Some((400_000, 2_403_000)));
        assert!(policy.offers("powersave") && policy.offers("performance"));
    }
    assert_eq!(machine.biased, [0_u32; 0]);
    assert_eq!(machine.platform, None);
    // Its one boost switch beside each policy's own: the policies' are
    // written, and it is not.
    assert!(machine.boost && !machine.lap && !machine.turbo);
    assert_eq!(machine.degraded(root.path()), []);
    assert_eq!(offered(&machine), Profile::ALL);

    let saving = row(&machine, Profile::PowerSaver, true);
    assert_eq!(values(&saving, "scaling_governor"), vec!["powersave"; 16]);
    assert_eq!(
        values(&saving, "energy_performance_preference"),
        vec!["power"; 16]
    );
    assert_eq!(values(&saving, "boost"), vec!["0"; 16]);
    assert_eq!(values(&saving, "scaling_min_freq"), vec!["400000"; 16]);
    let balanced = row(&machine, Profile::Balanced, false);
    assert_eq!(
        values(&balanced, "energy_performance_preference"),
        vec!["balance_performance"; 16]
    );
    assert_eq!(values(&balanced, "scaling_min_freq"), vec!["2403000"; 16]);
    assert_eq!(
        values(
            &row(&machine, Profile::Balanced, true),
            "energy_performance_preference"
        ),
        vec!["balance_power"; 16]
    );
    let performance = row(&machine, Profile::Performance, false);
    assert_eq!(
        values(&performance, "scaling_governor"),
        vec!["performance"; 16]
    );
    // The governor before the preference: amd-pstate-epp refuses another
    // preference under the performance governor.
    assert!(performance[0].place.ends_with("policy0/scaling_governor"));
    assert!(
        performance[1]
            .place
            .ends_with("policy0/energy_performance_preference")
    );
}

#[test]
fn every_row_of_the_development_host_reads_back_as_written() {
    let root = common::directory();
    common::copied("ryzen-8700g", root.path());
    let machine = Machine::found(root.path());
    for profile in Profile::ALL {
        for on_battery in [false, true] {
            let wanted = row(&machine, profile, on_battery);
            let applied = apply(root.path(), &wanted);
            assert_eq!(applied.len(), wanted.len());
            assert!(applied.iter().all(Applied::met), "{applied:?}");
            for setting in &wanted {
                assert_eq!(common::read(root.path(), &setting.place), setting.value);
            }
            assert_eq!(
                applied[0].to_string(),
                format!(
                    "devices/system/cpu/cpufreq/policy0/scaling_governor is {}",
                    wanted[0].value
                )
            );
        }
    }
}

#[test]
fn the_test_laptop_is_found_as_twelve_intel_policies_without_a_platform_profile() {
    // The HP EliteBook 650 G10 (Core i5 of Raptor Lake, intel_pstate active,
    // Linux 6.12) as `capture power` took it on 2026-12-22: no platform
    // profile, its turbo said, no lap.
    let root = common::directory();
    common::copied("hp-elitebook-650-g10", root.path());
    let machine = Machine::found(root.path());
    let numbers: Vec<u32> = machine
        .policies
        .iter()
        .map(|policy| policy.number)
        .collect();
    assert_eq!(numbers, (0..12).collect::<Vec<_>>());
    for policy in &machine.policies {
        assert_eq!(policy.driver, Driver::IntelPstate);
        assert!(policy.preference && !policy.boost);
        assert_eq!(policy.floor, None);
        assert!(policy.offers("powersave") && policy.offers("performance"));
    }
    assert_eq!(machine.biased, (0..12).collect::<Vec<_>>());
    assert_eq!(machine.platform, None);
    assert!(machine.turbo && !machine.lap && !machine.boost);
    assert_eq!(machine.degraded(root.path()), []);
    assert_eq!(offered(&machine), Profile::ALL);

    let saving = row(&machine, Profile::PowerSaver, true);
    assert_eq!(
        values(&saving, "energy_performance_preference"),
        vec!["power"; 12]
    );
    assert_eq!(values(&saving, "energy_perf_bias"), vec!["15"; 12]);
    assert_eq!(values(&saving, "platform_profile"), [""; 0]);
    let performance = row(&machine, Profile::Performance, false);
    assert_eq!(
        values(&performance, "scaling_governor"),
        vec!["powersave"; 12]
    );
    assert_eq!(
        values(&performance, "energy_performance_preference"),
        vec!["performance"; 12]
    );
}

#[test]
fn an_intel_laptop_is_found_with_its_bias_its_platform_profile_and_its_lap() {
    let root = common::directory();
    common::intel_laptop(root.path());
    let machine = Machine::found(root.path());
    assert_eq!(machine.policies.len(), 4);
    assert!(
        machine
            .policies
            .iter()
            .all(|policy| policy.driver == Driver::IntelPstate
                && policy.preference
                && !policy.boost
                && policy.floor.is_none())
    );
    assert_eq!(machine.biased, [0, 1, 2, 3]);
    assert_eq!(
        machine.platform.as_deref(),
        Some(&["low-power", "balanced", "performance"].map(str::to_owned)[..])
    );
    assert!(machine.lap && machine.turbo);
    assert_eq!(offered(&machine), Profile::ALL);

    let saving = row(&machine, Profile::PowerSaver, false);
    assert_eq!(values(&saving, "scaling_governor"), vec!["powersave"; 4]);
    assert_eq!(values(&saving, "energy_perf_bias"), vec!["15"; 4]);
    assert_eq!(values(&saving, "platform_profile"), ["low-power"]);
    assert_eq!(
        values(&row(&machine, Profile::Balanced, true), "energy_perf_bias"),
        vec!["8"; 4]
    );
    let performance = row(&machine, Profile::Performance, false);
    // ppd keeps intel_pstate on powersave: the preference says performance.
    assert_eq!(
        values(&performance, "scaling_governor"),
        vec!["powersave"; 4]
    );
    assert_eq!(values(&performance, "energy_perf_bias"), vec!["0"; 4]);
    assert_eq!(values(&performance, "platform_profile"), ["performance"]);

    assert_eq!(machine.degraded(root.path()), []);
    common::write(
        root.path(),
        "devices/platform/thinkpad_acpi/dytc_lapmode",
        "1\n",
    );
    common::write(
        root.path(),
        "devices/system/cpu/intel_pstate/no_turbo",
        "1\n",
    );
    let degraded = machine.degraded(root.path());
    assert_eq!(degraded, [Degraded::Lap, Degraded::Heat]);
}

#[test]
fn an_intel_processor_without_a_preference_is_governed_by_its_governor() {
    let root = common::directory();
    common::intel_laptop(root.path());
    for number in 0..4 {
        std::fs::remove_file(root.path().join(format!(
            "devices/system/cpu/cpufreq/policy{number}/energy_performance_preference"
        )))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    let machine = Machine::found(root.path());
    assert!(machine.policies.iter().all(|policy| !policy.preference));
    assert_eq!(
        values(
            &row(&machine, Profile::Performance, false),
            "scaling_governor"
        ),
        vec!["performance"; 4]
    );
    assert_eq!(
        values(&row(&machine, Profile::Balanced, false), "scaling_governor"),
        vec!["powersave"; 4]
    );
}

#[test]
fn an_older_desktop_switches_its_governor_and_its_one_boost() {
    let root = common::directory();
    common::older_desktop(root.path());
    let machine = Machine::found(root.path());
    assert!(machine.boost);
    assert!(machine.policies.iter().all(|policy| policy.driver
        == Driver::Governed("acpi-cpufreq".to_owned())
        && !policy.preference));
    assert_eq!(offered(&machine), Profile::ALL);
    let saving = row(&machine, Profile::PowerSaver, false);
    assert_eq!(values(&saving, "scaling_governor"), vec!["schedutil"; 2]);
    assert_eq!(
        saving.last(),
        Some(&Setting {
            place: "devices/system/cpu/cpufreq/boost".into(),
            value: "0".to_owned()
        })
    );
    assert_eq!(
        values(
            &row(&machine, Profile::Performance, false),
            "scaling_governor"
        ),
        vec!["performance"; 2]
    );
}

#[test]
fn a_governor_a_policy_does_not_offer_is_never_written() {
    let root = common::directory();
    common::older_desktop(root.path());
    for number in 0..2 {
        common::write(
            root.path(),
            format!("devices/system/cpu/cpufreq/policy{number}/scaling_available_governors"),
            "performance powersave\n",
        );
    }
    let machine = Machine::found(root.path());
    // No schedutil: the saving profiles leave the governor as it is, and
    // switch the boost alone.
    assert_eq!(
        row(&machine, Profile::Balanced, false),
        [Setting {
            place: "devices/system/cpu/cpufreq/boost".into(),
            value: "1".to_owned()
        }]
    );
    assert_eq!(
        values(
            &row(&machine, Profile::Performance, false),
            "scaling_governor"
        ),
        vec!["performance"; 2]
    );
    // Performance is not offered: balanced would not write the governor
    // back, and performance's would stay after it.
    assert_eq!(offered(&machine), [Profile::PowerSaver, Profile::Balanced]);
}

#[test]
fn a_machine_that_offers_nothing_has_no_profile_and_no_row() {
    let root = common::directory();
    // The build VM: an empty cpufreq directory, and a policy whose driver
    // file cannot be read is no policy either.
    common::write(
        root.path(),
        "devices/system/cpu/cpufreq/policy0/related_cpus",
        "0\n",
    );
    common::write(root.path(), "devices/system/cpu/cpu0/online", "1\n");
    common::write(
        root.path(),
        "firmware/acpi/platform_profile_choices",
        "balanced\n",
    );
    let machine = Machine::found(root.path());
    assert_eq!(machine, Machine::default());
    assert_eq!(offered(&machine), []);
    for profile in Profile::ALL {
        assert_eq!(row(&machine, profile, false), []);
    }
    assert_eq!(Machine::found(&root.path().join("absent")).policies, []);
}

#[test]
fn a_platform_profile_alone_offers_only_what_its_firmware_has() {
    let root = common::directory();
    common::write(root.path(), "firmware/acpi/platform_profile", "balanced\n");
    common::write(
        root.path(),
        "firmware/acpi/platform_profile_choices",
        "quiet balanced\n",
    );
    let machine = Machine::found(root.path());
    assert_eq!(offered(&machine), [Profile::PowerSaver, Profile::Balanced]);
    assert_eq!(
        values(
            &row(&machine, Profile::PowerSaver, false),
            "platform_profile"
        ),
        ["quiet"]
    );
    // No performance among its choices: balanced stands in, and the
    // profile is not offered.
    assert_eq!(
        row(&machine, Profile::Performance, false),
        row(&machine, Profile::Balanced, false)
    );
}

#[test]
fn what_the_hardware_does_not_take_is_said_unmet_or_failed() {
    let root = common::directory();
    let failed = apply(
        root.path(),
        &[Setting {
            place: "absent/energy_performance_preference".into(),
            value: "power".to_owned(),
        }],
    );
    assert!(matches!(&failed[0].outcome, Outcome::Failed(_)));
    assert!(!failed[0].met());
    assert!(
        failed[0]
            .to_string()
            .starts_with("absent/energy_performance_preference could not be set to power: "),
        "{}",
        failed[0]
    );
    // A file that reads back nothing of what it was written, as a
    // firmware that keeps its own value.
    let unmet = apply(
        Path::new("/"),
        &[Setting {
            place: "dev/null".into(),
            value: "power".to_owned(),
        }],
    );
    assert!(matches!(&unmet[0].outcome, Outcome::Unmet(read) if read.is_empty()));
    assert_eq!(unmet[0].to_string(), "dev/null was set to power and reads ");
}

#[test]
fn a_file_that_cannot_be_read_back_fails() {
    let root = common::directory();
    common::write(root.path(), "unreadable", "x");
    let file = root.path().join("unreadable");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the file this test wrote, made write-only"
    )]
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o200))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let applied = apply(
        root.path(),
        &[Setting {
            place: "unreadable".into(),
            value: "power".to_owned(),
        }],
    );
    // Root reads a file its mode refuses; anyone else is refused.
    if std::fs::read(&file).is_err() {
        assert!(matches!(&applied[0].outcome, Outcome::Failed(_)));
    } else {
        assert!(applied[0].met());
    }
}

/// A policy as `found` lists it.
fn policy(number: u32) -> Policy {
    Policy {
        number,
        driver: Driver::named("amd-pstate-epp"),
        governors: vec!["performance".to_owned(), "powersave".to_owned()],
        preference: true,
        boost: number.is_multiple_of(2),
        floor: None,
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_order_a_directory_lists_in_changes_no_machine(
        numbers in proptest::collection::btree_set(0_u32..64, 0..12)
            .prop_map(|numbers| numbers.into_iter().collect::<Vec<_>>())
            .prop_shuffle(),
        biased in proptest::collection::btree_set(0_u32..64, 0..12)
            .prop_map(|numbers| numbers.into_iter().collect::<Vec<_>>())
            .prop_shuffle(),
    ) {
        let listed = Machine::of(
            numbers.iter().copied().map(policy).collect(),
            biased.clone(),
            false,
            None,
            (false, false),
        );
        let mut sorted_numbers = numbers;
        sorted_numbers.sort_unstable();
        let mut sorted_biased = biased;
        sorted_biased.sort_unstable();
        let ordered = Machine::of(
            sorted_numbers.into_iter().map(policy).collect(),
            sorted_biased,
            false,
            None,
            (false, false),
        );
        prop_assert_eq!(&listed, &ordered);
        for profile in Profile::ALL {
            prop_assert_eq!(row(&listed, profile, true), row(&ordered, profile, true));
        }
    }
}

#[test]
fn the_machine_s_own_settings_are_read_where_balanced_writes() {
    let root = common::directory();
    common::older_desktop(root.path());
    let machine = Machine::found(root.path());
    let setting = |place: &str, value: &str| Setting {
        place: place.into(),
        value: value.to_owned(),
    };
    assert_eq!(
        own(root.path(), &machine),
        [
            setting(
                "devices/system/cpu/cpufreq/policy0/scaling_governor",
                "ondemand"
            ),
            setting(
                "devices/system/cpu/cpufreq/policy1/scaling_governor",
                "ondemand"
            ),
            setting("devices/system/cpu/cpufreq/boost", "0"),
        ]
    );
    // A place that cannot be read is left out.
    std::fs::remove_file(root.path().join("devices/system/cpu/cpufreq/boost"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(own(root.path(), &machine).len(), 2);
}

#[test]
fn a_platform_profile_the_firmware_chose_stands_for_the_profile_it_fits() {
    for (choice, profile) in [
        ("low-power", Some(Profile::PowerSaver)),
        ("cool", Some(Profile::PowerSaver)),
        ("quiet", Some(Profile::PowerSaver)),
        ("balanced", Some(Profile::Balanced)),
        ("balanced-performance", Some(Profile::Performance)),
        ("performance", Some(Profile::Performance)),
        ("custom", None),
        ("", None),
    ] {
        assert_eq!(followed(choice), profile, "{choice}");
    }
}

/// Requirement: every file a row writes lies below one of the paths the
/// unit makes writable ([`atomos_power::machine::WRITABLE`], decision
/// 0202): the rest of `/sys` stays read-only under
/// `ProtectKernelTunables=`, and a row written outside them would be
/// refused on every machine. Technique: equivalence partitioning over the
/// machines' kinds -- AMD's preference and boost, Intel's preference, its
/// bias and a platform profile, the test laptop's tree -- and every
/// profile on mains and on battery. Oracle: systemd.exec(5)'s
/// `ReadWritePaths=`, a path's prefix and systemd's `-` for one that may
/// be missing.
#[test]
fn every_file_a_row_writes_lies_below_what_its_unit_makes_writable() {
    let writable: Vec<&Path> = atomos_power::machine::writable()
        .map(|path| Path::new(path.trim_start_matches('-')))
        .collect();
    assert_eq!(writable.len(), 2, "{writable:?}");
    let mut written = 0;
    for made in ["ryzen-8700g", "hp-elitebook-650-g10", "intel"] {
        let root = common::directory();
        match made {
            "intel" => common::intel_laptop(root.path()),
            fixture => common::copied(fixture, root.path()),
        }
        let machine = Machine::found(root.path());
        for profile in Profile::ALL {
            for on_battery in [false, true] {
                for setting in row(&machine, profile, on_battery) {
                    let place = Path::new("/sys").join(&setting.place);
                    assert!(
                        writable.iter().any(|root| place.starts_with(root)),
                        "{} of {made} lies below none of {writable:?}",
                        place.display()
                    );
                    written += 1;
                }
            }
        }
    }
    assert!(written > 0);
}
