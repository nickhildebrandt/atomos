// SPDX-License-Identifier: Apache-2.0

//! The boot set a file writes (Q-508; roadmap M19.30): `boot.disks`, its
//! refusals each with its message, the findings it raises, and the plan of
//! machines of one to twenty-four disks held to its golden file.

use std::fmt::Write as _;

use atomos_catalogue::Severity;
use atomos_config::requirements::{Image, derived};
use atomos_config::schema::Config;
use atomos_hardware::redundancy;
use atomos_hardware::roles::Level;

use crate::common::projects::{alone, held_by};
use crate::common::raised;
use crate::common::refusals::expect_invalid;

/// The least a boot disk holds without a pool, as `atomos-image` lays one
/// out: the tables, the ESP and both slots (`atomos_boot_disk::disk::BOOT_DISK`).
const FIXED: u64 = atomos_boot_disk::disk::BOOT_DISK;

/// A pool `name` of `disks` disks, with one dataset.
fn pool_written(name: &str, disks: u32) -> String {
    format!(
        "  - name: {name}\n    disks: {disks}\n    datasets:\n      - name: {name}\n        path: \
         /srv/{name}\n"
    )
}

#[test]
fn a_boot_set_is_one_or_three_written_and_two_left_out_and_nothing_else() {
    // Requirement: M19.30 -- `2` refused as the standard written (decision
    // 0100); none and four or more refused; any `boot` on `vm` refused
    // (decision 0141). Technique: boundary values of `disks` around the
    // levels, and the one target that takes none. Oracle: Q-508's levels,
    // each refusal's message as the roadmap row words it.
    for (disks, problem) in [
        (0, "a boot set of 0 disk(s)".to_owned()),
        (
            2,
            "the standard written: a machine has mirrored boot without it".to_owned(),
        ),
        (4, "a boot set of 4 disk(s)".to_owned()),
        (24, "a boot set of 24 disk(s)".to_owned()),
    ] {
        let invalid = expect_invalid(&format!("boot:\n  disks: {disks}\n"));
        assert_eq!(invalid.field, "boot.disks", "{disks}");
        assert_eq!(invalid.problem, problem, "{disks}");
        assert_eq!(invalid.location.line, 2, "{disks}");
    }
    let vm = expect_invalid("target: vm\nboot:\n  disks: 3\n");
    assert_eq!(vm.field, "boot.disks");
    assert!(
        vm.problem.starts_with("a boot set on a virtual machine"),
        "{}",
        vm.problem
    );
    // Anything but `disks` in the block: refused by the reader.
    assert!(alone("boot:\n  disks: 3\n  copies: 3\n").is_err());
    for (written, level) in [
        ("", Level::Mirrored),
        ("boot:\n  disks: 1\n", Level::Single),
        ("boot:\n  disks: 3\n", Level::ThreeWay),
        ("target: vm\n", Level::Single),
    ] {
        let config =
            alone(written).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(config.boot_level(), level, "{written:?}");
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Q-508 over every count a file may write: `boot.disks` is taken for
    /// one and three disks alone -- two the standard written, nought and
    /// four or more no level -- each refusal at the field's line, and on a
    /// virtual machine none is taken (decision 0141). Technique: property
    /// over any `u32`. Oracle: the storage design's §3.1 table.
    #[test]
    fn any_count_of_boot_disks_is_taken_for_one_and_three_alone(disks in proptest::num::u32::ANY) {
        let written = format!("boot:\n  disks: {disks}\n");
        if let Ok(config) = alone(&written) {
            proptest::prop_assert!(disks == 1 || disks == 3, "{disks} taken");
            proptest::prop_assert_eq!(config.boot_level().disks(), disks);
        } else {
            proptest::prop_assert!(disks != 1 && disks != 3, "{disks} refused");
            let invalid = expect_invalid(&written);
            proptest::prop_assert_eq!(invalid.field.as_str(), "boot.disks");
            proptest::prop_assert_eq!(invalid.location.line, 2);
        }
        let vm = expect_invalid(&format!("target: vm\n{written}"));
        proptest::prop_assert_eq!(vm.field.as_str(), "boot.disks");
    }
}

/// A machine of `boot.disks: 1` whose file writes `before` first and the
/// pools `pools`, none where it is empty.
fn single(before: &str, pools: &str) -> Config {
    let pools = if pools.is_empty() {
        String::new()
    } else {
        format!("pools:\n{pools}")
    };
    alone(&format!("{before}boot:\n  disks: 1\n{pools}"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn a_single_boot_disk_is_held_and_one_disk_s_machine_says_it_once() {
    // Requirement: M19.30 -- `1` written only with an acknowledgement; a
    // machine that may be one disk raises one finding, for boot and pool
    // together, never the pool's of its own beside it. Technique:
    // partition of the pools a single boot disk carries -- none, one of
    // one disk, one of two, two pools. Oracle: the roadmap row's two
    // findings.
    for (pools, finding, other) in [
        (
            String::new(),
            "single-disk-machine",
            "boot-without-redundancy",
        ),
        (
            pool_written("data", 1),
            "single-disk-machine",
            "boot-without-redundancy",
        ),
        (
            pool_written("data", 2),
            "boot-without-redundancy",
            "single-disk-machine",
        ),
        (
            format!("{}{}", pool_written("data", 1), pool_written("scratch", 1)),
            "boot-without-redundancy",
            "single-disk-machine",
        ),
    ] {
        let config = single("", &pools);
        let findings = raised(&config);
        assert!(findings.contains(&finding), "{pools}: {findings:?}");
        assert!(!findings.contains(&other), "{pools}: {findings:?}");
        let held = held_by(&config, finding).unwrap_or_else(|| panic!("{finding} held"));
        assert_eq!(
            held.warning.at.as_ref().map(|(field, _)| field.as_str()),
            Some("boot.disks")
        );
        // The one disk's finding answers its pool's: never both.
        if finding == "single-disk-machine" {
            assert!(
                !findings.contains(&"pool-without-integrity"),
                "{findings:?}"
            );
        }
    }
    // Its facts name the pool on the one disk: an acknowledgement of a
    // machine of no pool, or of another pool, answers nothing of it
    // (Technique: metamorphic; oracle: decision 0154's digest of the facts).
    let digest = |pools: &str| {
        held_by(&single("", pools), "single-disk-machine").and_then(|held| held.warning.digest())
    };
    assert_ne!(digest(""), digest(&pool_written("data", 1)));
    assert_ne!(
        digest(&pool_written("data", 1)),
        digest(&pool_written("state", 1))
    );
    // The standard and the strengthening raise neither.
    for written in ["", "boot:\n  disks: 3\n"] {
        let config = alone(&format!("{written}pools:\n{}", pool_written("data", 3)))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let findings = raised(&config);
        assert!(
            !findings.contains(&"boot-without-redundancy")
                && !findings.contains(&"single-disk-machine"),
            "{written:?}: {findings:?}"
        );
    }
}

#[test]
fn a_single_boot_disk_says_and_weighs_why_the_machine_is_to_be_redundant() {
    // Requirement: the storage design's §3.1 -- a single boot disk weighed
    // low where the machine provides nothing; where the risk analysis
    // requires the machine redundant (it hosts a service), each finding
    // says why and weighs as the pool's would: the boot set's alone medium,
    // the one disk's high, as `pool-without-integrity`. Technique:
    // partition by the analysis's answer. Oracle: Q-337's reasons as `risk`
    // words them, and the impact §3.1 and the review's ruling (a) give each,
    // judged by Q-617's one matrix.
    let serving = "services:\n  - name: echo\n    package: socat\n    command: \
                   [/usr/bin/socat, \"TCP-LISTEN:8080\", \"EXEC:/usr/bin/cat\"]\n";
    let judged = |impact, config: &Config| {
        Some(atomos_config::risk::severity(
            atomos_config::risk::exposed(impact, atomos_config::risk::assess(config).level),
            config.scale.tier(),
        ))
    };
    for (pools, finding, required) in [
        (String::new(), "single-disk-machine", Severity::High),
        (
            pool_written("data", 2),
            "boot-without-redundancy",
            Severity::Medium,
        ),
    ] {
        let alone = single("", &pools);
        let served = single(serving, &pools);
        let held = |config: &Config| {
            held_by(config, finding)
                .unwrap_or_else(|| panic!("{finding} held"))
                .warning
        };
        assert!(!held(&alone).text.contains("risk analysis"), "{pools}");
        assert!(
            held(&served).text.ends_with(
                "the risk analysis requires the machine to be redundant: it hosts services"
            ),
            "{}",
            held(&served).text
        );
        assert_eq!(
            held(&alone).severity,
            judged(Severity::Low, &alone),
            "{finding}"
        );
        assert_eq!(
            held(&served).severity,
            judged(required, &served),
            "{finding}"
        );
        // The weight is no fact of it: one digest, weighed or not.
        assert_eq!(held(&alone).digest(), held(&served).digest(), "{finding}");
    }
}

#[test]
fn a_boot_set_larger_than_the_pools_takes_disks_of_the_region_alone() {
    // Requirement: decision 0099 as amended 2026-12-20 and roadmap M19.31
    // -- where the boot set has more disks than the pools give, the rest
    // carry the region alone; a single boot disk carries the largest
    // member, every other member a disk of its own with its tables.
    // Technique: boundary of the boot set against the members' count.
    // Oracle: the member rule by hand (a gibibyte above the least, rounded
    // up to one).
    use atomos_config::requirements::{by_role, disk};

    const GIB: u64 = 1 << 30;
    assert_eq!(
        by_role(Level::ThreeWay, &[GIB], FIXED),
        [disk(FIXED, 2 * GIB), disk(FIXED, 0), disk(FIXED, 0)]
    );
    assert_eq!(
        by_role(Level::Single, &[GIB, 4 * GIB], FIXED),
        [
            disk(FIXED, 5 * GIB),
            atomos_hardware::roles::TABLES + 2 * GIB
        ]
    );
    assert_eq!(
        by_role(Level::Mirrored, &[], FIXED),
        [disk(FIXED, 0), disk(FIXED, 0)]
    );
}

#[test]
fn a_boot_set_disk_anybody_can_take_out_is_declared_only_where_acknowledged() {
    // Requirement: the storage design's §3.4 -- a disk of the boot set
    // anybody can take out is declared admissible only where the
    // configuration acknowledges `boot-on-an-external-disk`, and its reason
    // is recorded with the hardware's. Technique: partition --
    // unacknowledged, acknowledged. Oracle: the section's "unless ...
    // acknowledged".
    use atomos_config::requirements::{acknowledged, acknowledged_findings, external_boot};

    let config =
        |text: &str| alone(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!external_boot(&config("")));
    let acknowledging = config(
        "acknowledge:\n  - warning: boot-on-an-external-disk\n    because: the machine starts \
         from its stick by design\n",
    );
    assert!(external_boot(&acknowledging));
    assert_eq!(
        acknowledged(&acknowledging)
            .reasons
            .get(atomos_hardware::EXTERNAL_BOOT)
            .map(String::as_str),
        Some("the machine starts from its stick by design")
    );
    // Nothing of the hardware's rules or dimensions: the installer holds it
    // by its own line.
    assert_eq!(
        acknowledged_findings(&acknowledging),
        atomos_hardware::judged::Acknowledged::default()
    );
}

/// A machine of the plan's golden file: its title, its file, and the
/// disks it needs by role as the specification counts them -- the boot
/// set's, each carrying the boot region, and the data-only ones, each a
/// member alone (Q-508; decision 0061 as amended 2026-12-20).
struct Planned {
    title: &'static str,
    file: String,
    region: usize,
    alone: usize,
}

/// The machines the plan is held to: one to twenty-four disks, a pool of
/// either medium, and a developer's machine with a second pool.
fn planned() -> Vec<Planned> {
    vec![
        Planned {
            title: "1 disk: a single boot disk, its pool on it",
            file: format!("boot:\n  disks: 1\npools:\n{}", pool_written("data", 1)),
            region: 1,
            alone: 0,
        },
        Planned {
            title: "1 disk: a single boot disk, no pool",
            file: "boot:\n  disks: 1\n".to_owned(),
            region: 1,
            alone: 0,
        },
        Planned {
            title: "2 disks: the standard, a mirror on both",
            file: format!("pools:\n{}", pool_written("data", 2)),
            region: 2,
            alone: 0,
        },
        Planned {
            title: "3 disks: three-way mirrored boot, a three-way mirror",
            file: format!("boot:\n  disks: 3\npools:\n{}", pool_written("data", 3)),
            region: 3,
            alone: 0,
        },
        Planned {
            title: "4 disks: the standard, two data-only disks",
            file: format!("pools:\n{}", pool_written("data", 4)),
            region: 2,
            alone: 2,
        },
        Planned {
            title: "6 disks: three-way mirrored boot, three data-only disks",
            file: format!("boot:\n  disks: 3\npools:\n{}", pool_written("data", 6)),
            region: 3,
            alone: 3,
        },
        // A pool lies in one top-level device until the plan lays several
        // out (roadmap M19.18): twenty-four disks are three pools of eight.
        Planned {
            title: "24 disks: the standard, three pools of eight, twenty-two data-only disks",
            file: format!(
                "pools:\n{}{}{}",
                pool_written("data", 8),
                pool_written("media", 8),
                pool_written("archive", 8)
            ),
            region: 2,
            alone: 22,
        },
        // Four disks are where the media part: two mirrors of solid-state
        // disks survive one, RAIDZ2 of rotational ones two.
        Planned {
            title: "mixed media: a pool of four whose standard differs by medium, three of \
                    its disks the boot set",
            file: format!("boot:\n  disks: 3\npools:\n{}", pool_written("data", 4)),
            region: 3,
            alone: 1,
        },
        Planned {
            title: "a developer's machine: a mirrored pool and a second pool of one disk",
            file: format!(
                "pools:\n{}{}",
                pool_written("data", 2),
                pool_written("scratch", 1)
            ),
            region: 2,
            alone: 1,
        },
    ]
}

/// What the plan of `config` is, as the golden file holds it: its boot set,
/// each pool's layout and its standard by medium, the disks it needs
/// largest first, and its findings.
fn storage_plan(config: &Config) -> String {
    let mut said = String::new();
    let level = config.boot_level();
    let _ = writeln!(
        said,
        "boot set: {} disk(s), {}",
        level.disks(),
        level.said()
    );
    for pool in &config.pools {
        let disks = pool.disks.value;
        let standards: Vec<String> = redundancy::standards(disks)
            .into_iter()
            .map(|(medium, standard)| {
                format!(
                    "{}: {}, survives {}",
                    medium.word(),
                    standard.shape,
                    standard.survives
                )
            })
            .collect();
        let _ = writeln!(
            said,
            "pool {}: {disks} disk(s), laid out as {}, survives {}; the standard by medium: {}",
            pool.name.value,
            pool.layout().said(),
            pool.survives(),
            standards.join("; ")
        );
    }
    let needs = derived(
        config,
        &Image {
            uki: 64 << 20,
            fixed: FIXED,
        },
    );
    let disks: Vec<String> = needs
        .minimum
        .disks
        .iter()
        .map(|bytes| {
            let tenths = bytes / 100_000_000;
            format!("{}.{} GB", tenths / 10, tenths % 10)
        })
        .collect();
    let _ = writeln!(said, "disks needed, largest first: {}", disks.join(", "));
    let findings: Vec<&str> = raised(config)
        .into_iter()
        .filter(|id| {
            [
                "boot-without-redundancy",
                "single-disk-machine",
                "pool-without-integrity",
                "pool-redundancy-lowered",
            ]
            .contains(id)
        })
        .collect();
    let _ = writeln!(
        said,
        "storage findings: {}",
        if findings.is_empty() {
            "none".to_owned()
        } else {
            findings.join(", ")
        }
    );
    said
}

#[test]
fn the_plan_of_one_to_twenty_four_disks_is_its_golden_file() {
    // Requirement: M19.30's golden files for 1, 2, 3, 4, 6 and 24 disks,
    // mixed media and a developer's second pool, and M19.17's boot set apart
    // from the pools. Technique: golden file over a partition of disk
    // counts and media. Oracle: the specification, asserted for each
    // machine before its plan is compared -- the boot region on as many
    // disks as Q-508's level says, every other member a disk of its own
    // needing no region (decision 0061 as amended 2026-12-20); the layouts
    // and standards are Q-509's table's (`atomos_hardware::redundancy`,
    // held by its own tests).
    let said: Vec<String> = planned()
        .into_iter()
        .map(|machine| {
            let config = alone(&machine.file).unwrap_or_else(|error| {
                panic!("{}: {}", machine.title, atomos_error::said(&error))
            });
            let needs = derived(
                &config,
                &Image {
                    uki: 64 << 20,
                    fixed: FIXED,
                },
            );
            let disks = &needs.minimum.disks;
            assert_eq!(
                disks.len(),
                machine.region + machine.alone,
                "{}",
                machine.title
            );
            assert!(
                disks
                    .iter()
                    .take(machine.region)
                    .all(|bytes| *bytes >= FIXED)
                    && disks
                        .iter()
                        .skip(machine.region)
                        .all(|bytes| *bytes < FIXED),
                "{}: {disks:?}",
                machine.title
            );
            format!(
                "## {}\n\n```yaml\n{}```\n\n{}",
                machine.title,
                machine.file,
                storage_plan(&config)
            )
        })
        .collect();
    let said = said.join("\n");
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/boot-set/plans.md"),
        said,
    );
}
