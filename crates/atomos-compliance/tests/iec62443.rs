// SPDX-License-Identifier: Apache-2.0

//! IEC 62443's rows and the security level a zone is capable of: the
//! published structure of IEC 62443-3-3's system requirements and of
//! IEC 62443-3-2's zone and conduit requirements, and the capability as the
//! standard's definition of it gives it -- a level reached where everything
//! required up to it is met, a foundational requirement's the lowest of its
//! system requirements'.

use std::collections::BTreeMap;

use atomos_compliance::iec62443::{
    self, Capability, Enhancement, Evidence, Foundational, Mechanism, Met, SYSTEM_ROWS,
    SecurityLevel, SystemRequirement, ZONE_ROWS, Zone, ZoneRequirement,
};
use atomos_compliance::{Framework, Reading, Requirement, Row, Standing};
use proptest::prelude::*;

/// The system requirement of `row`.
fn requirement(row: &Row) -> SystemRequirement {
    match row.requirement {
        Requirement::System(requirement) => requirement,
        other => panic!("{other:?} among IEC 62443-3-3's rows"),
    }
}

/// Verifies: REQ-COMPLIANCE-20. Technique: exhaustive (every system
/// requirement of every foundational requirement). Oracle: specification
/// -- IEC 62443-3-3:2013's published table of contents: 51 system
/// requirements, 13, 12, 9, 3, 4, 2 and 8 under FR 1 to FR 7, each
/// foundational requirement's numbered from 1.
///
/// Class: P.
#[test]
fn iec_62443_3_3_holds_a_row_for_each_of_its_51_system_requirements() {
    let mut by_foundational: BTreeMap<Foundational, Vec<u8>> = BTreeMap::new();
    for row in &SYSTEM_ROWS {
        let requirement = requirement(row);
        by_foundational
            .entry(requirement.foundational)
            .or_default()
            .push(requirement.number);
        assert!(
            requirement.title.is_ascii() && !requirement.title.ends_with('.'),
            "{requirement}"
        );
        assert_eq!(row.requirement.title(), Some(requirement.title));
    }
    let counts: Vec<(u8, usize)> = by_foundational
        .iter()
        .map(|(foundational, numbers)| (foundational.number(), numbers.len()))
        .collect();
    assert_eq!(
        counts,
        [(1, 13), (2, 12), (3, 9), (4, 3), (5, 4), (6, 2), (7, 8)]
    );
    for (foundational, numbers) in by_foundational {
        let expected: Vec<u8> = (1..=foundational.requirements()).collect();
        assert_eq!(numbers, expected, "{foundational}");
    }
    assert_eq!(
        Foundational::ALL.map(Foundational::title),
        [
            "Identification and authentication control",
            "Use control",
            "System integrity",
            "Data confidentiality",
            "Restricted data flow",
            "Timely response to events",
            "Resource availability",
        ]
    );
    assert_eq!(requirement(&SYSTEM_ROWS[46]).to_string(), "SR 7.4");
    assert_eq!(SYSTEM_ROWS[37].requirement.identifier(), "SR 5.1");
    assert!(iec62443::in_published_order(&SYSTEM_ROWS));
}

/// `SYSTEM_ROWS` with the row at `index` given `with` in its place.
fn altered(index: usize, with: impl Fn(SystemRequirement) -> SystemRequirement) -> Vec<Row> {
    let mut rows = SYSTEM_ROWS.to_vec();
    rows[index].requirement = Requirement::System(with(requirement(&rows[index])));
    rows
}

/// Verifies: REQ-COMPLIANCE-20. Technique: partition (each way out of the
/// published order: a row of another framework, a number skipped, a row of
/// the wrong foundational requirement, an enhancement numbered out of turn,
/// one required below its requirement or the enhancement before, a base
/// required from no level, a row missing, a row more). Oracle:
/// specification -- the published order the array compiles only in.
///
/// Class: P.
#[test]
fn rows_out_of_the_published_order_are_no_rows_of_iec_62443_3_3() {
    let mut foreign = SYSTEM_ROWS.to_vec();
    foreign[3].requirement = ZONE_ROWS[0].requirement;
    assert!(!iec62443::in_published_order(&foreign));
    assert!(!iec62443::in_published_order(&altered(4, |requirement| {
        SystemRequirement {
            number: 6,
            ..requirement
        }
    })));
    assert!(!iec62443::in_published_order(&altered(14, |requirement| {
        SystemRequirement {
            foundational: Foundational::SystemIntegrity,
            ..requirement
        }
    })));
    // SR 1.1's enhancements, renumbered, required below SR 1.1's base, and
    // required below the enhancement before.
    assert!(!iec62443::in_published_order(&altered(0, |requirement| {
        SystemRequirement {
            enhancements: &[Enhancement {
                number: 2,
                from: SecurityLevel::Two,
                met: Met::Never,
            }],
            ..requirement
        }
    })));
    assert!(!iec62443::in_published_order(&altered(1, |requirement| {
        SystemRequirement {
            enhancements: &[Enhancement {
                number: 1,
                from: SecurityLevel::One,
                met: Met::Never,
            }],
            ..requirement
        }
    })));
    assert!(!iec62443::in_published_order(&altered(0, |requirement| {
        SystemRequirement {
            enhancements: &[
                Enhancement {
                    number: 1,
                    from: SecurityLevel::Three,
                    met: Met::Never,
                },
                Enhancement {
                    number: 2,
                    from: SecurityLevel::Two,
                    met: Met::Never,
                },
            ],
            ..requirement
        }
    })));
    // SR 1.2's base required from no level.
    assert!(!iec62443::in_published_order(&altered(1, |requirement| {
        SystemRequirement {
            from: SecurityLevel::Zero,
            ..requirement
        }
    })));
    assert!(!iec62443::in_published_order(&SYSTEM_ROWS[..50]));
    let mut more = SYSTEM_ROWS.to_vec();
    more.push(SYSTEM_ROWS[50]);
    assert!(!iec62443::in_published_order(&more));
}

/// Verifies: REQ-COMPLIANCE-23. Technique: exhaustive (ZCR 1 to 7) and
/// partition (out of order, one missing, a row of another framework).
/// Oracle: specification -- IEC 62443-3-2:2020's published table of
/// contents, and Q-504: the asset owner's approval happens outside atomos.
///
/// Class: P.
#[test]
fn iec_62443_3_2_holds_its_seven_zone_and_conduit_requirements_each_the_operator_s() {
    let numbers: Vec<String> = ZONE_ROWS
        .iter()
        .map(|row| row.requirement.identifier())
        .collect();
    assert_eq!(
        numbers,
        [
            "ZCR 1", "ZCR 2", "ZCR 3", "ZCR 4", "ZCR 5", "ZCR 6", "ZCR 7"
        ]
    );
    for row in &ZONE_ROWS {
        assert!(
            matches!(row.standing, Standing::Organisational(_)),
            "{:?}",
            row.requirement
        );
        assert_eq!(
            row.requirement.framework(),
            Framework::Iec62443ZoneRequirements
        );
    }
    let Standing::Organisational(approval) = ZONE_ROWS[6].standing else {
        panic!("ZCR 7 is the asset owner's");
    };
    assert!(approval.how.contains("outside atomos"), "{}", approval.how);
    assert_eq!(
        ZONE_ROWS[5].requirement.title(),
        Some("Document cyber security requirements, assumptions and constraints")
    );
    let mut swapped = ZONE_ROWS.to_vec();
    swapped.swap(0, 1);
    assert!(!iec62443::zones_in_published_order(&swapped));
    assert!(!iec62443::zones_in_published_order(&ZONE_ROWS[..6]));
    assert!(!iec62443::zones_in_published_order(&SYSTEM_ROWS[..7]));
    assert!(iec62443::zones_in_published_order(&ZONE_ROWS));
    assert_eq!(
        ZoneRequirement {
            number: 3,
            title: "Partition the SUC into zones and conduits"
        }
        .to_string(),
        "ZCR 3"
    );
}

/// Verifies: REQ-COMPLIANCE-11. Technique: partition (both frameworks of
/// IEC 62443). Oracle: specification -- decision 0088's consequence: the
/// IEC texts are paid, and the mapping says where a clause was read only by
/// its title.
///
/// Class: P.
#[test]
fn every_iec_62443_row_says_it_was_read_by_its_title_alone() {
    for row in SYSTEM_ROWS.iter().chain(&ZONE_ROWS) {
        assert_eq!(row.requirement.framework().reading(), Reading::TitleOnly);
    }
}

/// Verifies: REQ-COMPLIANCE-20. Technique: exhaustive (every row) --
/// consistency of a row's standing with how its base and enhancements are
/// met. Oracle: invariant -- a requirement that does not apply asks a zone
/// nothing; one atomos is said to carry whole is met by mechanisms, base
/// and every enhancement; one it carries in part misses something it never
/// meets, its gap said with the row that closes it -- none the operator's
/// alone, which would hold a foundational requirement at a level with
/// nothing to close it.
///
/// Class: P.
#[test]
fn a_row_s_standing_and_how_its_requirement_is_met_say_the_same() {
    for row in &SYSTEM_ROWS {
        let requirement = requirement(row);
        let never = std::iter::once(requirement.met)
            .chain(
                requirement
                    .enhancements
                    .iter()
                    .map(|enhancement| enhancement.met),
            )
            .filter(|met| *met == Met::Never)
            .count();
        match row.standing {
            Standing::NotApplicable { .. } => {
                assert_eq!(requirement.met, Met::NotApplicable, "{requirement}");
                assert!(requirement.enhancements.is_empty(), "{requirement}");
            }
            Standing::Implemented(_) => {
                assert!(matches!(requirement.met, Met::By(_)), "{requirement}");
                assert_eq!(never, 0, "{requirement}");
            }
            Standing::Partial { .. } => {
                assert_ne!(requirement.met, Met::NotApplicable, "{requirement}");
                assert!(never > 0, "{requirement}");
            }
            Standing::Organisational(_) => {
                panic!(
                    "{requirement} is a system's requirement: one atomos does not meet whole \
                     names its gap and the row that closes it"
                );
            }
        }
        for enhancement in requirement.enhancements {
            assert_ne!(enhancement.met, Met::NotApplicable, "{requirement}");
        }
    }
}

/// Every mechanism.
const EVERY: [Mechanism; 20] = Mechanism::ALL;

/// Verifies: REQ-COMPLIANCE-21. Technique: boundary (every mechanism
/// present; none). Oracle: specification -- IEC 62443-3-3's levels, each
/// foundational requirement's read by hand from the rows: with every
/// mechanism present, the level below the lowest that asks something
/// atomos never meets, held there by the system requirements named.
///
/// Class: P.
#[test]
fn every_mechanism_present_gives_the_highest_level_the_rows_allow() {
    use SecurityLevel::{One, Two, Zero};
    let full = iec62443::capability(&EVERY);
    // FR 1: SR 1.7, 1.10, 1.11 and 1.12, never met, are required from SL 1.
    // FR 2: SR 2.3, 2.4, 2.5 and 2.10 likewise. FR 3: SR 3.5. FR 4: SR 4.2
    // RE 1, required from SL 3, holds it at SL 2. FR 5: SR 5.1 RE 1, from
    // SL 2. FR 6: SR 6.2, from SL 2. FR 7: SR 7.1 and 7.5, from SL 1.
    assert_eq!(full, Capability([Zero, Zero, Zero, Two, One, One, Zero]));
    for (foundational, held_by) in [
        (
            Foundational::IdentificationAndAuthenticationControl,
            vec!["SR 1.7", "SR 1.10", "SR 1.11", "SR 1.12"],
        ),
        (
            Foundational::UseControl,
            vec!["SR 2.3", "SR 2.4", "SR 2.5", "SR 2.10"],
        ),
        (Foundational::SystemIntegrity, vec!["SR 3.5"]),
        (Foundational::DataConfidentiality, vec!["SR 4.2"]),
        (Foundational::RestrictedDataFlow, vec!["SR 5.1"]),
        (Foundational::TimelyResponseToEvents, vec!["SR 6.2"]),
        (Foundational::ResourceAvailability, vec!["SR 7.1", "SR 7.5"]),
    ] {
        let level = full.of(foundational);
        let next = SecurityLevel::of(level.number() + 1).expect("below SL 4");
        assert_eq!(held(foundational, &EVERY, next), held_by, "{foundational}");
    }
    let none = iec62443::capability(&[]);
    assert_eq!(none, Capability([Zero; 7]));
}

/// The mechanisms of `bits`, one bit each.
fn subset(bits: u32) -> Vec<Mechanism> {
    EVERY
        .into_iter()
        .enumerate()
        .filter(|(index, _)| bits & (1 << index) != 0)
        .map(|(_, mechanism)| mechanism)
        .collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-COMPLIANCE-21. Technique: metamorphic (a mechanism
    /// added to any set of them). Oracle: relation -- IEC 62443-3-3's
    /// levels are reached by meeting more; a mechanism added never lowers a
    /// system requirement's level or a foundational requirement's.
    ///
    /// Class: P.
    #[test]
    fn a_mechanism_added_never_lowers_a_level(bits in 0_u32..(1 << 20), added in 0_usize..20) {
        let before = subset(bits);
        let mut after = before.clone();
        after.push(EVERY[added]);
        for row in &SYSTEM_ROWS {
            let requirement = requirement(row);
            prop_assert!(requirement.achieved(&after) >= requirement.achieved(&before));
        }
        let (was, is) = (iec62443::capability(&before), iec62443::capability(&after));
        for foundational in Foundational::ALL {
            prop_assert!(is.of(foundational) >= was.of(foundational));
        }
    }

    /// Verifies: REQ-COMPLIANCE-21. Technique: metamorphic (segmentation
    /// taken from any set that holds it). Oracle: relation -- SR 5.1's base
    /// is network segmentation, required from SL 1: without it SR 5.1 and
    /// FR 5 are at SL 0, and with it SR 5.1 at SL 1.
    ///
    /// Class: P.
    #[test]
    fn removing_segmentation_lowers_sr_5_1_to_no_level(bits in 0_u32..(1 << 20)) {
        let segmentation = SYSTEM_ROWS
            .iter()
            .map(requirement)
            .find(|requirement| requirement.to_string() == "SR 5.1")
            .expect("SR 5.1");
        let mut with = subset(bits);
        with.retain(|mechanism| *mechanism != Mechanism::Segmentation);
        let without = with.clone();
        with.push(Mechanism::Segmentation);
        prop_assert_eq!(segmentation.achieved(&with), SecurityLevel::One);
        prop_assert_eq!(segmentation.achieved(&without), SecurityLevel::Zero);
        prop_assert_eq!(
            iec62443::capability(&without).of(Foundational::RestrictedDataFlow),
            SecurityLevel::Zero
        );
    }
}

/// Verifies: REQ-COMPLIANCE-21. Technique: boundary (a requirement met
/// whole, its base alone, nothing, and one that does not apply). Oracle:
/// specification -- IEC 62443-3-3's levels: a level is reached where
/// everything required up to it is met.
///
/// Class: P.
#[test]
fn a_requirement_s_level_is_the_one_below_the_first_it_misses() {
    let timestamps = SystemRequirement {
        foundational: Foundational::UseControl,
        number: 11,
        title: "Timestamps",
        from: SecurityLevel::Two,
        met: Met::By(&[Mechanism::TimeSynchronisation]),
        enhancements: &[
            Enhancement {
                number: 1,
                from: SecurityLevel::Three,
                met: Met::By(&[Mechanism::TimeSynchronisation]),
            },
            Enhancement {
                number: 2,
                from: SecurityLevel::Four,
                met: Met::By(&[Mechanism::HostCertificates]),
            },
        ],
    };
    // Its base asks nothing at SL 1: a zone without time is capable of SL 1
    // for it and no more.
    assert_eq!(timestamps.achieved(&[]), SecurityLevel::One);
    assert_eq!(
        timestamps.achieved(&[Mechanism::TimeSynchronisation]),
        SecurityLevel::Three
    );
    assert_eq!(
        timestamps.achieved(&[Mechanism::TimeSynchronisation, Mechanism::HostCertificates]),
        SecurityLevel::Four
    );
    assert_eq!(
        timestamps.achieved(&[Mechanism::HostCertificates]),
        SecurityLevel::One
    );
    let deterministic = SystemRequirement {
        met: Met::NotApplicable,
        enhancements: &[],
        from: SecurityLevel::One,
        ..timestamps
    };
    assert_eq!(deterministic.achieved(&[]), SecurityLevel::Four);
    let never = SystemRequirement {
        met: Met::Never,
        ..deterministic
    };
    assert_eq!(never.achieved(&EVERY), SecurityLevel::Zero);
    assert_eq!(timestamps.to_string(), "SR 2.11");
}

/// Verifies: REQ-COMPLIANCE-22. Technique: boundary (a target not set
/// aside, SL-T 1, a target the zone reaches, SL-T above SL-C). Oracle:
/// specification -- IEC 62443-3-2's comparison of SL-T and SL-C: a
/// foundational requirement below the target is named with its level, and
/// none where the zone reaches it.
///
/// Class: P.
#[test]
fn a_target_above_the_capability_names_each_foundational_requirement_short_of_it() {
    let capability = Capability([
        SecurityLevel::Zero,
        SecurityLevel::One,
        SecurityLevel::Two,
        SecurityLevel::Three,
        SecurityLevel::Four,
        SecurityLevel::One,
        SecurityLevel::Two,
    ]);
    assert_eq!(
        capability.short_of(SecurityLevel::Three),
        [
            (
                Foundational::IdentificationAndAuthenticationControl,
                SecurityLevel::Zero
            ),
            (Foundational::UseControl, SecurityLevel::One),
            (Foundational::SystemIntegrity, SecurityLevel::Two),
            (Foundational::TimelyResponseToEvents, SecurityLevel::One),
            (Foundational::ResourceAvailability, SecurityLevel::Two),
        ]
    );
    assert_eq!(
        capability.short_of(SecurityLevel::One),
        [(
            Foundational::IdentificationAndAuthenticationControl,
            SecurityLevel::Zero
        )]
    );
    assert_eq!(
        Capability([SecurityLevel::Four; 7]).short_of(SecurityLevel::Four),
        Vec::new()
    );
    assert_eq!(capability.short_of(SecurityLevel::Zero), Vec::new());
}

/// The names of the system requirements of `foundational` that hold a zone
/// with `present` below `target`.
fn held(foundational: Foundational, present: &[Mechanism], target: SecurityLevel) -> Vec<String> {
    iec62443::holding(foundational, present, target)
        .into_iter()
        .map(ToString::to_string)
        .collect()
}

/// Verifies: REQ-COMPLIANCE-22. Technique: boundary (every mechanism and
/// none; a target at, above and below the capability). Oracle:
/// specification -- IEC 62443-3-3's levels: a foundational requirement is
/// held below a target by each of its system requirements below it, and by
/// none of another foundational requirement; FR 5's rows read by hand: with
/// every mechanism SR 5.1 is at SL 1 (physical segmentation never met), SR
/// 5.2 and SR 5.3 at SL 2, SR 5.4 at SL 4.
///
/// Class: P.
#[test]
fn a_foundational_requirement_short_of_its_target_is_held_there_by_its_system_requirements() {
    let flow = Foundational::RestrictedDataFlow;
    assert_eq!(held(flow, &EVERY, SecurityLevel::Two), ["SR 5.1"]);
    assert_eq!(
        held(flow, &EVERY, SecurityLevel::Three),
        ["SR 5.1", "SR 5.2", "SR 5.3"]
    );
    assert_eq!(
        held(flow, &EVERY, SecurityLevel::Four),
        ["SR 5.1", "SR 5.2", "SR 5.3"]
    );
    assert_eq!(held(flow, &EVERY, SecurityLevel::One), Vec::<String>::new());
    assert_eq!(
        held(flow, &[], SecurityLevel::One),
        ["SR 5.1", "SR 5.2", "SR 5.3", "SR 5.4"]
    );
    // Whatever holds a foundational requirement below a target is one of
    // its own, and it is held exactly where its capability is short.
    for foundational in Foundational::ALL {
        for target in SecurityLevel::ALL {
            let holding = iec62443::holding(foundational, &EVERY, target);
            assert!(
                holding
                    .iter()
                    .all(|requirement| requirement.foundational == foundational)
            );
            assert_eq!(
                holding.is_empty(),
                iec62443::capability(&EVERY).of(foundational) >= target,
                "{foundational} at {target}"
            );
        }
    }
}

/// The zone `lan`, no wireless network on it, with one machine of the
/// project asked `ids`.
fn one_machine(ids: &[&str]) -> Vec<Mechanism> {
    let machines = [ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>()];
    iec62443::mechanisms(&Zone {
        network: "lan",
        provided: false,
        wireless: false,
        machines: &machines,
    })
}

/// Verifies: REQ-COMPLIANCE-21. Technique: partition (no pool; one pool
/// holding the claim; two, one holding it and one not; two holding it).
/// Oracle: specification -- `pools.encrypted` and the backup are each a
/// pool's (docs/schema/fields.md), so a zone's storage is encrypted, backed
/// up and restorable only where every pool of every machine on it is: a
/// pool left unencrypted beside one encrypted is plaintext on the zone.
///
/// Class: P.
#[test]
fn a_mechanism_of_pools_is_present_only_where_every_pool_holds_it() {
    let per_pool = [
        (Mechanism::EncryptedStorage, "storage:key_not_on_disk/"),
        (Mechanism::ScheduledBackup, "backup:scheduled/"),
        (Mechanism::VerifiedBackup, "backup:restorable/"),
    ];
    for (mechanism, stem) in per_pool {
        let data = format!("{stem}data");
        let bulk = format!("{stem}bulk");
        assert!(!one_machine(&[&data]).contains(&mechanism), "no pool");
        assert!(
            one_machine(&["storage:disks/data", &data]).contains(&mechanism),
            "{mechanism:?} of its one pool"
        );
        assert!(
            !one_machine(&["storage:disks/data", "storage:disks/bulk", &data]).contains(&mechanism),
            "{mechanism:?} of one pool of two"
        );
        assert!(
            one_machine(&["storage:disks/data", "storage:disks/bulk", &data, &bulk])
                .contains(&mechanism),
            "{mechanism:?} of both pools"
        );
    }
    assert_eq!(
        Mechanism::EncryptedStorage.evidence(),
        Evidence::EveryPool(atomos_compliance::Claim("storage:key_not_on_disk/"))
    );
}

/// Verifies: REQ-COMPLIANCE-21. Technique: partition (a zone provided by a
/// machine of the project or not; none of its machines on it, some; each
/// asked a claim or one not; a wireless network admitted by WPA3-SAE, one
/// not, none). Oracle: specification -- each mechanism's evidence: its
/// provider, a machine on the zone, a claim every machine there is asked,
/// and the wireless claim of the zone itself.
///
/// Class: P.
#[test]
fn a_zone_s_mechanisms_are_what_its_provider_its_machines_and_their_claims_show() {
    let asked = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();
    let empty = Zone {
        network: "lan",
        provided: false,
        wireless: false,
        machines: &[],
    };
    // No machine of the project on it: only the absence of a wireless
    // network counts, as there is none.
    assert_eq!(
        iec62443::mechanisms(&empty),
        [Mechanism::WirelessControlled]
    );
    let machines = [
        asked(&[
            "time:synchronised",
            "journal:keep",
            "storage:disks/tank",
            "backup:scheduled/tank",
        ]),
        asked(&["time:synchronised", "journal:keep"]),
    ];
    let zone = Zone {
        network: "lan",
        provided: true,
        wireless: true,
        machines: &machines,
    };
    let present = iec62443::mechanisms(&zone);
    for mechanism in [
        Mechanism::Segmentation,
        Mechanism::BoundaryProtection,
        Mechanism::VerifiedImages,
        Mechanism::TimeSynchronisation,
        Mechanism::AuditTrail,
    ] {
        assert!(present.contains(&mechanism), "{mechanism:?} in {present:?}");
    }
    // Backed up by one machine of two; a wireless network admitted by
    // nothing shown.
    assert!(
        !present.contains(&Mechanism::ScheduledBackup),
        "{present:?}"
    );
    assert!(
        !present.contains(&Mechanism::WirelessControlled),
        "{present:?}"
    );
    let sae = [asked(&["networks:wifi_sae/lan"])];
    let admitted = Zone {
        machines: &sae,
        provided: false,
        ..zone
    };
    let present = iec62443::mechanisms(&admitted);
    assert!(
        present.contains(&Mechanism::WirelessControlled),
        "{present:?}"
    );
    assert!(!present.contains(&Mechanism::Segmentation), "{present:?}");
    // Another zone's admission is not this zone's.
    let elsewhere = [asked(&["networks:wifi_sae/lane"])];
    assert!(
        !iec62443::mechanisms(&Zone {
            machines: &elsewhere,
            ..admitted
        })
        .contains(&Mechanism::WirelessControlled)
    );
    assert_eq!(Mechanism::Segmentation.evidence(), Evidence::Provided);
}

/// Verifies: REQ-COMPLIANCE-20. Technique: exhaustive (every level).
/// Oracle: specification -- IEC 62443-3-3's levels 0 to 4, written `SL n`.
///
/// Class: P.
#[test]
fn a_level_is_its_number_written_as_the_standard_writes_it() {
    assert_eq!(
        SecurityLevel::ALL.map(SecurityLevel::number),
        [0, 1, 2, 3, 4]
    );
    for level in SecurityLevel::ALL {
        assert_eq!(SecurityLevel::of(level.number()), Some(level));
        assert_eq!(level.to_string(), format!("SL {}", level.number()));
    }
    assert_eq!(SecurityLevel::of(5), None);
    assert_eq!(
        SecurityLevel::ALL.map(SecurityLevel::below),
        [
            SecurityLevel::Zero,
            SecurityLevel::Zero,
            SecurityLevel::One,
            SecurityLevel::Two,
            SecurityLevel::Three
        ]
    );
    assert_eq!(Foundational::RestrictedDataFlow.to_string(), "FR 5");
    assert_eq!(
        iec62443::system_requirement(&ZONE_ROWS[0]),
        None,
        "a zone requirement is no system requirement"
    );
}
