// SPDX-License-Identifier: Apache-2.0

//! The wave plan, through the crate's surface: its waves for chosen fleets,
//! the machines it leaves for a later plan and why, every refusal, and the
//! invariants of M9.20 and M9.64 over generated fleets, held by an oracle
//! of their own.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_rollout::fleet::{Change, Fleet, Member, Model, Presence, Version};
use atomos_rollout::plan::{Error, Left, Stage, WavePlan, plan};
use atomos_rollout::profile::{ARRIVAL, DAY, FIRMWARE, HOUR, Profile, WEEK};
use proptest::prelude::*;

use common::{
    BEFORE, NEWER, SITES, TARGET, clustered, fleet, fleets, machine, model, patch, present,
    versions, with_roles,
};

/// The names of each wave's machines.
fn named(planned: &WavePlan) -> Vec<(Stage, Vec<&str>)> {
    planned
        .waves()
        .iter()
        .map(|wave| {
            (
                wave.stage.clone(),
                wave.machines
                    .iter()
                    .map(|member| member.machine.as_str())
                    .collect(),
            )
        })
        .collect()
}

/// Verifies: REQ-UPDATE-151, REQ-UPDATE-152. Technique: scenario. Oracle: specification.
#[test]
fn the_canary_comes_first_then_the_sites_in_the_project_s_order_then_the_plane_one_by_one() {
    let members = vec![
        machine("desk-1", "desks", "21HM0042GE", "berlin"),
        present(
            machine("desk-2", "desks", "21HM0042GE", "berlin"),
            Presence::Idle,
        ),
        machine("desk-3", "desks", "21HM0042GE", "hamburg"),
        machine("desk-4", "desks", "20XW0001GE", "hamburg"),
        Member {
            plane: true,
            ..machine("plane-a", "plane", "HP-800-G9", "berlin")
        },
        Member {
            plane: true,
            ..machine("plane-b", "plane", "HP-800-G9", "hamburg")
        },
    ];
    let planned = plan(
        &patch(),
        &fleet(&["hamburg", "berlin"], members),
        Profile::Normal,
    )
    .expect("a plan");
    assert_eq!(
        named(&planned),
        vec![
            (Stage::Canary, vec!["desk-1", "desk-4"]),
            (Stage::Site("hamburg".to_owned()), vec!["desk-3"]),
            (Stage::Site("berlin".to_owned()), vec!["desk-2"]),
            // The plane in the order of its sites, not of its names.
            (Stage::Plane, vec!["plane-b"]),
            (Stage::Plane, vec!["plane-a"]),
        ]
    );
    assert_eq!(planned.version(), TARGET);
    assert_eq!(planned.change(), Change::Patch);
    assert_eq!(planned.profile(), Profile::Normal);
    assert_eq!(planned.arrival(), ARRIVAL);
    assert!(planned.waves().iter().all(|wave| wave.window == DAY));
}

/// Verifies: REQ-UPDATE-151. Technique: boundary. Oracle: specification.
#[test]
fn a_plan_that_reaches_the_plane_s_machines_alone_has_no_canary_and_takes_them_one_by_one() {
    let plane = |name: &str| Member {
        plane: true,
        ..machine(name, "plane", "HP-800-G9", "berlin")
    };
    let planned = plan(
        &patch(),
        &fleet(&["berlin"], vec![plane("plane-b"), plane("plane-a")]),
        Profile::Normal,
    )
    .expect("a plan");
    assert_eq!(
        named(&planned),
        vec![
            (Stage::Plane, vec!["plane-a"]),
            (Stage::Plane, vec!["plane-b"]),
        ]
    );
}

/// Verifies: REQ-UPDATE-152. Technique: decision-table. Oracle: specification.
#[test]
fn the_canary_takes_the_machine_that_covers_most_and_of_equals_the_first_by_name() {
    let members = vec![
        with_roles(
            machine("b-desk", "desks", "21HM0042GE", "berlin"),
            &["files"],
        ),
        with_roles(
            machine("c-desk", "desks", "21HM0042GE", "berlin"),
            &["files", "router"],
        ),
        machine("a-desk", "desks", "21HM0042GE", "berlin"),
        machine("e-desk", "desks", "20XW0001GE", "berlin"),
        machine("d-desk", "desks", "20XW0001GE", "berlin"),
    ];
    let planned = plan(&patch(), &fleet(&["berlin"], members), Profile::Normal).expect("a plan");
    assert_eq!(
        named(&planned)[0],
        (Stage::Canary, vec!["c-desk", "d-desk"])
    );
}

/// Verifies: REQ-UPDATE-151. Technique: boundary. Oracle: specification.
#[test]
fn a_wave_takes_no_more_of_a_cluster_than_leaves_its_majority_and_of_a_pair_one() {
    let mut members: Vec<Member> = (1..=5)
        .map(|number| {
            clustered(
                present(
                    machine(&format!("db-{number}"), "databases", "HP-800-G9", "berlin"),
                    Presence::Idle,
                ),
                "postgres",
            )
        })
        .collect();
    members[0].presence = Presence::InUse;
    members.push(clustered(
        machine("gw-a", "gateways", "HP-800-G9", "berlin"),
        "gateway",
    ));
    members.push(clustered(
        present(
            machine("gw-b", "gateways", "HP-800-G9", "berlin"),
            Presence::Idle,
        ),
        "gateway",
    ));
    let planned = plan(&patch(), &fleet(&["berlin"], members), Profile::Normal).expect("a plan");
    // Five: a majority of three keeps running, so two at a time; a pair,
    // one.
    assert_eq!(
        named(&planned),
        vec![
            (Stage::Canary, vec!["db-1", "gw-a"]),
            (
                Stage::Site("berlin".to_owned()),
                vec!["db-2", "db-3", "gw-b"]
            ),
            (Stage::Site("berlin".to_owned()), vec!["db-4", "db-5"]),
        ]
    );
}

/// Verifies: REQ-UPDATE-152. Technique: partition. Oracle: specification.
#[test]
fn a_machine_on_the_version_is_the_plan_s_without_a_wave_and_a_newer_or_absent_one_is_left() {
    let members = vec![
        machine("desk-1", "desks", "21HM0042GE", "berlin"),
        Member {
            runs: TARGET.to_owned(),
            ..machine("desk-2", "desks", "21HM0042GE", "berlin")
        },
        present(
            machine("laptop-1", "laptops", "20XW0001GE", "berlin"),
            Presence::Absent,
        ),
        Member {
            runs: NEWER.to_owned(),
            ..machine("desk-0", "desks", "21HM0042GE", "berlin")
        },
    ];
    let planned = plan(&patch(), &fleet(&["berlin"], members), Profile::Normal).expect("a plan");
    assert_eq!(named(&planned), vec![(Stage::Canary, vec!["desk-1"])]);
    assert_eq!(planned.already()[0].machine, "desk-2");
    // A machine on a newer version is never taken back to the plan's.
    assert_eq!(
        left(&planned),
        vec![(Left::Newer, "desk-0"), (Left::Absent, "laptop-1")]
    );
    assert_eq!(
        planned
            .member("desk-1")
            .map(|(member, wave)| (member.machine.as_str(), wave)),
        Some(("desk-1", Some(0)))
    );
    assert_eq!(planned.member("desk-2").map(|(_, wave)| wave), Some(None));
    assert_eq!(planned.member("laptop-1").map(|(_, wave)| wave), Some(None));
    assert!(planned.member("desk-9").is_none());
}

/// Verifies: REQ-UPDATE-152, REQ-UPDATE-215. Technique: decision-table. Oracle: specification.
#[test]
fn a_wave_that_holds_a_model_the_version_brings_firmware_for_is_observed_the_longest() {
    let members = vec![
        machine("desk-1", "desks", "21HM0042GE", "berlin"),
        machine("desk-2", "desks", "20XW0001GE", "berlin"),
        present(
            machine("desk-3", "desks", "21HM0042GE", "hamburg"),
            Presence::Idle,
        ),
        present(
            machine("desk-4", "desks", "20XW0001GE", "munich"),
            Presence::Idle,
        ),
    ];
    let version = Version {
        firmware: BTreeSet::from([model("20XW0001GE")]),
        ..patch()
    };
    let sites = fleet(&["berlin", "hamburg", "munich"], members);
    let windows = |profile| -> Vec<u64> {
        plan(&version, &sites, profile)
            .expect("a plan")
            .waves()
            .iter()
            .map(|wave| wave.window)
            .collect()
    };
    assert_eq!(windows(Profile::Normal), vec![FIRMWARE, DAY, FIRMWARE]);
    assert_eq!(windows(Profile::Emergency), vec![FIRMWARE, HOUR, FIRMWARE]);
    let release = Version {
        change: Change::Release,
        firmware: BTreeSet::new(),
        ..patch()
    };
    let planned = plan(&release, &sites, Profile::Normal).expect("a plan");
    assert!(planned.waves().iter().all(|wave| wave.window == WEEK));
}

/// The refusal of `members` at the sites `sites`, said.
fn refused(version: &Version, sites: &[&str], members: Vec<Member>) -> (Error, String) {
    let error = plan(version, &fleet(sites, members), Profile::Normal).expect_err("refused");
    let said = error.to_string();
    (error, said)
}

/// Verifies: REQ-UPDATE-152, REQ-UPDATE-217. Technique: partition. Oracle: specification.
#[test]
fn a_version_site_or_machine_a_plan_cannot_hold_or_names_twice_is_refused() {
    let desk = || machine("desk-1", "desks", "21HM0042GE", "berlin");
    let version = Version {
        name: "yesterday".to_owned(),
        ..patch()
    };
    let (error, said) = refused(&version, &["berlin"], vec![desk()]);
    assert_eq!(error, Error::Version("yesterday".to_owned()));
    assert!(said.contains("\"yesterday\" is no version"), "{said}");
    let (error, said) = refused(&patch(), &["Berlin"], vec![desk()]);
    assert_eq!(error, Error::Name("Berlin".to_owned()));
    assert!(said.contains("no name a project gives"), "{said}");
    let (error, said) = refused(&patch(), &["berlin", "berlin"], vec![desk()]);
    assert_eq!(error, Error::Twice("berlin".to_owned()));
    assert_eq!(said, "berlin is named twice");
    let (error, _) = refused(&patch(), &["berlin"], vec![desk(), desk()]);
    assert_eq!(error, Error::Twice("desk-1".to_owned()));
    let (error, _) = refused(
        &patch(),
        &["berlin"],
        vec![Member {
            machine: "Desk 1".to_owned(),
            ..desk()
        }],
    );
    assert_eq!(error, Error::Name("Desk 1".to_owned()));
    let (error, said) = refused(
        &patch(),
        &["berlin"],
        vec![Member {
            runs: "old".to_owned(),
            ..desk()
        }],
    );
    assert_eq!(
        error,
        Error::Runs {
            machine: "desk-1".to_owned(),
            runs: "old".to_owned(),
        }
    );
    assert_eq!(said, "desk-1 runs \"old\", which is no version");
}

/// Verifies: REQ-UPDATE-152, REQ-UPDATE-217. Technique: partition. Oracle: specification.
#[test]
fn a_machine_s_image_site_cluster_roles_and_model_a_plan_cannot_hold_are_refused() {
    let desk = || machine("desk-1", "desks", "21HM0042GE", "berlin");
    let (error, _) = refused(
        &patch(),
        &["berlin"],
        vec![Member {
            image: "-desks".to_owned(),
            ..desk()
        }],
    );
    assert_eq!(error, Error::Name("-desks".to_owned()));
    let (error, said) = refused(
        &patch(),
        &["berlin"],
        vec![Member {
            site: "paris".to_owned(),
            ..desk()
        }],
    );
    assert_eq!(
        error,
        Error::Site {
            machine: "desk-1".to_owned(),
            site: "paris".to_owned(),
        }
    );
    assert_eq!(
        said,
        "desk-1 is at paris, which is none of the project's sites"
    );
    let (error, _) = refused(&patch(), &["berlin"], vec![clustered(desk(), "Quorum")]);
    assert_eq!(error, Error::Name("Quorum".to_owned()));
    let (error, _) = refused(
        &patch(),
        &["berlin"],
        vec![with_roles(desk(), &["the router"])],
    );
    assert_eq!(error, Error::Name("the router".to_owned()));
    for text in ["", " LENOVO", "LENOVO\n"] {
        let (error, said) = refused(
            &patch(),
            &["berlin"],
            vec![Member {
                model: Model {
                    vendor: text.to_owned(),
                    product: "21HM0042GE".to_owned(),
                },
                ..desk()
            }],
        );
        assert_eq!(error, Error::Model(text.to_owned()));
        assert!(said.contains("no model's name"), "{said}");
    }
    // A space inside a model's name is no refusal: it is written whole on
    // its own line.
    let planned = plan(
        &patch(),
        &fleet(
            &["berlin"],
            vec![Member {
                model: model("21HM 0042"),
                ..desk()
            }],
        ),
        Profile::Normal,
    )
    .expect("a plan");
    assert_eq!(planned.waves()[0].machines[0].model, model("21HM 0042"));
}

/// Verifies: REQ-UPDATE-151. Technique: partition. Oracle: specification.
#[test]
fn nothing_to_push_is_refused_as_such() {
    let members = vec![
        Member {
            runs: TARGET.to_owned(),
            ..machine("desk-1", "desks", "21HM0042GE", "berlin")
        },
        present(
            machine("desk-2", "desks", "21HM0042GE", "berlin"),
            Presence::Absent,
        ),
    ];
    let (error, said) = refused(&patch(), &["berlin"], members);
    assert_eq!(error, Error::Nothing(TARGET.to_owned()));
    assert_eq!(
        said,
        format!(
            "no plan is made, as no wave would push {TARGET}: every machine runs it, or is left \
             for a later plan -- on a newer one, absent, its pair or role covered by no canary, \
             or its cluster unable to spare one"
        )
    );
}

/// The machines `planned` leaves for a later plan, each with why.
fn left(planned: &WavePlan) -> Vec<(Left, &str)> {
    planned
        .left()
        .iter()
        .map(|left| (left.why, left.member.machine.as_str()))
        .collect()
}

/// Verifies: REQ-UPDATE-151, REQ-UPDATE-152. Technique: decision-table. Oracle: specification.
#[test]
fn a_machine_whose_pair_or_role_no_machine_in_use_stands_for_is_left_never_an_idle_canary() {
    let idle = |name: &str, product: &str| {
        present(machine(name, "desks", product, "berlin"), Presence::Idle)
    };
    let planned = plan(
        &patch(),
        &fleet(
            &["berlin"],
            vec![
                machine("desk-1", "desks", "21HM0042GE", "berlin"),
                idle("desk-2", "20XW0001GE"),
                idle("desk-3", "20XW0001GE"),
                with_roles(idle("desk-4", "21HM0042GE"), &["files"]),
                idle("desk-5", "21HM0042GE"),
            ],
        ),
        Profile::Normal,
    )
    .expect("a plan");
    assert_eq!(
        named(&planned),
        vec![
            (Stage::Canary, vec!["desk-1"]),
            (Stage::Site("berlin".to_owned()), vec!["desk-5"]),
        ]
    );
    assert_eq!(
        left(&planned),
        vec![
            (Left::Uncovered, "desk-2"),
            (Left::Uncovered, "desk-3"),
            (Left::Uncovered, "desk-4"),
        ]
    );
}

/// Verifies: REQ-UPDATE-151. Technique: boundary. Oracle: specification.
#[test]
fn a_cluster_that_cannot_spare_a_machine_online_is_left_whole() {
    let member = |name: &str, presence| {
        clustered(
            present(machine(name, "databases", "HP-800-G9", "berlin"), presence),
            "postgres",
        )
    };
    let desk = || machine("desk-1", "desks", "21HM0042GE", "berlin");
    // Two of three online: one taken would leave no majority running.
    let planned = plan(
        &patch(),
        &fleet(
            &["berlin"],
            vec![
                member("db-1", Presence::InUse),
                member("db-2", Presence::Idle),
                member("db-3", Presence::Absent),
                desk(),
            ],
        ),
        Profile::Normal,
    )
    .expect("a plan");
    assert_eq!(named(&planned), vec![(Stage::Canary, vec!["desk-1"])]);
    assert_eq!(
        left(&planned),
        vec![
            (Left::Absent, "db-3"),
            (Left::Quorum, "db-1"),
            (Left::Quorum, "db-2"),
        ]
    );
    // A pair whose other member is away.
    let planned = plan(
        &patch(),
        &fleet(
            &["berlin"],
            vec![
                member("db-1", Presence::InUse),
                member("db-2", Presence::Absent),
                desk(),
            ],
        ),
        Profile::Normal,
    )
    .expect("a plan");
    assert_eq!(
        left(&planned),
        vec![(Left::Absent, "db-2"), (Left::Quorum, "db-1")]
    );
    // Three of four online: none to spare either.
    let planned = plan(
        &patch(),
        &fleet(
            &["berlin"],
            vec![
                member("db-1", Presence::InUse),
                member("db-2", Presence::InUse),
                member("db-3", Presence::InUse),
                member("db-4", Presence::Absent),
                desk(),
            ],
        ),
        Profile::Normal,
    )
    .expect("a plan");
    assert_eq!(left(&planned).len(), 4);
    // The same cluster with nothing of it to update is no reason to leave.
    let mut updated = member("db-1", Presence::InUse);
    updated.runs = TARGET.to_owned();
    let planned = plan(
        &patch(),
        &fleet(
            &["berlin"],
            vec![
                updated,
                member("db-2", Presence::Absent),
                machine("desk-1", "desks", "21HM0042GE", "berlin"),
            ],
        ),
        Profile::Normal,
    )
    .expect("a plan");
    assert_eq!(named(&planned), vec![(Stage::Canary, vec!["desk-1"])]);
}

/// Verifies: REQ-UPDATE-151, REQ-UPDATE-152. Technique: decision-table. Oracle: specification.
#[test]
fn what_no_canary_covers_within_a_cluster_s_limit_leaves_its_machines_and_plans_the_rest() {
    // Two pairs, each of whose machines in use is of one cluster of three,
    // which gives one at a time: the first pair has the canary, the second
    // waits.
    let planned = plan(
        &patch(),
        &fleet(
            &["berlin"],
            vec![
                clustered(
                    machine("db-1", "databases", "HP-800-G9", "berlin"),
                    "postgres",
                ),
                clustered(
                    machine("db-2", "databases", "21HM0042GE", "berlin"),
                    "postgres",
                ),
                clustered(
                    present(
                        machine("db-3", "databases", "21HM0042GE", "berlin"),
                        Presence::Idle,
                    ),
                    "postgres",
                ),
            ],
        ),
        Profile::Normal,
    )
    .expect("a plan");
    assert_eq!(
        named(&planned),
        vec![
            (Stage::Canary, vec!["db-2"]),
            (Stage::Site("berlin".to_owned()), vec!["db-3"]),
        ]
    );
    assert_eq!(left(&planned), vec![(Left::Uncovered, "db-1")]);
    // Two roles, each on another machine of the cluster: the first role in
    // order has the canary.
    let planned = plan(
        &patch(),
        &fleet(
            &["berlin"],
            vec![
                clustered(
                    with_roles(
                        machine("db-1", "databases", "HP-800-G9", "berlin"),
                        &["files"],
                    ),
                    "postgres",
                ),
                clustered(
                    machine("db-2", "databases", "HP-800-G9", "berlin"),
                    "postgres",
                ),
                clustered(
                    with_roles(
                        machine("db-3", "databases", "HP-800-G9", "berlin"),
                        &["router"],
                    ),
                    "postgres",
                ),
            ],
        ),
        Profile::Normal,
    )
    .expect("a plan");
    assert_eq!(
        named(&planned),
        vec![
            (Stage::Canary, vec!["db-1"]),
            (Stage::Site("berlin".to_owned()), vec!["db-2"]),
        ]
    );
    assert_eq!(left(&planned), vec![(Left::Uncovered, "db-3")]);
}

/// Whether `planned` holds M9.20's and M9.64's invariants for `fleet`,
/// judged without the planner's own code: every machine once; the canary
/// first, of machines in use, covering every pair and role of the
/// machines a wave reaches but the plane's; the sites in the project's
/// order; the plane last, one to a wave; no wave taking more of a cluster
/// than leaves its majority -- of a pair, its other member -- running; each
/// window the one the table of M9.20 and Q-385 gives.
fn holds(
    planned: &WavePlan,
    fleet: &Fleet,
    version: &Version,
    profile: Profile,
) -> Result<(), TestCaseError> {
    let mut placed: Vec<&str> = planned
        .waves()
        .iter()
        .flat_map(|wave| &wave.machines)
        .chain(planned.already())
        .chain(planned.left().iter().map(|left| &left.member))
        .map(|member| member.machine.as_str())
        .collect();
    placed.sort_unstable();
    let mut all: Vec<&str> = fleet
        .members
        .iter()
        .map(|member| member.machine.as_str())
        .collect();
    all.sort_unstable();
    prop_assert_eq!(placed, all);
    prop_assert!(
        planned
            .already()
            .iter()
            .all(|member| member.runs == version.name)
    );
    left_for_its_reason(planned, fleet)?;
    let reached: Vec<&Member> = planned
        .waves()
        .iter()
        .flat_map(|wave| &wave.machines)
        .collect();
    prop_assert!(
        reached
            .iter()
            .all(|member| member.presence != Presence::Absent && member.runs == BEFORE)
    );
    covered(planned, &reached)?;
    ordered(planned)?;
    for wave in planned.waves() {
        majority_kept(fleet, &wave.machines)?;
        let firmware = wave
            .machines
            .iter()
            .any(|member| version.firmware.contains(&member.model));
        prop_assert_eq!(wave.window, window(profile, version.change, firmware));
    }
    Ok(())
}

/// How long a wave is observed, written out as M9.20 and Q-385 give it.
fn window(profile: Profile, change: Change, firmware: bool) -> u64 {
    match (firmware, profile, change) {
        (true, ..) | (false, Profile::Normal, Change::Release) => WEEK,
        (false, Profile::Emergency, _) => HOUR,
        (false, Profile::Normal, Change::Patch) => DAY,
    }
}

/// Whether `member`'s cluster in `fleet` has too few machines online to
/// spare one while its majority -- of a pair or a single member, all but
/// one -- keeps running.
fn short(fleet: &Fleet, member: &Member) -> bool {
    let Some(cluster) = &member.cluster else {
        return false;
    };
    let of = fleet
        .members
        .iter()
        .filter(|other| other.cluster.as_ref() == Some(cluster));
    let size = of.clone().count();
    let online = of
        .filter(|other| other.presence != Presence::Absent)
        .count();
    if size <= 2 {
        online < size
    } else {
        2 * (online - 1) <= size
    }
}

/// Whether each machine `planned` leaves is left for its own reason, and
/// every machine with such a reason is left: on a newer version; absent;
/// its cluster short; or, of the rest, not the plane's, with a pair or role
/// no machine in use stands for. Left uncovered beyond those, a machine
/// has a pair or role only machines of clusters stand for, which a canary
/// may not cover within their limits.
fn left_for_its_reason(planned: &WavePlan, fleet: &Fleet) -> Result<(), TestCaseError> {
    let candidates = |member: &&Member| {
        member.runs == BEFORE && member.presence != Presence::Absent && !short(fleet, member)
    };
    let standing: Vec<&Member> = fleet
        .members
        .iter()
        .filter(candidates)
        .filter(|member| !member.plane && member.presence == Presence::InUse)
        .collect();
    // Whether machines in use -- of any cluster, or outside all -- stand
    // for each of `member`'s pair and roles.
    let stands = |member: &Member, free: bool| {
        let by = |other: &&&Member| !free || other.cluster.is_none();
        let pair = standing
            .iter()
            .filter(by)
            .any(|other| other.pair() == member.pair());
        let roles = member.roles.iter().all(|role| {
            standing
                .iter()
                .filter(by)
                .any(|other| other.roles.contains(role))
        });
        pair && roles
    };
    let mut expected: Vec<(Left, &str)> = fleet
        .members
        .iter()
        .filter(|member| member.runs != TARGET)
        .filter_map(|member| {
            let why = if member.runs.as_str() > TARGET {
                Left::Newer
            } else if member.presence == Presence::Absent {
                Left::Absent
            } else if short(fleet, member) {
                Left::Quorum
            } else if !member.plane && !stands(member, false) {
                Left::Uncovered
            } else {
                return None;
            };
            Some((why, member.machine.as_str()))
        })
        .collect();
    expected.sort_unstable();
    let left = left(planned);
    let crowded = |entry: &(Left, &str)| entry.0 == Left::Uncovered && !expected.contains(entry);
    let sure: Vec<(Left, &str)> = left
        .iter()
        .copied()
        .filter(|entry| !crowded(entry))
        .collect();
    prop_assert_eq!(&sure, &expected);
    for (_, machine) in left.iter().copied().filter(|entry| crowded(entry)) {
        let member = fleet
            .members
            .iter()
            .find(|member| member.machine == machine)
            .expect("a machine of the fleet");
        let bound = candidates(&member) && !member.plane && !stands(member, true);
        prop_assert!(
            bound,
            "{} left uncovered, though free machines cover it",
            machine
        );
    }
    Ok(())
}

/// Whether the canary of `planned`, which reaches `reached`, comes first,
/// of machines in use and none of the plane's, and covers every pair and
/// role of the machines a wave reaches but the plane's.
fn covered(planned: &WavePlan, reached: &[&Member]) -> Result<(), TestCaseError> {
    let ordinary: Vec<&&Member> = reached.iter().filter(|member| !member.plane).collect();
    if ordinary.is_empty() {
        let plane = planned
            .waves()
            .iter()
            .all(|wave| wave.stage == Stage::Plane);
        prop_assert!(plane);
        return Ok(());
    }
    let canary = &planned.waves()[0];
    prop_assert_eq!(&canary.stage, &Stage::Canary);
    let in_use = canary
        .machines
        .iter()
        .all(|member| member.presence == Presence::InUse && !member.plane);
    prop_assert!(in_use);
    for member in &ordinary {
        let pair = canary
            .machines
            .iter()
            .any(|canary| canary.pair() == member.pair());
        prop_assert!(pair, "{} uncovered", member.machine);
        for role in &member.roles {
            let role_covered = canary
                .machines
                .iter()
                .any(|canary| canary.roles.contains(role));
            prop_assert!(role_covered, "{role} uncovered");
        }
    }
    Ok(())
}

/// Whether the waves of `planned` are the canary, the sites in the
/// project's order, then the plane one to a wave in the order of its sites,
/// none empty.
fn ordered(planned: &WavePlan) -> Result<(), TestCaseError> {
    let order: Vec<usize> = planned
        .waves()
        .iter()
        .map(|wave| match &wave.stage {
            Stage::Canary => 0,
            Stage::Site(site) => {
                1 + SITES
                    .iter()
                    .position(|known| known == site)
                    .expect("a site of the project")
            }
            Stage::Plane => 1 + SITES.len(),
        })
        .collect();
    prop_assert!(order.windows(2).all(|pair| pair[0] <= pair[1]));
    prop_assert!(order.iter().filter(|stage| **stage == 0).count() <= 1);
    for wave in planned.waves() {
        prop_assert!(!wave.machines.is_empty());
        match &wave.stage {
            Stage::Plane => {
                prop_assert_eq!(wave.machines.len(), 1);
                prop_assert!(wave.machines[0].plane);
            }
            Stage::Site(site) => {
                let here = wave
                    .machines
                    .iter()
                    .all(|member| &member.site == site && !member.plane);
                prop_assert!(here);
            }
            Stage::Canary => {}
        }
    }
    let plane: Vec<usize> = planned
        .waves()
        .iter()
        .filter(|wave| wave.stage == Stage::Plane)
        .map(|wave| {
            SITES
                .iter()
                .position(|site| *site == wave.machines[0].site)
                .expect("a site of the project")
        })
        .collect();
    prop_assert!(plane.windows(2).all(|pair| pair[0] <= pair[1]));
    Ok(())
}

/// Whether a wave of `machines` leaves each cluster of `fleet` its
/// majority running -- of a pair or a single member, all but one -- counted
/// over its machines online.
fn majority_kept(fleet: &Fleet, machines: &[Member]) -> Result<(), TestCaseError> {
    let mut taken: BTreeMap<&str, usize> = BTreeMap::new();
    for member in machines {
        if let Some(cluster) = &member.cluster {
            *taken.entry(cluster).or_default() += 1;
        }
    }
    for (cluster, taken) in taken {
        let of: Vec<&Member> = fleet
            .members
            .iter()
            .filter(|member| member.cluster.as_deref() == Some(cluster))
            .collect();
        let running = of
            .iter()
            .filter(|member| member.presence != Presence::Absent)
            .count()
            - taken;
        if of.len() <= 2 {
            prop_assert!(running + 1 >= of.len(), "{cluster}: {taken} of a pair");
        } else {
            prop_assert!(2 * running > of.len(), "{cluster}: {taken} of {}", of.len());
        }
    }
    Ok(())
}

/// Whether `refusal` of a plan for `fleet` names a real want, judged here
/// by itself.
fn refusal_holds(refusal: &Error, fleet: &Fleet) -> Result<(), TestCaseError> {
    let candidate = |member: &&Member| {
        member.runs == BEFORE && member.presence != Presence::Absent && !short(fleet, member)
    };
    match refusal {
        Error::Nothing(_) => {
            // No machine a wave would take for certain: the plane's, or one
            // in use outside every cluster, which is a canary always.
            let nothing = !fleet.members.iter().filter(candidate).any(|member| {
                member.plane || (member.presence == Presence::InUse && member.cluster.is_none())
            });
            prop_assert!(nothing);
        }
        other => {
            return Err(TestCaseError::fail(format!(
                "a generated fleet refused as {other}"
            )));
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-UPDATE-151, REQ-UPDATE-152. Technique: property. Oracle: invariant.
    #[test]
    fn every_plan_of_a_generated_fleet_holds_the_canary_the_majorities_and_the_order(
        fleet in fleets(24),
        version in versions(),
        emergency in any::<bool>(),
    ) {
        let profile = if emergency { Profile::Emergency } else { Profile::Normal };
        match plan(&version, &fleet, profile) {
            Ok(planned) => holds(&planned, &fleet, &version, profile)?,
            Err(refusal) => refusal_holds(&refusal, &fleet)?,
        }
    }

    /// Verifies: REQ-UPDATE-217. Technique: property. Oracle: invariant.
    #[test]
    fn the_same_inputs_give_the_same_plan_byte_for_byte_in_whatever_order_they_come(
        (fleet, members) in fleets(16).prop_flat_map(|fleet| {
            let members = fleet.members.clone();
            (Just(fleet), Just(members).prop_shuffle())
        }),
        version in versions(),
    ) {
        let first = plan(&version, &fleet, Profile::Normal);
        // Any order the caller may hand the machines in.
        let shuffled = Fleet { members, ..fleet.clone() };
        let second = plan(&version, &shuffled, Profile::Normal);
        prop_assert_eq!(&first, &second);
        if let (Ok(first), Ok(second)) = (first, second) {
            prop_assert_eq!(first.text(), second.text());
            prop_assert_eq!(first.digest(), second.digest());
        }
    }
}
