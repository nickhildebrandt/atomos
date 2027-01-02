// SPDX-License-Identifier: Apache-2.0

//! Conflicts between what the person adds and what atomos holds, said in
//! decision 0154's kinds (decision 0276 points 6 to 8; the owner's answers
//! CD-F1, CD-F2, CD-F4, CD-F5 and CD-F8; roadmap M3.169;
//! REQ-RESOURCE-73 to -77).

use atomos_catalogue::{Kind, Known};
use atomos_composition::{Outcome, Party, Resolution};
use atomos_config::conflicts::{self, Conflict, Side, TakenOver};
use atomos_config::error::Location;
use atomos_config::expectations::Origin;
use atomos_config::warnings::{self, Warning};
use atomos_objects::{NormalPath, Object};

mod common;

/// A pool whose one dataset, `scratch`, is mounted at `/tmp`, the path of a
/// filesystem the kernel mounts fresh at every boot.
const AT_TMP: &str = "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: scratch\n        \
                      path: /tmp\n";

/// A gateway that serves `lan` its resolver, its addresses and its clock,
/// with `more` after its machine's file.
fn a_providing_gateway(more: &str) -> atomos_config::schema::Config {
    atomos_config::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        &format!(
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n{more}"
        ),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The copy of `files[0]` at line 12 that took `path` over from atomos's
/// `writer` module.
fn taken_over_by_a_copy(path: &str, writer: &str) -> TakenOver {
    TakenOver {
        path: NormalPath::read(path).unwrap_or_else(|refused| panic!("{}", refused.why)),
        writer: writer.to_owned(),
        by: Some((
            "files".to_owned(),
            Location {
                line: 12,
                column: 5,
            },
        )),
    }
}

fn path(text: &str) -> Object {
    Object::Path(NormalPath::read(text).unwrap_or_else(|refused| panic!("{}", refused.why)))
}

/// A conflict of `outcome` befalling a side of `party`, at one path.
fn conflict(outcome: Outcome, party: Party, resolutions: Vec<Resolution>) -> Conflict {
    let other = match party {
        Party::Person => Party::Atomos,
        Party::Atomos => Party::Person,
    };
    Conflict {
        outcome,
        subject: Side {
            party,
            holder: "the one".to_owned(),
            origin: Some(Origin::at("services.name", Location { line: 7, column: 1 })),
        },
        other: Side {
            party: other,
            holder: "the other".to_owned(),
            origin: None,
        },
        objects: vec![(path("/etc/x"), path("/etc/x"))],
        resolutions,
    }
}

/// Verifies: REQ-RESOURCE-73. Technique: exhaustive over the outcomes.
/// Oracle: specification (decision 0276 point 6 with CD-F1 (a) and CD-F2
/// (a)) -- a contradiction is refused, a displacement and an unknown held
/// until acknowledged, a dormant conflict a note; a held one names its
/// object as its subject, a note none.
#[test]
fn each_outcome_is_said_in_its_kind() {
    for (outcome, kind) in [
        (Outcome::Contradiction, Kind::Refused),
        (Outcome::Displacement, Kind::Held),
        (Outcome::Unknown, Kind::Held),
        (Outcome::DormantConflict, Kind::Information),
    ] {
        let said = conflict(outcome, Party::Person, Vec::new()).warning();
        assert_eq!(said.entry.kind, kind, "{outcome:?}");
        assert_eq!(said.holds(), kind == Kind::Held, "{outcome:?}");
        let subject = (kind == Kind::Held).then(|| "path:/etc/x".to_owned());
        assert_eq!(said.subject, subject, "{outcome:?}");
        assert_eq!(said.entry.subject.is_some(), kind == Kind::Held);
        // Raised at the person's line, which the why-path names too.
        assert_eq!(
            said.at,
            Some(("services.name".to_owned(), Location { line: 7, column: 1 }))
        );
        assert!(
            said.text
                .contains("why: the one (services.name, line 7) claims path:/etc/x"),
            "{}",
            said.text
        );
    }
}

/// Verifies: REQ-RESOURCE-74. Technique: scenario, the owner's stand-down
/// of atomos's file (Q-099's `replaces_atomos`). Oracle: specification
/// (CD-F1 (a): a stand-down of atomos's component is a displacement held
/// until acknowledged; decision 0276 point 8's ways out) -- one held
/// finding about the file, at the copy's line, with its why-path naming
/// both holders and its ways out.
#[test]
fn a_file_of_atomos_s_a_copy_takes_over_is_a_displacement_held_until_acknowledged() {
    let found = conflicts::of_the_tree(&[taken_over_by_a_copy("/etc/issue", "login")]);
    assert_eq!(found.len(), 1, "{found:?}");
    let conflict = &found[0];
    assert_eq!(conflict.outcome, Outcome::Displacement);
    assert_eq!(conflict.subject.party, Party::Atomos);
    assert_eq!(conflict.subject.holder, "atomos's login module");
    assert_eq!(conflict.other.holder, "the copy to /etc/issue");
    assert_eq!(
        conflict.resolutions,
        vec![Resolution::GiveUp, Resolution::Acknowledge]
    );
    let config = a_providing_gateway("");
    let said = conflicts::of_the_build(&config, &[taken_over_by_a_copy("/etc/issue", "login")]);
    assert_eq!(said.len(), 1);
    let warning = &said[0];
    assert_eq!(warning.id(), "conflict-displacement");
    assert!(warning.holds());
    assert_eq!(warning.subject.as_deref(), Some("path:/etc/issue"));
    assert_eq!(
        warning.at,
        Some((
            "files".to_owned(),
            Location {
                line: 12,
                column: 5
            }
        ))
    );
    // Weighed by the risk analysis as every finding of a configuration is.
    assert!(warning.severity.is_some());
    assert_eq!(
        warning.text,
        "the copy to /etc/issue takes path:/etc/issue over from atomos's login module: \
         atomos's component stands down there, and what atomos does with it no longer holds \
         -- why: atomos's login module claims path:/etc/issue, and the copy to /etc/issue \
         (files, line 12) claims path:/etc/issue -- ways out: give the addition up; \
         acknowledge it, with why it is right anyway"
    );
}

/// Verifies: REQ-RESOURCE-74. Technique: partition, a file of the locked
/// core against one that is not. Oracle: specification (CD-F5 (b), decision
/// 0276 point 9) -- the locked core is never displaced: a copy over it is a
/// contradiction, refused, with no way to stand atomos down.
#[test]
fn a_copy_over_the_locked_core_is_a_contradiction_refused() {
    let found = conflicts::of_the_tree(&[taken_over_by_a_copy(
        atomos_time_interface::CONFIGURATION,
        "time",
    )]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].outcome, Outcome::Contradiction);
    assert!(!found[0].resolutions.contains(&Resolution::StandDown));
    let warning = found[0].warning();
    assert_eq!(warning.id(), "contradiction");
    assert_eq!(warning.entry.kind, Kind::Refused);
    assert_eq!(warning.subject, None);
}

/// Verifies: REQ-RESOURCE-74. Technique: boundary, a take-over no line of
/// the configuration placed. Oracle: specification (decision 0276 point 6:
/// the finding is raised at the person's line, where there is one) -- said
/// all the same, at no line.
#[test]
fn a_take_over_placed_at_no_line_is_said_at_none() {
    let placed_nowhere = TakenOver {
        by: None,
        ..taken_over_by_a_copy("/etc/issue", "login")
    };
    let said = conflicts::of_the_tree(&[placed_nowhere])[0].warning();
    assert_eq!(said.at, None);
}

/// Verifies: REQ-RESOURCE-75. Technique: metamorphic. Oracle: invariant
/// (CD-F4 (a), evening item 3.4 (a): an acknowledgement is bound to the
/// facts it saw) -- moving the copy's line changes no digest; another
/// writer, another path or another outcome changes it.
#[test]
fn a_conflict_s_digest_binds_its_holders_and_objects_and_no_line() {
    let digest = |over: TakenOver| conflicts::of_the_tree(&[over])[0].warning().digest();
    let first = digest(taken_over_by_a_copy("/etc/issue", "login"));
    assert!(first.is_some());
    let moved = TakenOver {
        by: Some((
            "files".to_owned(),
            Location {
                line: 40,
                column: 5,
            },
        )),
        ..taken_over_by_a_copy("/etc/issue", "login")
    };
    assert_eq!(digest(moved), first);
    assert_ne!(digest(taken_over_by_a_copy("/etc/issue", "motd")), first);
    assert_ne!(
        digest(taken_over_by_a_copy("/etc/issue.net", "login")),
        first
    );
    let mut unknown =
        conflicts::of_the_tree(&[taken_over_by_a_copy("/etc/issue", "login")])[0].clone();
    unknown.outcome = Outcome::Unknown;
    assert_ne!(unknown.warning().digest(), first);
}

/// Verifies: REQ-RESOURCE-75. Technique: state transition -- raised and
/// unanswered, answered, the facts changed. Oracle: specification
/// (decision 0154: a held finding stops the command until acknowledged;
/// CD-F4 (a): the acknowledgement lapses when its facts change) -- the one
/// acknowledgement of atomos answers a conflict as it answers any finding.
#[test]
fn an_acknowledgement_answers_a_displacement_until_its_facts_change() {
    let over = [taken_over_by_a_copy("/etc/issue", "login")];
    let digest = conflicts::of_the_build(&a_providing_gateway(""), &over)[0]
        .digest()
        .unwrap_or_else(|| panic!("a held conflict has facts"));
    let unanswered = a_providing_gateway("");
    let said = warnings::said(
        &unanswered,
        conflicts::of_the_build(&unanswered, &over),
        Some(Known::Tree),
    );
    assert!(warnings::held("gw.atomos.yaml", &unanswered, &said).is_err());
    let answered = a_providing_gateway(&format!(
        "acknowledge:\n  - warning: conflict-displacement\n    subject: path:/etc/issue\n    \
         digest: {digest}\n    because: the login banner is the organisation's own\n"
    ));
    let said = warnings::said(
        &answered,
        conflicts::of_the_build(&answered, &over),
        Some(Known::Tree),
    );
    assert_eq!(
        said[0].because.as_deref(),
        Some("the login banner is the organisation's own")
    );
    assert!(warnings::held("gw.atomos.yaml", &answered, &said).is_ok());
    // Another module writes the file now: the facts changed, and the
    // acknowledgement answers them no more.
    let said = warnings::said(
        &answered,
        conflicts::of_the_build(&answered, &[taken_over_by_a_copy("/etc/issue", "motd")]),
        Some(Known::Tree),
    );
    assert!(matches!(
        said[0].lapsed.as_ref().map(|lapsed| &lapsed.why),
        Some(atomos_config::schema::acknowledge::Lapse::FactsChanged { .. })
    ));
    assert!(warnings::held("gw.atomos.yaml", &answered, &said).is_err());
}

/// Verifies: REQ-RESOURCE-76. Technique: partition over the outcomes and
/// the side each befalls. Oracle: specification (decision 0276 points 6
/// and 8, CD-F8 (a): both directions by the same rules) -- each says what
/// befalls whom, and offers the ways out it has, none where it has none.
#[test]
fn each_outcome_says_what_befalls_whom_and_its_ways_out() {
    let text = |outcome, party, ways| conflict(outcome, party, ways).text();
    let contradiction = text(
        Outcome::Contradiction,
        Party::Person,
        vec![
            Resolution::GiveUp,
            Resolution::Rebind,
            Resolution::StandDown,
        ],
    );
    assert!(
        contradiction.starts_with(
            "the one and the other both claim path:/etc/x, and only one of the two can hold it"
        ),
        "{contradiction}"
    );
    // Atomos's component standing down is offered in words only where the
    // configuration has its switch; the record keeps it.
    assert!(
        contradiction.ends_with(
            "ways out: give the addition up; configure or bind it so that it claims nothing \
             the other holds"
        ),
        "{contradiction}"
    );
    let shared = text(
        Outcome::Contradiction,
        Party::Person,
        vec![Resolution::Share],
    );
    assert!(
        shared.ends_with("ways out: share the object, setting the value the other sets"),
        "{shared}"
    );
    let displaced = text(
        Outcome::Displacement,
        Party::Person,
        vec![Resolution::GiveUp],
    );
    assert!(
        displaced.starts_with("the other takes effect over the one at path:/etc/x"),
        "{displaced}"
    );
    let unknown = text(
        Outcome::Unknown,
        Party::Person,
        vec![Resolution::Acknowledge],
    );
    assert!(
        unknown.starts_with("the one may take path:/etc/x, which the other holds"),
        "{unknown}"
    );
    // A dormant conflict holds nothing, and offers no way out.
    let dormant = text(Outcome::DormantConflict, Party::Person, Vec::new());
    assert_eq!(
        dormant,
        "the one would take path:/etc/x, which the other holds, but nothing runs or activates \
         it -- why: the one (services.name, line 7) claims path:/etc/x, and the other claims \
         path:/etc/x"
    );
    // Atomos's side displaced, said at the person's line still.
    let atomos = conflict(Outcome::Displacement, Party::Atomos, Vec::new()).warning();
    assert_eq!(atomos.at, None, "the person's side has no line here");
}

/// Verifies: REQ-RESOURCE-76. Technique: partition of where a side is said.
/// Oracle: specification (the why-path names each holder with the field and
/// line that make it, the project's file named where the line is its).
#[test]
fn a_side_is_said_with_the_file_and_line_that_make_it() {
    let side = |origin| Side {
        party: Party::Person,
        holder: "lan".to_owned(),
        origin,
    };
    assert_eq!(side(None).said(), "lan");
    assert_eq!(
        side(Some(Origin::at(
            "networks.role",
            Location { line: 9, column: 1 }
        )))
        .said(),
        "lan (networks.role, line 9)"
    );
    assert_eq!(
        side(Some(Origin::in_the_project(
            "networks.name",
            Some(Location { line: 5, column: 3 })
        )))
        .said(),
        "lan (the project's file, networks.name, line 5)"
    );
    assert_eq!(
        side(Some(Origin::defaulted("networks.name"))).said(),
        "lan (networks.name)"
    );
}

/// The service `names` that answers DNS on `lan`, as a machine's file says
/// it.
const NAMES: &str = "services:\n  - name: names\n    command: [/usr/sbin/unbound]\n    speaks: \
                     [dns]\n    reachable_from: [lan]\n";

/// Verifies: REQ-RESOURCE-76. Technique: scenario, the brief's case -- a
/// project's own service on port 53 of a gateway that serves its network
/// atomos's resolver -- read as `atomos validate` reads it. Oracle:
/// specification (CD-F1 (a): what can never work together is an error;
/// decision 0276 points 6 and 8; the coordinator's ruling on the review of
/// block conflictfindings, finding 1 (a): one text and one why-path) --
/// refused by the conflict of the service with the resolver: its problem
/// says what befalls whom and the why-path naming the service's line and
/// the network line that makes atomos run the resolver, its help the ways
/// out; the same service on a machine that serves nothing is no conflict.
#[test]
fn a_service_on_the_resolver_s_port_is_refused_by_its_conflict_with_its_why_path() {
    // A network nobody of the project serves says what the internet is to
    // it.
    let consumer = atomos_config::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
         10\n    internet: none\n",
        &format!("networks:\n  - network: lan\n    address: 192.168.10.2\n{NAMES}"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(conflicts::of_the_file(&consumer), Vec::new());
    let refused = common::refusals::expect_contradiction_on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        &format!(
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n{NAMES}"
        ),
    );
    // The person's side first, at the service's line; then atomos's
    // resolver, at the line that makes atomos serve lan.
    assert!(
        refused.problem.starts_with("the service names and "),
        "{refused:?}"
    );
    assert!(
        refused.problem.contains(" both claim listen:"),
        "{refused:?}"
    );
    let Some((_, why)) = refused
        .problem
        .split_once(" -- why: the service names (services.name, line ")
    else {
        panic!("the why-path: {refused:?}");
    };
    assert!(why.contains(") claims listen:"), "{why}");
    assert!(why.contains("(networks.role, line "), "{why}");
    assert!(
        why.contains(", and the resolver this machine runs (networks.role, line "),
        "{why}"
    );
    assert!(
        refused.remedy.ends_with(
            " -- ways out: give the addition up; configure or bind it so that it claims nothing \
             the other holds"
        ),
        "{refused:?}"
    );
    assert_eq!(refused.primary.field, "services.speaks");
}

/// Verifies: REQ-RESOURCE-73. Technique: scenario, a contradiction no check
/// of the file's coherence words -- a pool's dataset at the very path of a
/// filesystem the kernel mounts fresh at every boot -- read as `atomos
/// validate` reads it. Oracle: specification (CD-F1 (a): what can never
/// work together is an error; decision 0154: what the file raises by itself
/// is held to before anything is built) -- the conflict refuses it, with
/// its why-path.
#[test]
fn a_contradiction_no_check_words_still_stops_validate() {
    let at = a_providing_gateway(AT_TMP);
    let Err(atomos_config::error::Error::Unacknowledged(stopped)) =
        warnings::acknowledged("gw.atomos.yaml", &at.clone().into())
    else {
        panic!("a contradiction stops validate");
    };
    let refused: Vec<&atomos_config::warnings::Stop> =
        stopped.stops().map(|(_, stop)| stop).collect();
    // Beside it, the pool's own held finding: data kept that nothing backs
    // up, which any pool of this gateway's raises.
    assert_eq!(
        refused
            .iter()
            .map(|stop| stop.warning.id())
            .collect::<Vec<_>>(),
        vec!["data-without-backup", "contradiction"],
        "{stopped:?}"
    );
    assert!(
        refused[1]
            .warning
            .text
            .contains("the dataset scratch of pool data (pools.datasets.path, line "),
        "{stopped:?}"
    );
}

/// The module of atomos's that writes each file a configuration the
/// repository keeps takes over (`replaces_atomos`): its writer, as the
/// build's run names it.
fn writer_of(path: &str) -> &'static str {
    match path {
        "/etc/motd" => "identity",
        "/etc/systemd/zram-generator.conf" => "memory",
        other => panic!("name the module of atomos's that writes {other}"),
    }
}

/// Verifies: REQ-RESOURCE-74. Technique: property over every configuration
/// the repository keeps. Oracle: specification (decision 0154: every
/// example and fixture acknowledges what it raises; CD-F1 (a): a copy that
/// takes atomos's file over is held until acknowledged) -- each take-over
/// such a configuration's copies say is answered, as the build says it.
#[test]
fn every_take_over_the_repository_keeps_is_acknowledged() {
    let mut seen = 0;
    let mut unanswered = Vec::new();
    for (name, config) in common::configurations() {
        let taken: Vec<TakenOver> = config
            .files
            .iter()
            .filter(|file| file.replaces_atomos())
            .map(|file| TakenOver {
                writer: writer_of(&file.to.value).to_owned(),
                by: None,
                ..taken_over_by_a_copy(&file.to.value, "")
            })
            .collect();
        seen += taken.len();
        // The take-overs alone, not every finding of a build: what else
        // the file acknowledges is the build's to answer.
        let said = warnings::said(&config, conflicts::of_the_build(&config, &taken), None);
        unanswered.extend(
            said.iter()
                .filter(|said| warnings::stops(said))
                .map(|said| {
                    (
                        name.clone(),
                        said.warning.subject.clone(),
                        said.warning.digest(),
                    )
                }),
        );
    }
    assert_eq!(unanswered, Vec::new(), "each to acknowledge by its digest");
    assert!(seen >= 2, "the reference project's and the files page's");
}

/// Verifies: REQ-RESOURCE-77. Technique: property over every configuration
/// the repository keeps. Oracle: specification (decision 0154: every
/// example and fixture acknowledges what it raises; decision 0276,
/// Consequences: the build's record carries the claims) -- none raises a
/// conflict between the person and atomos its file does not answer, and
/// the record holds every claim of it, each with its holder, its party, its
/// object and how live it is, atomos's beside the person's.
#[test]
fn every_configuration_the_repository_keeps_answers_its_conflicts_and_records_its_claims() {
    for (name, config) in common::configurations() {
        let said = warnings::said(&config, conflicts::of_the_configuration(&config), None);
        assert!(
            said.iter().all(|said| !warnings::stops(said)),
            "{name}: {said:?}"
        );
        let recorded = conflicts::recorded(&config, &[]);
        assert!(
            recorded.claims.iter().any(|claim| claim.party == "atomos"),
            "{name}: atomos's own claims, the kernel's filesystems at least"
        );
        for claim in &recorded.claims {
            assert!(!claim.holder.is_empty(), "{name}: {claim:?}");
            assert!(
                Object::read(&claim.object).is_ok(),
                "{name}: {} reads back",
                claim.object
            );
            assert!(
                ["present", "at-boot", "running"].contains(&claim.liveness),
                "{name}: {claim:?}"
            );
        }
    }
}

/// Verifies: REQ-RESOURCE-77. Technique: scenario. Oracle: specification
/// (decision 0276, Consequences) -- the build's record keeps a conflict of
/// the tree with its finding, its object, both sides and its ways out.
#[test]
fn the_record_keeps_the_tree_s_conflicts_beside_the_file_s_claims() {
    let config = a_providing_gateway("");
    let recorded = conflicts::recorded(&config, &[taken_over_by_a_copy("/etc/issue", "login")]);
    assert!(
        recorded
            .claims
            .iter()
            .any(|claim| claim.party == "atomos" && claim.liveness == "running"),
        "the resolver's ports: {:?}",
        recorded.claims
    );
    assert_eq!(recorded.conflicts.len(), 1);
    let conflict = &recorded.conflicts[0];
    assert_eq!(
        (
            conflict.outcome,
            conflict.finding,
            conflict.subject.as_str()
        ),
        ("displacement", "conflict-displacement", "path:/etc/issue")
    );
    assert_eq!(conflict.held.party, "atomos");
    assert_eq!(
        conflict.other.holder,
        "the copy to /etc/issue (files, line 12)"
    );
    assert_eq!(
        conflict.objects,
        vec![["path:/etc/issue".to_owned(), "path:/etc/issue".to_owned()]]
    );
    assert_eq!(conflict.resolutions, vec!["give-up", "acknowledge"]);
}

/// Verifies: REQ-RESOURCE-73. Technique: partition -- two datasets of a pool
/// below a filesystem the kernel mounts fresh at every boot, and one at it.
/// Oracle: specification (decision 0276 point 6 with its 2026-12-26
/// amendment: of two mounts one below the other the deeper takes effect, and
/// two at one path have no written order; 0154: one finding for each root
/// cause, each acknowledged by itself) -- each dataset below `/tmp`
/// displaces atomos's `/tmp` there, a held finding of its own, named by the
/// addition's object; a dataset at `/tmp` itself is a contradiction,
/// refused.
#[test]
fn two_additions_against_one_object_of_atomos_s_are_two_findings() {
    let below = a_providing_gateway(
        "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: a\n        path: /tmp/a\n      \
         - name: b\n        path: /tmp/b\n",
    );
    let said = conflicts::of_the_configuration(&below);
    let subjects: Vec<(&str, Option<&str>, bool)> = said
        .iter()
        .map(|warning| (warning.id(), warning.subject.as_deref(), warning.holds()))
        .collect();
    assert_eq!(
        subjects,
        vec![
            ("conflict-displacement", Some("path:/tmp/a/"), true),
            ("conflict-displacement", Some("path:/tmp/b/"), true),
        ]
    );
    assert_ne!(said[0].digest(), said[1].digest());
    let at = a_providing_gateway(AT_TMP);
    let said = conflicts::of_the_configuration(&at);
    assert_eq!(
        said.iter().map(Warning::id).collect::<Vec<_>>(),
        vec!["contradiction"]
    );
}
