// SPDX-License-Identifier: Apache-2.0

//! The findings on a project's owners -- the persons who hold `full`, by
//! the one count of `atomos_config::project::administration` -- and on the
//! entries of its administrator list not in force: too few owners in a
//! large project (`sole-owner-at-organisation-scale`, D-20261227-1912
//! as drafted), too many at any scale (`too-many-owners`,
//! D-20261225-0852), and an entry no administrator has admitted
//! (`administrator-not-admitted`, D-20261228-0305-4) -- and the one count
//! beneath them all: a project without a plane has one administrator
//! (D-20261225-0852, D-20261229-2152-16), a second refused at its
//! admission, so that several owners are a plane's.

mod common;

use atomos_catalogue::Severity;
use atomos_config::error::Error;
use atomos_config::project::{administration, plane};
use atomos_config::risk::Tier;
use atomos_config::schema::Config;
use atomos_vault::administrator::rights::Right;

use common::administrators::{administrators, appointed};
use common::projects::{held_by, on};

/// The machine `gw`, which serves `lan` where `serving`, of a project of
/// `blocks`.
fn gateway_of(blocks: &str, serving: bool) -> Result<Config, Error> {
    let (networks, file) = if serving {
        (
            "domain: office.example.com\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
        )
    } else {
        ("", "")
    };
    on(&format!("{networks}{blocks}"), file)
}

/// `gw` read and assembled, or why not, said.
fn read_gw(blocks: &str, serving: bool) -> Config {
    gateway_of(blocks, serving).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `blocks` with the project's plane written on `gw`: a project with a
/// Management Plane, whose atomos Identity admits several administrators
/// -- one without has one (D-20261225-0852, D-20261229-2152-16).
fn with_a_plane(blocks: &str) -> String {
    format!("{blocks}plane: gw\n")
}

/// The field a finding that holds a configuration was raised at.
fn stopped_field(stopped: &atomos_config::warnings::Stopped) -> &str {
    stopped
        .warning
        .at
        .as_ref()
        .map_or("", |(field, _)| field.as_str())
}

/// The identifier of the finding of too few owners.
const SOLE: &str = "sole-owner-at-organisation-scale";

/// The identifier of the finding of too many owners.
const MANY: &str = "too-many-owners";

/// The site of `people`, as a project's blocks declare it.
fn site_of(people: u32) -> String {
    format!("sites:\n  - name: hq\n    timezone: Europe/Berlin\n    people: {people}\n")
}

/// The finding of a sole owner `config` raises, if it raises one.
fn sole_owner(config: &Config) -> Option<atomos_config::warnings::Warning> {
    atomos_config::warnings::of_the_configuration(&config.clone().into())
        .into_iter()
        .find(|warning| warning.id() == SOLE)
}

/// Verifies: REQ-IDENTITY-104. Technique: partition. Oracle: specification.
///
/// Partition by scale (the owner, 2026-12-23 02:48; D-20261227-1912
/// as drafted): one owner of a household's router that keeps a pool, or of a
/// handful of people, is appropriate and raises nothing -- the router's own
/// data and the networks it serves never raise it.
#[test]
fn one_owner_of_a_household_or_a_handful_is_appropriate_and_said_nowhere() {
    let one = administrators(&["ada"]);
    let household = read_gw(&format!("{}{one}", site_of(4)), true);
    assert_eq!(household.scale.tier(), atomos_config::risk::Tier::Micro);
    assert_eq!(sole_owner(&household), None);
    assert!(held_by(&household, SOLE).is_none());
    let pooled = on(
        &format!(
            "domain: office.example.com\nnetworks:\n  - name: lan\n    range: \
             192.168.10.0/24\n    vlan: 10\n{}{one}",
            site_of(4)
        ),
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\npools:\n  \
         - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        path: /srv\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(sole_owner(&pooled), None);
    // A handful of people, a small office, an enterprise short of large:
    // still appropriate (the coordinator's ruling of 2026-12-23 on the
    // review's finding 5 -- the owner's "only where the infrastructure is
    // large").
    for people in [9, 49, 50, 249] {
        assert_eq!(
            sole_owner(&read_gw(&format!("{}{one}", site_of(people)), true)),
            None,
            "{people}"
        );
    }
}

/// Verifies: REQ-IDENTITY-104. Technique: boundary. Oracle: specification.
///
/// Boundary and state transition: from 250 people -- large, as the European
/// Recommendation draws the line -- one owner is one finding of the
/// project, raised at its `administrators` line, critical, held until the
/// project acknowledges it; two owners raise nothing.
#[test]
fn one_owner_of_a_large_project_is_one_finding_of_the_project_until_acknowledged() {
    let one = administrators(&["ada"]);
    let large = format!("{}{one}", site_of(250));
    let refused = held_by(&read_gw(&large, true), SOLE).expect("refused");
    assert_eq!(stopped_field(&refused), "administrators");
    assert!(refused.in_the_project, "acknowledged in the project's file");
    let warning = sole_owner(&read_gw(&large, true)).expect("raised");
    assert_eq!(warning.severity, Some(atomos_catalogue::Severity::Critical));
    assert!(
        warning.text.starts_with(
            "ada is the one administrator who holds `full` of a project of 250 people at its \
             sites and 1 machine -- large by the European Commission's measure"
        ),
        "{}",
        warning.text
    );
    let acknowledged = read_gw(
        &format!(
            "{large}acknowledge:\n{}",
            common::acknowledging(
                &read_gw(&large, true),
                "sole-owner-at-organisation-scale",
                None,
                "the second owner starts in January",
            )
        ),
        true,
    );
    assert!(held_by(&acknowledged, SOLE).is_none());
    // Its facts are the owner and the tier, never the counts: grown by a
    // hundred people, the acknowledgement still answers it (the review's
    // finding 3, scenario ii).
    let grown = format!("{}{one}", site_of(350));
    assert_eq!(
        sole_owner(&read_gw(&grown, true)).and_then(|raised| raised.digest()),
        warning.digest()
    );
    // Two owners, a plane's (D-20261229-2152-16): somebody who sees and can
    // act, and nothing to say.
    assert_eq!(
        sole_owner(&read_gw(
            &with_a_plane(&format!(
                "{}{}",
                site_of(300),
                administrators(&["ada", "bert"])
            )),
            true
        )),
        None
    );
    // A second administrator who holds no `full` is no second owner
    // (decision 0096): still one, still said.
    let scoped = appointed(&[("ada", Right::Full), ("bert", Right::Diagnostics)]);
    assert!(
        sole_owner(&read_gw(
            &with_a_plane(&format!("{}{scoped}", site_of(300))),
            true
        ))
        .is_some()
    );
    // No administrator at all: nothing of this.
    assert_eq!(sole_owner(&read_gw(&site_of(300), true)), None);
}

/// Verifies: REQ-IDENTITY-104. Technique: metamorphic. Oracle: specification.
///
/// Metamorphic (Q-617, the owner's 02:48 words): what one machine serves or
/// keeps never changes the project's finding -- the same text and severity
/// on a machine that serves a network and on one that serves nothing, the
/// project's plane written on it either way.
#[test]
fn one_machine_s_exposure_neither_raises_nor_changes_the_project_s_finding() {
    let one = administrators(&["ada"]);
    let blocks = with_a_plane(&format!("{}{one}", site_of(300)));
    let serving = sole_owner(&read_gw(&blocks, true)).expect("raised");
    let quiet = sole_owner(&read_gw(&blocks, false)).expect("raised");
    assert_eq!(serving.text, quiet.text);
    assert_eq!(serving.severity, quiet.severity);
}

/// Verifies: REQ-IDENTITY-104. Technique: partition. Oracle: specification.
///
/// A class's devices are its people's, counted as people (Q-617): a school
/// of a gateway and a class of tablets is judged by its headcount, never as
/// more machines than any number.
#[test]
fn a_class_of_devices_counts_by_its_people() {
    let one = administrators(&["ada"]);
    let school = |people: u32| {
        let project = format!(
            "{}{one}name: school\nmachines:\n  - name: gw\n    instances: one\n  - name: \
             tablet\n    instances: many\n",
            site_of(people)
        );
        common::projects::machine(&project, "gw", "")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    assert_eq!(school(6).scale.machines, 1);
    assert_eq!(sole_owner(&school(6)), None);
    assert!(sole_owner(&school(400)).is_some());
}

/// Verifies: REQ-IDENTITY-104. Technique: partition. Oracle: specification.
///
/// One finding per project, not per machine (the owner's 02:48 words): each
/// machine of a large project raises the same finding -- the same facts, by
/// their digest, at the project's line -- so that the project's one
/// acknowledgement answers it for all.
#[test]
fn a_large_project_s_machines_raise_its_one_finding_alike() {
    let one = administrators(&["ada"]);
    let project = format!(
        "{}{one}name: office\nmachines:\n  - name: gw\n    instances: one\n  - name: files\n    \
         instances: one\n",
        site_of(300)
    );
    let machine = |name: &str| {
        common::projects::machine(&project, name, "")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let (gw, files) = (machine("gw"), machine("files"));
    assert_eq!(gw.scale, files.scale);
    assert_eq!(gw.scale.machines, 2);
    let (raised_gw, raised_files) = (
        sole_owner(&gw).expect("raised"),
        sole_owner(&files).expect("raised"),
    );
    assert_eq!(raised_gw.digest(), raised_files.digest());
    assert_eq!(raised_gw.at, raised_files.at);
    assert!(atomos_config::warnings::of_the_project(&gw, &raised_gw));
}

/// The finding `id` on the owners `config` raises, if it raises one.
fn owners_finding(config: &Config, id: &str) -> Option<atomos_config::warnings::Warning> {
    atomos_config::warnings::of_the_configuration(&config.clone().into())
        .into_iter()
        .find(|warning| warning.id() == id)
}

/// `persons` owners -- `owner1`, `owner2`, ... -- or, for none, one person
/// who asked to be an administrator and was not admitted.
fn owners(persons: usize) -> String {
    if persons == 0 {
        return waiting_alone();
    }
    let names: Vec<String> = (1..=persons).map(|at| format!("owner{at}")).collect();
    administrators(&names.iter().map(String::as_str).collect::<Vec<_>>())
}

/// A list of one entry no administrator admitted: `ada`, who asked.
fn waiting_alone() -> String {
    let listed = administrators(&["ada"]);
    let (entry, _) = listed.split_once("    admitted:").expect("its admission");
    entry.replace("    rights:\n      - right: full\n", "")
}

/// Verifies: REQ-IDENTITY-104, REQ-IDENTITY-322. Technique: decision-table. Oracle: specification.
///
/// Decision table over persons x tiers -- none, one, two, four, five and
/// six owners, in a micro, small, medium-sized and large project: too few
/// is a finding exactly below two persons in a large project, too many
/// exactly above four at any scale, and each weighed against the tier
/// (D-20261227-1912; D-20261225-0852; CIS Microsoft 365 Foundations
/// 1.1.3, "between two and four global admins"). Oracle: the decisions'
/// thresholds and the risk matrix of NIST SP 800-30 Rev. 1 as atomos
/// draws it. Every project here writes its plane, as one without has one
/// administrator (D-20261229-2152-16).
#[test]
fn too_few_and_too_many_owners_partition_persons_by_tier() {
    let tiers = [
        (4, Tier::Micro),
        (49, Tier::Small),
        (249, Tier::Medium),
        (250, Tier::Large),
    ];
    for persons in [0, 1, 2, 4, 5, 6] {
        let listed = owners(persons);
        for (people, tier) in tiers {
            let config = read_gw(
                &with_a_plane(&format!("{}{listed}", site_of(people))),
                false,
            );
            assert_eq!(config.scale.tier(), tier);
            let counted = config.administration.as_ref().expect("a list").persons();
            assert_eq!(counted, persons, "{persons} at {tier:?}");
            let few = owners_finding(&config, SOLE);
            assert_eq!(
                few.is_some(),
                persons < administration::FEWEST_OWNERS && tier == Tier::Large,
                "too few: {persons} at {tier:?}"
            );
            if let Some(few) = few {
                assert_eq!(few.severity, Some(Severity::Critical));
            }
            let many = owners_finding(&config, MANY);
            assert_eq!(
                many.is_some(),
                persons > administration::MOST_OWNERS,
                "too many: {persons} at {tier:?}"
            );
            if let Some(many) = many {
                let expected = match tier {
                    Tier::Micro => Severity::Low,
                    Tier::Small | Tier::Medium => Severity::Medium,
                    Tier::Large => Severity::High,
                };
                assert_eq!(many.severity, Some(expected), "{tier:?}");
            }
        }
    }
}

/// Verifies: REQ-IDENTITY-322, REQ-IDENTITY-323. Technique: boundary. Oracle: specification.
///
/// Boundary of the count: the persons who hold `full`, never the
/// administrators of narrower rights nor an entry not in force -- four
/// owners beside a fifth administrator of `diagnostics` and a sixth who
/// asked are four, and no finding.
#[test]
fn only_admitted_holders_of_full_count_as_owners() {
    let mut listed = appointed(&[
        ("ada", Right::Full),
        ("bert", Right::Full),
        ("carl", Right::Full),
        ("dora", Right::Full),
        ("erin", Right::Diagnostics),
    ]);
    let asked = administrators(&["fynn"]);
    let (entry, _) = asked.split_once("    admitted:").expect("its admission");
    listed.push_str(
        entry
            .trim_start_matches("administrators:\n")
            .replace("    rights:\n      - right: full\n", "")
            .as_str(),
    );
    let config = read_gw(&with_a_plane(&format!("{}{listed}", site_of(300))), false);
    let administration = config.administration.as_ref().expect("a list");
    let names: Vec<&str> = administration
        .owners
        .iter()
        .map(|owner| owner.name.as_str())
        .collect();
    assert_eq!(names, ["ada", "bert", "carl", "dora"]);
    assert_eq!(administration.owners[0].mail, "ada@example.org");
    assert_eq!(administration.persons(), administration::MOST_OWNERS);
    assert_eq!(owners_finding(&config, MANY), None);
    assert_eq!(owners_finding(&config, SOLE), None);
}

/// Verifies: REQ-IDENTITY-328. Technique: partition. Oracle: specification.
///
/// Partition over persons x "every administrator holds `full`": none to
/// six owners, alone or beside an administrator of `diagnostics` and a
/// person who asked and was not admitted. The hint is said for three and
/// four owners who are every administrator, as a note that holds nothing;
/// below three nothing is said, above four `too-many-owners` is.
#[test]
fn a_team_of_three_or_more_owners_only_is_hinted_at_single_rights() {
    let hint = "every-administrator-an-owner";
    for persons in 0..=6 {
        for narrower in [false, true] {
            if persons == 0 && narrower {
                // The first administrator admits themselves, to `full`.
                continue;
            }
            let mut team: Vec<(String, Right)> = (1..=persons)
                .map(|at| (format!("owner{at}"), Right::Full))
                .collect();
            if narrower {
                team.push(("erin".to_owned(), Right::Diagnostics));
            }
            let mut listed = if persons == 0 {
                waiting_alone()
            } else {
                appointed(
                    &team
                        .iter()
                        .map(|(name, right)| (name.as_str(), *right))
                        .collect::<Vec<_>>(),
                )
            };
            if persons > 0 {
                listed.push_str(waiting_alone().trim_start_matches("administrators:\n"));
            }
            let config = read_gw(&with_a_plane(&format!("{}{listed}", site_of(10))), false);
            let label = format!("{persons} owners, narrower {narrower}");
            let administration = config.administration.as_ref().expect("a list");
            assert_eq!(administration.persons(), persons, "{label}");
            assert_eq!(
                administration.administrators,
                persons + usize::from(narrower),
                "{label}"
            );
            let said = owners_finding(&config, hint);
            let expected = !narrower
                && (administration::SINGLE_RIGHTS_FROM..=administration::MOST_OWNERS)
                    .contains(&persons);
            assert_eq!(said.is_some(), expected, "{label}");
            assert_eq!(
                owners_finding(&config, MANY).is_some(),
                persons > administration::MOST_OWNERS,
                "{label}"
            );
            if let Some(said) = said {
                assert_eq!(
                    said.entry.kind,
                    atomos_catalogue::Kind::Information,
                    "{label}"
                );
                assert_eq!(said.severity, None, "{label}");
                assert_eq!(said.facts, None, "{label}");
                assert_eq!(
                    said.at.as_ref().map(|(field, _)| field.as_str()),
                    Some("administrators")
                );
                let names: Vec<String> = (1..=persons).map(|at| format!("owner{at}")).collect();
                assert!(
                    said.text.starts_with(&format!(
                        "all {persons} administrators of the project hold `full` -- {}: a \
                         single right is the better choice",
                        names.join(", ")
                    )),
                    "{label}: {}",
                    said.text
                );
                assert!(said.text.contains("NIST SP 800-53 AC-6"), "{label}");
            }
        }
    }
}

/// Verifies: REQ-IDENTITY-322. Technique: state-transition. Oracle: specification.
///
/// State transition: five owners hold the build at the project's
/// `administrators` line until the project acknowledges them; the
/// acknowledgement answers those five, and a sixth owner is another finding,
/// which holds again.
#[test]
fn too_many_owners_hold_until_acknowledged_and_another_owner_lapses_it() {
    let five = administrators(&["ada", "bert", "carl", "dora", "erin"]);
    let config = read_gw(&with_a_plane(&format!("{}{five}", site_of(20))), false);
    let refused = held_by(&config, MANY).expect("held");
    assert_eq!(stopped_field(&refused), "administrators");
    assert!(refused.in_the_project, "acknowledged in the project's file");
    let warning = owners_finding(&config, MANY).expect("raised");
    assert!(
        warning.text.starts_with(
            "5 administrators hold `full` -- ada, bert, carl, dora, erin -- where at most 4 are \
             asked (CIS Microsoft 365 Foundations 1.1.3"
        ),
        "{}",
        warning.text
    );
    // Why, as it holds today (D-20261225-0846): never that every act goes
    // by one key alone, which D-20261227-1912 decides and the register and
    // the brake do not carry yet.
    assert!(
        warning
            .text
            .contains("each of their keys reads every secret of the project alone"),
        "{}",
        warning.text
    );
    let acknowledgement = format!(
        "acknowledge:\n{}",
        common::acknowledging(&config, MANY, None, "five owners share the night watch")
    );
    let acknowledged = read_gw(
        &with_a_plane(&format!("{}{five}{acknowledgement}", site_of(20))),
        false,
    );
    assert!(held_by(&acknowledged, MANY).is_none());
    let six = administrators(&["ada", "bert", "carl", "dora", "erin", "fynn"]);
    let grown = read_gw(
        &with_a_plane(&format!("{}{six}{acknowledgement}", site_of(20))),
        false,
    );
    assert!(held_by(&grown, MANY).is_some());
}

/// Verifies: REQ-IDENTITY-323. Technique: partition. Oracle: specification.
///
/// Partition of the list's entries: an entry no administrator admitted is
/// said, once, at its name, as not in force -- an operational finding that
/// holds nothing -- and an admitted one is not (D-20261228-0305-4).
#[test]
fn an_entry_no_administrator_admitted_is_said_not_in_force() {
    let one = administrators(&["ada"]);
    let asked = administrators(&["bert"]);
    let (entry, _) = asked.split_once("    admitted:").expect("its admission");
    let entry = entry
        .trim_start_matches("administrators:\n")
        .replace("    rights:\n      - right: full\n", "");
    let blocks = format!("{}{one}{entry}", site_of(4));
    let config = read_gw(&blocks, false);
    let said: Vec<atomos_config::warnings::Warning> =
        atomos_config::warnings::of_the_configuration(&config.clone().into())
            .into_iter()
            .filter(|warning| warning.id() == "administrator-not-admitted")
            .collect();
    assert_eq!(said.len(), 1, "{said:?}");
    let line = blocks
        .lines()
        .position(|line| line == "  - name: bert")
        .map(|at| u64::try_from(at + 1).expect("a line"))
        .expect("bert's line");
    let (field, location) = said[0].at.clone().expect("said at a line");
    assert_eq!(field, "administrators.name");
    assert_eq!(location.line, line);
    assert!(
        said[0]
            .text
            .starts_with("bert is in the administrator list (administrators.name, line")
            && said[0].text.contains("it is not in force"),
        "{}",
        said[0].text
    );
    assert!(said[0].digest().is_none(), "operational, never held");
    assert!(
        atomos_config::warnings::acknowledged("gw.atomos.yaml", &config.clone().into()).is_ok()
    );
    // Admitted, nothing is said of anyone: two, in a project with a plane.
    let two = read_gw(
        &with_a_plane(&format!(
            "{}{}",
            site_of(4),
            administrators(&["ada", "bert"])
        )),
        false,
    );
    assert!(
        atomos_config::warnings::of_the_configuration(&two.clone().into())
            .iter()
            .all(|warning| warning.id() != "administrator-not-admitted")
    );
}

/// Verifies: REQ-PLANE-10, REQ-IDENTITY-324. Technique: state-transition. Oracle: specification.
///
/// State transition from one administrator to two and through a plane and
/// back (D-20261225-0852, D-20261229-2152-16; D-20261228-0305-4): one
/// owner, an image project; a second owner admitted by the first, refused
/// while the project writes no plane; the plane written on a machine that
/// serves nothing, which makes it managed and takes both; the machine
/// serving a network, still managed by the same plane; the plane taken
/// away, refused again; and the second removed, an image project of one
/// again. At every step it reads, the owners are the same persons with the
/// same keys -- the first never loses hers -- and every machine takes a
/// version signed by any of them.
#[test]
fn administrators_go_from_one_to_several_only_through_a_plane_and_back() {
    let two = administrators(&["ada", "bert"]);
    let (one, _) = two.split_once("  - name: bert").expect("bert's entry");
    let blocks = |listed: &str| format!("{}{listed}", site_of(4));
    let image = plane::Management::Image(plane::Unmanaged::Untriggered);
    let owners_of = |config: &Config| -> Vec<(String, String)> {
        let published = config.published.as_ref().expect("signed versions");
        published
            .administrators
            .iter()
            .map(|owner| (owner.name.clone(), owner.key.fingerprint()))
            .collect()
    };
    let alone = read_gw(&blocks(one), false);
    assert_eq!(alone.management, image);
    let ada = owners_of(&alone);
    assert_eq!(ada.len(), 1);
    let refused = |text: &str, serving: bool| match gateway_of(text, serving) {
        Err(Error::Contradiction(contradiction)) => contradiction.primary.field,
        other => panic!("refused: {other:?}"),
    };
    assert_eq!(refused(&blocks(&two), false), "administrators.admitted");
    let several = read_gw(&with_a_plane(&blocks(&two)), false);
    assert!(
        matches!(several.management, plane::Management::Plane { .. }),
        "{:?}",
        several.management
    );
    let both = owners_of(&several);
    assert_eq!(both[0], ada[0], "ada keeps her key");
    assert_eq!(both.len(), 2);
    let serving = read_gw(&with_a_plane(&blocks(&two)), true);
    assert!(matches!(
        serving.management,
        plane::Management::Plane { .. }
    ));
    assert_eq!(owners_of(&serving), both);
    assert_eq!(refused(&blocks(&two), false), "administrators.admitted");
    let back = read_gw(&blocks(one), false);
    assert_eq!(back.management, image);
    assert_eq!(owners_of(&back), ada);
    for config in [&alone, &several, &serving, &back] {
        assert!(
            atomos_config::warnings::of_the_configuration(&config.clone().into())
                .iter()
                .all(|warning| warning.id() != "administrator-not-admitted")
        );
    }
}

/// The line of `blocks`, a project file's opening, at which the entry of
/// `name` writes who admitted them.
fn admission_line(blocks: &str, name: &str) -> u64 {
    let entry = blocks
        .lines()
        .position(|line| line == format!("  - name: {name}"))
        .expect("the entry");
    let by = blocks
        .lines()
        .skip(entry)
        .position(|line| line.starts_with("      by: "))
        .expect("its admission");
    u64::try_from(entry + by + 1).expect("a line")
}

/// Verifies: REQ-IDENTITY-324. Technique: decision-table. Oracle: specification.
///
/// One administrator without a plane (the owner, D-20261225-0852 and
/// D-20261229-2152-16): a decision table over the persons in force -- one,
/// one beside a person who asked, two of `full`, a second of a narrower
/// right, three -- and the plane, written or not. Without a plane a second
/// person in force is refused at their admission, the first's beside it,
/// with the sentence that names the decision and the way to several; the
/// third is not said, as the second already is. With a plane every row
/// reads.
#[test]
fn a_project_without_a_plane_has_one_administrator_and_a_second_is_refused_at_its_admission() {
    let asked = {
        let bert = administrators(&["bert"]);
        let (entry, _) = bert.split_once("    admitted:").expect("its admission");
        entry
            .trim_start_matches("administrators:\n")
            .replace("    rights:\n      - right: full\n", "")
    };
    let rows: [(String, Option<&str>); 5] = [
        (administrators(&["ada"]), None),
        (format!("{}{asked}", administrators(&["ada"])), None),
        (administrators(&["ada", "bert"]), Some("bert")),
        (
            appointed(&[("ada", Right::Full), ("bert", Right::Lock)]),
            Some("bert"),
        ),
        (administrators(&["ada", "bert", "carl"]), Some("bert")),
    ];
    for (listed, second) in rows {
        let blocks = format!("{}{listed}", site_of(4));
        let label = format!("second: {second:?}");
        assert!(gateway_of(&with_a_plane(&blocks), false).is_ok(), "{label}");
        let read = gateway_of(&blocks, false);
        let Some(second) = second else {
            assert!(read.is_ok(), "{label}");
            continue;
        };
        let Err(Error::Contradiction(refused)) = read else {
            panic!("{label}: {read:?}");
        };
        assert_eq!(refused.primary.field, "administrators.admitted", "{label}");
        assert_eq!(
            refused.primary.location.line,
            admission_line(&blocks, second),
            "{label}"
        );
        assert_eq!(refused.related.len(), 1, "{label}");
        assert_eq!(
            refused.related[0].location.line,
            admission_line(&blocks, "ada"),
            "{label}"
        );
        assert_eq!(
            refused.problem,
            format!("gw admits {second} beside ada, and writes no `plane`"),
            "{label}"
        );
        assert!(
            refused.remedy.starts_with(&format!(
                "gw has no Management Plane, and a project without one has one \
                 administrator (D-20261229-2152-16), ada, where {second} is a second: several \
                 administrators are a plane's, whose atomos Identity admits them"
            )) && refused
                .remedy
                .contains("name one administrator, or set up a plane"),
            "{label}: {}",
            refused.remedy
        );
    }
}

/// Verifies: REQ-IDENTITY-324. Technique: partition. Oracle: specification.
///
/// The one function both callers ask (D-20261229-2152-16), read of a
/// project as `atomos admin add` reads it: a person admitted now is a
/// second beside the one in force, and said so; the one in force admitted
/// again is none; the project's first admission, with nobody in force,
/// is none; with a plane, nobody is. A key renewed is the same person's:
/// an owner with two keys in her history is one, and reads.
#[test]
fn the_one_count_counts_a_person_admitted_now_and_never_a_key_of_one_s_own() {
    let read = |blocks: &str| {
        atomos_config::project::read("atomos.project.yaml", &common::projects::project_of(blocks))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let one = read(&administrators(&["ada"]));
    let second = administration::beyond_the_one(&one, Some("bert")).expect("a second");
    assert_eq!(
        (second.one.as_str(), second.second.as_str()),
        ("ada", "bert")
    );
    assert_eq!(second.second_at, None);
    assert!(
        second
            .to_string()
            .contains("ada, where bert would be a second"),
        "{second}"
    );
    assert_eq!(administration::beyond_the_one(&one, Some("ada")), None);
    assert_eq!(administration::beyond_the_one(&one, None), None);
    // Two in force already: the person admitted now is the one named, and
    // one of the two is named at their admission.
    let two = read(&administrators(&["ada", "bert"]));
    let now = administration::beyond_the_one(&two, Some("carl")).expect("a third");
    assert_eq!((now.second.as_str(), now.second_at), ("carl", None));
    let written = administration::beyond_the_one(&two, Some("bert")).expect("a second");
    assert_eq!(written.second, "bert");
    assert!(written.second_at.is_some());
    let asked = {
        let listed = administrators(&["ada"]);
        let (entry, _) = listed.split_once("    admitted:").expect("its admission");
        entry.replace("    rights:\n      - right: full\n", "")
    };
    assert_eq!(
        administration::beyond_the_one(&read(&asked), Some("ada")),
        None
    );
    let planed = read(&with_a_plane(&administrators(&["ada"])));
    assert_eq!(administration::beyond_the_one(&planed, Some("bert")), None);
    // Her own renewed key: one person, and a project that reads.
    let renewed = common::administrators::renewed_owner("ada");
    assert_eq!(administration::beyond_the_one(&read(&renewed), None), None);
    let config = read_gw(&format!("{}{renewed}", site_of(4)), false);
    assert_eq!(config.administration.as_ref().expect("a list").persons(), 1);
}

/// Verifies: REQ-IDENTITY-104. Technique: decision-table. Oracle: specification.
///
/// Decision table over the owners -- none, one -- and the plane: a large
/// project with too few owners is said either way (D-20261227-1912), and
/// the way to a second names what the project allows -- without a plane,
/// which has one administrator (D-20261229-2152-16), the plane; with one,
/// `atomos admin add`.
#[test]
fn too_few_owners_name_the_plane_as_the_way_to_a_second_where_there_is_none() {
    let large = |listed: &str, planed: bool| {
        let blocks = format!("{}{listed}", site_of(300));
        let blocks = if planed {
            with_a_plane(&blocks)
        } else {
            blocks
        };
        sole_owner(&read_gw(&blocks, false)).expect("raised").text
    };
    let one = administrators(&["ada"]);
    let without = large(&one, false);
    assert!(
        without.contains(
            "a project without a Management Plane has one administrator (D-20261229-2152-16)"
        ) && without.contains("`plane`")
            && !without.contains("atomos admin add"),
        "{without}"
    );
    let with = large(&one, true);
    assert!(
        with.contains("`atomos admin add --right full` by ada") && !with.contains("2152-16"),
        "{with}"
    );
    let none = waiting_alone();
    let without = large(&none, false);
    assert!(
        without.starts_with("no administrator the project admits holds `full`")
            && without.contains("D-20261229-2152-16")
            && without.contains("--recovery --right full`, who then removes any other"),
        "{without}"
    );
    let with = large(&none, true);
    assert!(
        with.contains("two persons who hold `full`") && !with.contains("2152-16"),
        "{with}"
    );
}
