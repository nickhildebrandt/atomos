// SPDX-License-Identifier: Apache-2.0

//! The findings on a project's owners -- the persons who hold `full`, by
//! the one count of `atomos_config::project::administration` -- and on the
//! entries of its administrator list not in force: too few owners in a
//! large project (`sole-owner-at-organisation-scale`, D-20261227-1912
//! as drafted), too many at any scale (`too-many-owners`,
//! D-20261225-0852), and an entry no administrator has admitted
//! (`administrator-not-admitted`, D-20261228-0305-4).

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
    // Two owners: somebody who sees and can act, and nothing to say.
    assert_eq!(
        sole_owner(&read_gw(
            &format!("{}{}", site_of(300), administrators(&["ada", "bert"])),
            true
        )),
        None
    );
    // A second administrator who holds no `full` is no second owner
    // (decision 0096): still one, still said.
    let scoped = appointed(&[("ada", Right::Full), ("bert", Right::Diagnostics)]);
    assert!(sole_owner(&read_gw(&format!("{}{scoped}", site_of(300)), true)).is_some());
    // No administrator at all: nothing of this.
    assert_eq!(sole_owner(&read_gw(&site_of(300), true)), None);
}

/// Verifies: REQ-IDENTITY-104. Technique: metamorphic. Oracle: specification.
///
/// Metamorphic (Q-617, the owner's 02:48 words): what one machine serves or
/// keeps never changes the project's finding -- the same text and severity
/// on a machine that serves a network and on one that serves nothing.
#[test]
fn one_machine_s_exposure_neither_raises_nor_changes_the_project_s_finding() {
    let one = administrators(&["ada"]);
    let blocks = format!("{}{one}", site_of(300));
    let serving = sole_owner(&read_gw(&blocks, true)).expect("raised");
    let quiet = sole_owner(&read_gw(&blocks, false)).expect("raised");
    assert_eq!(serving.text, quiet.text);
    assert_eq!(serving.severity, quiet.severity);
}

/// Verifies: REQ-IDENTITY-104. Technique: partition. Oracle: specification.
///
/// A class's machines are its people's, counted as people (Q-617): a school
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
/// draws it.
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
            let config = read_gw(&format!("{}{listed}", site_of(people)), false);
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
    let config = read_gw(&format!("{}{listed}", site_of(300)), false);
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
            let config = read_gw(&format!("{}{listed}", site_of(10)), false);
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
    let config = read_gw(&format!("{}{five}", site_of(20)), false);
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
    let acknowledged = read_gw(&format!("{}{five}{acknowledgement}", site_of(20)), false);
    assert!(held_by(&acknowledged, MANY).is_none());
    let six = administrators(&["ada", "bert", "carl", "dora", "erin", "fynn"]);
    let grown = read_gw(&format!("{}{six}{acknowledgement}", site_of(20)), false);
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
    // Admitted, nothing is said of anyone.
    let two = read_gw(
        &format!("{}{}", site_of(4), administrators(&["ada", "bert"])),
        false,
    );
    assert!(
        atomos_config::warnings::of_the_configuration(&two.clone().into())
            .iter()
            .all(|warning| warning.id() != "administrator-not-admitted")
    );
}

/// Verifies: REQ-PLANE-10. Technique: state-transition. Oracle: specification.
///
/// State transition from one administrator to several and through a plane
/// and back (D-20261227-1526-31, D-20261228-0305-4): one owner; a second
/// owner admitted by the first, the project still an image project, the
/// machine serving a network or not (D-20261229-2348-3); its plane written
/// on that machine, which makes it managed; and the plane taken away, an
/// image project again.
/// At every step the owners are the same persons with the same keys -- the
/// first never loses hers, and no step asks anyone to leave -- and every
/// machine takes a version signed by any of them.
#[test]
fn administrators_stay_whole_from_one_to_several_through_a_plane_and_back() {
    let two = administrators(&["ada", "bert"]);
    let (one, _) = two.split_once("  - name: bert").expect("bert's entry");
    let read = |listed: &str, serving: bool| read_gw(&format!("{}{listed}", site_of(4)), serving);
    let image = plane::Management::Image(plane::Unmanaged::Untriggered);
    let owners_of = |config: &Config| -> Vec<(String, String)> {
        let published = config.published.as_ref().expect("signed versions");
        published
            .administrators
            .iter()
            .map(|owner| (owner.name.clone(), owner.key.fingerprint()))
            .collect()
    };
    let alone = read(one, false);
    assert_eq!(alone.management, image);
    let ada = owners_of(&alone);
    assert_eq!(ada.len(), 1);
    let several = read(&two, true);
    assert_eq!(several.management, image);
    let both = owners_of(&several);
    assert_eq!(both[0], ada[0], "ada keeps her key");
    assert_eq!(both.len(), 2);
    let managed = read(&format!("{two}plane: gw\n"), true);
    assert!(
        matches!(managed.management, plane::Management::Plane { .. }),
        "{:?}",
        managed.management
    );
    assert_eq!(owners_of(&managed), both);
    let back = read(&two, true);
    assert_eq!(back.management, image);
    assert_eq!(owners_of(&back), both);
    for config in [&alone, &several, &managed, &back] {
        assert!(
            atomos_config::warnings::of_the_configuration(&config.clone().into())
                .iter()
                .all(|warning| warning.id() != "administrator-not-admitted")
        );
    }
}
