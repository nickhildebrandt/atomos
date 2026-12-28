// SPDX-License-Identifier: Apache-2.0

//! "All well." exactly where the agent answered and every item this
//! machine can know was read and judged fine or notice -- whoever reads:
//! every verdict is anyone's, so a person's "All well." is reachable and
//! honest. The first page's summary line, the JSON's `all_well` and the
//! exit code say the same; a value is never shown above its tier, a
//! verdict always. Held over any number of items, every kind of reading,
//! both tiers of value and of caller, and the agent answering or not,
//! against an oracle written from decision 0302's rules, not from the code;
//! and exhaustively over every pair of items (the study statusview's
//! 5,488-case test of three items, its seed).

mod common;

use atomos_catalogue::status::{Category, Verdict};
use atomos_status::table::{ALL, HEALTH_UNITS, ItemId, Spec};
use atomos_status::{
    Absence, Agent, Detail, Fact, Item, Reading, SHORT_FORM, Status, Summary, Tier, Unreadable,
    Value, Via, category_page, first_page, item_page, json, judge, wire,
};
use proptest::prelude::Strategy;

use common::{Dated, ago, now};

/// What a reading of an item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Read within its bounds and judged so.
    Read(Verdict),
    /// Read longer ago than its rule allows.
    Stale,
    /// Said to be read after now.
    Ahead,
    /// Told as of a moment past its bound.
    Expired,
    /// Told without the moment it holds as of.
    Undated,
    /// Its source unreadable.
    Unreadable,
    /// Unknown because the agent did not answer: a cause of its own where
    /// the agent answered all the same.
    Agent,
    /// Not this machine's to know.
    Absent,
}

/// The first page's headings, as a person reads them.
const HEADINGS: [&str; 16] = [
    "Machine",
    "Image",
    "Update",
    "Project",
    "Health",
    "Services",
    "Network",
    "Time",
    "Security",
    "Storage",
    "Backup",
    "Applications",
    "People",
    "Hardware",
    "Messages",
    "Build",
];

const KINDS: [Kind; 12] = [
    Kind::Read(Verdict::Fine),
    Kind::Read(Verdict::Notice),
    Kind::Read(Verdict::Warning),
    Kind::Read(Verdict::Unknown),
    Kind::Read(Verdict::Fault),
    Kind::Stale,
    Kind::Ahead,
    Kind::Expired,
    Kind::Undated,
    Kind::Unreadable,
    Kind::Agent,
    Kind::Absent,
];

/// The text that stands for item `n`'s values, which a caller below their
/// tier must never be shown.
fn secret(n: usize) -> String {
    format!("secret{n}x")
}

/// The name of item `n`'s subject, a value of its row's tier: a caller
/// below it is never shown it, but where they name it themselves.
fn subject(n: usize) -> String {
    format!("name{n}x")
}

/// The text of item `n`'s detail for root, which only root is ever shown.
fn detail(n: usize) -> String {
    format!("detail{n}x")
}

/// The subject's name of what depends on item `n`: what depends on an
/// item is root's, whatever the tier of the row it is of.
fn dependent(n: usize) -> String {
    format!("dependent{n}x")
}

/// Item `n` of row `spec` with a reading of `kind`: its facts are
/// `secret(n)`, its subject's name `subject(n)`, its detail for root
/// `detail(n)`.
fn make(n: usize, spec: &'static Spec, kind: Kind) -> Item {
    let facts = vec![Fact {
        term: "value".into(),
        value: Value::Name(secret(n)),
    }];
    let read = |at, as_of| Reading::Read {
        value: facts.clone(),
        at,
        as_of,
    };
    let (reading, verdict) = match kind {
        Kind::Read(verdict) => (read(ago(1), None), verdict),
        Kind::Stale => (read(ago(61), None), Verdict::Fine),
        Kind::Ahead => (read(ago(-61), None), Verdict::Fine),
        Kind::Expired | Kind::Undated => {
            let as_of = (kind == Kind::Expired).then(|| ago(90_000));
            let judged = judge(&read(ago(1), as_of), &Dated(Verdict::Fine), now());
            return with_detail(n, Item::new(common::id(spec, &subject(n)), judged));
        }
        Kind::Unreadable => (
            Reading::Unreadable(Unreadable::Source { why: secret(n) }),
            Verdict::Fine,
        ),
        Kind::Agent => (Reading::Unreadable(Unreadable::Agent), Verdict::Fine),
        Kind::Absent => (
            Reading::Absent(Absence {
                because: "it is known elsewhere".into(),
                look: secret(n),
            }),
            Verdict::Fine,
        ),
    };
    with_detail(n, common::item(spec, &subject(n), &reading, verdict))
}

/// Item `n` with a detail for root, `detail(n)`, and a unit that depends
/// on it, `dependent(n)`.
fn with_detail(n: usize, item: Item) -> Item {
    item.with_details(vec![Detail {
        fact: Fact {
            term: "detail".into(),
            value: Value::Name(detail(n)),
        },
        tier: Tier::Root,
    }])
    .with_dependents(vec![
        ItemId::about(&HEALTH_UNITS, &dependent(n)).expect("a unit"),
    ])
}

/// The oracle of "All well.", from the rule: the agent answered, and every
/// item was read within its bounds and judged fine or notice, or is not
/// this machine's to know.
fn expected_all_well(kinds: &[Kind], answered: bool) -> bool {
    answered
        && kinds.iter().all(|kind| {
            matches!(
                kind,
                Kind::Read(Verdict::Fine | Verdict::Notice) | Kind::Absent
            )
        })
}

/// The oracle of the exit code, decision 0302's table, the first that
/// applies: a fault 4; the agent silent 1; any unknown 3 -- an item that
/// waits for an agent that answered is unknown for a cause of its own;
/// else 0.
fn expected_exit(kinds: &[Kind], answered: bool) -> u8 {
    let unknown = |kind: &Kind| {
        matches!(
            kind,
            Kind::Read(Verdict::Unknown)
                | Kind::Stale
                | Kind::Ahead
                | Kind::Expired
                | Kind::Undated
                | Kind::Unreadable
                | Kind::Agent
        )
    };
    if kinds.contains(&Kind::Read(Verdict::Fault)) {
        4
    } else if !answered {
        1
    } else if kinds.iter().any(unknown) {
        3
    } else {
        0
    }
}

/// Who answered, and from where: a machine's name, and the computer that
/// received its report, where it answered by one.
#[derive(Debug, Clone)]
struct Answerer {
    machine: String,
    via: Via,
}

impl Answerer {
    fn here() -> Self {
        Self {
            machine: "machine".to_owned(),
            via: Via::Here,
        }
    }
}

/// Checks one status against the oracles, for both tiers of caller.
fn holds(chosen: &[(&'static Spec, Kind)], answered: bool, who: &Answerer) {
    let kinds: Vec<Kind> = chosen.iter().map(|(_, kind)| *kind).collect();
    for tier in [Tier::Anyone, Tier::Root] {
        let status = Status {
            machine: who.machine.clone(),
            version: "20261226t0000z".to_owned(),
            via: who.via.clone(),
            tier,
            at: now(),
            agent: if answered {
                Agent::Answered
            } else {
                Agent::Silent { since: None }
            },
            items: chosen
                .iter()
                .enumerate()
                .map(|(n, (spec, kind))| make(n, spec, *kind))
                .collect(),
        };
        let summary = Summary::of(&status);
        assert_eq!(summary.all_well(), expected_all_well(&kinds, answered));
        assert_eq!(summary.exit_code(), expected_exit(&kinds, answered));
        for columns in [80, 120] {
            let page = first_page(&status, columns);
            assert_eq!(
                page.lines().any(|line| line.starts_with("All well.")),
                summary.all_well(),
                "{page}"
            );
            assert!(
                page.lines().all(|line| line.chars().count() <= columns),
                "{page}"
            );
            if columns == 80 {
                assert!(page.lines().count() <= 24, "{page}");
                for line in page.lines().filter(|line| {
                    HEADINGS
                        .iter()
                        .any(|heading| line.get(2..15) == Some(&format!("{heading:<12} ")))
                }) {
                    let text: String = line.chars().skip(15).collect();
                    let short = text.split(" (+").next().unwrap_or_default();
                    assert!(short.chars().count() <= SHORT_FORM, "{line}");
                }
            }
            let categories: Vec<String> = Category::ALL
                .iter()
                .map(|category| category_page(&status, *category, columns))
                .collect();
            for (n, (spec, _)) in chosen.iter().enumerate() {
                let item = item_page(&status, status.items[n].id(), columns).expect("its page");
                if tier < spec.tier {
                    // Of an item the caller does not see, not even how
                    // much more there is.
                    assert!(!item.contains("Depends on it"), "{item}");
                    assert!(!item.contains("more for root"), "{item}");
                }
                for text in kept(n, spec, tier) {
                    // A caller below the tier is answered the name they gave.
                    if text != subject(n) {
                        assert!(!item.contains(&text), "{item}");
                    }
                    assert!(!page.contains(&text), "{page}");
                    for category in &categories {
                        assert!(!category.contains(&text), "{category}");
                    }
                }
            }
        }
        holds_in_json(&status, chosen, summary);
        holds_on_the_wire(&status);
    }
}

/// Checks that a status's view, as the agent answers it, reads back as the
/// status its caller is told: written again it is the same view, and every
/// page of it is the page the agent's own status gives.
fn holds_on_the_wire(status: &Status) {
    let view = wire::view(status).expect("the view");
    let back = wire::read(view.clone(), common::entries).expect("the view read back");
    assert_eq!(wire::view(&back).expect("the view again"), view);
    assert_eq!(Summary::of(&back), Summary::of(status));
    for columns in [80, 120] {
        assert_eq!(first_page(&back, columns), first_page(status, columns));
        for category in Category::ALL {
            assert_eq!(
                category_page(&back, category, columns),
                category_page(status, category, columns)
            );
        }
        // An item whose subject the tier does not see is named by its row
        // alone, which says no more of it than the first page.
        for (agent_s, caller_s) in status
            .items
            .iter()
            .zip(&back.items)
            .filter(|(item, _)| item.seen_by(status.tier))
        {
            assert_eq!(
                item_page(&back, caller_s.id(), columns),
                item_page(status, agent_s.id(), columns)
            );
        }
    }
}

/// What a caller of `tier` must never be shown of item `n` of row `spec`.
fn kept(n: usize, spec: &Spec, tier: Tier) -> Vec<String> {
    let mut kept = Vec::new();
    if tier < spec.tier {
        kept.extend([secret(n), subject(n)]);
    }
    if tier < Tier::Root {
        kept.extend([detail(n), dependent(n)]);
    }
    kept
}

/// Checks a status's JSON against the oracles and the page's summary.
fn holds_in_json(status: &Status, chosen: &[(&'static Spec, Kind)], summary: Summary) {
    let tier = status.tier;
    let written = json(status).expect("the JSON");
    let answer: atomos_json::Value = atomos_json::from_str(&written).expect("JSON");
    let result = &answer["result"];
    assert_eq!(result["summary"]["all_well"], summary.all_well());
    assert_eq!(result["summary"]["exit_code"], summary.exit_code());
    let items = result["items"].as_array().expect("the items");
    assert_eq!(items.len(), chosen.len());
    for (n, ((spec, kind), item)) in chosen.iter().zip(items).enumerate() {
        let verdict = match kind {
            Kind::Read(verdict) => Some(verdict.word()),
            Kind::Absent => None,
            _ => Some("unknown"),
        };
        assert_eq!(item["verdict"].as_str(), verdict);
        let text = item.to_string();
        for kept in kept(n, spec, tier) {
            assert!(!text.contains(&kept), "{text}");
        }
        if tier < spec.tier {
            assert_eq!(item["value_for"], "root");
        }
        // How much of an item is root's is itself told only of an
        // item the caller sees; of one they do not, nothing is.
        let (details, dependents) = if tier < spec.tier {
            (None, None)
        } else if tier < Tier::Root {
            (Some(1), Some(1))
        } else {
            (Some(0), None)
        };
        assert_eq!(item["details_withheld"].as_u64(), details, "{text}");
        assert_eq!(item["dependents_withheld"].as_u64(), dependents, "{text}");
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-STATUS-5, REQ-STATUS-6, REQ-STATUS-7, REQ-STATUS-8, REQ-STATUS-9, REQ-STATUS-12, REQ-STATUS-16. Technique: property. Oracle: specification.
    ///
    /// Any number of items of any rows, every kind of reading, both tiers
    /// of caller, the agent answering or not.
    #[test]
    fn all_well_holds_exactly_where_everything_was_read_and_fine_whoever_reads(
        chosen in proptest::collection::vec(
            (0..ALL.len(), proptest::sample::select(KINDS.to_vec())).prop_map(|(row, kind)| (ALL[row], kind)),
            0..20,
        ),
        answered in proptest::bool::ANY,
        machine in "[a-z0-9-]{1,63}",
        received_on in proptest::option::of("[a-z0-9-]{1,63}"),
    ) {
        let via = match received_on {
            Some(on) => Via::Report { on },
            None => Via::Here,
        };
        holds(&chosen, answered, &Answerer { machine, via });
    }
}

/// Verifies: REQ-STATUS-5, REQ-STATUS-6, REQ-STATUS-7. Technique: exhaustive. Oracle: specification.
///
/// Every pair of readings, each of a row anyone sees and of a row only root
/// sees, for both tiers of caller and the agent answering or not: the
/// study's exhaustive test of three items, over two.
#[test]
fn every_pair_of_readings_and_tiers_comes_to_what_the_rules_say() {
    let anyone = ALL
        .iter()
        .copied()
        .find(|spec| spec.tier == Tier::Anyone && spec.subject.is_some())
        .expect("a row anyone sees");
    let root = ALL
        .iter()
        .copied()
        .find(|spec| spec.tier == Tier::Root && spec.subject.is_some())
        .expect("a row root sees");
    let mut cases = 0;
    for first in KINDS {
        for second in KINDS {
            for (one, other) in [
                (anyone, root),
                (root, anyone),
                (anyone, anyone),
                (root, root),
            ] {
                for answered in [true, false] {
                    holds(
                        &[(one, first), (other, second)],
                        answered,
                        &Answerer::here(),
                    );
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 12 * 12 * 4 * 2);
}

/// Verifies: REQ-STATUS-6, REQ-STATUS-7. Technique: boundary. Oracle: specification.
///
/// A status of no items: all well, exit 0, where the agent answered; no
/// verdict and exit 1 where it did not.
#[test]
fn a_status_of_no_items_is_all_well_only_where_the_agent_answered() {
    holds(&[], true, &Answerer::here());
    holds(&[], false, &Answerer::here());
}
