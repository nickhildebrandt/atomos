// SPDX-License-Identifier: Apache-2.0

//! A reading becomes a verdict only by `judge`: a value read within its
//! rule's bounds is the rule's to judge, and every other reading is judged
//! the same way for every item -- unknown with its cause, or absent with
//! where to look.

mod common;

use std::borrow::Cow;
use std::time::Duration;

use atomos_catalogue::Entry;
use atomos_catalogue::runtime::entries::POOL_HEALTH;
use atomos_catalogue::runtime::{self, Check, Observed};
use atomos_catalogue::status::Verdict;
use atomos_status::{
    Absence, Assessment, Cause, Fact, Freshness, Reading, Rule, Stated, Unreadable, Value, judge,
};

use common::{Dated, ENTRY, FRESHNESS, REMEDY, Told, ago, now};

fn used() -> Vec<Fact> {
    vec![Fact {
        term: "used".into(),
        value: Value::Ratio {
            part: 83,
            whole: 100,
        },
    }]
}

/// Verifies: REQ-STATUS-3. Technique: partition. Oracle: specification.
///
/// A value read within its bounds is judged by its rule, every verdict the
/// rule gives kept, with its facts, its moments, its entry and what to do.
#[test]
fn a_value_read_within_its_bounds_is_judged_by_its_rule() {
    let told = ago(3_600);
    for verdict in Verdict::ALL {
        let reading = Reading::Read {
            value: used(),
            at: ago(60),
            as_of: Some(told),
        };
        let judged = judge(&reading, &Told(verdict), now());
        assert_eq!(judged.verdict(), Some(verdict));
        assert_eq!(
            judged.assessment(),
            &Assessment::Judged {
                verdict,
                facts: used(),
                at: ago(60),
                as_of: Some(told),
            }
        );
        assert_eq!(judged.entry(), Some(&ENTRY));
        assert_eq!(judged.remedy(), verdict.is_problem().then_some(REMEDY));
        assert_eq!(judged.stated(), None, "its rule judges no states");
    }
}

/// Verifies: REQ-STATUS-3. Technique: partition, boundary. Oracle: specification.
///
/// Whatever the rule would say -- here, fine -- a source unreadable for
/// its own cause or for the agent's silence, a value read a second past
/// its bound, a value said to be read after the moment it is judged at,
/// and a told fact a second past its bound, told as of a moment still to
/// come, or told as of no moment where its rule bounds it, are unknown, each said with its cause and its entry's remedy
/// for an unknown.
#[test]
fn whatever_was_not_read_within_its_bounds_is_unknown_with_its_cause() {
    let unreadable = Unreadable::Source {
        why: "permission denied".to_owned(),
    };
    let cases = [
        (
            Reading::Unreadable(unreadable.clone()),
            Cause::Unreadable(unreadable),
        ),
        (
            Reading::Unreadable(Unreadable::Agent),
            Cause::Unreadable(Unreadable::Agent),
        ),
        (
            Reading::Read {
                value: used(),
                at: ago(61),
                as_of: None,
            },
            Cause::Stale { at: ago(61) },
        ),
        (
            Reading::Read {
                value: used(),
                at: ago(-1),
                as_of: None,
            },
            Cause::Ahead { at: ago(-1) },
        ),
        (
            Reading::Read {
                value: used(),
                at: ago(0),
                as_of: Some(ago(86_401)),
            },
            Cause::Expired { as_of: ago(86_401) },
        ),
        (
            Reading::Read {
                value: used(),
                at: ago(0),
                as_of: Some(ago(-1)),
            },
            Cause::Expired { as_of: ago(-1) },
        ),
        (
            Reading::Read {
                value: used(),
                at: ago(0),
                as_of: None,
            },
            Cause::Undated,
        ),
    ];
    for (reading, cause) in cases {
        let judged = judge(&reading, &Dated(Verdict::Fine), now());
        assert_eq!(judged.verdict(), Some(Verdict::Unknown), "{reading:?}");
        assert_eq!(judged.assessment(), &Assessment::Unknown(cause));
        assert_eq!(judged.remedy(), Some(REMEDY));
    }
}

/// Verifies: REQ-STATUS-3. Technique: boundary. Oracle: specification.
///
/// At its bounds exactly a value and a told fact are still judged.
#[test]
fn a_value_at_its_bounds_exactly_is_still_judged() {
    let reading = Reading::Read {
        value: used(),
        at: ago(60),
        as_of: Some(ago(86_400)),
    };
    assert_eq!(
        judge(&reading, &Dated(Verdict::Warning), now()).verdict(),
        Some(Verdict::Warning)
    );
}

/// Verifies: REQ-STATUS-4. Technique: partition. Oracle: specification.
///
/// What the machine cannot know has no verdict and nothing to do: it is
/// said with why and where to look.
#[test]
fn what_the_machine_cannot_know_has_no_verdict_and_says_where_to_look() {
    let absence = Absence {
        because: "the restore is tested where the copies are".into(),
        look: "atomos status on the hub".to_owned(),
    };
    let judged = judge(
        &Reading::<Vec<Fact>>::Absent(absence.clone()),
        &Told(Verdict::Fault),
        now(),
    );
    assert_eq!(judged.verdict(), None);
    assert_eq!(judged.assessment(), &Assessment::Absent(absence));
    assert_eq!(judged.remedy(), None);
}

/// Verifies: REQ-STATUS-3. Technique: partition. Oracle: specification.
///
/// A fact that is only said is fine where it was read within its bound,
/// belongs to no entry and asks nothing; past its bound it is unknown, as
/// any other; with no bound on what it was told, any moment it was told as
/// of stands.
#[test]
fn a_fact_only_said_is_fine_where_it_was_read_and_unknown_where_it_was_not() {
    let stated = Stated {
        freshness: Freshness {
            read_within: Duration::from_mins(1),
            told_within: None,
        },
    };
    let fresh = Reading::Read {
        value: used(),
        at: ago(1),
        as_of: Some(ago(10_000_000)),
    };
    let judged = judge(&fresh, &stated, now());
    assert_eq!(judged.verdict(), Some(Verdict::Fine));
    assert_eq!(judged.entry(), None);
    assert_eq!(judged.remedy(), None);
    let stale = Reading::Read {
        value: used(),
        at: ago(61),
        as_of: None,
    };
    assert_eq!(
        judge(&stale, &stated, now()).verdict(),
        Some(Verdict::Unknown)
    );
}

/// The check of a pool's health, the runtime catalogue's own: judged by
/// its state's word.
struct PoolHealth;

impl Rule<Vec<Fact>> for PoolHealth {
    fn verdict(&self, value: &Vec<Fact>) -> Verdict {
        match self.state(value) {
            Some(word) => pool_check().judge(&Observed::State(word)),
            None => Verdict::Unknown,
        }
    }

    fn freshness(&self) -> Freshness {
        FRESHNESS
    }

    fn entry(&self) -> Option<&'static Entry> {
        Some(&POOL_HEALTH)
    }

    fn state(&self, value: &Vec<Fact>) -> Option<&'static str> {
        value.iter().find_map(|fact| match fact.value {
            Value::Word(Cow::Borrowed(word)) => Some(word),
            _ => None,
        })
    }
}

/// The pool's check and its states, as the catalogue holds them.
fn pool_check() -> &'static Check {
    POOL_HEALTH
        .check()
        .expect("the pool's health is a runtime check")
}

/// What the catalogue says to do about a pool in the state `word`, from
/// its table of states.
fn said_of(word: &str) -> Option<runtime::Action> {
    let runtime::Rule::States(states) = &pool_check().rule else {
        panic!("a pool's health is judged by its states");
    };
    states
        .states
        .iter()
        .find(|state| state.word == word)
        .and_then(|state| state.remedy)
}

/// Verifies: REQ-STATUS-11. Technique: partition. Oracle: specification
/// -- the catalogue's table of a pool's states.
///
/// A judgement holds its entry, its verdict and the state its source was
/// read in, never a text: what to do is asked of the check the catalogue's
/// entry holds, for that verdict and that state -- two faults of one pool
/// mended apart -- a word its states do not name said with their own text,
/// and for an unreadable source, the check's text for it.
#[test]
fn what_to_do_is_asked_of_the_entry_for_the_state_the_source_was_read_in() {
    let in_state = |word: &'static str| Reading::Read {
        value: vec![Fact {
            term: "state".into(),
            value: Value::Word(word.into()),
        }],
        at: ago(1),
        as_of: None,
    };
    let faulted = judge(&in_state("FAULTED"), &PoolHealth, now());
    assert_eq!(faulted.verdict(), Some(Verdict::Fault));
    assert_eq!(faulted.state(), Some("FAULTED"));
    assert_eq!(
        faulted.stated().map(|meant| (meant.source, meant.word)),
        Some(("ZFS", "FAULTED"))
    );
    assert_eq!(faulted.remedy(), said_of("FAULTED"));
    let suspended = judge(&in_state("SUSPENDED"), &PoolHealth, now());
    assert_eq!(suspended.remedy(), said_of("SUSPENDED"));
    assert!(suspended.remedy().is_some());
    assert_ne!(suspended.remedy(), faulted.remedy());
    assert_eq!(
        judge(&in_state("ONLINE"), &PoolHealth, now()).remedy(),
        None
    );
    let runtime::Rule::States(states) = &pool_check().rule else {
        panic!("a pool's health is judged by its states");
    };
    let unlisted = judge(&in_state("online"), &PoolHealth, now());
    assert_eq!(unlisted.verdict(), Some(Verdict::Unknown));
    assert_eq!(unlisted.remedy(), Some(states.unlisted));
    assert_eq!(
        unlisted.stated().map(|meant| meant.to_string()).as_deref(),
        Some("a word atomos does not know (ZFS: online)")
    );
    let unreadable = judge(
        &Reading::Unreadable(Unreadable::Source {
            why: "permission denied".to_owned(),
        }),
        &PoolHealth,
        now(),
    );
    assert_eq!(unreadable.state(), None);
    assert_eq!(unreadable.stated(), None);
    assert_eq!(unreadable.remedy(), Some(pool_check().unreadable));
    assert_ne!(unreadable.remedy(), unlisted.remedy());
}

/// Verifies: the review of outputforms, finding 2 (decision 0028,
/// 2026-12-28). Technique: boundary -- the narrowest terminal and a wide
/// one. Oracle: the command a check's remedy names, the pool's own
/// identifier in place of its pattern.
///
/// What to do names the command to run apart from its text: on a line of
/// its own a step in, whole at any width, the item it is about named as
/// this page names it -- never a placeholder a shell takes for a
/// redirection.
#[test]
fn an_item_s_page_lays_the_command_to_run_whole_under_what_to_do() {
    let id = atomos_status::table::ItemId::read("storage.pool.tank").expect("the pool");
    let faulted = Reading::Read {
        value: used(),
        at: ago(5),
        as_of: None,
    };
    let unread = Reading::Unreadable(Unreadable::Source {
        why: "permission denied".to_owned(),
    });
    // A fault names its own item; a source not read names every pool, a
    // command of no item's pattern, as the check writes it.
    for (reading, command) in [
        (&faulted, "      inspect storage.pool.tank"),
        (&unread, "      inspect storage"),
    ] {
        let status = atomos_status::Status {
            via: atomos_status::Via::Here,
            machine: "store".to_owned(),
            version: "20261216T0200Z".to_owned(),
            tier: atomos_status::Tier::Root,
            at: now(),
            agent: atomos_status::Agent::Answered,
            items: vec![atomos_status::Item::new(
                id.clone(),
                judge(reading, &Commanding(Verdict::Fault), now()),
            )],
        };
        pages_name(&status, &id, command);
    }
}

/// A check of a pool whose remedies name a command to run: by its item's
/// pattern at a fault, by none where its source was not read. No check of
/// the catalogue names a command by its pattern today; the page lays every
/// command the same.
static COMMANDING: Entry = Entry {
    id: "test-commanding",
    category: atomos_catalogue::Category::Reliability,
    kind: atomos_catalogue::Kind::Operational,
    known: atomos_catalogue::Known::Operation,
    subject: Some("pool"),
    title: "The tests' check that names a command",
    impact: None,
    explanation: atomos_catalogue::Explanation::Check(&COMMANDING_CHECK),
    message_id: None,
};

/// [`COMMANDING`]'s check.
static COMMANDING_CHECK: Check = Check {
    item: "storage.pool.<pool>",
    evaluator: "none: a test tells the verdict",
    inputs: &[],
    rule: runtime::Rule::Bounds(&COMMANDING_BOUNDS),
    explanation: "The tests' check, whose verdict a test tells.",
    unreadable: runtime::Action::run(
        "The pool's state was not read: this names every pool.",
        "inspect storage",
    ),
};

/// [`COMMANDING`]'s bounds: a fault names the pool's own command.
static COMMANDING_BOUNDS: runtime::Threshold = runtime::Threshold {
    name: "test-commanding",
    quantity: "what a test tells",
    measure: runtime::Measure::Count,
    worse: runtime::Worse::Higher,
    notice: None,
    warning: None,
    fault: Some(runtime::Bound {
        at: runtime::Exact::whole(1),
        remedy: runtime::Action::run(
            "The pool is faulted: this names the disks that are missing.",
            "inspect storage.pool.<pool>",
        ),
    }),
    window: "as told",
    source: "the tests",
    vectors: &[],
    readers: &[],
};

/// The check [`COMMANDING`] is, giving the verdict it is told.
struct Commanding(Verdict);

impl Rule<Vec<Fact>> for Commanding {
    fn verdict(&self, _value: &Vec<Fact>) -> Verdict {
        self.0
    }

    fn freshness(&self) -> Freshness {
        FRESHNESS
    }

    fn entry(&self) -> Option<&'static Entry> {
        Some(&COMMANDING)
    }

    fn state(&self, _value: &Vec<Fact>) -> Option<&'static str> {
        None
    }
}

/// What [`an_item_s_page_lays_the_command_to_run_whole_under_what_to_do`]
/// holds of the page of `id` in `status`: `command` alone, whole, at forty
/// and at a hundred and twenty columns, and what is said around it inside
/// the terminal.
fn pages_name(status: &atomos_status::Status, id: &atomos_status::table::ItemId, command: &str) {
    for columns in [40, 120] {
        let page = atomos_status::item_page(status, id, columns).expect("the pool's page");
        let commands: Vec<&str> = page
            .lines()
            .filter(|line| line.contains("inspect"))
            .collect();
        assert_eq!(commands, [command], "{columns} columns:\n{page}");
        let what = page.find("What to do:").expect("what to do");
        assert!(
            page[what..]
                .lines()
                .filter(|line| !line.contains("inspect"))
                .all(|line| line.len() <= columns),
            "{columns} columns:\n{page}"
        );
    }
}
