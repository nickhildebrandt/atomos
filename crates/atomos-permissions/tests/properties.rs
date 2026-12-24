// SPDX-License-Identifier: Apache-2.0

//! The model held to any input (§7): a table and a history read back as
//! themselves and refuse any other text without a panic, and the decision
//! keeps its invariants whatever the tables hold -- nothing beyond what was
//! asked, nothing by the project for what the person alone grants, no
//! prompt for a service, and the person's word kept as said.

use atomos_permissions::decision::{
    Narrowing, Outcome, Reply, Source, Tables, Verdict, decide, narrowed, replied,
};
use atomos_permissions::history::{History, RECORDS, Record, WINDOW};
use atomos_permissions::once::Once;
use atomos_permissions::resource::{Access, Resource};
use atomos_permissions::subject::{Kind, Subject};
use atomos_permissions::table::{Answer, Coarsenable, Key, Machine, Origin, Refused, Table};
use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

fn any_machine() -> impl Strategy<Value = Machine> {
    prop_oneof![Just(Machine::WithPersons), Just(Machine::WithoutPerson)]
}

fn any_subject() -> impl Strategy<Value = Subject> {
    let named = prop_oneof![
        "[a-z][a-z0-9_]{0,6}\\.[A-Za-z][A-Za-z0-9_-]{0,8}".prop_map(|name| (Kind::App, name)),
        "[a-z][a-z0-9-]{0,8}\\.service".prop_map(|name| (Kind::Service, name)),
    ]
    .prop_map(|(kind, name)| Subject::new(kind, &name).expect("a subject"));
    let unit = ("(run-)?[a-z][a-z0-9-]{0,8}\\.service", proptest::bool::ANY)
        .prop_map(|(name, transient)| Subject::unit(&name, transient).expect("a unit"));
    prop_oneof![named, unit, any_executable()]
}

/// A program at any path the kernel may name, linked or not: its parts of
/// any bytes but `/` and NUL.
fn any_executable() -> impl Strategy<Value = Subject> {
    let part = proptest::collection::vec(proptest::num::u8::ANY, 0..4).prop_map(|bytes| {
        let mut part = vec![b'p'];
        part.extend(bytes.into_iter().filter(|byte| *byte != b'/' && *byte != 0));
        part
    });
    (proptest::collection::vec(part, 1..4), proptest::bool::ANY).prop_map(|(parts, deleted)| {
        let mut path = Vec::new();
        for part in parts {
            path.push(b'/');
            path.extend(part);
        }
        if deleted {
            path.extend_from_slice(b" (deleted)");
        }
        Subject::executable(&path).expect("an executable")
    })
}

fn any_resource() -> impl Strategy<Value = Resource> {
    (0..Resource::ALL.len()).prop_map(|index| Resource::ALL[index])
}

fn any_access() -> impl Strategy<Value = Access> {
    prop_oneof![Just(Access::Approximate), Just(Access::Whole)]
}

fn any_key() -> impl Strategy<Value = Key> {
    (
        any_subject(),
        any_resource(),
        "[a-z][a-z0-9]{0,5}\\.[A-Z][a-z]{0,5}",
    )
        .prop_map(|(subject, resource, object)| {
            let object = resource.per_object().then(|| {
                if resource == Resource::Secrets {
                    format!("app:{object}")
                } else {
                    object
                }
            });
            Key::new(subject, resource, object).expect("a key")
        })
}

fn any_answer() -> impl Strategy<Value = Answer> {
    (0..Answer::ALL.len()).prop_map(|index| Answer::ALL[index])
}

/// A table of `origin` with whatever of `grants` it takes.
fn table_of(origin: Origin, grants: Vec<(Key, Answer)>) -> Table {
    let mut table = Table::new(origin);
    for (key, answer) in grants {
        let _refused = table.set(key, answer);
    }
    table
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_table_written_reads_back_as_itself(
        grants in proptest::collection::vec((any_key(), any_answer()), 0..24),
        project in proptest::bool::ANY,
        machine in any_machine(),
    ) {
        let origin = if project { Origin::Project(machine) } else { Origin::Person };
        let table = table_of(origin, grants);
        let written = table.written();
        prop_assert_eq!(Table::read(written.as_bytes(), origin), Ok(table));
    }

    #[test]
    fn any_text_is_a_table_or_refused_and_what_reads_is_its_one_text(
        input in proptest::collection::vec(proptest::num::u8::ANY, 0..256),
    ) {
        for origin in [
            Origin::Project(Machine::WithPersons),
            Origin::Project(Machine::WithoutPerson),
            Origin::Person,
        ] {
            if let Ok(table) = Table::read(&input, origin) {
                let written = table.written();
                prop_assert_eq!(written.as_bytes(), &input[..]);
            }
        }
    }

    #[test]
    fn a_table_s_line_altered_is_read_or_refused_never_misread(
        grants in proptest::collection::vec((any_key(), any_answer()), 1..8),
        at in proptest::num::usize::ANY,
        byte in proptest::num::u8::ANY,
    ) {
        let table = table_of(Origin::Person, grants);
        let mut text = table.written().into_bytes();
        let at = at % text.len().max(1);
        if let Some(place) = text.get_mut(at) {
            *place = byte;
        }
        if let Ok(read) = Table::read(&text, Origin::Person) {
            prop_assert_eq!(read.written().into_bytes(), text);
        }
    }

    #[test]
    fn nothing_is_granted_beyond_what_was_asked_or_by_the_project_to_the_person_s_own(
        project in proptest::collection::vec((any_key(), any_answer()), 0..12),
        machine in any_machine(),
        person in proptest::collection::vec((any_key(), any_answer()), 0..12),
        once in proptest::collection::vec((any_key(), 0_u64..3, any_access()), 0..6),
        key in any_key(),
        instance in 0_u64..3,
        asked in any_access(),
    ) {
        let project = table_of(Origin::Project(machine), project);
        let person = table_of(Origin::Person, person);
        let mut held = Once::new();
        let mut replies = Table::new(Origin::Person);
        for (key, instance, access) in once {
            let _refused = replied(&mut replies, &mut held, key, instance, Reply::OnlyThisTime(access));
        }
        let tables = Tables::new(&project, &person, &held).expect("tables of their origins");
        let verdict = decide(tables, &key, instance, asked);
        match verdict {
            Verdict::Granted(access, source) => {
                prop_assert!(access <= key.resource().given(asked));
                prop_assert!(key.resource().coarsens() || access == Access::Whole);
                if source == Source::Project {
                    prop_assert!(!key.subject().consent_only());
                    prop_assert!(project.answer(&key).is_some());
                    if machine == Machine::WithPersons {
                        prop_assert_eq!(key.subject().kind(), Kind::Service);
                        prop_assert!(!key.resource().senses());
                    }
                }
            }
            Verdict::Denied => {}
            Verdict::Ask => {
                prop_assert!(key.subject().asks_the_person());
                prop_assert_eq!(person.answer(&key), None);
                prop_assert_eq!(held.access(&key, instance), None);
            }
        }
        if !key.subject().asks_the_person() {
            prop_assert!(verdict != Verdict::Ask);
            prop_assert!(!matches!(verdict, Verdict::Granted(_, Source::Person | Source::Once)));
        }
        if project.answer(&key).is_none() && person.answer(&key) == Some(Answer::Denied) {
            prop_assert_eq!(verdict, Verdict::Denied);
        }
    }

    #[test]
    fn a_reply_is_decided_as_it_was_given(
        key in any_key(),
        instance in 0_u64..3,
        reply in prop_oneof![
            any_access().prop_map(Reply::Always),
            any_access().prop_map(Reply::OnlyThisTime),
            Just(Reply::Never),
        ],
    ) {
        let project = Table::new(Origin::Project(Machine::WithPersons));
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let kept = replied(&mut person, &mut once, key.clone(), instance, reply);
        let said = match reply {
            Reply::Always(access) | Reply::OnlyThisTime(access) => {
                access == Access::Whole || key.resource().coarsens()
            }
            Reply::Never => true,
        };
        let keepable = key.subject().asks_the_person()
            && said
            && (key.subject().remembered() || matches!(reply, Reply::OnlyThisTime(_)));
        prop_assert_eq!(kept.is_ok(), keepable);
        let tables = Tables::new(&project, &person, &once).expect("tables of their origins");
        let verdict = decide(tables, &key, instance, Access::Whole);
        let expected = match (kept, reply) {
            (Err(_), _) if key.subject().asks_the_person() => Verdict::Ask,
            (Err(_), _) | (Ok(()), Reply::Never) => Verdict::Denied,
            (Ok(()), Reply::Always(access)) => Verdict::Granted(access, Source::Person),
            (Ok(()), Reply::OnlyThisTime(access)) => Verdict::Granted(access, Source::Once),
        };
        prop_assert_eq!(verdict, expected);
        if matches!(reply, Reply::OnlyThisTime(_)) && keepable {
            prop_assert_eq!(decide(tables, &key, instance + 1, Access::Whole), Verdict::Ask);
        }
    }

    /// A narrowing is refused exactly where it would widen, undo the
    /// project's grant or reach a service, and then changes nothing;
    /// otherwise the key is narrowed as said in the person's table and in
    /// every instance's "only this time", and nothing else changes -- a
    /// "never" of a subject nothing names again ending its grants and
    /// saying so ([`Outcome::Ended`]) --; it
    /// never widens what any instance is given, nor lifts a denial, nor
    /// undoes the project's grant; and "approximate" is written only of a
    /// resource that has an approximate form. The key's own answer, its
    /// grants to several instances beside other keys', and a project's
    /// table are drawn, a precise grant of the key in more than half the
    /// cases, and a resource without an approximate form at least as
    /// often as the location (narrowinghole).
    #[test]
    fn narrowing_holds_or_changes_nothing_and_never_widens(
        project in proptest::collection::vec((any_key(), any_answer()), 0..6),
        machine in any_machine(),
        person in proptest::collection::vec((any_key(), any_answer()), 0..12),
        key in prop_oneof![
            any_key(),
            any_key().prop_filter("a resource without an approximate form", |key| {
                !key.resource().coarsens()
            }),
            any_key().prop_map(|key| {
                Key::new(key.subject().clone(), Resource::Location, None).expect("a key")
            }),
        ],
        granted in proptest::option::weighted(0.5, any_answer()),
        answer in prop_oneof![Just(Some(Answer::Precise)), proptest::option::of(any_answer())],
        only_this_time in proptest::collection::vec(
            (proptest::bool::ANY, any_key(), 0_u64..3, any_access()),
            0..6,
        ),
        to in 0_usize..3,
    ) {
        let mut project = table_of(Origin::Project(machine), project);
        if let Some(granted) = granted {
            let _refused = project.set(key.clone(), granted);
        }
        let mut person = table_of(Origin::Person, person);
        if let Some(answer) = answer {
            let _refused = person.set(key.clone(), answer);
        }
        let mut once = Once::new();
        let mut replies = Table::new(Origin::Person);
        for (own, other, instance, access) in only_this_time {
            let held = if own { key.clone() } else { other };
            let reply = Reply::OnlyThisTime(access);
            let _refused = replied(&mut replies, &mut once, held, instance, reply);
        }
        let (person_before, once_before) = (person.clone(), once.clone());
        let verdicts = |person: &Table, once: &Once| {
            let tables = Tables::new(&project, person, once).expect("tables of their origins");
            (0..3).map(|instance| decide(tables, &key, instance, Access::Whole)).collect::<Vec<_>>()
        };
        let before = verdicts(&person, &once);
        let narrowing = match to {
            0 => Narrowing::Ask(key.clone()),
            1 => match Coarsenable::new(key.clone()) {
                Ok(coarsenable) => Narrowing::Approximate(coarsenable),
                Err(refused) => {
                    prop_assert!(!key.resource().coarsens());
                    prop_assert_eq!(
                        refused,
                        Refused::Answer { resource: key.resource(), answer: Answer::Approximate }
                    );
                    return Ok(());
                }
            },
            _ => Narrowing::Never(key.clone()),
        };
        let held = person_before.answer(&key);
        let granted_once = once_before.grants().any(|(granted, _, _)| granted == &key);
        let refused = !key.subject().asks_the_person()
            || (!key.subject().consent_only() && project.answer(&key).is_some())
            || match &narrowing {
                Narrowing::Ask(_) => held == Some(Answer::Denied),
                Narrowing::Approximate(_) => {
                    held == Some(Answer::Denied) || (held.is_none() && !granted_once)
                }
                Narrowing::Never(_) => false,
            };
        let ended = matches!(narrowing, Narrowing::Never(_)) && !key.subject().remembered();
        let result = narrowed(&project, &mut person, &mut once, narrowing.clone());
        let after = verdicts(&person, &once);
        prop_assert_eq!(result.is_err(), refused);
        if let Ok(outcome) = result {
            prop_assert_eq!(outcome, if ended { Outcome::Ended } else { Outcome::Kept });
            let mut expected = person_before.clone();
            match narrowing {
                Narrowing::Ask(_) => {
                    expected.remove(&key);
                }
                Narrowing::Approximate(_) => {
                    if held == Some(Answer::Precise) {
                        expected.set(key.clone(), Answer::Approximate).expect("a location");
                    }
                }
                Narrowing::Never(_) => {
                    if key.subject().remembered() {
                        expected.set(key.clone(), Answer::Denied).expect("a denial kept");
                    }
                }
            }
            prop_assert_eq!(&person, &expected);
            let approximate = matches!(narrowing, Narrowing::Approximate(_));
            let expected: Vec<(Key, u64, Access)> = once_before
                .grants()
                .filter_map(|(granted, instance, access)| match (granted == &key, approximate) {
                    (false, _) => Some((granted.clone(), instance, access)),
                    (true, true) => Some((granted.clone(), instance, Access::Approximate)),
                    (true, false) => None,
                })
                .collect();
            let kept: Vec<(Key, u64, Access)> = once
                .grants()
                .map(|(granted, instance, access)| (granted.clone(), instance, access))
                .collect();
            prop_assert_eq!(kept, expected);
            if ended {
                prop_assert!(after.iter().all(|verdict| *verdict == Verdict::Ask));
            }
        } else {
            prop_assert_eq!(&person, &person_before);
            prop_assert_eq!(&once, &once_before);
        }
        for (was, is) in before.into_iter().zip(after) {
            match (was, is) {
                (Verdict::Denied, is) => prop_assert_eq!(is, Verdict::Denied),
                (Verdict::Ask, is) => prop_assert!(!matches!(is, Verdict::Granted(..))),
                (Verdict::Granted(was, _), Verdict::Granted(is, _)) => prop_assert!(is <= was),
                (Verdict::Granted(..), Verdict::Denied | Verdict::Ask) => {}
            }
        }
    }

    #[test]
    fn a_history_keeps_seven_days_in_order_and_reads_back_as_itself(
        records in proptest::collection::vec((0_u64..4 * WINDOW, any_key(), any_access()), 0..64),
        now in 0_u64..5 * WINDOW,
    ) {
        let mut history = History::new();
        for (at, key, access) in records {
            history.push(Record::new(at, key, access), now);
        }
        let held = history.records();
        prop_assert!(held.len() <= RECORDS);
        prop_assert!(held.windows(2).all(|pair| pair[0].at() <= pair[1].at()));
        prop_assert!(held.iter().all(|record| record.at() <= now));
        prop_assert!(held.iter().all(|record| now - record.at() <= WINDOW));
        prop_assert_eq!(History::read(history.written().as_bytes()), Ok(history));
    }

    #[test]
    fn any_text_is_a_history_or_refused_and_what_reads_is_its_one_text(
        input in proptest::collection::vec(proptest::num::u8::ANY, 0..256),
    ) {
        if let Ok(history) = History::read(&input) {
            let written = history.written();
            prop_assert_eq!(written.as_bytes(), &input[..]);
        }
    }
}
