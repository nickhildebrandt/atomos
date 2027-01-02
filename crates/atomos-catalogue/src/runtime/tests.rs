// SPDX-License-Identifier: MIT OR Apache-2.0

//! The runtime catalogue's own tests: every entry complete, every row's
//! and every check's vectors held to its rule, and the rule's judgement
//! against an oracle written from the bounds.

#![cfg(test)]

use std::collections::BTreeSet;
use std::str::FromStr as _;

use super::entries::ENTRIES;
use super::rows::{THRESHOLDS, row};
use super::{Bound, Check, Exact, Judged, Measure, Observed, Rule, Threshold, Worse};
use crate::status::{Category, Verdict};
use crate::{Kind, Known};

/// Every check of the catalogue, with its entry's identifier.
fn checks() -> Vec<(&'static str, &'static Check)> {
    ENTRIES
        .iter()
        .map(|entry| {
            (
                entry.id,
                entry.check.expect("a runtime entry has its check"),
            )
        })
        .collect()
}

/// Verifies: REQ-OBSERVE-369. Technique: exhaustive. Oracle: specification.
#[test]
fn every_runtime_entry_is_an_operational_check_of_an_item_of_a_category() {
    // Every runtime entry is of 0154's operational kind and first known by
    // the operation (decision 0256 §2), has its check, names an item whose
    // first part is a category of status (decision 0302) and a subject
    // where it raises once per thing, and says itself in words.
    for entry in ENTRIES {
        assert_eq!(entry.kind, Kind::Operational, "{}", entry.id);
        assert_eq!(entry.known, Known::Operation, "{}", entry.id);
        assert_eq!(entry.impact, None, "{}", entry.id);
        let check = entry.check.expect("a check");
        let category = check.item.split('.').next().expect("a first part");
        assert!(
            Category::from_str(category).is_ok(),
            "{}: {}",
            entry.id,
            check.item
        );
        // The status model's grammar: words of lower-case letters joined
        // by dots, and at most a subject's place last, `<word>`.
        let (row, subject) = match check.item.split_once(".<") {
            Some((row, place)) => (row, place.strip_suffix('>')),
            None => (check.item, Some("subject")),
        };
        let word =
            |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_lowercase());
        assert!(
            row.split('.').all(word) && subject.is_some_and(word),
            "{}: {}",
            entry.id,
            check.item
        );
        for text in [entry.title, check.explanation, check.unreadable.text] {
            assert!(text.len() > 10 && text.is_ascii(), "{}: {text:?}", entry.id);
        }
        assert!(!check.inputs.is_empty(), "{}", entry.id);
        assert!(
            entry
                .id
                .split('-')
                .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase())),
            "{}",
            entry.id
        );
    }
    let ids: BTreeSet<&str> = ENTRIES.iter().map(|entry| entry.id).collect();
    assert_eq!(ids.len(), ENTRIES.len(), "an identifier twice");
}

/// Verifies: REQ-OBSERVE-369. Technique: exhaustive. Oracle: specification.
#[test]
fn every_problem_verdict_a_check_can_give_says_what_to_do() {
    // Each vector's reading has a remedy where it is a problem and none
    // where it is fine, what cannot be read has the check's own, and each
    // problem verdict the rule can give has a text of its (decision 0302:
    // a problem's item says what to do). A states rule names each fine
    // state without one and each other with one.
    for (id, check) in checks() {
        for vector in check.rule.vectors() {
            let remedy = check.remedy(&vector.observed);
            if vector.verdict.is_problem() {
                assert!(
                    remedy.is_some_and(|action| action.text.len() > 10 && action.text.is_ascii()),
                    "{id}: {vector:?}"
                );
            } else if vector.verdict == Verdict::Fine {
                assert_eq!(remedy, None, "{id}: {vector:?}");
            }
        }
        let remedies = check.rule.remedies();
        for verdict in check.rule.verdicts() {
            assert!(
                !verdict.is_problem() || remedies.iter().any(|remedy| remedy.verdict == verdict),
                "{id}: {verdict:?}"
            );
        }
        assert!(
            remedies
                .iter()
                .all(|remedy| remedy.verdict != Verdict::Fine),
            "{id}"
        );
        assert_eq!(
            check.remedy(&Observed::Unreadable),
            Some(check.unreadable),
            "{id}"
        );
        if let Rule::States(states) = check.rule {
            assert!(!states.because.is_empty(), "{id}");
            assert!(states.unlisted.text.len() > 10, "{id}");
            assert_eq!(
                check.remedy(&Observed::State("a word no source says")),
                Some(states.unlisted),
                "{id}"
            );
            for state in states.states {
                assert_eq!(
                    state.remedy.is_some(),
                    state.verdict.is_problem(),
                    "{id}: {}",
                    state.word
                );
            }
        }
        if let Rule::Marks(marks) = check.rule {
            assert!(
                !marks.because.is_empty() && !marks.unmarked.is_empty(),
                "{id}"
            );
        }
    }
}

/// Verifies: REQ-OBSERVE-370. Technique: exhaustive. Oracle: specification.
#[test]
fn every_row_s_bounds_lie_in_order_the_worse_way_and_its_vectors_hold() {
    // A row's bounds lie notice, warning, fault, each past the one before
    // the worse way; its vectors read each bound below, at and above it --
    // the side the bound begins on given the bound's verdict -- and each
    // vector is judged as it says.
    let names: BTreeSet<&str> = THRESHOLDS.iter().map(|row| row.name).collect();
    assert_eq!(names.len(), THRESHOLDS.len(), "a name twice");
    for row in THRESHOLDS {
        assert_eq!(super::rows::row(row.name), Some(*row));
        let bounds = row.bounds();
        assert!(!bounds.is_empty(), "{}", row.name);
        for pair in bounds.windows(2) {
            let (milder, worse) = (pair[0].1.at, pair[1].1.at);
            match row.worse {
                Worse::Higher => assert!(milder < worse, "{}", row.name),
                Worse::Lower => assert!(milder > worse, "{}", row.name),
            }
        }
        for (verdict, bound) in &bounds {
            assert!(
                bound.remedy.text.len() > 10 && bound.remedy.text.is_ascii(),
                "{}",
                row.name
            );
            let read = |quantity: Exact| {
                row.vectors
                    .iter()
                    .find(|(read, _)| *read == quantity)
                    .map(|(_, verdict)| *verdict)
            };
            // At the bound: its verdict.
            assert_eq!(
                read(bound.at),
                Some(*verdict),
                "{} at {}",
                row.name,
                bound.at
            );
            // On the milder side: a vector milder than the bound, and none
            // of them of this verdict or worse.
            let milder = row.vectors.iter().filter(|(quantity, _)| match row.worse {
                Worse::Higher => *quantity < bound.at,
                Worse::Lower => *quantity > bound.at,
            });
            assert!(
                milder.clone().count() > 0,
                "{} below {}",
                row.name,
                bound.at
            );
            assert!(
                milder.clone().all(|(_, given)| given < verdict),
                "{}",
                row.name
            );
            // Past it: a vector, none milder than this verdict.
            let past = row.vectors.iter().filter(|(quantity, _)| match row.worse {
                Worse::Higher => *quantity > bound.at,
                Worse::Lower => *quantity < bound.at,
            });
            assert!(past.clone().count() > 0, "{} above {}", row.name, bound.at);
            assert!(
                past.clone().all(|(_, given)| given >= verdict),
                "{}",
                row.name
            );
        }
        for (quantity, verdict) in row.vectors {
            assert_eq!(row.judge(*quantity), *verdict, "{} at {quantity}", row.name);
        }
        assert!(
            row.source.len() > 10 && row.quantity.len() > 10,
            "{}",
            row.name
        );
    }
}

/// Verifies: REQ-OBSERVE-370, REQ-OBSERVE-371. Technique: exhaustive.
/// Oracle: specification.
#[test]
fn every_check_s_vectors_hold_against_its_evaluator_and_cover_its_verdicts() {
    // The device's evaluation of each check (A16) -- its evaluator, given
    // the reading in the evaluator's own units -- gives every vector its
    // verdict, a sensor's reading without a mark is absent, every verdict
    // its rule can give has a vector, and an unreadable source is unknown
    // for every check.
    for (id, check) in checks() {
        let vectors = check.rule.vectors();
        assert!(!vectors.is_empty(), "{id}");
        for vector in &vectors {
            assert_eq!(
                check.judge(&vector.observed),
                vector.verdict,
                "{id}: {vector:?}"
            );
            let absent = matches!(check.rule, Rule::Marks(_)) && vector.verdict == Verdict::Unknown;
            assert_eq!(
                evaluated(check.evaluator, &vector.observed)
                    .map(|judged| (judged.entry.id, judged.verdict)),
                (!absent).then_some((id, vector.verdict)),
                "{id}: {vector:?}"
            );
        }
        let given: BTreeSet<Verdict> = vectors.iter().map(|vector| vector.verdict).collect();
        for verdict in check.rule.verdicts() {
            assert!(
                given.contains(&verdict),
                "{id}: no vector gives {verdict:?}"
            );
        }
        assert_eq!(check.judge(&Observed::Unreadable), Verdict::Unknown, "{id}");
    }
}

/// `observed` handed to the evaluator named `evaluator` in its own units:
/// bytes, seconds, a time now and a period, nanoseconds, microseconds,
/// per cent, a count. None where it says the reading is absent.
fn evaluated(evaluator: &str, observed: &Observed<'_>) -> Option<Judged> {
    use std::time::{Duration, SystemTime};

    use super::evaluate::{
        backup_late, battery_low, certificate_expiring, clock_offset, current_alarm,
        esp_carried_twice, fan_alarm, file_system_room, intrusion_detected, io_pressure,
        memory_errors_corrected, memory_errors_uncorrected, memory_pressure, pod_tasks_at_bound,
        pool_health, pool_room, project_resolver_unreached, sensor_alarm, temperature_high,
        temperature_low, unit_failed, unit_restarting, voltage_alarm,
    };
    let (numerator, denominator) = match observed {
        Observed::Exact(quantity) => quantity.parts(),
        Observed::State(_) | Observed::Marked(_) | Observed::Unreadable => (0, 1),
    };
    let whole = || u64::try_from(numerator).expect("a reading of nought or more");
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX));
    let seconds = |count: i64| Duration::from_secs(count.unsigned_abs());
    let word = match observed {
        Observed::State(word) => Some(*word),
        Observed::Exact(_) | Observed::Marked(_) | Observed::Unreadable => None,
    };
    Some(match evaluator {
        "pool_room" => pool_room("tank", Some((whole(), 0, denominator - whole()))),
        "file_system_room" => file_system_room("/var", Some((whole(), denominator))),
        "pool_health" => pool_health("tank", word),
        "unit_failed" => unit_failed("kea.service", word),
        "certificate_expiring" => {
            assert_eq!(denominator, 1, "whole seconds");
            let ends = if numerator < 0 {
                now - seconds(numerator)
            } else {
                now + seconds(numerator)
            };
            certificate_expiring("example.org", Some(ends), now)
        }
        "backup_late" => backup_late(
            "state",
            Some(now - seconds(numerator)),
            Duration::from_secs(denominator),
            now,
        ),
        "clock_offset" => {
            let scale = 1_000_000_000 / denominator;
            assert_eq!(scale * denominator, 1_000_000_000, "whole nanoseconds");
            clock_offset(Some(numerator * i64::try_from(scale).expect("a scale")))
        }
        "memory_pressure" | "io_pressure" => {
            let stalled = Some(Duration::from_micros(whole()));
            let within = Duration::from_micros(denominator);
            if evaluator == "memory_pressure" {
                memory_pressure(stalled, within)
            } else {
                io_pressure(stalled, within)
            }
        }
        "battery_low" => {
            assert_eq!(whole() * 100 % denominator, 0, "whole per cent");
            let percent = u8::try_from(whole() * 100 / denominator).expect("a per cent");
            battery_low(Some(percent), true)
        }
        "temperature_high" | "temperature_low" => {
            let marked = match observed {
                Observed::Marked(marked) => Some(*marked),
                Observed::Exact(_) | Observed::State(_) | Observed::Unreadable => None,
            };
            return if evaluator == "temperature_high" {
                temperature_high("sensor", marked)
            } else {
                temperature_low("sensor", marked)
            };
        }
        "fan_alarm" => fan_alarm("nct6775, fan 1", word),
        "voltage_alarm" => voltage_alarm("nct6775, voltage 0", word),
        "current_alarm" => current_alarm("ina3221, current 1", word),
        "intrusion_detected" => intrusion_detected("nct6775, intrusion 0", word),
        "sensor_alarm" => sensor_alarm("k10temp, temperature 1", word),
        "memory_errors_corrected" => memory_errors_corrected("mc0", Some(whole())),
        "memory_errors_uncorrected" => memory_errors_uncorrected("mc0", Some(whole())),
        "unit_restarting" => unit_restarting(
            "kea.service",
            Some(u32::try_from(whole()).expect("a count")),
        ),
        "esp_carried_twice" => esp_carried_twice(Some(usize::try_from(whole()).expect("a count"))),
        "pod_tasks_at_bound" => pod_tasks_at_bound("shop/database-0", Some(whole())),
        "project_resolver_unreached" => project_resolver_unreached(
            "192.168.10.1",
            Some(&format!(
                "192.168.10.1@853 lab.example.com. ttl 899 rto 12032 tA {} tAAAA 0 tother 0 \
                 ednsknown 0 edns 0 delay 14 lame dnssec 0 rec 0 A 0 other 0\n",
                u32::try_from(whole()).expect("a count")
            )),
        ),
        other => panic!("no evaluator {other}"),
    })
}

/// Verifies: REQ-OBSERVE-371. Technique: partition. Oracle: specification.
#[test]
fn a_reading_of_another_kind_than_the_rule_judges_is_unknown() {
    // Each rule kind meets each reading of another kind: none is ever
    // guessed fine.
    let quantity = Observed::Exact(Exact::whole(0));
    let state = Observed::State("ONLINE");
    let marked = Observed::Marked(super::Marked {
        value: Exact::whole(0),
        warning: None,
        critical: None,
        alarm: false,
    });
    for (id, check) in checks() {
        let others: Vec<Observed<'_>> = match check.rule {
            Rule::Bounds(_) => vec![state, marked],
            Rule::States(_) => vec![quantity, marked],
            Rule::Marks(_) => vec![quantity, state],
        };
        for other in others {
            assert_eq!(check.judge(&other), Verdict::Unknown, "{id}: {other:?}");
            // The rule says nothing to do about what it cannot judge; the
            // check says its own text for an unknown.
            assert_eq!(check.rule.remedy(&other), None, "{id}: {other:?}");
            assert_eq!(check.remedy(&other), Some(check.unreadable), "{id}");
        }
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-OBSERVE-370. Technique: property. Oracle:
    /// specification -- the verdict is the worst whose bound the reading
    /// is at or past the worse way, written from the bounds alone.
    #[test]
    fn a_row_gives_the_worst_verdict_whose_bound_a_reading_reaches(
        index in 0..THRESHOLDS.len(),
        numerator in -10_000_000_i64..10_000_000,
        denominator in 1..10_000_u64,
    ) {
        let row = THRESHOLDS[index];
        let reading = Exact::fraction(numerator, denominator).expect("a denominator");
        let reached = |bound: &Bound| match row.worse {
            Worse::Higher => reading >= bound.at,
            Worse::Lower => reading <= bound.at,
        };
        let oracle = row
            .bounds()
            .into_iter()
            .filter(|(_, bound)| reached(bound))
            .map(|(verdict, _)| verdict)
            .max()
            .unwrap_or(Verdict::Fine);
        proptest::prop_assert_eq!(row.judge(reading), oracle);
    }
}

/// Verifies: REQ-OBSERVE-370. Technique: partition. Oracle: specification.
#[test]
fn a_row_is_found_by_its_name_and_no_other() {
    // Partitions: a name of the table, a name of none -- an entry's
    // identifier is not a row's -- and the `full` stall of memory, a row
    // of its own, whose bounds are its own.
    assert_eq!(
        row("pool-room-used").map(|row| row.measure),
        Some(Measure::Ratio)
    );
    assert_eq!(row("pool-room"), None);
    assert_eq!(row("memory-some-stall-share"), None);
    let full = row("memory-stall-share").expect("the `full` row");
    assert_eq!(
        full.bounds()
            .into_iter()
            .map(|(verdict, bound)| (verdict, bound.at))
            .collect::<Vec<_>>(),
        [
            (Verdict::Warning, Exact::decimal(5, 2)),
            (Verdict::Fault, Exact::decimal(2, 1))
        ]
    );
}

/// Verifies: REQ-OBSERVE-370, REQ-OBSERVE-389, REQ-ZFS-11. Technique:
/// boundary value analysis of the pool's room's bounds. Oracle:
/// specification -- Q-296's nine tenths, of the room the root dataset
/// says (measurement 0203), and the study statusview's 80 % warning.
#[test]
fn a_pool_s_room_is_one_row_the_status_judges_by_and_the_watch_reads() {
    // The room the datasets may fill, not the pool's blocks written: the
    // one row of a pool's room, which the check of `atomos status` judges
    // by and whose fault the room watch says; nothing else of a pool's
    // fill is a row.
    let room = row("pool-room-used").expect("the pool's room");
    assert_eq!((room.measure, room.worse), (Measure::Ratio, Worse::Higher));
    assert_eq!(
        room.bounds()
            .into_iter()
            .map(|(verdict, bound)| (verdict, bound.at))
            .collect::<Vec<_>>(),
        [
            (Verdict::Warning, Exact::decimal(8, 1)),
            (Verdict::Fault, Exact::decimal(9, 1))
        ]
    );
    assert_eq!(room.judge(Exact::decimal(799, 3)), Verdict::Fine);
    assert_eq!(room.judge(Exact::decimal(8, 1)), Verdict::Warning);
    assert_eq!(room.judge(Exact::decimal(899, 3)), Verdict::Warning);
    assert_eq!(room.judge(Exact::decimal(9, 1)), Verdict::Fault);
    assert_eq!(room.judge(Exact::whole(1)), Verdict::Fault);
    assert!(room.source.contains("measurement 0203"), "{}", room.source);
    // One sense of the root's `used` in the row (M19.83): what it holds
    // is read of it less the headroom and what reservations keep
    // unwritten; its `used` whole, each reservation counted whole, is
    // what the row is not of.
    assert!(
        room.quantity
            .contains("the root dataset's `used` less the headroom's reservation"),
        "{}",
        room.quantity
    );
    assert!(
        room.source
            .contains("not of the root dataset's `used` whole, which counts each reservation"),
        "{}",
        room.source
    );
    let check = super::entries::POOL_ROOM.check.expect("a check");
    assert!(matches!(check.rule, Rule::Bounds(by) if std::ptr::eq(by, room)));
    assert_eq!(check.evaluator, "pool_room");
    assert_eq!(
        room.readers
            .iter()
            .map(|reader| reader.name)
            .collect::<Vec<_>>(),
        ["atomos-modules", "atomos-config"]
    );
    assert_eq!(
        THRESHOLDS
            .iter()
            .filter(|row| row.name.starts_with("pool-"))
            .count(),
        1
    );
}

/// The checks that judge by `row`, by their entries' identifiers.
fn judging(row: &Threshold) -> Vec<&'static str> {
    checks()
        .into_iter()
        .filter(|(_, check)| matches!(check.rule, Rule::Bounds(by) if std::ptr::eq(by, row)))
        .map(|(id, _)| id)
        .collect()
}

/// Verifies: REQ-OBSERVE-390. Technique: exhaustive. Oracle:
/// specification -- a row is read by a check that judges by it or by a
/// crate it names, and by nothing else.
#[test]
fn every_row_is_judged_by_a_check_or_read_by_a_crate_it_names() {
    // Each row: some check judges by it, or it names a crate, each by the
    // name of a crate of atomos's -- whose own test holds the row to
    // naming it -- with what it reads the row for.
    for row in THRESHOLDS {
        assert!(
            !judging(row).is_empty() || !row.readers.is_empty(),
            "{}: no check judges by it and no crate reads it",
            row.name
        );
        for reader in row.readers {
            assert!(
                reader.name.starts_with("atomos-")
                    && reader
                        .name
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
                "{}: {}",
                row.name,
                reader.name
            );
            assert!(
                !reader.reads.trim().is_empty() && reader.reads.is_ascii(),
                "{}",
                row.name
            );
        }
    }
}

/// Verifies: REQ-OBSERVE-390. Technique: partition. Oracle: specification
/// -- decision 0302: the table holds the checks' thresholds; the room
/// watch's is a check's too.
#[test]
fn a_row_is_judged_by_a_check_and_may_be_read_by_a_crate_besides() {
    // The rows a check judges by, and those a crate reads: the pool's
    // room is both, and every row is in their union.
    let checked: BTreeSet<&str> = THRESHOLDS
        .iter()
        .filter(|row| !judging(row).is_empty())
        .map(|row| row.name)
        .collect();
    let read: BTreeSet<&str> = THRESHOLDS
        .iter()
        .filter(|row| !row.readers.is_empty())
        .map(|row| row.name)
        .collect();
    assert_eq!(read, BTreeSet::from(["pool-room-used"]));
    assert!(read.is_subset(&checked));
    let named: BTreeSet<&str> = THRESHOLDS.iter().map(|row| row.name).collect();
    assert_eq!(&checked | &read, named);
}

/// Verifies: REQ-OBSERVE-369. Technique: exhaustive. Oracle: specification.
#[test]
fn an_entry_s_explanation_is_its_check_s() {
    // `Entry::explanation` is the check's for a runtime entry, and none for
    // an entry without a check.
    for entry in ENTRIES {
        let check = entry.check.expect("a check");
        assert_eq!(entry.explanation(), Some(check.explanation));
    }
    let built = crate::Entry {
        id: "some-finding",
        category: crate::Category::Security,
        kind: Kind::Held,
        known: Known::Configuration,
        subject: None,
        title: "A finding",
        impact: None,
        check: None,
        message_id: None,
        logged: None,
    };
    assert_eq!(built.explanation(), None);
}

/// A row as a test makes one: a bound of each verdict where given.
fn made(worse: Worse, bounds: [Option<i64>; 3]) -> Threshold {
    let bound = |at: Option<i64>| {
        at.map(|at| Bound {
            at: Exact::whole(at),
            remedy: super::Action::said("what to do"),
        })
    };
    Threshold {
        name: "made",
        quantity: "a quantity",
        measure: Measure::Count,
        worse,
        notice: bound(bounds[0]),
        warning: bound(bounds[1]),
        fault: bound(bounds[2]),
        window: "now",
        source: "a test",
        vectors: &[],
        readers: &[],
    }
}

/// Verifies: REQ-OBSERVE-370. Technique: boundary, partition. Oracle:
/// specification.
#[test]
fn a_row_with_a_notice_gives_it_and_a_row_without_a_bound_gives_none() {
    // Boundaries of a row with all three bounds, each side; a row the
    // lower the worse; and the verdicts and remedies of a row without a
    // fault.
    let three = made(Worse::Higher, [Some(1), Some(2), Some(3)]);
    let judged: Vec<Verdict> = (0..=4).map(|at| three.judge(Exact::whole(at))).collect();
    assert_eq!(
        judged,
        [
            Verdict::Fine,
            Verdict::Notice,
            Verdict::Warning,
            Verdict::Fault,
            Verdict::Fault
        ]
    );
    let lower = made(Worse::Lower, [None, Some(5), Some(2)]);
    let judged: Vec<Verdict> = [6, 5, 3, 2, -1]
        .map(|at| lower.judge(Exact::whole(at)))
        .to_vec();
    assert_eq!(
        judged,
        [
            Verdict::Fine,
            Verdict::Warning,
            Verdict::Warning,
            Verdict::Fault,
            Verdict::Fault
        ]
    );
    let rule = Rule::Bounds(&super::rows::IO_STALL_SHARE);
    assert_eq!(rule.verdicts(), [Verdict::Fine, Verdict::Warning]);
    assert_eq!(
        rule.remedies()
            .iter()
            .map(|remedy| remedy.verdict)
            .collect::<Vec<_>>(),
        [Verdict::Warning]
    );
    assert_eq!(rule.remedy(&Observed::Exact(Exact::whole(0))), None);
    assert_eq!(three.bound(Verdict::Fine), None);
    assert_eq!(three.bound(Verdict::Unknown), None);
    assert_eq!(
        Rule::Bounds(&super::rows::POOL_ROOM_USED).verdicts(),
        [Verdict::Fine, Verdict::Warning, Verdict::Fault]
    );
}

/// Verifies: REQ-OBSERVE-369. Technique: exhaustive. Oracle: specification
/// -- decision 0302, points 7 and 11: a machine is changed only through
/// atomos's command line, and a pool changed by hand is a departure.
#[test]
fn no_text_of_what_to_do_names_a_tool_that_changes_the_machine_by_hand() {
    // Every remedy, every unread and unlisted text, of every check and row.
    let texts: Vec<&str> = actions()
        .into_iter()
        .flat_map(|action| std::iter::once(action.text).chain(action.run))
        .collect();
    for text in texts {
        for tool in ["zpool", "zfs ", "systemctl", "chronyc", "timedatectl"] {
            assert!(!text.contains(tool), "{tool}: {text}");
        }
    }
}

/// The states `entry`'s check judges by.
fn states_of(entry: &'static crate::Entry) -> &'static super::States {
    match entry.check.map(|check| &check.rule) {
        Some(Rule::States(states)) => states,
        _ => panic!("{} judges by states", entry.id),
    }
}

/// Each of a source's words against its documentation: the words `listed`
/// are the source's, every one, and each meaning keeps what the source
/// says of its word -- the terms given beside the source's own sentence --
/// and is said with the word beside it; a word the list does not name is
/// one atomos does not know.
fn held_to<'word>(
    listed: impl IntoIterator<Item = &'word str>,
    of: impl Fn(&str) -> super::Meant<'_>,
    source: &[(&str, &str, &[&str])],
) {
    assert_eq!(
        listed.into_iter().collect::<BTreeSet<_>>(),
        source
            .iter()
            .map(|(word, ..)| *word)
            .collect::<BTreeSet<_>>(),
        "the source's words, every one"
    );
    for (word, documented, terms) in source {
        let meant = of(word);
        let said = meant.to_string();
        for term in *terms {
            assert!(
                meant.meaning.contains(term),
                "{word}: {said:?} keeps {term:?} of {documented:?}"
            );
        }
        assert_eq!(
            said,
            format!("{} ({}: {word})", meant.meaning, meant.source)
        );
        assert_ne!(meant.meaning, super::UNLISTED_MEANING, "{word}");
    }
    let unlisted = of("Bogus");
    assert_eq!(
        unlisted.to_string(),
        format!("a word atomos does not know ({}: Bogus)", unlisted.source)
    );
}

/// Requirement: a unit's state is said in what it means, systemd's word
/// beside it -- `stopped with an error: ... (systemd: failed)` (brief
/// outcomewords, Do 2; clarity round 12, X5). Technique: exhaustive over
/// the states. Oracle: systemd 257's table of unit active states,
/// `org.freedesktop.systemd1(5)` "Unit ACTIVE states" (`man/unit-states.xml`),
/// each description quoted.
#[test]
fn a_unit_s_state_is_said_as_systemd_documents_it() {
    let source: &[(&str, &str, &[&str])] = &[
        (
            "active",
            "Started, bound, plugged in, ..., depending on the unit type.",
            &["running", "started, bound or plugged in"],
        ),
        (
            "inactive",
            "Stopped, unbound, unplugged, ..., depending on the unit type.",
            &["stopped", "unbound or unplugged"],
        ),
        (
            "failed",
            "Similar to inactive, but the unit failed in some way (process returned error code \
             on exit, crashed, an operation timed out, or after too many restarts).",
            &[
                "stopped with an error",
                "error code",
                "crashed",
                "timed out",
                "restarted too often",
            ],
        ),
        (
            "activating",
            "Changing from inactive to active.",
            &["being started"],
        ),
        (
            "deactivating",
            "Changing from active to inactive.",
            &["being stopped"],
        ),
        (
            "maintenance",
            "Unit is inactive and a maintenance operation is in progress.",
            &["stopped", "maintenance operation is in progress"],
        ),
        (
            "reloading",
            "Unit is active and it is reloading its configuration.",
            &["running", "reloading its configuration"],
        ),
        (
            "refreshing",
            "Unit is active and a new mount is being activated in its namespace.",
            &["running", "new mount", "its namespace"],
        ),
    ];
    let states = states_of(&super::entries::UNIT_FAILED);
    held_to(
        states.states.iter().map(|state| state.word),
        |word| states.of(word),
        source,
    );
    assert_eq!(
        states.of("failed").to_string(),
        "stopped with an error: its process exited with an error code or crashed, an operation \
         timed out, or it was restarted too often (systemd: failed)"
    );
}

/// Requirement: a pool's health is said in what it means, ZFS's word
/// beside it -- `running without its full redundancy: a device of it is
/// missing or failing ... (ZFS: DEGRADED)` (brief outcomewords, Do 2).
/// Technique: exhaustive over the states. Oracle: OpenZFS 2.3's
/// `zpoolconcepts(7)`, "Device Failure and Recovery", each state quoted,
/// and `zpoolprops(7)`'s `failmode=wait` for a suspended pool, which
/// `zpoolconcepts(7)` does not list.
#[test]
fn a_pool_s_health_is_said_as_zfs_documents_it() {
    let source: &[(&str, &str, &[&str])] = &[
        (
            "ONLINE",
            "The device is online and functioning.",
            &["online", "working"],
        ),
        (
            "DEGRADED",
            "One or more component devices is in the degraded or faulted state, but sufficient \
             replicas exist to continue functioning.",
            &[
                "without its full redundancy",
                "missing or failing",
                "enough copies remain",
            ],
        ),
        (
            "FAULTED",
            "One or more component devices is in the faulted state, and insufficient replicas \
             exist to continue functioning. The device could be opened, but the contents did not \
             match expected values. The number of I/O errors exceeds acceptable levels.",
            &[
                "stopped",
                "beyond its redundancy",
                "does not match",
                "too few copies",
            ],
        ),
        (
            "OFFLINE",
            "The device was explicitly taken offline by the zpool offline command.",
            &["taken offline on purpose", "zpool offline"],
        ),
        (
            "REMOVED",
            "The device was physically removed while the system was running.",
            &["removed while the machine ran"],
        ),
        (
            "UNAVAIL",
            "The device could not be opened.",
            &["could not be opened"],
        ),
        (
            "SUSPENDED",
            "failmode=wait: Blocks all I/O access until the device connectivity is recovered and \
             the errors are cleared with zpool clear.",
            &["input and output stopped", "errors are cleared"],
        ),
    ];
    let states = states_of(&super::entries::POOL_HEALTH);
    held_to(
        states.states.iter().map(|state| state.word),
        |word| states.of(word),
        source,
    );
    assert_eq!(states.source, "ZFS");
}

/// Requirement: how a service's run ended is said in what it means,
/// systemd's word beside it -- `its process exited with an error ...
/// (systemd: exit-code)`. Technique: exhaustive over the results. Oracle:
/// systemd 257's `systemd.exec(5)`, "Defined `$SERVICE_RESULT` values",
/// each meaning quoted.
#[test]
fn a_service_s_result_is_said_as_systemd_documents_it() {
    let source: &[(&str, &str, &[&str])] = &[
        (
            "success",
            "The service ran successfully and exited cleanly.",
            &["ran and ended cleanly"],
        ),
        (
            "protocol",
            "A protocol violation occurred: the service did not take the steps required by its \
             unit configuration (specifically what is configured in its Type= setting).",
            &["did not take the steps", "`Type=`"],
        ),
        (
            "timeout",
            "One of the steps timed out.",
            &["one of its steps took longer"],
        ),
        (
            "exit-code",
            "Service process exited with a non-zero exit code.",
            &["exited with an error", "exit code other than nought"],
        ),
        (
            "signal",
            "A service process was terminated abnormally by a signal, without dumping core.",
            &["ended by a signal", "without dumping core"],
        ),
        (
            "core-dump",
            "A service process terminated abnormally with a signal and dumped core.",
            &["crashed", "signal", "dumped core"],
        ),
        (
            "watchdog",
            "Watchdog keep-alive ping was enabled for the service, but the deadline was missed.",
            &["watchdog", "deadline"],
        ),
        (
            "exec-condition",
            "Service did not run because ExecCondition= failed.",
            &["did not run", "`ExecCondition=`"],
        ),
        (
            "oom-kill",
            "A service process was terminated by the Out-Of-Memory (OOM) killer.",
            &["killed its process for want of memory"],
        ),
        (
            "start-limit-hit",
            "A start limit was defined for the unit and it was hit, causing the unit to fail to \
             start.",
            &["start limit", "not started again"],
        ),
        (
            "resources",
            "A catch-all condition in case a system operation failed.",
            &["a system operation it needed failed"],
        ),
    ];
    let results = &super::results::SERVICE_RESULTS;
    held_to(
        results.words.iter().map(|(word, _)| *word),
        |word| results.of(word),
        source,
    );
    assert_eq!(results.source, "systemd");
}

/// Every text of what to do, of every check and row: each bound's, each
/// remedy of a rule, and each check's for what it cannot read or a word its
/// states do not name.
fn actions() -> Vec<super::Action> {
    let mut actions: Vec<super::Action> = THRESHOLDS
        .iter()
        .flat_map(|row| row.bounds().into_iter().map(|(_, bound)| bound.remedy))
        .collect();
    for (_, check) in checks() {
        actions.extend(check.rule.remedies().iter().map(|remedy| remedy.action));
        actions.push(check.unreadable);
        if let Rule::States(states) = check.rule {
            actions.push(states.unlisted);
        }
    }
    actions
}

/// Verifies: the review of outputforms, finding 2 (decision 0028,
/// 2026-12-28). Technique: exhaustive over every text of what to do.
/// Oracle: the programs a person runs to look -- atomos and its `ls`
/// tools.
///
/// A command a text of what to do names is apart from it, a line to copy
/// that every surface lays out whole under the text, never a code span
/// inside a sentence a terminal wraps: the text names it as "this".
///
/// No row of the catalogue names a command to run today: the last ones
/// named commands atomos does not have (`atomos status storage`, `atomos
/// logs`), and 799f9171d62 said their texts without them. So the rule is
/// held on a row of the test's own as well, which a row with a command
/// would meet, and on every row there is.
#[test]
fn a_command_to_run_stands_apart_from_the_text_of_what_to_do() {
    // The programs an image carries that a remedy may hand a person: a
    // command of any other is no command to run there.
    const PROGRAMS: [&str; 3] = ["atomos ", "journalctl ", "ls "];
    let apart = |action: &super::Action| {
        for program in PROGRAMS {
            assert!(
                !action.text.contains(&format!("`{program}")),
                "{program}: {action:?}"
            );
        }
        if let Some(run) = action.run {
            assert!(
                PROGRAMS.iter().any(|program| run.starts_with(program))
                    && !run.contains('\n')
                    && action.text.to_lowercase().contains("this"),
                "{action:?}"
            );
        }
    };
    for action in &actions() {
        apart(action);
    }
    let own = super::Action::run(
        "The machine's configuration is read again, and this says what it finds.",
        "atomos validate",
    );
    assert_eq!(
        own,
        super::Action {
            text: "The machine's configuration is read again, and this says what it finds.",
            run: Some("atomos validate"),
        }
    );
    apart(&own);
}
