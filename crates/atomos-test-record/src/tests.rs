// SPDX-License-Identifier: Apache-2.0

//! The records every format's tests draw from -- a run's of every verdict
//! ([`sample`]), records of any shape ([`records`]) and the boundary
//! values ([`least`]) -- and the property that every format reads back to
//! what the record says.

#![cfg(test)]

use std::path::PathBuf;

use proptest::prelude::{Just, Strategy, prop_oneof};
use proptest::{collection, option, sample as chosen};

use crate::{
    Asker, Attachment, Conclusion, DIGEST, Entry, Fault, HostLoad, HostTook, Kept, Measure, Phase,
    Place, Record, Said, Tool, Unit, Verdict, Whose,
};

/// The tool every record of the tests is made by.
pub(crate) fn tool() -> Tool {
    Tool {
        name: "atomos test".to_owned(),
        version: "0.1.0".to_owned(),
    }
}

/// The entry of the claim `claim` of the machine `gw`, come out as
/// `verdict` for `reason` in `phase`, declared in its file at `field`,
/// `line`, and asked by its daemon.
fn entry(claim: &str, verdict: Verdict, reason: &str, phase: Phase) -> Entry {
    Entry {
        conclusion: Conclusion::new(claim, verdict, reason),
        machine: "gw".to_owned(),
        whose: if claim.starts_with("tests:") {
            Whose::Project
        } else {
            Whose::Atomos
        },
        kind: None,
        place: Place {
            file: Some("/srv/gw config.yaml".to_owned()),
            field: claim.split(':').next().unwrap_or(claim).to_owned(),
            line: Some(4),
            column: None,
            unread: false,
        },
        phase,
        expected: None,
        found: None,
        asked_by: Some(Asker::Machine),
        from: None,
        duration_ms: None,
        asked: None,
        raw: None,
        at_ms: None,
        attachments: Vec::new(),
        rerun: "atomos test '/srv/gw config.yaml'".to_owned(),
        host_took: None,
    }
}

/// The first round's failure, with all a record says beside its verdict:
/// where it is in the configuration, what was expected and found, and
/// the logs kept with it.
fn failed() -> Entry {
    Entry {
        place: Place {
            file: Some("/srv/gw config.yaml".to_owned()),
            field: "tests.forwarding-off".to_owned(),
            line: Some(14),
            column: Some(7),
            unread: false,
        },
        kind: Some("sysctl".to_owned()),
        expected: Some("0".to_owned()),
        found: Some("1".to_owned()),
        attachments: vec![Attachment {
            what: Kept::SerialLog,
            path: PathBuf::from("/run/x/image.serial.log"),
        }],
        ..entry(
            "tests:forwarding-off",
            Verdict::Failed,
            "/proc/sys/net/ipv4/ip_forward holds \"1\"",
            Phase::First,
        )
    }
}

/// A run's record of every verdict: the first round, the breaking run, a
/// round after a disturbance, the hardware harness's verdicts, a machine
/// that never answered, and a reason of every character XML must escape or
/// cannot hold.
pub(crate) fn sample() -> Record {
    let held = Entry {
        duration_ms: Some(1),
        ..entry("system:hostname/live", Verdict::Held, "", Phase::First)
    };
    let odd = Entry {
        asked_by: Some(Asker::Prober),
        from: Some("lan".to_owned()),
        ..entry(
            "dns:reaches/9.9.9.9",
            Verdict::Failed,
            "<&\"'>\t\u{1}\u{ffff} caf\u{e9}",
            Phase::First,
        )
    };
    let measured = |claim: &str, verdict: Verdict, reason: &str| Entry {
        conclusion: Conclusion {
            requirements: vec!["M22.33".to_owned(), "0263".to_owned()],
            measures: vec![Measure::new("package-power", 647, Unit::Milliwatts)],
            ..Conclusion::new(claim, verdict, reason)
        },
        ..entry(claim, verdict, reason, Phase::First)
    };
    Record {
        run: "atomos-test-1-1".to_owned(),
        tool: tool(),
        started_ms: 1_000,
        stopped_ms: 4_500,
        entries: vec![
            held.clone(),
            failed(),
            odd,
            entry(
                "vault:sealed",
                Verdict::NotBuilt,
                "the TPM's seal waits for the installer",
                Phase::First,
            ),
            Entry {
                asked_by: None,
                ..entry(
                    "tests:left",
                    Verdict::NotAsked,
                    "left out by --leave-out tests:left",
                    Phase::First,
                )
            },
            entry(
                "system:hostname/live",
                Verdict::HeldWhileBroken,
                "given back",
                Phase::Breaking,
            ),
            entry(
                "time:servers/0",
                Verdict::NotBreakable,
                "nothing",
                Phase::Breaking,
            ),
            Entry {
                phase: Phase::After("reset".to_owned()),
                ..held
            },
            measured("wifi", Verdict::Unmet, "no network is configured"),
            measured("rollback", Verdict::Invalid, "the trace lost events"),
            measured("power", Verdict::Recorded, ""),
            entry(
                "exhaustion:log_flood",
                Verdict::Unjudged,
                "not made: an attack's units outlived their kill",
                Phase::First,
            ),
        ],
        faults: vec![Fault {
            machine: "dmz".to_owned(),
            message: "it did not start: no console".to_owned(),
        }],
        host: None,
    }
}

/// A conclusion of any shape: any claim, verdict, requirements, measures in
/// every unit, and evidence sentences of `text`.
fn conclusions(text: &'static str) -> impl Strategy<Value = Conclusion> {
    (
        "[a-z]{1,5}:[!-~\u{e9}\u{4e2d}]{0,10}",
        collection::vec("[A-Z0-9.-]{1,8}", 0..2),
        chosen::select(Verdict::ALL.to_vec()),
        collection::vec(
            (
                "[a-z-]{1,10}",
                proptest::num::i64::ANY,
                chosen::select(Unit::ALL.to_vec()),
            ),
            0..2,
        ),
        collection::vec(text, 0..3),
    )
        .prop_map(
            |(claim, requirements, verdict, measures, evidence)| Conclusion {
                claim,
                requirements,
                verdict,
                measures: measures
                    .into_iter()
                    .map(|(name, value, unit)| Measure { name, value, unit })
                    .collect(),
                evidence,
            },
        )
}

/// What was asked or answered, said whole -- any text, every character a
/// format escapes among it -- or by any digest.
fn saids() -> impl Strategy<Value = Said> {
    prop_oneof![
        "(?s).{0,16}".prop_map(Said::Whole),
        (
            proptest::prelude::any::<u64>(),
            proptest::prelude::any::<[u8; DIGEST]>()
        )
            .prop_map(|(length, sha256)| Said::Digest { length, sha256 }),
    ]
}

/// An entry of any shape: any verdict in any phase, a place with and
/// without a line, a column and a file, values and reasons of any text --
/// every character a format must escape among them -- measures and
/// attachments. Its id and file are printable, as a claims file's are.
fn entries() -> impl Strategy<Value = Entry> {
    let place = (
        option::of("/[!-~\u{e9}]{1,12}"),
        "[a-z][a-z.]{0,8}",
        option::of((1..100_000_u64, option::of(1..400_u64))),
    )
        .prop_map(|(file, field, at)| Place {
            file,
            field,
            line: at.map(|(line, _)| line),
            column: at.and_then(|(_, column)| column),
            unread: false,
        });
    let phase = prop_oneof![
        Just(Phase::First),
        Just(Phase::Breaking),
        chosen::select(vec!["cables", "reset", "dns"])
            .prop_map(|word| Phase::After(word.to_owned())),
    ];
    let text = "(?s).{0,16}";
    (
        (
            conclusions(text),
            "[a-z][a-z0-9-]{0,6}",
            option::of("[a-z-]{1,10}"),
            place,
            phase,
        ),
        (
            option::of(text),
            option::of(text),
            option::of(chosen::select(vec![
                Asker::Machine,
                Asker::Prober,
                Asker::Run,
            ])),
            option::of("[a-z]{1,8}"),
            option::of(0..10_000_000_u64),
        ),
        (
            collection::vec(
                (
                    chosen::select(Kept::ALL.to_vec()),
                    "/run/[a-z]{1,6}/[a-z0-9.]{1,10}",
                ),
                0..3,
            ),
            option::of(saids()),
            option::of(saids()),
            option::of(0..u64::MAX),
            option::of((0..u64::MAX, 0..u64::MAX)),
        ),
    )
        .prop_map(
            |(
                (conclusion, machine, kind, place, phase),
                (expected, found, asked_by, from, duration_ms),
                (attachments, asked, raw, at_ms, host_took),
            )| Entry {
                whose: if conclusion.claim.starts_with("tests:") {
                    Whose::Project
                } else {
                    Whose::Atomos
                },
                rerun: format!("atomos test '{machine}.yaml'"),
                conclusion,
                machine,
                kind,
                place,
                phase,
                expected,
                found,
                asked_by,
                from,
                duration_ms,
                asked,
                raw,
                at_ms,
                host_took: host_took.map(|(steal_ms, unaccounted_ms)| HostTook {
                    steal_ms,
                    unaccounted_ms,
                }),
                attachments: attachments
                    .into_iter()
                    .map(|(what, path)| Attachment {
                        what,
                        path: PathBuf::from(path),
                    })
                    .collect(),
            },
        )
}

/// Records of every shape a run can make, for every format's property:
/// any verdict in any phase, places with and without a line, a column and
/// a file, values and reasons of any text -- every character a format must
/// escape among them -- attachments and faults. Ids and files are
/// printable, as a claims file's are.
pub(crate) fn records() -> impl Strategy<Value = Record> {
    let text = "(?s).{0,16}";
    (
        collection::vec(entries(), 0..8),
        collection::vec(("[a-z]{1,6}", text), 0..2),
        0..4_000_000_000_000_u64,
        0..100_000_000_u64,
        option::of((
            1..256_u64,
            0..u64::MAX / 4,
            0..u64::MAX / 4,
            0..u64::MAX / 4,
        )),
    )
        .prop_map(|(entries, faults, started, took, host)| {
            // Each test once, as a run records it.
            let mut seen = std::collections::BTreeSet::new();
            let entries = entries
                .into_iter()
                .filter(|entry| seen.insert(entry.test_id()))
                .collect();
            Record {
                run: format!("atomos-test-{started}-1"),
                tool: tool(),
                started_ms: started,
                stopped_ms: started + took,
                entries,
                faults: faults
                    .into_iter()
                    .map(|(machine, message)| Fault { machine, message })
                    .collect(),
                host: host.map(|(processors, ticks, busy_ticks, steal_ticks)| HostLoad {
                    processors,
                    ticks,
                    busy_ticks,
                    steal_ticks,
                }),
            }
        })
}

/// A record of the boundary values the property reaches only by chance:
/// an entry with no file or line, a skipped one with no reason, a failed
/// one with a value found and none expected -- and a fault whose message
/// begins with a space.
pub(crate) fn least() -> Record {
    let held = entry("base:held", Verdict::Held, "", Phase::First);
    let bare = Entry {
        conclusion: Conclusion::new("base:bare", Verdict::Held, ""),
        place: Place {
            file: None,
            field: "base".to_owned(),
            line: None,
            column: None,
            unread: false,
        },
        ..held.clone()
    };
    let skipped = Entry {
        conclusion: Conclusion::new("base:skipped", Verdict::NotBuilt, ""),
        ..held.clone()
    };
    let found = Entry {
        conclusion: Conclusion::new("base:found", Verdict::Failed, ""),
        expected: None,
        found: Some("1".to_owned()),
        ..held
    };
    Record {
        run: "atomos-test-1-1-0".to_owned(),
        tool: tool(),
        started_ms: 1,
        stopped_ms: 2,
        entries: vec![bare, skipped, found],
        faults: vec![Fault {
            machine: "dmz".to_owned(),
            message: " it did not start".to_owned(),
        }],
        host: None,
    }
}

/// `record` said by an event stream, as a run says it: opened, each entry
/// and each fault, closed -- the stream's text.
pub(crate) fn streamed(record: &Record) -> String {
    let now = std::time::SystemTime::now();
    let mut written = Vec::new();
    let mut stream =
        crate::stream::Stream::begun(&mut written, &record.run, &record.tool, now).expect("begun");
    for entry in &record.entries {
        stream.attempt(entry, 1, now).expect("said");
        stream.ended(entry, 1, now).expect("said");
    }
    for fault in &record.faults {
        stream.fault(fault, now).expect("said");
    }
    stream.closed(record, now).expect("closed");
    String::from_utf8(written).expect("UTF-8")
}

#[test]
fn a_moment_is_said_in_utc_as_rfc_3339_writes_it() {
    // Technique: boundary values -- the epoch, a leap day, the turn of a
    // century that is no leap year and one that is. Oracle: the civil
    // calendar.
    let at_second = |seconds: u64| crate::utc(crate::moment(seconds * 1_000));
    assert_eq!(at_second(0), "1970-01-01T00:00:00Z");
    assert_eq!(at_second(951_782_400), "2000-02-29T00:00:00Z");
    assert_eq!(at_second(1_766_382_486), "2025-12-22T05:48:06Z");
    assert_eq!(at_second(4_107_542_399), "2100-02-28T23:59:59Z");
    assert_eq!(at_second(4_107_542_400), "2100-03-01T00:00:00Z");
    // Past what a calendar of jiff's can say: its last moment.
    assert_eq!(crate::moment(u64::MAX), jiff::Timestamp::MAX);
    assert_eq!(
        crate::milliseconds(std::time::UNIX_EPOCH + std::time::Duration::from_millis(1500)),
        1_500
    );
    assert_eq!(
        crate::milliseconds(std::time::UNIX_EPOCH - std::time::Duration::from_secs(1)),
        0
    );
}

/// The first second of the year 0, the first four digits of a year
/// write.
const FIRST: i64 = -62_167_219_200;

/// The last second a [`jiff::Timestamp`] holds: 9999-12-30T22:00:00Z.
const LAST: i64 = 253_402_207_200;

/// The moment `seconds` after the epoch.
fn at(seconds: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_second(seconds).expect("a moment jiff holds")
}

/// The seconds since 1970 RFC 3339's text `text` names in UTC, read by
/// jiff's parser of RFC 3339 (its Temporal grammar, of which RFC 3339
/// is a part) into its date, its time and its offset; none for a text
/// it refuses, or one whose offset is not `Z`.
fn rfc_3339(text: &str) -> Option<i64> {
    let pieces = jiff::fmt::temporal::Pieces::parse(text).ok()?;
    if !matches!(
        pieces.offset(),
        Some(jiff::fmt::temporal::PiecesOffset::Zulu)
    ) {
        return None;
    }
    let civil = pieces.date().to_datetime(pieces.time()?);
    let epoch = jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0);
    Some(civil.duration_since(epoch).as_secs())
}

#[test]
fn a_time_is_written_as_rfc_3339_writes_it_in_utc() {
    assert_eq!(crate::utc(at(0)), "1970-01-01T00:00:00Z");
    assert_eq!(crate::utc(at(951_782_400)), "2000-02-29T00:00:00Z");
    assert_eq!(crate::utc(at(1_797_914_383)), "2026-12-22T04:39:43Z");
    assert_eq!(crate::utc(at(4_107_542_399)), "2100-02-28T23:59:59Z");
}

/// Verifies: REQ-CI-6090. Technique: boundary. Oracle: specification
/// (RFC 3339's form, which writes four digits of a year and a second
/// without its fraction where none is asked; POSIX time: the epoch, the
/// last second a signed 32-bit count holds and the one after, the
/// proleptic Gregorian calendar's leap day of a year divisible by 400,
/// the first second four digits of a year write, and the last second a
/// `Timestamp` holds).
#[test]
fn the_calendar_s_edges_are_written_as_rfc_3339_names_them() {
    for (seconds, text) in [
        (FIRST, "0000-01-01T00:00:00Z"),
        (0, "1970-01-01T00:00:00Z"),
        (951_868_799, "2000-02-29T23:59:59Z"),
        (2_147_483_647, "2038-01-19T03:14:07Z"),
        (2_147_483_648, "2038-01-19T03:14:08Z"),
        (LAST, "9999-12-30T22:00:00Z"),
    ] {
        assert_eq!(crate::utc(at(seconds)), text, "{seconds}");
        assert_eq!(rfc_3339(text), Some(seconds), "{text}");
    }
    // A second is written whole, its fraction left out.
    assert_eq!(
        crate::utc(jiff::Timestamp::new(0, 999_999_999).expect("a moment")),
        "1970-01-01T00:00:00Z"
    );
    assert_eq!(jiff::Timestamp::MAX.as_second(), LAST);
    // The oracle reads UTC alone.
    assert_eq!(rfc_3339("1970-01-01T01:00:00+01:00"), None);
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_time_written_has_its_form_and_its_seconds(seconds in FIRST..=LAST) {
        let written = crate::utc(at(seconds));
        proptest::prop_assert_eq!(written.len(), 20);
        proptest::prop_assert!(written.ends_with('Z'));
        proptest::prop_assert_eq!(&written[17..19], format!("{:02}", seconds.rem_euclid(60)));
    }

    /// Verifies: REQ-CI-6090. Technique: property. Oracle:
    /// specification (RFC 3339: the text written is read by jiff's
    /// parser of RFC 3339 as the very second, over every second from
    /// the year 0 to the last a `Timestamp` holds).
    #[test]
    fn every_time_written_is_read_by_rfc_3339_as_its_second(seconds in FIRST..=LAST) {
        proptest::prop_assert_eq!(rfc_3339(&crate::utc(at(seconds))), Some(seconds));
    }
}

/// A writer that takes every byte until it is told to refuse -- told
/// through a shared borrow, while a stream writes through another.
#[derive(Default)]
struct Refusing {
    refuses: std::cell::Cell<bool>,
    taken: std::cell::RefCell<Vec<u8>>,
}

impl std::io::Write for &Refusing {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.refuses.get() {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
        }
        self.taken.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_stream_says_where_its_writer_refuses_and_writes_on_once_it_takes_again() {
    // Technique: state transition -- taking, refusing, taking again.
    // Oracle: each event a whole line, or the writer's refusal.
    let record = sample();
    let now = std::time::SystemTime::now();
    let writer = Refusing::default();
    let mut stream =
        crate::stream::Stream::begun(&writer, &record.run, &record.tool, now).expect("begun");
    writer.refuses.set(true);
    let refused = stream
        .attempt(&record.entries[0], 1, now)
        .expect_err("refused");
    assert_eq!(refused.kind(), std::io::ErrorKind::StorageFull);
    assert!(stream.fault(&record.faults[0], now).is_err());
    writer.refuses.set(false);
    stream
        .ended(&record.entries[0], 1, now)
        .expect("taken again");
    let taken = String::from_utf8(writer.taken.borrow().clone()).expect("UTF-8");
    assert_eq!(taken.lines().count(), 2, "{taken}");
    assert!(taken.ends_with('\n'));
}

#[test]
fn an_entry_concluded_anew_keeps_its_claim_requirements_and_measures() {
    // Technique: equivalence partitions -- a reason and none. Oracle: the
    // entry's own fields, but its verdict and evidence.
    let measured = sample().entries[8].clone();
    let failed = measured.clone().concluded(Verdict::Failed, "it fell");
    assert_eq!(failed.verdict(), Verdict::Failed);
    assert_eq!(failed.conclusion.evidence, ["it fell"]);
    assert_eq!(failed.conclusion.claim, measured.conclusion.claim);
    assert_eq!(
        failed.conclusion.requirements,
        measured.conclusion.requirements
    );
    assert_eq!(failed.conclusion.measures, measured.conclusion.measures);
    assert_eq!(failed.machine, measured.machine);
    let bare = failed.concluded(Verdict::Held, "");
    assert_eq!(bare.conclusion.evidence, Vec::<String>::new());
}

#[test]
fn an_entry_s_ids_and_names_carry_its_machine_and_phase() {
    let record = sample();
    let ids: Vec<String> = record.entries.iter().map(Entry::test_id).collect();
    assert_eq!(ids[0], "gw/system:hostname/live");
    assert_eq!(ids[5], "gw/system:hostname/live@breaking");
    assert_eq!(ids[7], "gw/system:hostname/live@after:reset");
    assert_eq!(record.entries[5].name(), "system:hostname/live (breaking)");
    assert_eq!(record.entries[1].family(), "tests");
    assert_eq!(record.entries[8].family(), "wifi", "an id without a colon");
    let begun = Record::begun("r", tool(), 7);
    assert_eq!((begun.started_ms, begun.stopped_ms), (7, 7));
    assert!(begun.entries.is_empty() && begun.faults.is_empty());
}

#[test]
fn a_phase_is_read_from_its_word_and_no_other() {
    // Requirement: the review of testrecord, finding 8 -- another runner
    // makes a phase from what it reads. Technique: round trip and
    // partition. Oracle: the phase's own word.
    for phase in [
        Phase::First,
        Phase::Breaking,
        Phase::After("cables".to_owned()),
        Phase::After("a:b".to_owned()),
    ] {
        assert_eq!(Phase::of_word(&phase.word()), Some(phase));
    }
    for word in ["", "after:", "First", "after", "breaking "] {
        assert_eq!(Phase::of_word(word), None, "{word:?}");
    }
    let refused = atomos_json::from_str::<Phase>("\"later\"").expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(said.contains("\"later\" is no phase"), "{said}");
}

#[test]
fn what_a_host_took_and_the_run_s_host_s_load_are_atomos_s_own_in_ctrf() {
    // Requirement: REQ-TEST-894 -- what a machine's host took is kept in
    // the claim's entry, the run's host's own load in the run's, both
    // written by CTRF under atomos's key. Technique: partition -- an entry
    // with a take and one without, a record with a load and one without.
    // Oracle: the record's schema (`host_took`, `host`) and CTRF's
    // `extra` (§4.6.1) of a test and of the run's environment.
    let took = Entry {
        host_took: Some(HostTook {
            steal_ms: 1200,
            unaccounted_ms: 25_100,
        }),
        ..failed()
    };
    let extra = &crate::ctrf::test(&took)["extra"][crate::ctrf::EXTRA]["host_took"];
    assert_eq!(
        (extra["steal_ms"].as_u64(), extra["unaccounted_ms"].as_u64()),
        (Some(1200), Some(25_100))
    );
    let none = &crate::ctrf::test(&failed())["extra"][crate::ctrf::EXTRA];
    assert!(none.get("host_took").is_none(), "{none}");
    let load = HostLoad {
        processors: 2,
        ticks: 60,
        busy_ticks: 20,
        steal_ticks: 5,
    };
    let environment = |record: &Record| {
        let document: atomos_json::Value =
            atomos_json::from_str(&crate::ctrf::document(record)).expect("CTRF");
        document["results"]["environment"]["extra"][crate::ctrf::EXTRA]["host"].clone()
    };
    let loaded = Record {
        host: Some(load),
        ..least()
    };
    let host = environment(&loaded);
    assert_eq!(
        [
            host["processors"].as_u64(),
            host["ticks"].as_u64(),
            host["busy_ticks"].as_u64(),
            host["steal_ticks"].as_u64(),
        ],
        [Some(2), Some(60), Some(20), Some(5)]
    );
    assert!(environment(&least()).is_null());
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: the review of testrecord, finding 8 -- the record is
    /// read back by any runner as it was written. Technique: property over
    /// generated records, a round trip through the record's own JSON.
    /// Oracle: the record's type.
    #[test]
    fn every_record_reads_back_from_its_json_as_it_was(record in records()) {
        let written = atomos_json::to_string(&record).expect("JSON");
        let read: Record = atomos_json::from_str(&written).expect("read back");
        proptest::prop_assert_eq!(read, record);
    }
}

mod formats {
    use std::collections::BTreeMap;

    use atomos_json::Value;
    use proptest::prelude::proptest;
    use proptest::test_runner::TestCaseError;

    use super::{least, records, streamed};
    use crate::{Entry, Record, Status, Verdict, ctrf, junit, tap};

    /// What a format says of one test: its id, its verdict, its place,
    /// and -- where the format carries them -- its column, its reason (the
    /// format's one message), its evidence (each sentence apart), its
    /// values, its requirements, its measures, its attachments, what was
    /// asked and the raw answer (each its text, or `<bytes>
    /// sha256:<hexadecimal>` and that it is a digest) and when.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
    struct Said {
        test_id: String,
        verdict: String,
        file: Option<String>,
        line: Option<u64>,
        column: Option<u64>,
        reason: Option<String>,
        evidence: Vec<String>,
        expected: Option<String>,
        found: Option<String>,
        requirements: Vec<String>,
        measures: Vec<String>,
        attachments: Vec<String>,
        asked: Option<(String, bool)>,
        raw: Option<(String, bool)>,
        at_ms: Option<u64>,
    }

    /// The record's own, each test by its id.
    fn recorded(record: &Record) -> BTreeMap<String, Said> {
        record
            .entries
            .iter()
            .map(|entry| {
                let said = Said {
                    test_id: entry.test_id(),
                    verdict: entry.verdict().word().to_owned(),
                    file: entry.place.file.clone(),
                    line: entry.place.line,
                    column: entry.place.column,
                    reason: Some(entry.conclusion.reason()).filter(|reason| !reason.is_empty()),
                    evidence: entry.conclusion.evidence.clone(),
                    expected: entry.expected.clone(),
                    found: entry.found.clone(),
                    requirements: entry.conclusion.requirements.clone(),
                    measures: measured(entry),
                    attachments: entry
                        .attachments
                        .iter()
                        .map(|kept| kept.path.display().to_string())
                        .collect(),
                    asked: entry
                        .asked
                        .as_ref()
                        .map(|said| (said.written(), said.is_digest())),
                    raw: entry
                        .raw
                        .as_ref()
                        .map(|said| (said.written(), said.is_digest())),
                    at_ms: entry.at_ms,
                };
                (said.test_id.clone(), said)
            })
            .collect()
    }

    /// An entry's measures, each as `<name> <value> <unit>`.
    fn measured(entry: &Entry) -> Vec<String> {
        entry
            .conclusion
            .measures
            .iter()
            .map(|measure| format!("{} {} {}", measure.name, measure.value, measure.unit.word()))
            .collect()
    }

    /// The strings of a JSON or YAML sequence, none where there is none.
    fn strings(value: &Value) -> Vec<String> {
        value.as_array().map_or_else(Vec::new, |texts| {
            texts
                .iter()
                .map(|text| text.as_str().expect("a string").to_owned())
                .collect()
        })
    }

    /// Each measure of a JSON or YAML sequence of them, as
    /// `<name> <value> <unit>`.
    fn measures_of(value: &Value) -> Vec<String> {
        value.as_array().map_or_else(Vec::new, |measures| {
            measures
                .iter()
                .map(|measure| {
                    format!(
                        "{} {} {}",
                        text(measure, "name").expect("a name"),
                        measure["value"].as_i64().expect("an integer"),
                        text(measure, "unit").expect("a unit")
                    )
                })
                .collect()
        })
    }

    /// A JSON string field of `value`.
    fn text(value: &Value, key: &str) -> Option<String> {
        value.get(key).and_then(Value::as_str).map(str::to_owned)
    }

    /// atomos's own fields of a CTRF test object or event: its
    /// requirements and its measures.
    fn own(value: &Value) -> (Vec<String>, Vec<String>) {
        let own = &value["extra"][ctrf::EXTRA];
        let requirements = own["requirements"]
            .as_array()
            .expect("requirements, always")
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        assert!(own["measures"].is_array(), "measures, always");
        (requirements, measures_of(&own["measures"]))
    }

    /// What was asked or the raw answer under `key` of atomos's own
    /// fields, read as JSON: `{"text": ...}`, or `{"length": <bytes>,
    /// "sha256": "<hexadecimal>"}` said as the daemon's line says it.
    fn bytes(own: &Value, key: &str) -> Option<(String, bool)> {
        let said = own.get(key)?;
        if let Some(whole) = text(said, "text") {
            return Some((whole, false));
        }
        let length = said.get("length").and_then(Value::as_u64)?;
        let sha256 = text(said, "sha256")?;
        Some((format!("{length} sha256:{sha256}"), true))
    }

    /// What the CTRF document says, read as JSON.
    fn from_ctrf(document: &str) -> BTreeMap<String, Said> {
        let document: Value = atomos_json::from_str(document).expect("JSON");
        document["results"]["tests"]
            .as_array()
            .expect("tests")
            .iter()
            .map(|test| {
                let extra = &test["extra"][ctrf::EXTRA];
                let (requirements, measures) = own(test);
                let said = Said {
                    test_id: text(test, "testId").expect("an id"),
                    verdict: text(test, "rawStatus").expect("the verdict"),
                    file: text(test, "filePath"),
                    line: test.get("line").and_then(Value::as_u64),
                    column: extra["place"].get("column").and_then(Value::as_u64),
                    reason: text(test, "message"),
                    evidence: strings(&extra["evidence"]),
                    expected: text(extra, "expected"),
                    found: text(extra, "found"),
                    requirements,
                    measures,
                    attachments: test
                        .get("attachments")
                        .and_then(Value::as_array)
                        .map_or_else(Vec::new, |kept| {
                            kept.iter().filter_map(|one| text(one, "path")).collect()
                        }),
                    asked: bytes(extra, "asked"),
                    raw: bytes(extra, "raw"),
                    at_ms: extra.get("at_ms").and_then(Value::as_u64),
                };
                (said.test_id.clone(), said)
            })
            .collect()
    }

    /// What the event stream says: each execution's place, its attempt's
    /// verdict and evidence -- what was asked, the raw answer and when --
    /// and its attachments.
    fn from_events(stream: &str) -> BTreeMap<String, Said> {
        let mut said: BTreeMap<String, Said> = BTreeMap::new();
        for line in stream.lines() {
            let event: Value = atomos_json::from_str(line).expect("a record a line");
            let Some(test_id) = text(&event, "testId") else {
                continue;
            };
            let entry = said.entry(test_id.clone()).or_insert_with(|| Said {
                test_id,
                ..Said::default()
            });
            match event["event"].as_str() {
                Some("attempt.finished") => {
                    entry.verdict = text(&event, "rawStatus").expect("the verdict");
                    entry.reason = text(&event, "message");
                    let own = &event["extra"][ctrf::EXTRA];
                    entry.asked = bytes(own, "asked");
                    entry.raw = bytes(own, "raw");
                    entry.at_ms = own.get("at_ms").and_then(Value::as_u64);
                }
                Some("attempt.attachment") => entry.attachments.extend(
                    event["attachments"]
                        .as_array()
                        .expect("attachments")
                        .iter()
                        .filter_map(|one| text(one, "path")),
                ),
                Some("execution.finished") => {
                    let extra = &event["extra"][ctrf::EXTRA];
                    entry.file = text(&event, "filePath");
                    entry.line = event.get("line").and_then(Value::as_u64);
                    entry.column = extra["place"].get("column").and_then(Value::as_u64);
                    entry.expected = text(extra, "expected");
                    entry.found = text(extra, "found");
                    entry.evidence = strings(&extra["evidence"]);
                    (entry.requirements, entry.measures) = own(&event);
                }
                other => panic!("{other:?} carries a test's id"),
            }
        }
        said
    }

    /// What the TAP document says, read by TAP 14's grammar: each test
    /// point's description, and its YAML block.
    fn from_tap(document: &str) -> Result<BTreeMap<String, Said>, TestCaseError> {
        let read = atomos_report_oracles::tap::read(document)
            .map_err(|why| TestCaseError::fail(format!("{why}\n{document}")))?;
        Ok(read
            .points
            .into_iter()
            .map(|point| {
                let block = point.block.unwrap_or_default();
                // Whole under its key, or its digest under `<key>_digest`.
                let bytes = |key: &str| {
                    text(&block, key).map(|whole| (whole, false)).or_else(|| {
                        text(&block, &format!("{key}_digest")).map(|digest| (digest, true))
                    })
                };
                let said = Said {
                    test_id: point.description,
                    verdict: text(&block, "verdict").unwrap_or_default(),
                    file: text(&block, "file"),
                    line: block.get("line").and_then(Value::as_u64),
                    column: block.get("column").and_then(Value::as_u64),
                    evidence: strings(&block["evidence"]),
                    expected: text(&block, "expected"),
                    found: text(&block, "found"),
                    requirements: strings(&block["requirements"]),
                    measures: measures_of(&block["measures"]),
                    asked: bytes("asked"),
                    raw: bytes("raw"),
                    at_ms: block.get("at_ms").and_then(Value::as_u64),
                    ..Said::default()
                };
                (said.test_id.clone(), said)
            })
            .collect())
    }

    /// CTRF, TAP and the event stream of `record` read back, each by its
    /// specification's means -- JSON and CTRF's schema, TAP 14's grammar,
    /// CTRF Stream's lifecycle -- saying what the record holds of each
    /// entry, as much as the format carries. JUnit's is read by xmllint,
    /// the reader a CI's tools are built on, in the mechanism stage's
    /// oracle (`junit.rs`): no reader of atomos's own stands in for it.
    fn agreed(record: &Record) -> Result<(), TestCaseError> {
        let recorded = recorded(record);
        let document = ctrf::document(record);
        let read: Value = atomos_json::from_str(&document).expect("JSON");
        proptest::prop_assert_eq!(atomos_report_oracles::ctrf::report(&read), Ok(()));
        proptest::prop_assert_eq!(&from_ctrf(&document), &recorded);
        // TAP's block names no attachment -- a file is the CI's to keep --
        // and has no message of its own: its evidence says each sentence.
        let in_tap: BTreeMap<String, Said> = recorded
            .iter()
            .map(|(id, said)| {
                (
                    id.clone(),
                    Said {
                        attachments: Vec::new(),
                        reason: None,
                        ..said.clone()
                    },
                )
            })
            .collect();
        proptest::prop_assert_eq!(&from_tap(&tap::document(record))?, &in_tap);
        let events = streamed(record);
        proptest::prop_assert_eq!(
            atomos_report_oracles::stream::read(&events),
            Ok(atomos_report_oracles::stream::Ended::Complete)
        );
        proptest::prop_assert_eq!(&from_events(&events), &recorded);
        Ok(())
    }

    #[test]
    fn evidence_split_otherwise_is_written_otherwise_by_every_format() {
        // Requirement: the review of testrecord, finding 5 -- a reader of
        // any form gets the conclusion's evidence back, not only its
        // sentences joined. Technique: example of the one pair the joined
        // reason cannot tell apart. Oracle: the record's type.
        let split = |evidence: &[&str]| {
            let mut record = least();
            record.entries.truncate(1);
            record.entries[0].conclusion.verdict = Verdict::Failed;
            record.entries[0].conclusion.evidence = evidence
                .iter()
                .map(|sentence| (*sentence).to_owned())
                .collect();
            record
        };
        let (one, two) = (split(&["a; b"]), split(&["a", "b"]));
        assert_eq!(
            one.entries[0].conclusion.reason(),
            two.entries[0].conclusion.reason()
        );
        for record in [&one, &two] {
            let evidence = &record.entries[0].conclusion.evidence;
            let read = |said: &BTreeMap<String, Said>| {
                said.values().next().expect("one test").evidence.clone()
            };
            assert_eq!(&read(&from_ctrf(&ctrf::document(record))), evidence);
            assert_eq!(&read(&from_events(&streamed(record))), evidence);
            assert_eq!(
                &read(&from_tap(&tap::document(record)).expect("TAP")),
                evidence
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: archreview-r19 R19-10 and decision 0277 §6 -- every
        /// form the record is written in reads back to the same entries.
        /// Technique: property over generated records, a round trip per
        /// format. Oracle: the record's type, each format read by its
        /// specification's reader.
        #[test]
        fn every_format_says_the_same_ids_verdicts_and_places(record in records()) {
            agreed(&record)?;
        }

        #[test]
        fn every_record_streamed_is_a_complete_stream_of_each_test_once(record in records()) {
            let stream = streamed(&record);
            proptest::prop_assert_eq!(
                atomos_report_oracles::stream::read(&stream),
                Ok(atomos_report_oracles::stream::Ended::Complete)
            );
            let events: Vec<Value> = stream
                .lines()
                .map(|line| atomos_json::from_str(line).expect("a record a line"))
                .collect();
            let count = |event: &str| events.iter().filter(|said| said["event"] == event).count();
            proptest::prop_assert_eq!(count("execution.finished"), record.entries.len());
            proptest::prop_assert_eq!(count("attempt.finished"), record.entries.len());
            proptest::prop_assert_eq!(
                count("attempt.attachment"),
                record.entries.iter().filter(|entry| !entry.attachments.is_empty()).count()
            );
            proptest::prop_assert_eq!(count("run.error"), record.faults.len());
            // Every record of the run's, and each execution its test's.
            for event in &events {
                proptest::prop_assert_eq!(&event["runId"], &Value::from(record.run.as_str()));
            }
            let ids: std::collections::BTreeSet<&str> = events
                .iter()
                .filter_map(|said| said["executionId"].as_str())
                .collect();
            proptest::prop_assert_eq!(ids.len(), record.entries.len());
        }

        #[test]
        fn every_record_is_a_ctrf_document_whose_summary_counts_its_tests(record in records()) {
            let text = ctrf::document(&record);
            let written: Value = atomos_json::from_str(&text).expect("JSON");
            proptest::prop_assert_eq!(atomos_report_oracles::ctrf::report(&written), Ok(()));
            let summary = &written["results"]["summary"];
            let tests = written["results"]["tests"].as_array().expect("tests");
            proptest::prop_assert_eq!(summary["tests"].as_u64(), u64::try_from(tests.len()).ok());
            for status in ["passed", "failed", "skipped", "pending", "other"] {
                let counted = tests.iter().filter(|test| test["status"] == status).count();
                proptest::prop_assert_eq!(summary[status].as_u64(), u64::try_from(counted).ok());
            }
            proptest::prop_assert!(summary["stop"].as_u64() >= summary["start"].as_u64());
            // An assertion failure only where a test failed, with a value.
            for test in tests {
                if test.get("assertionFailures").is_some() {
                    proptest::prop_assert_eq!(&test["status"], "failed");
                }
            }
            proptest::prop_assert!(text.ends_with("}\n"), "{text}");
        }
    }

    /// What a person's suite's report says of each case once atomos's
    /// own readers read it back ([`crate::suite`], decision 0277 §5): its
    /// name and status, by its word, in the order the document holds them,
    /// and whether it says the run was incomplete.
    fn imported(document: &str) -> (Vec<(String, &'static str)>, bool) {
        let read = crate::suite::read(document.as_bytes())
            .unwrap_or_else(|refusal| panic!("{}\n{document}", atomos_error::said(&refusal)));
        (
            read.cases
                .into_iter()
                .map(|case| (case.name, case.outcome.word()))
                .collect(),
            read.incomplete.is_some(),
        )
    }

    /// A verdict's status as JUnit and TAP say it, read back by a suite's
    /// readers: what lets no run pass failed -- JUnit's `failure` or
    /// `error`, TAP's `not ok` -- and neither (CTRF's `other`), which they
    /// have no word for, skipped.
    fn as_junit_and_tap_say(verdict: Verdict) -> &'static str {
        match (verdict.status(), verdict.passes()) {
            (_, false) => Status::Failed.word(),
            (Status::Other, true) => Status::Skipped.word(),
            (status @ (Status::Passed | Status::Failed | Status::Skipped), true) => status.word(),
        }
    }

    /// The record written in each format a suite's report may be and
    /// read back by the readers a suite's report is imported with.
    fn round_tripped(record: &Record) -> Result<(), TestCaseError> {
        // CTRF: one test an entry, in the record's order, by its name and
        // its very status, `other` too: one type decides it, written and
        // read.
        let (cases, incomplete) = imported(&ctrf::document(record));
        let expected: Vec<(String, &str)> = record
            .entries
            .iter()
            .map(|entry| (entry.name(), entry.verdict().status().word()))
            .collect();
        proptest::prop_assert_eq!(&cases, &expected);
        proptest::prop_assert!(!incomplete);
        // TAP: a point an entry, by its test's id; a fault bails out,
        // which leaves the run incomplete.
        let (cases, incomplete) = imported(&tap::document(record));
        let expected: Vec<(String, &str)> = record
            .entries
            .iter()
            .map(|entry| (entry.test_id(), as_junit_and_tap_say(entry.verdict())))
            .collect();
        proptest::prop_assert_eq!(&cases, &expected);
        proptest::prop_assert_eq!(incomplete, !record.faults.is_empty());
        // JUnit: a case an entry, by its class and name, a suite a
        // machine in the machines' order -- and an error case a fault.
        let (mut cases, incomplete) = imported(&junit::document(record));
        let mut expected: Vec<(String, &str)> = record
            .entries
            .iter()
            .map(|entry| {
                (
                    format!("{}.{}.{}", entry.machine, entry.family(), entry.name()),
                    as_junit_and_tap_say(entry.verdict()),
                )
            })
            .chain(
                record
                    .faults
                    .iter()
                    .map(|fault| (format!("{0}.{0}", fault.machine), Status::Failed.word())),
            )
            .collect();
        cases.sort_by(|one, other| one.0.cmp(&other.0));
        expected.sort_by(|one, other| one.0.cmp(&other.0));
        proptest::prop_assert_eq!(&cases, &expected);
        proptest::prop_assert!(!incomplete);
        Ok(())
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: decision 0277 §5 and §6 -- a suite's report in
        /// JUnit's XML, CTRF or TAP is read by atomos's own readers, and
        /// atomos's record writes the same three. Technique: property
        /// over generated records, a round trip. Oracle: the invariant
        /// that each format's own words for a verdict (CTRF's status,
        /// JUnit's `failure`/`error`/`skipped`, TAP's `not ok`/`# SKIP`)
        /// are what is read back, for every entry and fault.
        #[test]
        fn every_report_atomos_writes_reads_back_as_a_suite_s_report(record in records()) {
            round_tripped(&record)?;
        }
    }

    #[test]
    fn every_format_says_the_same_of_entries_with_least_and_of_every_verdict() {
        // Technique: boundary values (`least`), which the property reaches
        // by chance and the coverage run, which skips it, never; and an
        // equivalence class of each verdict (`sample`). Oracle: each
        // format's reading, as the property's.
        let record = least();
        let found = &record.entries[2];
        agreed(&record).expect("agreed");
        round_tripped(&record).expect("read back");
        agreed(&super::sample()).expect("agreed");
        round_tripped(&super::sample()).expect("read back");
        // CTRF's assertion failure of a value found alone: its actual
        // value, nothing expected and no message.
        assert_eq!(
            ctrf::assertion_failure(found),
            Some(atomos_json::json!({ "actual": "1" }))
        );
        assert!(tap::document(&record).contains("ok 2 - gw/base:skipped # SKIP \"not built\"\n"));
        // JUnit's case of a claim with no place has neither file nor
        // line, and a skip with no reason says only the verdict; how the
        // whole reads is xmllint's to say (`junit.rs`).
        let junit = junit::document(&record);
        let bare = junit
            .lines()
            .find(|line| line.contains("name=\"base:bare\""))
            .expect("a case of its own");
        assert!(
            !bare.contains(" file=") && !bare.contains(" line="),
            "{bare}"
        );
        assert!(
            junit.contains("<skipped message=\"not built\"/>"),
            "{junit}"
        );
    }

    // The CLI's record's test of the answer's evidence (roadmap M0.268,
    // b1136b6672e), carried with the record into this crate (D-3).
    #[test]
    fn every_format_says_what_was_asked_whole_and_the_raw_answer_by_its_digest() {
        // Technique: example, one of each form -- a value said whole
        // with a character each format escapes, and a digest whose bytes
        // count up, so that their order in its hexadecimal shows.
        // Oracle: each format's text, written out by hand from its
        // specification: CTRF's `extra` (§4.6.1), TAP 14's YAML block
        // (a tab escaped as YAML's double-quoted scalar escapes it) and
        // JUnit's `system-out`.
        let sha256: [u8; crate::DIGEST] =
            std::array::from_fn(|at| u8::try_from(at).expect("small"));
        let hexadecimal = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let entry = Entry {
            asked: Some(crate::Said::Whole("file-equals\t/etc/hostname".to_owned())),
            raw: Some(crate::Said::Digest {
                length: 300,
                sha256,
            }),
            at_ms: Some(1_798_134_594_000),
            ..super::entry("system:hostname", Verdict::Held, "", crate::Phase::First)
        };
        let record = Record {
            entries: vec![entry],
            faults: Vec::new(),
            ..least()
        };
        agreed(&record).expect("agreed");
        let document: Value = atomos_json::from_str(&ctrf::document(&record)).expect("JSON");
        let own = &document["results"]["tests"][0]["extra"]["de.ts13.atomos.test"];
        assert_eq!(
            own["asked"],
            atomos_json::json!({ "text": "file-equals\t/etc/hostname" })
        );
        assert_eq!(
            own["raw"],
            atomos_json::json!({ "length": 300, "sha256": hexadecimal })
        );
        assert_eq!(own["at_ms"], atomos_json::json!(1_798_134_594_000_u64));
        let tap = tap::document(&record);
        for line in [
            "  asked: \"file-equals\\u0009/etc/hostname\"\n".to_owned(),
            format!("  raw_digest: \"300 sha256:{hexadecimal}\"\n"),
            "  at_ms: 1798134594000\n".to_owned(),
        ] {
            assert!(tap.contains(&line), "{line}{tap}");
        }
        assert!(!tap.contains("  raw: "), "{tap}");
        let junit = junit::document(&record);
        let out = format!(
            "<system-out>asked: file-equals&#9;/etc/hostname&#10;raw digest: 300 sha256:{hexadecimal}&#10;at_ms: 1798134594000</system-out>"
        );
        assert!(junit.contains(&out), "{junit}");
    }
}
