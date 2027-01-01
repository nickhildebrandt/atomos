// SPDX-License-Identifier: Apache-2.0

//! The answers of the feeds' reader, written by the reader and read by the
//! scan. Technique: round trip of every kind of answer, each field given
//! every value its reader may give it; a partition of what is no answer,
//! item by item; and any bytes read as every kind. Oracle: the value
//! written, and the reader's refusal naming the item.

#![cfg(test)]

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_cbor::{Form, Value};
use atomos_intake::chromiumdash::Published;
use atomos_security_documents::osv;
use atomos_testkit::golden;
use proptest::prelude::{any, proptest};

use super::{
    Answer, Answered, Held, ITEM, MOST, Malformed, RECORDS, VALUES, moment, moment_value, read,
    written,
};
use crate::confined::Piece;
use crate::confined::request::{self, Request, Work};
use crate::feeds::nvd::meta::Meta;
use crate::feeds::nvd::{Assessment, Scored};
use crate::feeds::osv::archive::Ecosystem;
use crate::feeds::{epss, kev, tracker};

/// `items` as an array.
fn list(items: Vec<Value>) -> Value {
    Value::from(items)
}

/// What a document was held to.
fn held() -> Held {
    Held {
        sha256: "ab".repeat(32),
        size: 7,
    }
}

/// `value` read back as it was written, and a refusal of its kind too.
fn round_trip<T: Answered + PartialEq + std::fmt::Debug + Clone>(value: &T) {
    let answer = Answer::Read {
        held: held(),
        value: value.clone(),
    };
    assert_eq!(read::<T>(&written(&answer)), Ok(answer));
    for refused in [
        Answer::Refused {
            held: Some(held()),
            why: "it does not read".to_owned(),
        },
        Answer::Refused {
            held: None,
            why: String::new(),
        },
    ] {
        assert_eq!(read::<T>(&written(&refused)), Ok(refused));
    }
}

/// 2026-12-20T18:00:07.062642614Z, and a moment before the Unix epoch.
fn moments() -> [SystemTime; 3] {
    let epoch = SystemTime::UNIX_EPOCH;
    [
        epoch + Duration::new(1_797_789_607, 62_642_614),
        epoch - Duration::new(86_400, 250_000_000),
        epoch - Duration::new(1, 0),
    ]
}

#[test]
fn a_moment_is_read_back_to_the_nanosecond_either_side_of_the_epoch() {
    for at in moments().into_iter().chain([SystemTime::UNIX_EPOCH]) {
        assert_eq!(moment(&moment_value(at)), Some(at));
    }
    let pair = |seconds: u64, nanoseconds: u64| list(vec![seconds.into(), nanoseconds.into()]);
    for none in [
        pair(0, 1_000_000_000),
        list(vec![Value::from(0_u64)]),
        Value::from("2026-12-20"),
        // Seconds past what a moment holds.
        pair(u64::MAX, 0),
        // The first second of the signed range, which no moment is
        // written back as.
        list(vec![i64::MIN.into(), Value::from(0_u64)]),
    ] {
        assert_eq!(moment(&none), None, "{none:?}");
    }
}

#[test]
fn a_gzip_file_unpacked_is_answered_by_its_digest_alone() {
    round_trip(&());
}

#[test]
fn nvd_s_meta_is_read_back() {
    for modified in moments() {
        round_trip(&Meta {
            modified,
            size: u64::MAX,
            sha256: "cd".repeat(32),
        });
    }
}

/// Debian's tracker: every status, urgency and scope, and a package of no
/// issue.
fn a_tracker() -> tracker::Tracker {
    let statuses = [
        tracker::Status::Resolved,
        tracker::Status::Open,
        tracker::Status::Undetermined,
    ];
    let urgencies = [
        tracker::Urgency::Unimportant,
        tracker::Urgency::Low,
        tracker::Urgency::Medium,
        tracker::Urgency::High,
        tracker::Urgency::EndOfLife,
        tracker::Urgency::Unassigned,
    ];
    let mut releases = BTreeMap::new();
    for (index, urgency) in urgencies.into_iter().enumerate() {
        releases.insert(
            format!("release-{index}"),
            tracker::Assessment {
                status: statuses[index % statuses.len()],
                fixed: (index % 2 == 0).then(|| "1:9.2p1-2+deb12u8".to_owned()),
                urgency,
                no_advisory: (index % 3 == 0).then(|| "postponed".to_owned()),
            },
        );
    }
    let issue = |name: &str, scope| tracker::Issue {
        name: name.to_owned(),
        description: "regreSSHion".to_owned(),
        scope,
        releases: releases.clone(),
    };
    tracker::Tracker {
        packages: BTreeMap::from([
            (
                "openssh".to_owned(),
                vec![
                    issue("CVE-2024-6387", Some(tracker::Scope::Remote)),
                    issue("CVE-2008-3844", Some(tracker::Scope::Local)),
                    issue("TEMP-0000000-1A2B3C", None),
                ],
            ),
            ("zlib".to_owned(), Vec::new()),
        ]),
    }
}

#[test]
fn the_tracker_is_read_back_with_every_status_urgency_and_scope() {
    round_trip(&a_tracker());
    round_trip(&tracker::Tracker::default());
}

/// CISA's catalogue of two entries, released at `released`.
fn a_catalogue(released: SystemTime) -> kev::Catalogue {
    kev::Catalogue {
        version: "2026.12.11".to_owned(),
        released,
        entries: BTreeMap::from([
            (
                "CVE-2021-44228".to_owned(),
                kev::Exploited {
                    added: "2021-12-10".to_owned(),
                    due: Some("2021-12-24".to_owned()),
                    ransomware: true,
                },
            ),
            (
                "CVE-2024-6387".to_owned(),
                kev::Exploited {
                    added: "2024-07-01".to_owned(),
                    due: None,
                    ransomware: false,
                },
            ),
        ]),
    }
}

#[test]
fn cisa_s_catalogue_is_read_back() {
    for released in moments() {
        round_trip(&a_catalogue(released));
    }
}

/// FIRST's scores, from nought to whole.
fn some_scores() -> epss::Scores {
    epss::Scores {
        model: "v2026.06.15".to_owned(),
        scored: moments()[0],
        scores: BTreeMap::from([
            (
                "CVE-2024-6387".to_owned(),
                epss::Likelihood {
                    probability: 3324,
                    percentile: epss::WHOLE,
                },
            ),
            (
                "CVE-2008-3844".to_owned(),
                epss::Likelihood {
                    probability: 0,
                    percentile: 0,
                },
            ),
        ]),
    }
}

#[test]
fn first_s_scores_are_read_back_from_nought_to_whole() {
    round_trip(&some_scores());
}

/// NVD's assessments, from nought to a hundred.
fn some_assessments() -> Vec<Scored> {
    vec![
        Scored {
            id: "CVE-2024-6387".to_owned(),
            assessments: vec![
                Assessment {
                    version: "3.1".to_owned(),
                    vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H".to_owned(),
                    score: 81,
                    source: "nvd@nist.gov".to_owned(),
                    primary: true,
                },
                Assessment {
                    version: "2.0".to_owned(),
                    vector: "AV:N/AC:L/Au:N/C:N/I:N/A:N".to_owned(),
                    score: 0,
                    source: "cna".to_owned(),
                    primary: false,
                },
            ],
        },
        Scored {
            id: "CVE-2026-9".to_owned(),
            assessments: vec![Assessment {
                version: "4.0".to_owned(),
                vector: String::new(),
                score: 100,
                source: String::new(),
                primary: false,
            }],
        },
    ]
}

#[test]
fn nvd_s_assessments_are_read_back_from_nought_to_a_hundred() {
    round_trip(&some_assessments());
    round_trip(&Vec::<Scored>::new());
}

/// An OSV record whose every field holds something.
fn record() -> osv::Record {
    let specific = osv::Specific {
        severity: Some("HIGH".to_owned()),
        informational: Some("unmaintained".to_owned()),
        categories: vec!["memory-corruption".to_owned(), "malicious".to_owned()],
    };
    osv::Record {
        id: "RUSTSEC-2024-0001".to_owned(),
        aliases: vec!["CVE-2024-1".to_owned(), "GHSA-xxxx".to_owned()],
        related: vec!["DSA-1".to_owned()],
        upstream: vec!["CVE-2024-2".to_owned()],
        modified: Some("2026-12-20T18:00:07.062642614Z".to_owned()),
        withdrawn: Some("2026-12-21T00:00:00Z".to_owned()),
        summary: Some("a summary".to_owned()),
        details: Some("details, of any length".to_owned()),
        affected: vec![osv::Affected {
            package: osv::Package {
                ecosystem: "crates.io".to_owned(),
                name: "smallvec".to_owned(),
            },
            ranges: vec![osv::Range {
                kind: "SEMVER".to_owned(),
                events: vec![
                    osv::Event {
                        introduced: Some("0".to_owned()),
                        ..osv::Event::default()
                    },
                    osv::Event {
                        fixed: Some("1.6.1".to_owned()),
                        last_affected: Some("1.6.0".to_owned()),
                        limit: Some("2".to_owned()),
                        ..osv::Event::default()
                    },
                ],
            }],
            versions: vec!["1.6.0".to_owned()],
            database_specific: specific.clone(),
        }],
        severity: vec![osv::Scoring {
            kind: "CVSS_V3".to_owned(),
            vector: "CVSS:3.1/AV:N".to_owned(),
        }],
        database_specific: specific,
    }
}

/// An OSV record of nothing but its name and a package of no name.
fn a_bare_record() -> osv::Record {
    osv::Record {
        id: "DSA-1".to_owned(),
        aliases: Vec::new(),
        related: Vec::new(),
        upstream: Vec::new(),
        modified: None,
        withdrawn: None,
        summary: None,
        details: None,
        affected: vec![osv::Affected {
            package: osv::Package::default(),
            ranges: Vec::new(),
            versions: Vec::new(),
            database_specific: osv::Specific::default(),
        }],
        severity: Vec::new(),
        database_specific: osv::Specific::default(),
    }
}

#[test]
fn osv_s_records_are_read_back_whole_and_the_archive_s_newest_moment_beside() {
    for newest in [Some(moments()[0]), None] {
        round_trip(&Ecosystem {
            records: vec![record(), a_bare_record()],
            newest,
        });
    }
}

/// Google's releases, one at the Unix epoch.
fn some_releases() -> Vec<Published> {
    let published = |version: &str, milliseconds: i64| Published {
        version: atomos_intake::version::read(version).expect("a version"),
        at: jiff::Timestamp::from_millisecond(milliseconds).expect("a moment"),
    };
    vec![
        published("159.0.8154.112", 1_797_789_607_062),
        published("143.0.7499.40", 0),
    ]
}

#[test]
fn google_s_releases_are_read_back_as_the_listing_wrote_them() {
    round_trip(&some_releases());
}

/// `items`, each written as an item of an answer.
fn items(items: &[Value]) -> Vec<u8> {
    items
        .iter()
        .flat_map(|item| atomos_cbor::write(item, Form::Deterministic).expect("written"))
        .collect()
}

/// The first item of an answer read of `count` records, held to
/// [`held`].
fn reading(count: u64) -> Value {
    let digest: Vec<u8> = vec![0xab; 32];
    list(vec![
        0_u64.into(),
        list(vec![digest.into(), 7_u64.into()]),
        count.into(),
    ])
}

#[test]
fn what_is_no_answer_is_refused_naming_its_item() {
    fn shape<T>(item: u64, expected: &'static str) -> Result<Answer<T>, Malformed> {
        Err(Malformed::Shape { item, expected })
    }
    // Its first item: no answer, a reading of no digest, a refusal of no
    // reason.
    for first in [
        Value::from("an answer"),
        list(vec![2_u64.into(), Value::Null, "why".into()]),
        list(vec![0_u64.into(), Value::Null]),
    ] {
        assert_eq!(
            read::<()>(&items(std::slice::from_ref(&first))),
            shape(0, super::ANSWER),
            "{first:?}"
        );
    }
    let short_digest = list(vec![
        0_u64.into(),
        list(vec![vec![0_u8; 31].into(), 7_u64.into()]),
        0_u64.into(),
    ]);
    assert_eq!(
        read::<()>(&items(&[short_digest])),
        shape(0, super::READING)
    );
    let uncounted = list(vec![
        0_u64.into(),
        list(vec![vec![0_u8; 32].into(), 7_u64.into()]),
        "none".into(),
    ]);
    assert_eq!(read::<()>(&items(&[uncounted])), shape(0, super::READING));
    for refusal in [
        list(vec![1_u64.into(), Value::Null, 0_u64.into()]),
        list(vec![1_u64.into(), "held".into(), "why".into()]),
    ] {
        assert_eq!(read::<()>(&items(&[refusal])), shape(0, super::REFUSAL));
    }
    // More records than an answer may hold, said before any is read.
    assert_eq!(
        read::<()>(&items(&[reading(RECORDS + 1)])),
        Err(Malformed::Records { count: RECORDS + 1 })
    );
    // A head of another kind's shape, at the head's item.
    assert_eq!(
        read::<kev::Catalogue>(&items(&[reading(0), Value::Null])),
        shape(1, <kev::Catalogue as Answered>::HEAD)
    );
    // A record not of its kind's shape, at its item.
    assert_eq!(
        read::<Vec<Scored>>(&items(&[reading(2), Value::Null, Value::from("CVE")])),
        shape(2, <Vec<Scored> as Answered>::RECORD)
    );
    // Records a kind of none holds, said where the first is.
    assert_eq!(
        read::<()>(&items(&[reading(1), Value::Null, Value::Null])),
        shape(2, <() as Answered>::RECORD)
    );
    // Fewer records than it said: the answer ends inside.
    assert!(matches!(
        read::<Vec<Scored>>(&items(&[reading(1), Value::Null])),
        Err(Malformed::Cbor { item: 2, .. })
    ));
    // Bytes after its last item.
    let mut trailing = items(&[reading(0), Value::Null]);
    let end = trailing.len();
    trailing.push(0);
    assert_eq!(read::<()>(&trailing), Err(Malformed::Trailing { at: end }));
    // No CBOR, or not in the deterministic form: an integer in more bytes
    // than it needs.
    assert!(matches!(
        read::<()>(b"\xff"),
        Err(Malformed::Cbor { item: 0, .. })
    ));
    assert!(matches!(
        read::<()>(b"\x18\x01"),
        Err(Malformed::Cbor { item: 0, .. })
    ));
    // Longer than an answer may be, refused before it is read.
    assert_eq!(
        read::<()>(&vec![0; MOST + 1]),
        Err(Malformed::Long { length: MOST + 1 })
    );
}

#[test]
fn a_field_out_of_its_range_is_no_record() {
    let refused = |record: Value| {
        read::<epss::Scores>(&items(&[
            reading(1),
            list(vec!["v1".into(), moment_value(moments()[0])]),
            record,
        ]))
    };
    let expected = Err(Malformed::Shape {
        item: 2,
        expected: <epss::Scores as Answered>::RECORD,
    });
    let whole = u64::from(epss::WHOLE);
    for record in [
        list(vec!["CVE-1".into(), (whole + 1).into(), 0_u64.into()]),
        list(vec!["CVE-1".into(), 0_u64.into(), u64::MAX.into()]),
        list(vec!["CVE-1".into(), 0_u64.into()]),
    ] {
        assert_eq!(refused(record), expected);
    }
    let score = |score: u64| {
        read::<Vec<Scored>>(&items(&[
            reading(1),
            Value::Null,
            list(vec![
                "CVE-1".into(),
                list(vec![list(vec![
                    "3.1".into(),
                    "v".into(),
                    score.into(),
                    "s".into(),
                    true.into(),
                ])]),
            ]),
        ]))
    };
    assert!(score(100).is_ok());
    assert!(score(101).is_err());
    assert!(score(256).is_err());
}

#[test]
fn every_kind_s_refusals_are_said() {
    assert_eq!(
        Malformed::Shape {
            item: 3,
            expected: "record"
        }
        .to_string(),
        "item 3 of the answer is no record"
    );
    assert_eq!(
        Malformed::Records { count: 9 }.to_string(),
        format!("the answer says it holds 9 records, more than the {RECORDS} one may")
    );
    assert_eq!(
        Malformed::Long { length: 9 }.to_string(),
        format!("the answer is 9 bytes, more than the {MOST} one may be")
    );
    assert_eq!(
        Malformed::Trailing { at: 9 }.to_string(),
        "the answer holds bytes after its last item, at byte 9"
    );
    assert_eq!(
        Malformed::Values { item: 1 }.to_string(),
        format!("item 1 of the answer holds more values than the {VALUES} an answer may")
    );
    assert!(
        read::<()>(b"\xff")
            .map_err(|malformed| atomos_error::said(&malformed))
            .is_err_and(|said| said.starts_with("item 0 of the answer is no CBOR it admits: "))
    );
    // An item as long as OSV's largest record is admitted.
    assert!(u64::try_from(ITEM).is_ok_and(|item| item > osv::BYTES));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_bytes_end_in_an_answer_of_each_kind_or_its_refusal(bytes in any::<Vec<u8>>()) {
        let _ = read::<()>(&bytes);
        let _ = read::<Meta>(&bytes);
        let _ = read::<tracker::Tracker>(&bytes);
        let _ = read::<kev::Catalogue>(&bytes);
        let _ = read::<epss::Scores>(&bytes);
        let _ = read::<Vec<Scored>>(&bytes);
        let _ = read::<Ecosystem>(&bytes);
        let _ = read::<Vec<Published>>(&bytes);
    }
}

#[test]
fn an_answer_of_more_values_than_it_may_hold_is_refused_before_it_is_decoded() {
    // A head of nothing but nulls, as many as the answer may hold whole:
    // one value each, a byte each, and the head and the first item's
    // values past the bound.
    let array = |count: u64| {
        let length = u32::try_from(count).expect("a length");
        let mut array = vec![0x9a];
        array.extend_from_slice(&length.to_be_bytes());
        array.resize(array.len() + usize::try_from(count).expect("a count"), 0xf6);
        array
    };
    let nulls = array(VALUES);
    let answer = [items(&[reading(0)]), nulls].concat();
    assert_eq!(read::<()>(&answer), Err(Malformed::Values { item: 1 }));
    // One value fewer, and the answer is read on, to its head's shape.
    let first = items(&[reading(0)]);
    let spent = 6;
    let fewer = array(VALUES - spent - 1);
    assert!(matches!(
        read::<()>(&[first, fewer].concat()),
        Err(Malformed::Shape { item: 1, .. })
    ));
}

/// A read answer of `value`, and a refusal of its kind.
fn answers_of<T: Answered>(value: T) -> [Vec<u8>; 2] {
    let refused = Answer::<T>::Refused {
        held: Some(held()),
        why: "it does not read".to_owned(),
    };
    [
        written(&Answer::Read {
            held: held(),
            value,
        }),
        written(&refused),
    ]
}

/// The seeds of the fuzz target `read_feed_reader_answer`, held to what is
/// written now; `ATOMOS_BLESS=1 cargo test -p atomos-scan --lib seeds`
/// writes them again. A seed is its first byte -- the reader the target
/// picks by it -- and what that reader reads: a piece of an answer and an
/// answer's end; an answer read and one refused of every kind of work; a
/// request of every work. So a run starts at each of the readers' paths.
#[test]
fn the_fuzz_target_s_seeds_are_what_is_written_now() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join("read_feed_reader_answer");
    let seed = |name: &str, which: u8, bytes: &[u8]| {
        golden::held(directory.join(name), [&[which][..], bytes].concat());
    };
    seed("piece-bytes.bin", 0, &Piece::Bytes(b"an answer").written());
    seed("piece-end.bin", 0, &Piece::End(9).written());
    for (which, kind, [read, refused]) in [
        (1, "digest", answers_of(())),
        (
            2,
            "meta",
            answers_of(Meta {
                modified: moments()[0],
                size: 7,
                sha256: "cd".repeat(32),
            }),
        ),
        (3, "tracker", answers_of(a_tracker())),
        (4, "catalogue", answers_of(a_catalogue(moments()[0]))),
        (5, "scores", answers_of(some_scores())),
        (6, "assessments", answers_of(some_assessments())),
        (
            7,
            "records",
            answers_of(Ecosystem {
                records: vec![record(), a_bare_record()],
                newest: Some(moments()[0]),
            }),
        ),
        (8, "releases", answers_of(some_releases())),
    ] {
        seed(&format!("{kind}-read.bin"), which, &read);
        seed(&format!("{kind}-refused.bin"), which, &refused);
    }
    let wanted = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
    for (name, work) in [
        ("unpacked", Work::Unpacked),
        ("meta", Work::Meta),
        (
            "tracker",
            Work::Tracker {
                wanted: wanted(&["openssh", "zlib"]),
            },
        ),
        ("catalogue", Work::Kev),
        ("scores", Work::Epss),
        ("assessments", Work::Nvd),
        (
            "records",
            Work::Osv {
                ecosystem: "Debian:13".to_owned(),
                wanted: wanted(&["openssh"]),
                now: moments()[0],
            },
        ),
        ("releases", Work::Chromium),
    ] {
        let asked = request::written(&Request {
            at: 0,
            length: 7,
            work,
        });
        seed(&format!("request-{name}.bin"), 9, &asked);
    }
}

/// `value` with each array in it, one at a time, one member longer -- a
/// null more -- and each null an empty array: no array of an answer is
/// read at another length than it is written at, or where a null may
/// stand (an absent optional field, a head of nothing), and no list of an
/// answer holds a null.
fn reshaped(value: &Value) -> Vec<Value> {
    match value {
        Value::Null => vec![list(Vec::new())],
        Value::Array(members) => {
            let mut longer = members.clone();
            longer.push(Value::Null);
            let mut all = vec![list(longer)];
            all.extend(within(members, reshaped));
            all
        }
        _ => Vec::new(),
    }
}

/// `value` with each number in it, one at a time, made 6: one past the
/// tracker's most urgency, and past its statuses and scopes.
fn renumbered(value: &Value) -> Vec<Value> {
    match value {
        Value::Integer(_) => vec![Value::from(6_u64)],
        Value::Array(members) => within(members, renumbered),
        _ => Vec::new(),
    }
}

/// The array of `members` with one of them, one at a time, changed as
/// `changes` changes it.
fn within(members: &[Value], changes: fn(&Value) -> Vec<Value>) -> Vec<Value> {
    let mut all = Vec::new();
    for (at, member) in members.iter().enumerate() {
        for changed in changes(member) {
            let mut members = members.to_vec();
            if let Some(place) = members.get_mut(at) {
                *place = changed;
            }
            all.push(list(members));
        }
    }
    all
}

/// `value` with each value in it, one at a time, given another type: a
/// text a number, anything else but a null a text. A null stays: it is
/// what an absent optional field is written as, and a text there may be
/// the field's value.
fn retyped(value: &Value) -> Vec<Value> {
    let mut all = match value {
        Value::Null => Vec::new(),
        Value::Text(_) => vec![Value::from(0_u64)],
        _ => vec![Value::from("retyped")],
    };
    if let Value::Array(members) = value {
        all.extend(within(members, retyped));
    }
    all
}

/// Every head and record of an answer of `value` with one of its values
/// given another type ([`retyped`]): refused, at that item.
fn refused_retyped<T: Answered + std::fmt::Debug>(value: T) {
    refused_changed(value, 1, retyped);
}

/// Every item of an answer of `value` from its item `first` on -- its
/// first item, which says what the answer is, is item 0 -- with one of its
/// values changed as `changes` changes it, one at a time: refused, at that
/// item.
fn refused_changed<T: Answered + std::fmt::Debug>(
    value: T,
    first: usize,
    changes: fn(&Value) -> Vec<Value>,
) {
    let answer = written(&Answer::Read {
        held: held(),
        value,
    });
    let mut decoded = Vec::new();
    let mut rest = answer.as_slice();
    while !rest.is_empty() {
        let (item, length) = atomos_cbor::read_first(rest, &super::ADMITTED).expect("an item");
        decoded.push(item.value);
        rest = rest.get(length..).expect("within the answer");
    }
    for (at, item) in decoded.iter().enumerate().skip(first) {
        for changed in changes(item) {
            let mut changed_items = decoded.clone();
            if let Some(place) = changed_items.get_mut(at) {
                *place = changed.clone();
            }
            let outcome = read::<T>(&items(&changed_items));
            assert!(
                matches!(outcome, Err(Malformed::Shape { item, .. }) if item == at as u64),
                "item {at} as {changed:?}: {outcome:?}"
            );
        }
    }
}

#[test]
fn a_value_of_another_type_anywhere_in_an_answer_is_refused_at_its_item() {
    refused_retyped(());
    refused_retyped(Meta {
        modified: moments()[1],
        size: 7,
        sha256: "cd".repeat(32),
    });
    refused_retyped(a_tracker());
    refused_retyped(a_catalogue(moments()[0]));
    refused_retyped(some_scores());
    refused_retyped(some_assessments());
    refused_retyped(Ecosystem {
        records: vec![record(), a_bare_record()],
        newest: Some(moments()[0]),
    });
    refused_retyped(Ecosystem {
        records: Vec::new(),
        newest: None,
    });
    refused_retyped(some_releases());
}

/// Verifies: M4.341 (the scan's reader of answers reads no shape but its
/// own). Technique: partition of shapes -- every array of every item,
/// the first included, one member longer, and every null an array.
/// Oracle: specification (refused, naming that item).
#[test]
fn an_array_of_another_length_or_a_null_made_an_array_anywhere_in_an_answer_is_refused_at_its_item()
{
    refused_changed((), 0, reshaped);
    refused_changed(
        Meta {
            modified: moments()[1],
            size: 7,
            sha256: "cd".repeat(32),
        },
        0,
        reshaped,
    );
    refused_changed(a_tracker(), 0, reshaped);
    refused_changed(a_catalogue(moments()[0]), 0, reshaped);
    refused_changed(some_scores(), 0, reshaped);
    refused_changed(some_assessments(), 0, reshaped);
    refused_changed(
        Ecosystem {
            records: vec![record(), a_bare_record()],
            newest: Some(moments()[0]),
        },
        0,
        reshaped,
    );
    refused_changed(
        Ecosystem {
            records: Vec::new(),
            newest: None,
        },
        0,
        reshaped,
    );
    refused_changed(some_releases(), 0, reshaped);
}

/// Verifies: M4.341 (the tracker's enumerations read as the reader wrote
/// them). Technique: boundary -- each number of the tracker's records, all
/// of them a scope, a status or an urgency, one past the most any of them
/// numbers. Oracle: specification (refused, naming that item).
#[test]
fn a_number_past_the_tracker_s_enumerations_is_refused_at_its_item() {
    refused_changed(a_tracker(), 1, renumbered);
}
