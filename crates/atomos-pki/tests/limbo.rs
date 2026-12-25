// SPDX-License-Identifier: Apache-2.0

//! The verifier held to x509-limbo (C2SP), an external corpus of chains
//! and the verdict each must get (decision 0346; roadmap M18.3): every case
//! of the corpus this verifier can be asked -- a server's or a client's
//! chain, a DNS name or none, no chain depth and no revocation list --
//! verified as `atomos_pki::verification` asks OpenSSL, through
//! `atomos_cryptography::certificate::verify`, and its verdict compared
//! with the corpus's. Where they differ the case is on
//! `tests/fixtures/limbo/divergences.tsv` with why, and that list is exact: a new
//! divergence fails, and so does one that is gone.
//!
//! The corpus is fetched at a fixed revision and held to its SHA-256, so
//! the oracle never moves under the test; behind the `network` feature, as
//! the mechanism stage builds it (ci/oracles.tsv).

#![cfg(feature = "network")]

use std::collections::BTreeMap;

use atomos_cryptography::certificate::{self, Certificate, ExtendedKeyUsage, Verification};
use atomos_testkit::timeout::Timeout;
use serde_json::Value;

/// The corpus: x509-limbo's `limbo.json` at the revision of 2026-12-24.
const CORPUS: &str = "https://raw.githubusercontent.com/C2SP/x509-limbo/815c1fbd1e84768bfb7d4b830f358a3e234a0901/limbo.json";

/// Its SHA-256, as fetched on 2026-12-24.
const CORPUS_SHA256: &str = "5251fb2c621b3d3e46fb2ed618ee4a93097751479eb2d234306d487d99fac540";

/// The most the corpus may be: 41 812 493 bytes, with room.
const CORPUS_MOST: u64 = 64 * 1024 * 1024;

/// The cases where this verifier's verdict is not the corpus's, and why.
const DIVERGENCES: &str = include_str!("fixtures/limbo/divergences.tsv");

/// A verdict, as the corpus writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    Success,
    Failure,
}

impl Verdict {
    fn read(text: &str) -> Self {
        match text {
            "SUCCESS" => Self::Success,
            "FAILURE" => Self::Failure,
            other => panic!("no verdict: {other}"),
        }
    }
}

/// Seconds since 1970 of an RFC 3339 time in UTC, as the corpus writes
/// one: `2024-01-01T00:00:00Z` or with `+00:00`, a fraction of a second
/// left off -- certificates and OpenSSL count whole seconds.
fn seconds(text: &str) -> i64 {
    let (date, time) = text.split_once('T').expect("a date and a time");
    let time = time
        .strip_suffix('Z')
        .or_else(|| time.strip_suffix("+00:00"))
        .expect("in UTC");
    let time = time.split_once('.').map_or(time, |(whole, _)| whole);
    let number = |part: &str| part.parse::<i64>().expect("a number");
    let date: Vec<i64> = date.split('-').map(number).collect();
    let time: Vec<i64> = time.split(':').map(number).collect();
    let (year, month, day) = (date[0], date[1], date[2]);
    // Days from 1970-01-01 to the date, by the proleptic Gregorian
    // calendar (H. Hinnant's days_from_civil).
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let of_cycle = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    let days = era * 146_097 + of_cycle - 719_468;
    days * 86_400 + time[0] * 3_600 + time[1] * 60 + time[2]
}

/// Every certificate of the PEM texts in `value`, or `None` where one does
/// not read.
fn certificates(value: &Value) -> Option<Vec<Certificate>> {
    value
        .as_array()
        .expect("a list")
        .iter()
        .map(|pem| Certificate::read_pem(pem.as_str().expect("PEM").as_bytes()).ok())
        .collect()
}

/// This verifier's verdict on `case`, or `None` where the case asks what
/// it does not do.
fn judged(case: &Value) -> Option<Verdict> {
    let usage = match case["validation_kind"].as_str() {
        Some("SERVER") => ExtendedKeyUsage::Server,
        Some("CLIENT") => ExtendedKeyUsage::Client,
        _ => return None,
    };
    let host = match &case["expected_peer_name"] {
        Value::Null => None,
        name if name["kind"] == "DNS" => Some(name["value"].as_str().expect("a name")),
        _ => return None,
    };
    if !case["max_chain_depth"].is_null()
        || case["crls"].as_array().is_some_and(|crls| !crls.is_empty())
    {
        return None;
    }
    let at = case["validation_time"].as_str().map(seconds);
    let read = || {
        let leaf = Certificate::read_pem(case["peer_certificate"].as_str()?.as_bytes()).ok()?;
        Some((
            leaf,
            certificates(&case["untrusted_intermediates"])?,
            certificates(&case["trusted_certs"])?,
        ))
    };
    let Some((leaf, intermediates, anchors)) = read() else {
        return Some(Verdict::Failure);
    };
    let verified = certificate::verify(
        &leaf,
        &intermediates,
        &anchors,
        &Verification {
            at,
            usage: Some(usage),
            host,
        },
    );
    Some(if verified.is_ok() {
        Verdict::Success
    } else {
        Verdict::Failure
    })
}

#[test]
#[ignore = "an oracle: needs the network, and the mechanism stage runs it"]
fn the_verifier_judges_x509_limbo_s_cases_as_the_corpus_does_but_where_it_says_why() {
    // Requirement: decision 0346, 7 -- chain verification held to an
    // external oracle. Technique: a corpus of specified cases (x509-limbo,
    // whose verdicts follow RFC 5280 and the CA/Browser Forum's profile).
    let agent = atomos_https::agent(
        ureq::Agent::config_builder().timeout_global(Some(Timeout::Start.duration())),
    );
    let mut response = agent.get(CORPUS).call().expect("the corpus fetched");
    let bytes = response
        .body_mut()
        .with_config()
        .limit(CORPUS_MOST)
        .read_to_vec()
        .expect("the corpus read");
    assert_eq!(
        hex::encode(atomos_cryptography::digest::sha256(&bytes)),
        CORPUS_SHA256,
        "the corpus is the one pinned"
    );
    let corpus: Value = serde_json::from_slice(&bytes).expect("JSON");
    let listed: BTreeMap<&str, (Verdict, &str)> = DIVERGENCES
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            let mut fields = line.splitn(3, '\t');
            let id = fields.next().expect("an id");
            let ours = Verdict::read(fields.next().expect("our verdict"));
            let why = fields.next().expect("why");
            assert!(!why.trim().is_empty(), "{id}: why");
            (id, (ours, why))
        })
        .collect();
    let mut judged_cases = 0;
    let mut found = BTreeMap::new();
    for case in corpus["testcases"].as_array().expect("its cases") {
        let Some(ours) = judged(case) else { continue };
        judged_cases += 1;
        let expected = Verdict::read(case["expected_result"].as_str().expect("a verdict"));
        if ours != expected {
            found.insert(case["id"].as_str().expect("an id").to_owned(), ours);
        }
    }
    let unlisted: Vec<String> = found
        .iter()
        .filter(|(id, ours)| listed.get(id.as_str()).map(|(said, _)| said) != Some(*ours))
        .map(|(id, ours)| {
            format!(
                "{id}\t{}",
                if *ours == Verdict::Success {
                    "SUCCESS"
                } else {
                    "FAILURE"
                }
            )
        })
        .collect();
    let gone: Vec<&&str> = listed
        .keys()
        .filter(|id| !found.contains_key(**id))
        .collect();
    assert!(
        unlisted.is_empty() && gone.is_empty(),
        "{judged_cases} cases judged, {} divergent; divergent and not listed:\n{}\nlisted and no \
         longer divergent: {gone:?}",
        found.len(),
        unlisted.join("\n")
    );
    // The corpus's bulk is asked, not a corner of it.
    assert!(judged_cases > 5_000, "{judged_cases}");
}

#[test]
fn a_corpus_time_is_read_as_seconds_since_1970() {
    // Boundary values of the calendar: the epoch, a leap day, a year's
    // end, the corpus's both forms of UTC.
    assert_eq!(seconds("1970-01-01T00:00:00Z"), 0);
    assert_eq!(seconds("2024-02-29T12:00:00Z"), 1_709_208_000);
    assert_eq!(seconds("2035-12-31T23:59:59+00:00"), 2_082_758_399);
    assert_eq!(seconds("2035-12-31T23:59:59.999+00:00"), 2_082_758_399);
}
