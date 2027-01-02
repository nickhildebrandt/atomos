// SPDX-License-Identifier: Apache-2.0

//! The reader against a filter clubcard-crlite 0.6.2 wrote itself, in
//! encoding 3 as Mozilla publishes it, and the answers it gave of it
//! (`tests/fixtures/crlite/`, written by its `make-fixtures.sh`): where the
//! model of the other tests is the test's own reading of the encoding,
//! this filter is the foreign writer's.

use atomos_clubcard::Status;
use atomos_cryptography::tls::revocation::Moment;
use atomos_revocation_reader::Leaf;
use atomos_revocation_reader::crlite::Filter;
use atomos_revocation_reader::list::{self, Contents, List};

/// The filter clubcard-crlite wrote.
const FILTER: &[u8] = include_bytes!("fixtures/crlite/filter.bin");

/// clubcard-crlite's answers of it, a row each: the issuer's key hash, the
/// serial, the key's hash, the log, the moment and the answer.
const ANSWERS: &str = include_str!("fixtures/crlite/answers.tsv");

/// The bytes a run of hexadecimal digits spells.
fn spelled(digits: &str) -> Vec<u8> {
    digits
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// A digest a run of 64 hexadecimal digits spells.
fn spelled_digest(digits: &str) -> [u8; 32] {
    spelled(digits).try_into().unwrap()
}

/// Verifies: REQ-REVOCATION-8, REQ-REVOCATION-9, REQ-REVOCATION-10.
/// Technique: differential. Oracle: reference (clubcard-crlite 0.6.2's
/// own writer and its answers, committed).
/// A filter clubcard-crlite wrote in encoding 3 reads, and every key at
/// every moment answers as clubcard-crlite answered it -- asked of the
/// filter alone and through a list that holds it.
#[test]
fn a_filter_clubcard_crlite_wrote_answers_as_it_answered() {
    let filter = Filter::read(FILTER).unwrap();
    let written = list::write(&Contents {
        crlite_moment: Moment(1),
        onecrl_moment: Moment(1),
        issuer_serial: Vec::new(),
        subject_and_key: Vec::new(),
        filters: vec![FILTER],
    })
    .unwrap();
    let listed = List::read(written).unwrap();
    let mut answered = Vec::new();
    for row in ANSWERS.lines().skip(1) {
        let fields: Vec<&str> = row.split('\t').collect();
        let [issuer, serial, hash, log, moment, answer] = fields[..] else {
            panic!("a row of six fields: {row}");
        };
        let expected = match answer {
            "Good" => Status::Good,
            "Revoked" => Status::Revoked,
            "NotEnrolled" => Status::NotEnrolled,
            "NotCovered" => Status::NotCovered,
            other => panic!("an answer clubcard-crlite gives: {other}"),
        };
        let serial = spelled(serial);
        let timestamps = [(spelled_digest(log), moment.parse().unwrap())];
        let leaf = Leaf::new(
            spelled_digest(issuer),
            spelled_digest(hash),
            &serial,
            &timestamps,
        );
        assert_eq!(filter.status(&leaf).unwrap(), expected, "{row}");
        assert_eq!(listed.crlite(&leaf).unwrap(), Some(expected), "{row}");
        answered.push(expected);
    }
    for (status, rows) in [
        (Status::Good, 264),
        (Status::Revoked, 146),
        (Status::NotEnrolled, 10),
        (Status::NotCovered, 210),
    ] {
        let found = answered.iter().filter(|each| **each == status).count();
        assert_eq!(found, rows, "{status:?}");
    }
}
