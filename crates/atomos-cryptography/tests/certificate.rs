// SPDX-License-Identifier: Apache-2.0

//! Chain verification held to C2SP's x509-limbo: every case of the suite
//! whose verdict rests on what `certificate::verify` checks -- signatures,
//! times, `basicConstraints`, path lengths and name constraints, at
//! OpenSSL's security level 2, to the anchors the case trusts -- gets the
//! verdict limbo expects, but the few cases named below, where OpenSSL's
//! documented behaviour is not limbo's reading of RFC 5280.
//!
//! `tests/fixtures/limbo/limbo-subset.json` is those cases of limbo's
//! `limbo.json` at commit 815c1fbd1e84768bfb7d4b830f358a3e234a0901 of
//! <https://github.com/C2SP/x509-limbo> (Apache-2.0), each as limbo writes
//! it but for the leaf's private key, which no verification reads and the
//! repository does not hold; the README beside it says the rule that
//! selected them and how, and `SHA256SUMS` pins the file.

use atomos_cryptography::certificate::{self, Certificate};
use atomos_cryptography::digest;
use atomos_json::Value;

/// The cases taken, as they are vendored.
const SUBSET: &str = include_str!("fixtures/limbo/limbo-subset.json");

/// The digest of each file beside the test, as `sha256sum` writes it.
const SUMS: &str = include_str!("fixtures/limbo/SHA256SUMS");

/// How many cases the subset holds: a file emptied or cut fails here.
const CASES: usize = 55;

/// The cases whose verdict OpenSSL's verification does not share with
/// limbo, each with the behaviour of OpenSSL's that explains it. Each is
/// held to disagree, so that one OpenSSL comes to agree on leaves the list.
const DISAGREEMENTS: [(&str, &str); 7] = [
    (
        "rfc5280::validity::notafter-exact",
        "OpenSSL counts a certificate expired at its notAfter second itself: X509_cmp_time(3) \
         answers -1, the time past, for a time 'earlier than, or equal to' the one it is compared \
         with, where RFC 5280 section 4.1.2.5 takes notAfter as inclusive",
    ),
    (
        "rfc5280::nc::invalid-dnsname-leading-period",
        "OpenSSL reads a DNS constraint with a leading period as the names below it \
         (crypto/x509/v3_ncons.c, nc_dns), not as a malformed constraint to refuse -- as limbo's \
         own description of the case says",
    ),
    (
        "rfc5280::nc::nc-permits-invalid-dns-san",
        "OpenSSL does not check a dNSName's syntax: `.example.com` is matched against the \
         permitted subtree as text, and lies within it",
    ),
    (
        "rfc5280::nc::not-allowed-in-ee-noncritical",
        "OpenSSL applies a certificate's name constraints to the certificates below it alone, \
         and does not refuse the extension in an end entity, which RFC 5280 section 4.2.1.10 \
         reserves to a CA's certificate",
    ),
    (
        "rfc5280::nc::not-allowed-in-ee-critical",
        "OpenSSL applies a certificate's name constraints to the certificates below it alone, \
         and does not refuse the extension in an end entity, which RFC 5280 section 4.2.1.10 \
         reserves to a CA's certificate",
    ),
    (
        "rfc5280::nc::nc-forbids-alternate-chain-ica",
        "OpenSSL builds one chain and then checks it, name constraints among the checks; it \
         seeks another chain only where the first reaches no trusted certificate \
         (X509_VERIFY_PARAM_set_flags(3), X509_V_FLAG_NO_ALT_CHAINS), never where a chain to a \
         trusted root fails a constraint, as the other path of limbo's graph would need",
    ),
    (
        "rfc5280::nc::nc-forbids-same-chain-ica",
        "OpenSSL builds one chain and then checks it, name constraints among the checks; it \
         seeks another chain only where the first reaches no trusted certificate \
         (X509_VERIFY_PARAM_set_flags(3), X509_V_FLAG_NO_ALT_CHAINS), never where a chain to a \
         trusted root fails a constraint, as the other path of limbo's graph would need",
    ),
];

/// The namespaces the cases are taken from (the README's rule 1).
const NAMESPACES: [&str; 3] = ["pathlen::", "rfc5280::nc::", "rfc5280::validity::"];

/// The subset, read once its digest is the one pinned.
fn subset() -> Value {
    let pinned = SUMS
        .lines()
        .find_map(|line| line.strip_suffix("  limbo-subset.json"))
        .unwrap_or_else(|| panic!("SHA256SUMS names no limbo-subset.json"));
    assert_eq!(
        hex::encode(digest::content(SUBSET.as_bytes())),
        pinned,
        "limbo-subset.json is not the file pinned"
    );
    assert!(SUBSET.is_ascii(), "the subset is held to ASCII");
    atomos_json::from_str(SUBSET)
        .unwrap_or_else(|error| panic!("the subset is no JSON: {}", atomos_error::said(&error)))
}

/// The text of `case`'s field `key`, which limbo always writes.
fn text<'a>(case: &'a Value, key: &str) -> &'a str {
    case.get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a case without its {key}: {case}"))
}

/// The certificates of `case`'s list `key`, in PEM, read; `None` where
/// OpenSSL reads one of them not.
fn certificates(case: &Value, key: &str) -> Option<Vec<Certificate>> {
    case.get(key)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("a case without its {key}"))
        .iter()
        .map(|pem| {
            let pem = pem.as_str().unwrap_or_else(|| panic!("{key}: no PEM"));
            Certificate::read_pem(pem.as_bytes()).ok()
        })
        .collect()
}

/// The seconds since 1970 of a time as limbo writes a whole second in UTC,
/// `2024-04-01T00:00:00+00:00`: read by the test's own grammar and counted
/// by jiff's calendar, so that the moment never comes from OpenSSL's
/// `ASN1_TIME`, which the test judges.
fn seconds(time: &str) -> i64 {
    let number = |digits: &str| -> i64 {
        digits
            .parse()
            .unwrap_or_else(|_| panic!("{time}: {digits} is no number"))
    };
    let (date, clock) = time
        .strip_suffix("+00:00")
        .and_then(|time| time.split_once('T'))
        .unwrap_or_else(|| panic!("{time}: not a time in UTC"));
    let date: Vec<i64> = date.split('-').map(number).collect();
    let clock: Vec<i64> = clock.split(':').map(number).collect();
    let (&[year, month, day], &[hour, minute, second]) = (date.as_slice(), clock.as_slice()) else {
        panic!("{time}: not a date and a time of day")
    };
    let part = |value: i64| -> i8 {
        i8::try_from(value).unwrap_or_else(|_| panic!("{time}: {value} is out of its range"))
    };
    let year = i16::try_from(year).unwrap_or_else(|_| panic!("{time}: {year} is no year"));
    jiff::civil::DateTime::new(
        year,
        part(month),
        part(day),
        part(hour),
        part(minute),
        part(second),
        0,
    )
    .and_then(|moment| jiff::tz::TimeZone::UTC.to_timestamp(moment))
    .unwrap_or_else(|error| panic!("{time}: {}", atomos_error::said(&error)))
    .as_second()
}

/// Verifies: REQ-CRYPTO-264. Technique: differential. Oracle: reference
/// (x509-limbo's expected verdict of each case, its maintainers' reading
/// of RFC 5280), the disagreements named with OpenSSL's documented
/// behaviour.
#[test]
fn every_limbo_case_of_what_verify_checks_gets_limbo_s_verdict_but_those_named() {
    let subset = subset();
    let cases = subset
        .get("testcases")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("the subset has no testcases"));
    assert_eq!(cases.len(), CASES);
    let mut differing = Vec::new();
    let mut disagreeing = Vec::new();
    for case in cases {
        let id = text(case, "id");
        // The README's rules 1 to 5, held again: they are read from the
        // case alone.
        assert!(
            NAMESPACES.iter().any(|namespace| id.starts_with(namespace)),
            "{id}"
        );
        assert!(
            ["SERVER", "CLIENT"].contains(&text(case, "validation_kind")),
            "{id}"
        );
        for key in [
            "extended_key_usage",
            "key_usage",
            "signature_algorithms",
            "crls",
        ] {
            let list = case.get(key).and_then(Value::as_array);
            assert!(list.is_some_and(Vec::is_empty), "{id}: {key}");
        }
        assert!(
            case.get("max_chain_depth").is_some_and(Value::is_null),
            "{id}"
        );
        let features = case.get("features").and_then(Value::as_array);
        assert!(
            features.is_some_and(|features| features
                .iter()
                .all(|feature| feature.as_str() == Some("name-constraint-dn"))),
            "{id}"
        );
        let at = case
            .get("validation_time")
            .and_then(Value::as_str)
            .map(seconds);
        let leaf = Certificate::read_pem(text(case, "peer_certificate").as_bytes()).ok();
        let intermediates = certificates(case, "untrusted_intermediates");
        let anchors = certificates(case, "trusted_certs");
        // A certificate OpenSSL cannot read verifies nothing.
        let verified = match (leaf, intermediates, anchors) {
            (Some(leaf), Some(intermediates), Some(anchors)) => certificate::verify(
                &leaf,
                &intermediates,
                &anchors,
                &certificate::Verification {
                    at,
                    ..certificate::Verification::default()
                },
            )
            .is_ok(),
            _ => false,
        };
        let found = if verified { "SUCCESS" } else { "FAILURE" };
        let expected = text(case, "expected_result");
        let named = DISAGREEMENTS.iter().any(|(named, _)| *named == id);
        if named {
            disagreeing.push(id);
        }
        if (found == expected) == named {
            differing.push(format!(
                "{id}: limbo expects {expected}, verify found {found}{}",
                if named {
                    ", and it is named a disagreement"
                } else {
                    ""
                }
            ));
        }
    }
    assert!(
        differing.is_empty(),
        "verdicts not as limbo's and the named disagreements say:\n{}",
        differing.join("\n")
    );
    assert_eq!(
        disagreeing.len(),
        DISAGREEMENTS.len(),
        "a disagreement named that is no case of the subset"
    );
}
