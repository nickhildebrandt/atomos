#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# A CRLite filter in Mozilla's encoding 3, written by clubcard-crlite 0.6.2
# itself -- its own builder and its own `to_bytes`, with bincode, as
# Mozilla's publisher writes the filters it publishes -- and the answers
# clubcard-crlite gives of it, read back from those bytes. Run by hand, on
# a build machine with Rust and the crate registry; `filter.bin` and
# `answers.tsv` it writes beside itself are committed, and
# `tests/encoding.rs` holds atomos-revocation-reader's reader and query to them.
# Nothing builds or runs this. clubcard's builder draws its free bits from
# the thread's random numbers and keeps the coverage in a hash map, so a
# run writes another filter, of the same answers to every key it was built
# with, each time.
#
# The filter: two logs, 0x11 repeated from 1000 to 2000 and 0x22 repeated
# from 500 to 900; seven issuers, each the SHA-256 of `issuer-<n>`, of
# serials of 16 bytes and every fourth of 1 to 20, revoked as the plan
# says -- a tenth, most (an inverted block), none (an empty block), one,
# a third, a half, and all. The answers: every serial built, at a moment
# covered; the ends of both intervals; moments outside them and of a log
# not read; serials never built; issuers not enrolled. Each row gives the
# issuer's key hash, the serial, the SHA-256 of the two (the key's hash),
# the log, the moment and clubcard-crlite's answer.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -r -- "$work"' EXIT
mkdir "$work/src"

cat > "$work/Cargo.toml" <<'TOML'
[package]
name = "make-crlite-fixtures"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
clubcard = { version = "=0.3.4", features = ["builder"] }
clubcard-crlite = { version = "=0.6.2", default-features = false, features = ["builder", "bincode", "sha2"] }
sha2 = "0.10"
TOML

cat > "$work/src/main.rs" <<'RUST'
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use clubcard::Clubcard;
use clubcard::builder::{ApproximateRibbon, ClubcardBuilder, ExactRibbon};
use clubcard_crlite::builder::CRLiteBuilderItem;
use clubcard_crlite::{
    CRLiteClubcard, CRLiteCoverage, CRLiteKey, CRLiteQuery, CRLiteStatus, Encoding,
    IssuerSpkiHash, LogId, Timestamp,
};
use sha2::{Digest as _, Sha256};

const LOG_A: [u8; 32] = [0x11; 32];
const LOG_B: [u8; 32] = [0x22; 32];
const LOG_X: [u8; 32] = [0x33; 32];
const COVERAGE: &str = r#"[
 {"LogID": "ERERERERERERERERERERERERERERERERERERERERERE=", "MinTimestamp": 1000, "MaxTimestamp": 2000, "MMD": 0, "MinEntry": 0},
 {"LogID": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=", "MinTimestamp": 500, "MaxTimestamp": 900, "MMD": 0, "MinEntry": 0}
]"#;

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

struct Issuer {
    name: String,
    id: [u8; 32],
    serials: Vec<(Vec<u8>, bool)>,
}

fn issuers() -> Vec<Issuer> {
    let plan: [(&str, usize, fn(usize) -> bool); 7] = [
        ("ten-percent", 120, |m| m % 10 == 3),
        ("mostly-revoked", 40, |m| m % 7 != 0),
        ("none-revoked", 30, |_| false),
        ("one-revoked", 8, |m| m == 5),
        ("mixed-third", 60, |m| m % 3 == 1),
        ("mixed-rank0", 25, |m| m % 2 == 1),
        ("all-revoked", 5, |_| true),
    ];
    plan.iter()
        .enumerate()
        .map(|(n, (name, count, revoked))| {
            let mut serials: Vec<(Vec<u8>, bool)> = Vec::new();
            for m in 0..*count {
                let full = sha(&[format!("serial-{n}-{m}").as_bytes()]);
                let mut length = if m % 4 == 3 { 1 + (n * 7 + m) % 20 } else { 16 };
                if serials.iter().any(|(serial, _)| serial[..] == full[..length]) {
                    length = 20;
                }
                serials.push((full[..length].to_vec(), revoked(m)));
            }
            Issuer { name: (*name).to_owned(), id: sha(&[format!("issuer-{n}").as_bytes()]), serials }
        })
        .collect()
}

fn item(issuer: &Issuer, serial: &[u8], revoked: bool) -> CRLiteBuilderItem {
    if revoked {
        CRLiteBuilderItem::revoked(IssuerSpkiHash(issuer.id), serial.to_vec())
    } else {
        CRLiteBuilderItem::not_revoked(IssuerSpkiHash(issuer.id), serial.to_vec())
    }
}

fn main() {
    let out = std::env::args().nth(1).expect("the directory to write to");
    let issuers = issuers();

    // As clubcard-crlite's tests and Mozilla's publisher build: the
    // approximate ribbons, inverted where more than half is revoked, then
    // the exact ribbons over each issuer's whole universe.
    let mut builder = ClubcardBuilder::<4, CRLiteBuilderItem>::new();
    let mut approximate = Vec::new();
    for issuer in &issuers {
        let count = issuer.serials.len();
        let revoked = issuer.serials.iter().filter(|(_, revoked)| *revoked).count();
        let inverted = 2 * revoked > count && revoked < count;
        let mut ribbon = builder.new_approx_builder(&issuer.id);
        ribbon.set_universe_size(count);
        ribbon.set_inverted(inverted);
        for (serial, revoked) in &issuer.serials {
            if *revoked != inverted {
                ribbon.insert(item(issuer, serial, *revoked));
            }
        }
        approximate.push(ApproximateRibbon::from(ribbon));
    }
    builder.collect_approx_ribbons(approximate);
    let mut exact = Vec::new();
    for issuer in &issuers {
        let mut ribbon = builder.new_exact_builder(&issuer.id);
        for (serial, revoked) in &issuer.serials {
            ribbon.insert(item(issuer, serial, *revoked));
        }
        exact.push(ExactRibbon::from(ribbon));
    }
    builder.collect_exact_ribbons(exact);
    let coverage = CRLiteCoverage::from_mozilla_ct_logs_json(COVERAGE.as_bytes());
    let card: Clubcard<4, CRLiteCoverage, ()> = builder.build::<CRLiteQuery>(coverage, ());
    let bytes = CRLiteClubcard::from(card).to_bytes(Encoding::V3).expect("encoding 3");
    assert_eq!(bytes[..2], [3, 0]);
    let out = Path::new(&out);
    fs::write(out.join("filter.bin"), &bytes).expect("filter.bin written");
    let filter = CRLiteClubcard::from_bytes(&bytes).expect("encoding 3 read back");

    // (issuer, serial, log, moment, the answer a row must have where known)
    let mut rows: Vec<([u8; 32], Vec<u8>, [u8; 32], u64, Option<CRLiteStatus>)> = Vec::new();
    for issuer in &issuers {
        let built = |revoked: bool| Some(if revoked { CRLiteStatus::Revoked } else { CRLiteStatus::Good });
        for (k, (serial, revoked)) in issuer.serials.iter().enumerate() {
            let (log, moment) = match k % 4 {
                0 => (LOG_A, 1500),
                1 => (LOG_B, 700),
                2 => (LOG_A, 1000 + (k as u64 * 37) % 1001),
                _ => (LOG_B, 500 + (k as u64 * 13) % 401),
            };
            rows.push((issuer.id, serial.clone(), log, moment, built(*revoked)));
        }
        let mut ends: Vec<&(Vec<u8>, bool)> = issuer.serials.iter().take(2).collect();
        ends.extend(issuer.serials.iter().find(|(_, revoked)| *revoked));
        for (serial, revoked) in ends {
            for (log, moment) in [(LOG_A, 1000), (LOG_A, 2000), (LOG_B, 500), (LOG_B, 900)] {
                rows.push((issuer.id, serial.clone(), log, moment, built(*revoked)));
            }
            for (log, moment) in [
                (LOG_A, 999), (LOG_A, 2001), (LOG_B, 499), (LOG_B, 901), (LOG_B, 1500),
                (LOG_A, 700), (LOG_X, 1500), (LOG_X, 700), (LOG_A, 0), (LOG_A, u64::MAX),
            ] {
                rows.push((issuer.id, serial.clone(), log, moment, Some(CRLiteStatus::NotCovered)));
            }
        }
        for k in 0..6_u64 {
            let serial = sha(&[format!("stranger-serial-{}-{k}", issuer.name).as_bytes()])[..16].to_vec();
            let (log, moment) = if k % 2 == 0 { (LOG_A, 1234) } else { (LOG_B, 800) };
            rows.push((issuer.id, serial, log, moment, None));
        }
    }
    for k in 0..20 {
        let issuer = sha(&[format!("stranger-issuer-{k}").as_bytes()]);
        let serial = sha(&[format!("stranger-issuer-serial-{k}").as_bytes()])[..16].to_vec();
        let (log, moment, answer) = match k % 4 {
            0 => (LOG_A, 1500, CRLiteStatus::NotEnrolled),
            1 => (LOG_B, 900, CRLiteStatus::NotEnrolled),
            2 => (LOG_A, 999, CRLiteStatus::NotCovered),
            _ => (LOG_X, 1500, CRLiteStatus::NotCovered),
        };
        rows.push((issuer, serial, log, moment, Some(answer)));
    }

    let mut table = String::from("issuer_spki_sha256_hex\tserial_hex\tkey_hash_hex\tlog_hex\ttimestamp_ms\tstatus\n");
    for (issuer, serial, log, moment, known) in &rows {
        let spki = IssuerSpkiHash(*issuer);
        let hash = sha(&[&issuer[..], &serial[..]]);
        let key = CRLiteKey::new(&spki, serial);
        assert_eq!(format!("{key:?}"), format!("{:?}", CRLiteKey::with_hash(&spki, serial, hash)));
        let answer = filter.contains(&key, std::iter::once((LogId(*log), Timestamp(*moment))));
        if let Some(known) = known {
            assert_eq!(answer, *known, "{} {}", hex(issuer), hex(serial));
        }
        writeln!(table, "{}\t{}\t{}\t{}\t{moment}\t{answer:?}", hex(issuer), hex(serial), hex(&hash), hex(log))
            .expect("a row written");
    }
    fs::write(out.join("answers.tsv"), table).expect("answers.tsv written");
}
RUST

(cd "$work" && cargo run --release --quiet -- "$here")
