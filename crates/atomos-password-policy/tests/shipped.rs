// SPDX-License-Identifier: Apache-2.0

//! The list of compromised passwords every release ships, against what it
//! is made of (decision 0270): `data/blocklist-sources.tsv` names each list
//! it is built from -- where it was downloaded, and its SHA-256 -- and the
//! list built, by its SHA-256 and its count.
//!
//! The first test holds the shipped file to that record, on every run. The
//! second builds the list again from the lists themselves, downloaded into
//! the directory `ATOMOS_PASSWORD_LISTS` names, each held to its SHA-256
//! first; with `ATOMOS_BLESS=1` it writes the file and the record.

use atomos_password_policy::blocklist::{BUCKETS, Blocklist, MAGIC, build};

/// The shipped list.
const LIST_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/blocklist");

/// The record of what it is made of.
const SOURCES_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/blocklist-sources.tsv");

/// A line of the record.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// A list it is built from: its name, its SHA-256 and where it was
    /// downloaded.
    Source {
        name: String,
        digest: String,
        url: String,
    },
    /// The list built: its SHA-256, and how many passwords it holds.
    Built { digest: String, count: usize },
}

/// The record's lines, its comments passed over.
fn record() -> Vec<Line> {
    let text = std::fs::read_to_string(SOURCES_PATH).expect("the record reads");
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["source", name, digest, url] => Line::Source {
                    name: (*name).to_owned(),
                    digest: (*digest).to_owned(),
                    url: (*url).to_owned(),
                },
                ["built", digest, count] => Line::Built {
                    digest: (*digest).to_owned(),
                    count: count.parse().expect("a count"),
                },
                _ => panic!("a line of the record of no known shape: {line:?}"),
            }
        })
        .collect()
}

/// The SHA-256 of `bytes`, in hex.
fn digest(bytes: &[u8]) -> String {
    hex::encode(atomos_cryptography::digest::sha256(bytes))
}

/// Verifies: REQ-LOGIN-8. Technique: scenario.
/// Oracle: approved (the SHA-256 and count `data/blocklist-sources.tsv` records).
#[test]
fn the_shipped_list_is_the_one_recorded_and_reads() {
    let bytes = std::fs::read(LIST_PATH).expect("the list reads");
    let built: Vec<(String, usize)> = record()
        .into_iter()
        .filter_map(|line| match line {
            Line::Built { digest, count } => Some((digest, count)),
            Line::Source { .. } => None,
        })
        .collect();
    assert_eq!(
        built,
        [(
            digest(&bytes),
            bytes.len().saturating_sub(MAGIC.len() + 4 + 4 * BUCKETS) / 4
        )]
    );
    let list = Blocklist::shipped().expect("the shipped list reads");
    assert_eq!(list.len(), built[0].1);
    // Passwords of every list it is built from, of eight characters and
    // more, are on it; one nobody would have chosen is not.
    for password in ["password1234", "qwertyuiop", "1q2w3e4r5t"] {
        assert!(list.contains(password), "{password}");
    }
    assert!(!list.contains("tulips under a violet harbour at noon"));
}

/// Verifies: REQ-LOGIN-8. Technique: scenario.
/// Oracle: approved (the shipped file, byte for byte; each source by its recorded SHA-256).
#[test]
#[ignore = "a measurement: run it with --ignored when the lists data/blocklist-sources.tsv names are downloaded into the directory ATOMOS_PASSWORD_LISTS names"]
fn the_shipped_list_is_built_from_its_sources() {
    let directory = std::env::var_os("ATOMOS_PASSWORD_LISTS")
        .map(std::path::PathBuf::from)
        .expect("ATOMOS_PASSWORD_LISTS names the directory of the lists");
    let mut texts = Vec::new();
    let mut lines = Vec::new();
    for line in record() {
        if let Line::Source {
            name,
            digest: recorded,
            url,
        } = line
        {
            let bytes = std::fs::read(directory.join(&name)).expect("the list reads");
            assert_eq!(digest(&bytes), recorded, "{name}, downloaded from {url}");
            lines.push(format!("source\t{name}\t{recorded}\t{url}"));
            texts.push(String::from_utf8_lossy(&bytes).into_owned());
        }
    }
    let made = build(
        texts
            .iter()
            .flat_map(|text| text.lines().map(|line| line.trim_end_matches('\r'))),
    );
    let count = Blocklist::read(&made).expect("the list made reads").len();
    if atomos_testkit::golden::Mode::asked().blesses() {
        let text = std::fs::read_to_string(SOURCES_PATH).expect("the record reads");
        let mut written: Vec<String> = text
            .lines()
            .filter(|line| line.starts_with('#'))
            .map(str::to_owned)
            .collect();
        written.extend(lines);
        written.push(format!("built\t{}\t{count}", digest(&made)));
        std::fs::write(SOURCES_PATH, written.join("\n") + "\n").expect("the record written");
        std::fs::write(LIST_PATH, &made).expect("the list written");
    }
    let shipped = std::fs::read(LIST_PATH).expect("the list reads");
    assert!(
        shipped == made,
        "data/blocklist is not what its sources make; ATOMOS_BLESS=1 writes it"
    );
}
