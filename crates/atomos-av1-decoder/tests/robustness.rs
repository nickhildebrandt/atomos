// SPDX-License-Identifier: Apache-2.0

//! A broken AV1 file through atomos's element, in a graph of one branch,
//! ends -- whole, or refused with the element that refused it named -- and
//! never hangs. That a stall of a graph of several branches becomes a named
//! error is the graph's to show (decision 0272, point 3; measurement 0236:
//! the element drops a broken stream's frames without an error). The files
//! are conformance streams -- 0189 changed files of its own -- changed as
//! measurement 0189's `mutate.py` changed them, one to three times, each
//! change drawn as often: 1 to 32 single bytes set (45 %), the edge of a
//! count written over (25 %), a run of 16 to 4,096 bytes copied over
//! another (15 %), and the tail cut, never before byte 64 (15 %). The
//! Matroska file goes through `av1parse` and, as a project without
//! `GStreamer`'s bad set has it, straight into the element.

mod common;

use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use common::{Ended, atomos, decoded, fixture};

/// The streams mutated -- 8 and 10 bits, film grain, a growing size in
/// Matroska -- and whether `av1parse` reads each before the element.
const SEEDS: [(&str, bool); 5] = [
    ("av1-1-b8-23-film_grain-50.ivf", true),
    ("av1-1-b10-23-film_grain-50.ivf", true),
    ("av1-1-b8-04-cdfupdate.ivf", true),
    ("av1-1-b8-03-sizeup.mkv", true),
    ("av1-1-b8-03-sizeup.mkv", false),
];

/// How long a mutant may take before it counts as a stall: the testkit's
/// strictest category, which every valid one of these files ends far
/// within (decision 0272's 10 s are the graph's deadline, M22.170's).
const DEADLINE: Timeout = Timeout::Answer;

/// The values measurement 0189's mutants wrote over a file's bytes: the
/// edges of 32-bit and 16-bit counts and sizes, and a 64-bit one.
const INTERESTING: [&[u8]; 8] = [
    &[0xff, 0xff, 0xff, 0xff],
    &[0x00, 0x00, 0x00, 0x00],
    &[0x7f, 0xff, 0xff, 0xff],
    &[0x80, 0x00, 0x00, 0x00],
    &[0x00, 0x00, 0x00, 0x01],
    &[0xff, 0xff],
    &[0x00, 0x00],
    &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
];

/// One change to a file, of the four measurement 0189's mutants were made
/// of.
#[derive(Debug, Clone)]
enum Change {
    /// Single bytes, each at its place as a fraction of the file, set.
    Scattered(Vec<(u16, u8)>),
    /// One of [`INTERESTING`] written at a place.
    Interesting(u16, usize),
    /// A run copied from one place over another.
    Copied(u16, u16, u16),
    /// The file cut at a place.
    Cut(u16),
}

/// A place in a file of `length` bytes, from a fraction in 65,536ths.
fn place(at: u16, length: usize) -> usize {
    length * usize::from(at) / 65_536
}

/// `data` with `change` made.
fn changed(mut data: Vec<u8>, change: &Change) -> Vec<u8> {
    match change {
        Change::Scattered(bytes) => {
            for (at, byte) in bytes {
                let at = place(*at, data.len());
                data[at] = *byte;
            }
        }
        Change::Interesting(at, which) => {
            let value = INTERESTING[*which];
            let from = place(*at, data.len() - value.len());
            data[from..from + value.len()].copy_from_slice(value);
        }
        Change::Copied(from, to, length) => {
            let length = usize::from(*length).min(data.len());
            let from = place(*from, data.len() - length);
            let to = place(*to, data.len() - length);
            let run = data[from..from + length].to_vec();
            data[to..to + length].copy_from_slice(&run);
        }
        Change::Cut(at) => data.truncate(64 + place(*at, data.len().saturating_sub(64))),
    }
    data
}

/// One change of those the measurement's mutants were made of.
fn change() -> impl Strategy<Value = Change> {
    prop_oneof![
        45 => prop::collection::vec((any::<u16>(), any::<u8>()), 1..=32)
            .prop_map(Change::Scattered),
        25 => (any::<u16>(), 0..INTERESTING.len())
            .prop_map(|(at, which)| Change::Interesting(at, which)),
        15 => (any::<u16>(), any::<u16>(), 16..=4096_u16)
            .prop_map(|(from, to, length)| Change::Copied(from, to, length)),
        15 => any::<u16>().prop_map(Change::Cut),
    ]
}

proptest! {
    // Each case decodes a whole file through a pipeline: 96, about
    // 0189's 120 mutants of a seed, keep the test within its tier's time.
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Verifies: R22.18. Technique: property, fault-injection. Oracle: invariant.
    #[test]
    fn a_broken_av1_file_ends_whole_or_refused_and_never_stalls(
        seed in 0..SEEDS.len(),
        changes in prop::collection::vec(change(), 1..4),
    ) {
        let (name, parsed) = SEEDS[seed];
        let original = std::fs::read(fixture(name))
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let mutant = changes.iter().fold(original, changed);
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = directory.path().join(name);
        std::fs::write(&path, &mutant).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (_, ended) = decoded(&path, parsed, true, &atomos(), DEADLINE.duration());
        prop_assert!(
            matches!(ended, Ended::Whole | Ended::Refused(_)),
            "{} (parsed: {}) changed by {:?}: {:?}", name, parsed, changes, ended
        );
    }
}
