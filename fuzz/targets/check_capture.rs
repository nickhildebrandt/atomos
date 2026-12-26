// SPDX-License-Identifier: Apache-2.0

//! A capture's archive held to the hardware harness's privacy check
//! (decision 0263's capture, amended 2026-12-26): whatever the members'
//! names and bytes, and whatever the machine is named, the check never
//! panics; what it writes holds no pattern of any identifier, by a naive
//! search of its own, and reads back as every member that holds none, as it
//! was; every member it withholds holds one in its name or its bytes -- or
//! nothing is written, where every member held one, the writer refused the
//! rest, or the rest's written bytes held one.
//!
//! The input is parts, each its length as a little-endian `u16` and then
//! its bytes -- any bytes, `0xff` among them, as an EDID's header and a MAC
//! with an `ff` octet hold it: the machine's host name, its MAC's six
//! bytes, and then each member's name and bytes in turn.

use atomos_archive::tar::Reader;
use atomos_hardware_harness::capture::archive::Archive;
use atomos_hardware_harness::capture::passed;
use atomos_hardware_harness::capture::privacy::{Check, Identifier, Kind, Value};

/// Whether `pattern`'s bytes occur in `bytes`, by its case where it is
/// folded: a search that shares nothing with the check's.
fn holds(pattern: &[u8], folded: bool, bytes: &[u8]) -> bool {
    let bytes = if folded {
        bytes.to_ascii_lowercase()
    } else {
        bytes.to_vec()
    };
    bytes.windows(pattern.len()).any(|window| window == pattern)
}

/// The parts of `data`: each a little-endian `u16` of its length, then its
/// bytes; one longer than what is left is what is left.
fn parts(mut data: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let (length, rest) = data.split_first_chunk::<2>()?;
        let length = usize::from(u16::from_le_bytes(*length)).min(rest.len());
        let (part, after) = rest.split_at(length);
        data = after;
        Some(part)
    })
}

/// One run: the input as a machine's identifiers and an archive, held to
/// the check.
fn exercise(data: &[u8]) {
    let mut parts = parts(data);
    let name = String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned();
    let mac = parts.next().unwrap_or_default();
    let identifiers: Vec<Identifier> = [
        Identifier::new(Kind::HostName, Value::Text(name)),
        Identifier::new(
            Kind::Mac,
            Value::Bytes(mac.iter().take(6).copied().collect()),
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    let Ok(check) = Check::of(&identifiers) else {
        return;
    };
    let patterns: Vec<(Vec<u8>, bool)> = identifiers
        .iter()
        .flat_map(Identifier::patterns)
        .map(|pattern| (pattern.bytes().to_vec(), pattern.is_folded()))
        .collect();
    let held = |bytes: &[u8]| {
        patterns
            .iter()
            .any(|(pattern, folded)| holds(pattern, *folded, bytes))
    };
    let mut archive = Archive::default();
    while let Some(name) = parts.next() {
        let bytes = parts.next().unwrap_or_default();
        archive.put(String::from_utf8_lossy(name).into_owned(), bytes.to_vec());
    }
    let holding: Vec<String> = archive
        .members()
        .filter(|(name, bytes)| held(name.as_bytes()) || held(bytes))
        .map(|(name, _)| name.to_owned())
        .collect();
    let mut rest = archive.clone();
    for name in &holding {
        rest.remove(name);
    }
    match passed(&check, &archive) {
        Ok(passed) => {
            assert!(!held(&passed.bytes), "an identifier was written");
            let withheld: Vec<String> = passed
                .withheld
                .iter()
                .map(|member| member.member.clone())
                .collect();
            assert_eq!(withheld, holding, "withheld otherwise than held");
            assert_eq!(passed.members, rest.len());
            assert_eq!(
                members_of(&passed.bytes),
                rest.members()
                    .map(|(name, bytes)| (name.as_bytes().to_vec(), bytes.to_vec()))
                    .collect::<Vec<_>>(),
                "written otherwise than kept"
            );
        }
        Err(said) => {
            // Nothing is written only where every member held an
            // identifier, the writer refused the rest, or the rest's
            // written bytes held one.
            let refused = (rest.is_empty() && !holding.is_empty())
                || rest.written().map_or(true, |bytes| held(&bytes));
            assert!(refused, "refused for no reason: {said:?}");
        }
    }
}

/// The members of the archive `written`, by name and bytes, as atomos's
/// own tar reader reads them.
fn members_of(written: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut reader = Reader::new(written);
    let mut members = Vec::new();
    while let Some(member) = reader.next_member().expect("a written archive reads") {
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut reader.data(), &mut data).expect("its data");
        members.push((member.name, data));
    }
    members
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("check_capture: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
