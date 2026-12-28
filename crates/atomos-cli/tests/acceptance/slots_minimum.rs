// SPDX-License-Identifier: Apache-2.0

//! The minimum's counter of the TPM of a machine of [`super`]'s, as the
//! host lays, reads, counts and takes it away through the machine's
//! emulator ([`super::seeded`]), and another program's counter ahead of it.

use std::path::Path;

use super::seeded;

/// The TPM of the machine started in `at` ([`seeded`]) as atomos Setup
/// leaves it, its minimum version counted to the day of `version`, before
/// the machine first starts: the minimum's counter, the brake's anchor and
/// the record of its begin, and the record of the latest time the machine
/// vouches for defined, each of the attributes atomos
/// defines it with, and the counter counted to the day. The record of the
/// last version marked good, whose write policy holds the Secure Boot
/// state the machine measures -- which the host's emulator, measuring
/// none, never has -- is left out: with an index of atomos's already there,
/// the stand-in for Setup lays nothing at the first start, and nothing at
/// run time defines the record.
pub(super) fn minimum_kept(at: &Path, version: &str) {
    use atomos_tpm_model::{NvIndex, SIZE};
    let day = atomos_update::floor::day_of(version).expect("a day");
    let target = atomos_image::floor::count(day.number());
    let words: Vec<[String; 7]> = [
        NvIndex::Minimum,
        NvIndex::LedgerAnchor,
        NvIndex::AnchorBegun,
        NvIndex::Vouched,
    ]
    .into_iter()
    .map(|index| {
        [
            format!("{:#x}", index.handle()),
            "-C".to_owned(),
            "o".to_owned(),
            "-s".to_owned(),
            SIZE.to_string(),
            "-a".to_owned(),
            format!("{:#x}", index.attributes()),
        ]
    })
    .collect();
    let defines: Vec<Vec<&str>> = words
        .iter()
        .map(|words| words.iter().map(String::as_str).collect())
        .collect();
    let minimum = format!("{:#x}", NvIndex::Minimum.handle());
    let increment = ["-C", minimum.as_str(), minimum.as_str()];
    let mut seed: Vec<(&str, &[&str])> = defines
        .iter()
        .map(|words| ("tpm2_nvdefine", words.as_slice()))
        .collect();
    for _ in 0..target {
        seed.push(("tpm2_nvincrement", &increment));
    }
    seeded(at, &seed);
    assert_eq!(minimum_in(at), target, "the minimum seeded");
}

/// The count the minimum's counter of the TPM of the machine in `at`
/// ([`seeded`]) holds, read on the host by its own empty authorization.
pub(super) fn minimum_in(at: &Path) -> u64 {
    use atomos_tpm_model::{NvIndex, SIZE};
    let read = at.join("minimum-read");
    let minimum = format!("{:#x}", NvIndex::Minimum.handle());
    let into = read.display().to_string();
    let size = SIZE.to_string();
    seeded(
        at,
        &[(
            "tpm2_nvread",
            &["-C", &minimum, "-s", &size, "-o", &into, &minimum],
        )],
    );
    let count = std::fs::read(&read).expect("read");
    let _ = std::fs::remove_file(&read);
    u64::from_be_bytes(count.try_into().expect("a count of eight bytes"))
}

/// The minimum's counter of the TPM of the machine in `at` ([`seeded`]),
/// as atomos Setup laid it, counted on to the day of `version`, as a
/// process that may open the TPM counts it ahead of the clock (decision
/// 0078, "The residual risk").
pub(super) fn minimum_counted_to(at: &Path, version: &str) {
    let day = atomos_update::floor::day_of(version).expect("a day");
    let target = atomos_image::floor::count(day.number());
    let minimum = format!("{:#x}", atomos_tpm_model::NvIndex::Minimum.handle());
    let increment = ["-C", minimum.as_str(), minimum.as_str()];
    let seed: Vec<(&str, &[&str])> = (minimum_in(at)..target)
        .map(|_| ("tpm2_nvincrement", &increment[..]))
        .collect();
    seeded(at, &seed);
    assert_eq!(minimum_in(at), target, "the minimum counted on");
}

/// The minimum's counter of the TPM of the machine in `at` ([`seeded`])
/// taken away, as a system that holds the owner's empty authorization
/// takes it.
pub(super) fn minimum_taken_away(at: &Path) {
    let index = format!("{:#x}", atomos_tpm_model::NvIndex::Minimum.handle());
    seeded(at, &[("tpm2_nvundefine", &[index.as_str(), "-C", "o"])]);
}

/// The TPM of the machine started in `at` ([`seeded`]) given a counter of
/// another program's, counted to the day of `version` and taken away: the
/// counter atomos defines after it starts above it (decision 0078, "The
/// residual risk").
pub(super) fn counter_ran_ahead(at: &Path, version: &str) {
    let ahead = atomos_update::floor::day_of(version).expect("a day");
    let other = "0x1800200";
    let attributes = format!("{:#x}", atomos_tpm_model::NvIndex::Minimum.attributes());
    let define = [other, "-C", "o", "-s", "8", "-a", attributes.as_str()];
    let (increment, undefine) = (["-C", other, other], [other, "-C", "o"]);
    let mut seed: Vec<(&str, &[&str])> = vec![("tpm2_nvdefine", &define)];
    for _ in 0..atomos_image::floor::count(ahead.number()) {
        seed.push(("tpm2_nvincrement", &increment));
    }
    seed.push(("tpm2_nvundefine", &undefine));
    seeded(at, &seed);
}
