// SPDX-License-Identifier: Apache-2.0

//! The TPM's minimum and the record of the last proven version on the
//! machine of a test: seeded before its first start, read, counted, taken
//! away and written elsewhere, as the slots' scenarios break them; and
//! another program's counter ahead of the minimum.

use std::path::Path;

/// The TPM of the machine started in `at` -- swtpm, its state in `at`'s
/// `tpm`, manufactured as the test kit manufactures a machine's -- given
/// `seed` before the machine first starts: each a tool of `tpm2-tools` and
/// its arguments, each to succeed.
pub(super) fn seeded(at: &Path, seed: &[(&str, &[&str])]) {
    let tpm = atomos_testkit::qemu::manufactured(at);
    let served = atomos_testkit::qemu::Served::of(&tpm);
    for (tool, arguments) in seed {
        let out = served
            .tool(tool)
            .args(*arguments)
            .output()
            .expect("the tool runs");
        assert!(out.status.success(), "{tool}: {out:?}");
    }
}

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
    use atomos_cryptography::tpm_policy::nv::{NvIndex, SIZE};
    let day = atomos_update::floor::day_of(version).expect("a day");
    let target = atomos_image::floor::count(day.number());
    let words: Vec<[String; 7]> = [
        NvIndex::Minimum,
        NvIndex::LedgerAnchor,
        NvIndex::AnchorBegun,
        NvIndex::Vouched,
        NvIndex::RecordAnchor,
        NvIndex::RecordBegun,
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
fn minimum_in(at: &Path) -> u64 {
    use atomos_cryptography::tpm_policy::nv::{NvIndex, SIZE};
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
    let minimum = format!(
        "{:#x}",
        atomos_cryptography::tpm_policy::nv::NvIndex::Minimum.handle()
    );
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
    let index = format!(
        "{:#x}",
        atomos_cryptography::tpm_policy::nv::NvIndex::Minimum.handle()
    );
    seeded(at, &[("tpm2_nvundefine", &[index.as_str(), "-C", "o"])]);
}

/// The TPM of the machine started in `at` ([`seeded`]) given a counter of
/// another program's, counted to the day of `version` and taken away: the
/// counter atomos defines after it starts above it (decision 0078, "The
/// residual risk").
pub(super) fn counter_ran_ahead(at: &Path, version: &str) {
    let ahead = atomos_update::floor::day_of(version).expect("a day");
    let other = "0x1800200";
    let attributes = format!(
        "{:#x}",
        atomos_cryptography::tpm_policy::nv::NvIndex::Minimum.attributes()
    );
    let define = [other, "-C", "o", "-s", "8", "-a", attributes.as_str()];
    let (increment, undefine) = (["-C", other, other], [other, "-C", "o"]);
    let mut seed: Vec<(&str, &[&str])> = vec![("tpm2_nvdefine", &define)];
    for _ in 0..atomos_image::floor::count(ahead.number()) {
        seed.push(("tpm2_nvincrement", &increment));
    }
    seed.push(("tpm2_nvundefine", &undefine));
    seeded(at, &seed);
}

/// The record of the last version marked good of the TPM of the machine in `at`
/// ([`seeded`]) taken away, as a system that holds the owner's empty
/// authorization takes it.
pub(super) fn record_taken_away(at: &Path) {
    let index = format!(
        "{:#x}",
        atomos_cryptography::tpm_policy::nv::NvIndex::Proven.handle()
    );
    seeded(at, &[("tpm2_nvundefine", &[index.as_str(), "-C", "o"])]);
    assert_eq!(record_in(at), None, "the record taken away");
}

/// The TPM of the machine started in `at` ([`seeded`]) given a record of
/// the last version marked good of the day of `version`, defined and
/// written on the host under `TPM2_PolicyPCR` of the host emulator's PCR 7
/// -- another Secure Boot state than the machine's, as another system the
/// firmware starts writes one (decision 0094).
pub(super) fn record_written_elsewhere(at: &Path, version: &str) {
    use atomos_cryptography::tpm_policy::nv::{NvIndex, SIZE};
    let left = at.join("seeded");
    std::fs::create_dir_all(&left).expect("a directory");
    let day = atomos_update::floor::day_of(version).expect("a day");
    let written = atomos_image::floor::count(day.number()).to_be_bytes();
    let value = left.join("record");
    std::fs::write(&value, written).expect("left to be written");
    let policy = left.join("record-policy");
    let index = format!("{:#x}", NvIndex::Proven.handle());
    let commands = format!(
        "/usr/bin/tpm2_createpolicy --policy-pcr -l sha256:7 -L {policy} >/dev/null && \
         /usr/bin/tpm2_nvdefine {index} -C o -s {SIZE} -a {attributes:#x} -L {policy} \
         >/dev/null && /usr/bin/tpm2_nvwrite -C {index} -P pcr:sha256:7 -i {value} {index}",
        policy = policy.display(),
        attributes = NvIndex::Proven.attributes(),
        value = value.display(),
    );
    seeded(at, &[("sh", &["-c", &commands])]);
    assert_eq!(record_in(at), Some(written.to_vec()), "written elsewhere");
}

/// The file beside a TPM's workspace that holds what the last read of its
/// record said on its standard error.
const NO_RECORD: &str = "record-read.errors";

/// What the last read of the record in `at` said on its standard error.
pub(super) fn why_no_record(at: &Path) -> String {
    std::fs::read_to_string(at.join(NO_RECORD)).unwrap_or_default()
}

/// What the record of the last version marked good of the TPM of the machine in
/// `at` ([`seeded`]) holds, read on the host by its own empty
/// authorization: none where the TPM holds no index there.
pub(super) fn record_in(at: &Path) -> Option<Vec<u8>> {
    let read = at.join("record-read");
    let _ = std::fs::remove_file(&read);
    let index = format!(
        "{:#x}",
        atomos_cryptography::tpm_policy::nv::NvIndex::Proven.handle()
    );
    // What tpm2_nvread says where it reads nothing is kept beside, for a
    // test that expected a record to say why there was none
    // ([`why_no_record`]).
    let command = format!(
        "/usr/bin/tpm2_nvread -C {index} -s {} -o {} {index} 2>{} || :",
        atomos_cryptography::tpm_policy::nv::SIZE,
        read.display(),
        at.join(NO_RECORD).display()
    );
    seeded(at, &[("sh", &["-c", &command])]);
    let held = std::fs::read(&read).ok();
    let _ = std::fs::remove_file(&read);
    held
}
