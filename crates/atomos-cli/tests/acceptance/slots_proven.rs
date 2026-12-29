// SPDX-License-Identifier: Apache-2.0

//! The record of the last version marked good, which the TPM of a machine
//! of [`super`]'s holds beside its minimum (decision 0094): laid by atomos
//! Setup as it installs the machine, taken away, or written under another
//! Secure Boot state, as the host lays and reads it; and a machine started
//! below it -- on trial, chosen from the boot menu, or taking an update --
//! and what it said.

use std::path::Path;

use atomos_image::sector::Size;
use atomos_journal::message::test_setup::TEST_SETUP_INDICES_DEFINED;
use atomos_qemu::machine;
use atomos_testkit::qemu::{
    Machine, booted_from, card, credential, described, plain, user_network,
};
use atomos_testkit::timeout::Timeout;

use super::lowered::{Lowered, UNPROVEN, started_on_trial_held};
use super::minimum::{minimum_counted_to, minimum_kept, minimum_taken_away};
use super::{
    FELL_BACK, FLIPPED, Fitted, Laying, Started, Update, Updated, after_the_last,
    counter_ran_ahead, days_before, enrolled_firmware, entries, has_entry, held,
    its_vault_s_passphrase, laid, one_project, reported, seeded, setup_credential, tail,
    until_said, updated_from, version_built, versions,
};

/// How many days before today a test builds the version it lowers a
/// machine to where nothing but its own moment could admit it -- the record
/// of the last version marked good lost, the minimum ahead of the clock
/// (decision 0094, amended 2026-12-23): a day past the
/// [`atomos_update::floor::RECENT`] days, so that it is older whatever hour
/// of today the machine's clock is at.
const OLDER: i64 = atomos_update::floor::RECENT + 1;

/// How many days before today a test builds a version its own moment
/// admits there: a day within the [`atomos_update::floor::RECENT`] days, so
/// that a machine whose clock passed midnight since the test began still
/// admits it.
const RECENT: i64 = atomos_update::floor::RECENT - 1;

/// The first words of what the check of the boot's assessment says of a
/// record the TPM holds none of: never laid by atomos Setup, or taken away
/// since ([`atomos_update::floor::Lost::Absent`]).
const NONE_HELD: &str = "the TPM holds none at its index, which atomos Setup lays as it installs \
                         the machine and nothing at run time does";

/// What the check of the boot's assessment says, in one line, of the
/// minimum's counter the TPM holds none of: nothing at run time defines it,
/// and the way to lay it named (`atomos_tpm::Error::Missing`).
const MINIMUM_MISSING: [&str; 2] = [
    "the TPM holds no NV index at the handle of the minimum version's counter, 0x01a70001: \
     atomos Setup defines it as it installs the machine, and nothing defines it again at run \
     time",
    "installing the machine with atomos Setup lays it",
];

/// What a start says where no record could be written once its version is
/// marked good -- none at the record's handle, nothing at run time defining
/// one (decision 0094 as amended 2026-12-26) -- of `version`.
fn unrecorded(version: &str) -> [String; 2] {
    [
        "is recorded by nothing on the machine: atomos Setup lays the record as it installs it"
            .to_owned(),
        format!("{version} is not recorded as the last version marked good"),
    ]
}

/// What the TPM of a machine of [`below_the_last_proven`] holds beside its
/// counter, ahead of the clock (decision 0094).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recorded {
    /// Today's version, the last marked good, as atomos Setup records it
    /// as it installs the machine with that version: under the Secure Boot
    /// state the machine's start measures ([`recorded_by_its_installation`]).
    Today,
    /// Nothing: the record taken away beside the counted counter, by a
    /// system that holds the owner's empty authorization.
    TakenAway,
    /// Nothing, and no counter of atomos's: after the installation, both
    /// taken away and another counter pumped ahead, by a system that holds
    /// the owner's empty authorization -- where a start once defined the
    /// counter again, ahead of the clock, and made the record as none, and
    /// none let any version pass (decision 0094). Nothing at run time
    /// defines either now (decision 0094 as amended 2026-12-26): the
    /// minimum is said missing, and the check fails closed.
    TakenAwayWithTheCounter,
    /// An index of the record's attributes, written under another Secure
    /// Boot state than the machine's: by the host, which measured none --
    /// as another system the firmware starts writes one.
    ElsewhereWritten,
}

/// How the version below the record is started: on trial, as the writer
/// puts a version in place, or chosen from the boot menu, uncounted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Chosen {
    /// Its UKI named with three tries.
    OnTrial,
    /// Its UKI named as built, counting nothing: what a start chosen by
    /// hand from the boot menu is.
    FromTheMenu,
}

/// The rollback the record exists for (decision 0094): a machine of `at`
/// built as an older version -- a release as old, its signatures valid: of
/// two days before where today's version is recorded, and, where the record
/// is lost, of [`OLDER`] days before, older than its own moment admits it
/// by -- started as `chosen` says, whose TPM's counter ran thirty-one days
/// ahead of the clock, as the residual risk of decision 0078 leaves it, so
/// that the minimum is not enforced; beside it the record as `recorded`
/// says. Started on QEMU's network alone, its daemon told the claims the
/// start breaks.
pub(crate) fn below_the_last_proven(at: &Path, (recorded, chosen): (Recorded, Chosen)) -> Lowered {
    let [_, _, today] = versions();
    let days = if recorded == Recorded::Today {
        2
    } else {
        OLDER
    };
    let lowered = days_before(&today, days);
    let ahead = days_before(&today, -31);
    let (named, failing): (&[(&str, &str)], &[&str]) = match chosen {
        Chosen::OnTrial => (&[(&lowered, "+3")], &UNPROVEN),
        Chosen::FromTheMenu => (&[(&lowered, "")], &BELOW_THE_RECORD),
    };
    started_on_trial_held(at, (&lowered, named), failing, || match recorded {
        Recorded::Today => {
            recorded_by_its_installation(at, &today);
            minimum_counted_to(at, &ahead);
        }
        Recorded::TakenAway => {
            minimum_kept(at, &ahead);
            record_written_elsewhere(at, &lowered);
            record_taken_away(at);
        }
        Recorded::TakenAwayWithTheCounter => {
            minimum_kept(at, &today);
            minimum_taken_away(at);
            counter_ran_ahead(at, &ahead);
        }
        Recorded::ElsewhereWritten => {
            minimum_kept(at, &ahead);
            record_written_elsewhere(at, &lowered);
        }
    })
}

/// What `started` -- [`below_the_last_proven`] on trial -- said on trial and
/// on the start after it: the minimum ahead of the clock not enforced, and
/// the version held in its place to the record -- below today's version
/// recorded, or, where the record was taken away or written under another
/// Secure Boot state, older than its own moment admits it by; or, the
/// counter taken away, the minimum said missing and the check failed
/// closed, with no record held to -- never marked good, and started again
/// at once, a try counted off ([`FELL_BACK`]).
pub(crate) fn fell_back_below_the_last_proven(started: &Lowered, recorded: Recorded) -> String {
    let Lowered {
        machine,
        version,
        verified,
    } = started;
    let two_boots = Timeout::Boot.duration() * 2;
    let said = plain(
        &machine.waiting_for(&format!("{verified:?} twice"), two_boots, |said| {
            plain(said).matches(verified.as_str()).count() >= 2
        }),
    );
    let first = &said[..said.rfind(verified.as_str()).unwrap_or(said.len())];
    // The minimum's own entry says what a version on trial is held to; a
    // minimum missing says only how to lay it.
    let held = if recorded == Recorded::TakenAwayWithTheCounter {
        MINIMUM_MISSING.iter().all(|told| first.contains(told))
    } else {
        has_entry(
            first,
            "version-below-last-marked-good",
            &[version.as_str(), held_below(recorded)],
        )
    };
    assert!(held && has_entry(first, FELL_BACK, &[]), "{}", tail(first));
    assert!(
        first.contains("reboot: Restarting system")
            && !reported(first)
                .iter()
                .any(|line| line.starts_with("TESTD ok updates:blessed ")),
        "a version marked good below the last one recorded:\n{}",
        tail(first)
    );
    said
}

/// What the check of the boot's assessment names, in its entry of a
/// version below what `recorded` leaves: the record of today's version --
/// held first, whatever the minimum -- or, ahead of the clock, with no
/// record to hold it to, the cause the TPM gave.
fn held_below(recorded: Recorded) -> &'static str {
    match recorded {
        Recorded::Today => "as the day of the last version this machine ran and marked good",
        Recorded::TakenAway | Recorded::TakenAwayWithTheCounter => NONE_HELD,
        Recorded::ElsewhereWritten => {
            "the index there was written under another Secure Boot state than this start's"
        }
    }
}

/// What `started` -- [`below_the_last_proven`] chosen from the boot menu,
/// today's version recorded -- said once its boot was reported, and what
/// its TPM holds once it is shut down: the start below the record said at
/// the critical priority and not started again -- nothing falls back from a
/// start chosen by hand (decision 0078) -- no minimum raised and nothing
/// recorded, and the record still today's version's day.
pub(crate) fn said_below_the_last_proven(started: Lowered, at: &Path) -> String {
    let Lowered {
        mut machine,
        version,
        verified,
    } = started;
    let [_, _, today] = versions();
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {verified:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), &verified).contains("TESTD summary"),
    ));
    let booted = after_the_last(&said, &verified);
    crate::acceptance::booted::failed_as_told(booted, &BELOW_THE_RECORD);
    assert!(
        has_entry(
            booted,
            "version-below-last-marked-good",
            &[version.as_str(), held_below(Recorded::Today)]
        ),
        "{}",
        tail(booted)
    );
    assert_eq!(
        said.matches(&verified).count(),
        1,
        "started again:\n{}",
        tail(&said)
    );
    let raise = atomos_config::schema::update::RAISE;
    assert!(
        booted.contains(&format!("Dependency failed for {raise}"))
            && !booted.contains(&format!("Finished {raise}"))
            && entries(booted, "marked-good-recorded").next().is_none(),
        "raised from a start below the record:\n{}",
        tail(booted)
    );
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    let day = atomos_update::floor::day_of(&today).expect("a day");
    assert_eq!(
        record_in(at),
        Some(
            atomos_image::floor::count(day.number())
                .to_be_bytes()
                .to_vec()
        ),
        "the record moved"
    );
    said
}

/// The breaker of the refusal of [`below_the_last_proven`] where the record
/// is lost (decision 0094, amended 2026-12-23): a machine of `at` on trial,
/// built as a version of [`RECENT`] days before -- within the days its own
/// moment, signed in its image, admits it by -- whose TPM's counter ran
/// thirty-one days ahead of the clock and whose record of the last version
/// marked good was taken away beside it, as [`Recorded::TakenAway`] leaves it.
/// Started on QEMU's network alone, its daemon told the claims a start
/// below the minimum breaks.
pub(crate) fn recent_with_the_record_taken_away(at: &Path) -> Lowered {
    let [_, _, today] = versions();
    let recent = days_before(&today, RECENT);
    let ahead = days_before(&today, -31);
    started_on_trial_held(at, (&recent, &[(&recent, "+3")]), &UNPROVEN, || {
        minimum_kept(at, &ahead);
        record_written_elsewhere(at, &recent);
        record_taken_away(at);
    })
}

/// What `started` -- [`recent_with_the_record_taken_away`] -- said once its
/// boot was reported: the minimum said ahead of the clock and not enforced,
/// the record said lost and the version passed by its own signed moment, a
/// warning; marked good and started once -- no machine locked out by a
/// record taken away -- and the record said written by nothing, as nothing
/// at run time defines it again (decision 0094 as amended 2026-12-26): its
/// claim failing, as told.
pub(crate) fn passed_by_its_own_moment(started: &Lowered) -> String {
    let Lowered {
        machine,
        version,
        verified,
    } = started;
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {verified:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), verified).contains("TESTD summary"),
    ));
    let booted = after_the_last(&said, verified);
    for (message, data) in [
        ("minimum-ahead-of-clock", vec![]),
        ("admitted-by-its-moment", vec![version.as_str(), NONE_HELD]),
    ] {
        assert!(
            has_entry(booted, message, &data),
            "{message}:\n{}",
            tail(booted)
        );
    }
    // Nothing at run time records the version: atomos Setup does, as it
    // installs the machine (decision 0094 as amended 2026-12-26).
    for told in unrecorded(version) {
        assert!(booted.contains(&told), "{told}:\n{}", tail(booted));
    }
    held(booted, &["updates:blessed", "updates:slot"]);
    crate::acceptance::booted::failed_as_told(booted, &["updates:recorded"]);
    assert!(
        !booted.contains("reboot: Restarting system"),
        "{}",
        tail(booted)
    );
    assert_eq!(
        said.matches(verified.as_str()).count(),
        1,
        "started again:\n{}",
        tail(&said)
    );
    said
}

/// What fails where the version that runs is below the record of the last
/// version proven -- chosen from the boot menu, or with the record taken
/// away -- as its daemon is told: its minimum and its record, and nothing
/// of its slot or blessing, which hold (measured 2026-12-23).
pub(crate) const BELOW_THE_RECORD: [&str; 2] = ["updates:floor", "updates:recorded"];

/// The TPM of the machine started in `at` as atomos Setup leaves it once it
/// installed `version`: every index of atomos's laid, the minimum counted to
/// its day and the record of the last version marked good written with it,
/// under the Secure Boot state the machine's start measures, which the
/// host's emulator, measuring none, never has (decision 0094 as amended
/// 2026-12-26). A build of `version`, by the first build's keys, on a disk
/// of its own in `at`'s `recording`, started by the same firmware, on
/// QEMU's network alone, Setup stood in for at its first start
/// (`atomos-test-setup nv`), and shut down. The record read back on the
/// host is `version`'s day.
fn recorded_by_its_installation(at: &Path, version: &str) {
    use atomos_image::floor::count;
    let recording = at.join("recording");
    let build = recording.join("first");
    one_project(&at.join("first"), &build);
    let quiet = Fitted {
        pushed: true,
        breaking: false,
        sealed: false,
        laid_over: &[],
    };
    let (fitted, made) = version_built(&build, "", quiet, version);
    assert_eq!(made, version, "the version asked for");
    let disk = laid(&recording, &build, &fitted, Size::Bytes512);
    let own = its_vault_s_passphrase(at, &FLIPPED);
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("first/keys"), at),
        at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
            // Beside its passphrase, the image's key the stand-in for atomos
            // Setup installs its vault with at the first start
            // (D-20261224-0120): of the vault the build in `recording`
            // carries.
            credentials: vec![
                credential("atomos.vault", &own),
                setup_credential(&build, &own),
            ],
            ..described(at)
        },
    );
    let day = atomos_update::floor::day_of(version).expect("a day");
    let recorded = format!(
        "[{}] atomos's NV indices are defined as Setup defines them: the minimum counted to {}, \
         the record of the last version marked good at {}",
        TEST_SETUP_INDICES_DEFINED.name,
        count(day.number()),
        count(day.number())
    );
    let said = plain(&machine.waiting_for(
        &format!("{recorded:?}"),
        Timeout::Scenario.duration(),
        |said| plain(said).contains(&recorded),
    ));
    assert!(said.contains(&recorded), "{}", tail(&said));
    // Laid before `sysinit.target`, where no one yet hears the power
    // button: shut down once the start is done.
    until_said(&machine, "TESTD summary", Timeout::Scenario.duration());
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the recording machine shut down");
    std::fs::remove_file(&disk).expect("the recording disk removed");
    assert_eq!(
        record_in(at),
        Some(count(day.number()).to_be_bytes().to_vec()),
        "the record Setup wrote; read, the TPM said: {}",
        why_no_record(at)
    );
}

/// The record of the last version marked good of the TPM of the machine in `at`
/// ([`seeded`]) taken away, as a system that holds the owner's empty
/// authorization takes it.
fn record_taken_away(at: &Path) {
    let index = format!("{:#x}", atomos_tpm_model::NvIndex::Proven.handle());
    seeded(at, &[("tpm2_nvundefine", &[index.as_str(), "-C", "o"])]);
    assert_eq!(record_in(at), None, "the record taken away");
}

/// The TPM of the machine started in `at` ([`seeded`]) given a record of
/// the last version marked good of the day of `version`, defined and
/// written on the host under `TPM2_PolicyPCR` of the host emulator's PCR 7
/// -- another Secure Boot state than the machine's, as another system the
/// firmware starts writes one (decision 0094).
fn record_written_elsewhere(at: &Path, version: &str) {
    use atomos_tpm_model::{NvIndex, SIZE};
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
fn why_no_record(at: &Path) -> String {
    std::fs::read_to_string(at.join(NO_RECORD)).unwrap_or_default()
}

/// What the record of the last version marked good of the TPM of the machine in
/// `at` ([`seeded`]) holds, read on the host by its own empty
/// authorization: none where the TPM holds no index there.
fn record_in(at: &Path) -> Option<Vec<u8>> {
    let read = at.join("record-read");
    let _ = std::fs::remove_file(&read);
    let index = format!("{:#x}", atomos_tpm_model::NvIndex::Proven.handle());
    // What tpm2_nvread says where it reads nothing is kept beside, for a
    // test that expected a record to say why there was none
    // ([`why_no_record`]).
    let command = format!(
        "/usr/bin/tpm2_nvread -C {index} -s {} -o {} {index} 2>{} || :",
        atomos_tpm_model::SIZE,
        read.display(),
        at.join(NO_RECORD).display()
    );
    seeded(at, &[("sh", &["-c", &command])]);
    let held = std::fs::read(&read).ok();
    let _ = std::fs::remove_file(&read);
    held
}

/// The F2 breaker of the review of 2026-12-16 (decision 0094, amended
/// 2026-12-23): a machine of `at` taking an update, as [`updated_from`]
/// makes it from a version of [`OLDER`] days before on its disk, whose
/// TPM's counter is counted thirty-one days past today -- ahead of the
/// clock -- with the record beside it taken away. The version on the disk,
/// older than its own moment admits it by, is held closed; the update, a
/// version of today, is not locked out.
pub(crate) fn with_the_record_taken_away(at: &Path) -> Updated {
    let [today, ..] = versions();
    let update = updated_from(
        at,
        (Update::AsBuilt, [false, false]),
        (
            &days_before(&today, OLDER),
            Size::Bytes512,
            Laying::ByTheTest,
        ),
        [&FLIPPED, &FLIPPED],
    );
    // Counted from today, not from the version on the disk: thirty-one
    // days past one `OLDER` days old is today, which the clock does not
    // run behind, and the minimum would be enforced.
    minimum_kept(at, &days_before(&today, -31));
    record_written_elsewhere(at, &update.before);
    record_taken_away(at);
    update
}

/// What `started` -- [`with_the_record_taken_away`] -- said once the
/// version pushed to it started, and what its TPM holds once it is shut
/// down: the version on the disk held closed for the record taken away,
/// the version pushed written all the same, started on trial, passed as a
/// version of the last thirty days by its own signed moment, said as a
/// warning that names the record lost, marked good, and the publication
/// done -- no lock-out -- while the record stays missing: said written by
/// nothing, its claim failing as told, and none read on the host, as
/// nothing at run time defines it again (decision 0094 as amended
/// 2026-12-26).
pub(crate) fn taken_with_the_record_missing(
    update: &Updated,
    started: Started,
    at: &Path,
) -> String {
    let Started { mut machine, port } = started;
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let started = update.verified_after();
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {started:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), &started).contains("TESTD summary"),
    ));
    let first = &said[..said.find(&started).unwrap_or(said.len())];
    crate::acceptance::booted::failed_as_told(first, &BELOW_THE_RECORD);
    assert!(
        has_entry(
            first,
            "version-below-last-marked-good",
            &[update.before.as_str(), held_below(Recorded::TakenAway)]
        ) && has_entry(first, "update-written", &[&update.after, "tester"]),
        "{}",
        tail(first)
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    let booted = after_the_last(&said, &started).to_owned();
    assert!(
        has_entry(
            &booted,
            "admitted-by-its-moment",
            &[&update.after, NONE_HELD]
        ),
        "{}",
        tail(&booted)
    );
    for told in unrecorded(&update.after) {
        assert!(booted.contains(&told), "{told}:\n{}", tail(&booted));
    }
    // The minimum ahead of the clock is not enforced, so its claim fails on
    // the update's start too (measured 2026-12-23); the record's, as the
    // version on the disk fails it, as nothing writes it.
    held(&booted, &["updates:blessed", "updates:slot"]);
    crate::acceptance::booted::failed_as_told(&booted, &BELOW_THE_RECORD);
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    assert_eq!(record_in(at), None, "a record defined at run time");
    booted
}
