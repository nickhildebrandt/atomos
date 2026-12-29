// SPDX-License-Identifier: Apache-2.0

//! A machine of [`super`]'s started from a version below its TPM's minimum
//! (decision 0078, amended 2026-12-23): on trial under its own name, or
//! renamed on the ESP to a newer version's, or started uncounted under a
//! name systemd-boot does not count -- each held to the version its own
//! image says -- and one whose version before fails the check too, which
//! stays; and what each said.

use std::path::Path;

use atomos_qemu::machine;
use atomos_testkit::qemu::{
    self, Machine, booted_from, card, credential, described, plain, user_network,
};
use atomos_testkit::timeout::Timeout;

use super::minimum::minimum_kept;
use super::{
    FELL_BACK, FLIPPED, after_the_last, counted, days_before, enrolled_firmware, entries,
    has_entry, its_vault_s_passphrase, on_a_disk_as, on_the_esp, reported, setup_credential, tail,
    verified, versions,
};

/// A machine started from a version older than what it is held to: the
/// machine, the version its own image says it is, and what `atomos-init`
/// says on every start of it ([`verified`]).
pub(crate) struct Lowered {
    /// The machine.
    pub(crate) machine: Machine,
    /// The version its image says.
    pub(crate) version: String,
    /// What `atomos-init` says on each of its starts.
    pub(crate) verified: String,
}

/// A machine of `at` on trial below its TPM's minimum (decision 0078): built
/// as a version of two days before, its TPM's minimum today's, its UKI on
/// the ESP with three tries -- as an older image put in place to be started
/// on trial is -- started, on QEMU's network alone, its daemon told the
/// claims the trial breaks.
pub(crate) fn on_trial_below_the_minimum(at: &Path) -> Lowered {
    let [_, _, today] = versions();
    let lowered = days_before(&today, 2);
    started_on_trial(at, &lowered, &[(&lowered, "+3")])
}

/// [`on_trial_below_the_minimum`], and beside it on the ESP, counting no
/// boots, the same UKI's copy under the name of a version of three days
/// before -- as the writer leaves the version before, never renamed, here
/// one whose image says the same older version and so fails the check too.
/// systemd-boot starts it after the three tries: of one version, the later
/// name first, and one with no tries left last.
fn on_trial_below_the_minimum_and_the_version_before(at: &Path) -> Lowered {
    let [_, _, today] = versions();
    let (lowered, before) = (days_before(&today, 2), days_before(&today, 3));
    started_on_trial(at, &lowered, &[(&lowered, "+3"), (&before, "")])
}

/// What fails where a version runs that is no version proven for the
/// machine -- one started under a name no version has, or one on trial
/// below what the machine's TPM holds -- as its daemon is told: neither its
/// slot nor its record, its blessing nor its minimum holds.
pub(super) const UNPROVEN: [&str; 4] = [
    "updates:floor",
    "updates:recorded",
    "updates:blessed",
    "updates:slot",
];

/// The breaker of the name nothing signs (decision 0078, amended
/// 2026-12-23): a machine of `at` on trial, built as a version of two days
/// before -- an older release, its signatures valid -- whose UKI was renamed
/// on the ESP to today's version, newer than the TPM's minimum, with three
/// tries, as an older image put in place under a newer name to be started
/// on trial is; started as [`on_trial_below_the_minimum`] is. What it is
/// held to is the version its own image says.
pub(crate) fn on_trial_renamed_newer(at: &Path) -> Lowered {
    let [_, _, today] = versions();
    let lowered = days_before(&today, 2);
    started_on_trial(at, &lowered, &[(&today, "+3")])
}

/// Review 3's breaker of the name a check reads past (decision 0078,
/// amended 2026-12-23): a machine of `at`, built as a version of two days
/// before, its TPM's minimum today's, whose UKI was written on the ESP as
/// `atomos_<today>+x.efi` -- today's version's name with a suffix
/// systemd-boot does not count -- and made `loader.conf`'s `default`:
/// started uncounted under a newer version's name. Started on QEMU's
/// network alone. What it is held to is the version its own image says.
pub(crate) fn uncounted_under_an_irregular_name(at: &Path) -> Lowered {
    let [_, _, today] = versions();
    let lowered = days_before(&today, 2);
    let first = at.join("first");
    let (disk, installed) = on_a_disk_as(at, &lowered);
    let conf = at.join("loader.conf");
    std::fs::write(&conf, "default atomos_*+x.efi\n").expect("loader.conf");
    on_the_esp(
        &disk,
        &[
            (
                "/usr/bin/mren",
                vec![
                    format!("::/{}", atomos_image::disk::boot_image(&lowered)),
                    format!(
                        "::/{}/atomos_{today}+x.efi",
                        atomos_image::disk::BOOT_IMAGES
                    ),
                ],
            ),
            ("/usr/bin/mmd", vec!["::/loader".to_owned()]),
            (
                "/usr/bin/mcopy",
                vec![
                    conf.display().to_string(),
                    "::/loader/loader.conf".to_owned(),
                ],
            ),
        ],
    );
    std::fs::remove_file(&conf).expect("the copy removed");
    minimum_kept(at, &today);
    let own = its_vault_s_passphrase(at, &FLIPPED);
    let machine = Machine::start(
        &enrolled_firmware(&first.join("keys"), at),
        at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
            // Beside its passphrase, the image's key the stand-in for atomos
            // Setup installs its vault with at the first start
            // (D-20261224-0120).
            credentials: [
                credential("atomos.vault", &own),
                setup_credential(&first, &own),
            ]
            .into_iter()
            .chain(qemu::failing(&UNPROVEN))
            .collect(),
            ..described(at)
        },
    );
    Lowered {
        machine,
        version: lowered,
        verified: verified(&installed),
    }
}

/// What `started` -- [`uncounted_under_an_irregular_name`] -- said once its
/// boot was reported: the version its own image says, below the minimum,
/// the check of the boot's assessment failed for it, nothing raised, and
/// the machine started once -- nothing falls back from a start that counts
/// nothing (decision 0078).
pub(crate) fn refused_under_an_irregular_name(started: &Lowered) -> String {
    let Lowered {
        machine,
        version,
        verified,
    } = started;
    let said = plain(
        &machine.waiting_for("TESTD summary", Timeout::Scenario.duration(), |said| {
            plain(said).contains("TESTD summary")
        }),
    );
    crate::acceptance::booted::failed_as_told(&said, &UNPROVEN);
    assert!(
        has_entry(&said, "version-below-minimum", &[version.as_str()]),
        "{}",
        tail(&said)
    );
    assert!(
        entries(&said, "minimum-raised").next().is_none(),
        "raised:\n{}",
        tail(&said)
    );
    assert!(
        !reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD ok updates:floor ")),
        "the minimum's check held:\n{}",
        tail(&said)
    );
    assert!(
        !said.contains("reboot: Restarting system"),
        "{}",
        tail(&said)
    );
    assert_eq!(
        said.matches(verified.as_str()).count(),
        1,
        "{}",
        tail(&said)
    );
    said
}

/// A machine of `at` built as the version `built`, its UKI then named on
/// the ESP as `named` says ([`counted`]), its TPM's minimum today's,
/// started on QEMU's network alone, its daemon told the claims a trial
/// below the minimum breaks.
fn started_on_trial(at: &Path, built: &str, named: &[(&str, &str)]) -> Lowered {
    let [_, _, today] = versions();
    started_on_trial_held(at, (built, named), &UNPROVEN, || minimum_kept(at, &today))
}

/// [`started_on_trial`], its TPM given what `held` gives it in place of
/// today's minimum.
pub(super) fn started_on_trial_held(
    at: &Path,
    (built, named): (&str, &[(&str, &str)]),
    failing: &[&str],
    held: impl FnOnce(),
) -> Lowered {
    let (disk, installed) = on_a_disk_as(at, built);
    counted(&disk, built, named);
    held();
    let own = its_vault_s_passphrase(at, &FLIPPED);
    let machine = Machine::start(
        &enrolled_firmware(&at.join("first/keys"), at),
        at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
            // Beside its passphrase, the image's key the stand-in for atomos
            // Setup installs its vault with at the first start
            // (D-20261224-0120).
            credentials: [
                credential("atomos.vault", &own),
                setup_credential(&at.join("first"), &own),
            ]
            .into_iter()
            .chain(qemu::failing(failing))
            .collect(),
            ..described(at)
        },
    );
    Lowered {
        machine,
        version: built.to_owned(),
        verified: verified(&installed),
    }
}

/// What `started` -- [`on_trial_below_the_minimum`], or
/// [`on_trial_renamed_newer`], whatever name its UKI was given -- said on
/// trial, and on the start after it: the check of the boot's assessment
/// failed for the minimum, the version its own image says below it, the
/// version never marked good, and the machine started again at once, a try
/// counted off -- two boots within less than the trial window, which a boot
/// that hangs alone waits out (decision 0078).
pub(crate) fn fell_back_below_the_minimum(started: &Lowered) -> String {
    let Lowered {
        machine,
        version,
        verified,
    } = started;
    // The trial window, a quarter of an hour as a scenario is.
    assert_eq!(atomos_config::schema::update::TRIAL_WINDOW, "15min");
    let two_boots = Timeout::Boot.duration() * 2;
    assert!(two_boots < Timeout::Scenario.duration(), "{two_boots:?}");
    let said = plain(
        &machine.waiting_for(&format!("{verified:?} twice"), two_boots, |said| {
            plain(said).matches(verified.as_str()).count() >= 2
        }),
    );
    assert!(
        said.matches(verified.as_str()).count() >= 2,
        "not started again within {two_boots:?}, less than the trial window:\n{}",
        tail(&said)
    );
    let first = &said[..said.rfind(verified.as_str()).unwrap_or(said.len())];
    assert!(
        has_entry(first, "version-below-minimum", &[version.as_str()]),
        "{}",
        tail(first)
    );
    assert!(
        first.contains("reboot: Restarting system"),
        "{}",
        tail(first)
    );
    // Decided by the fallback, confined, which left its reason for the
    // reboot (decision 0067, as amended 2026-12-23).
    assert!(has_entry(first, FELL_BACK, &[]), "{}", tail(first));
    assert!(
        !reported(first)
            .iter()
            .any(|line| line.starts_with("TESTD ok updates:blessed ")),
        "marked good below the minimum:\n{}",
        tail(first)
    );
    said
}

/// Decision 0067, stage 3: a machine of `at` on trial, the check of the
/// boot's assessment failing on the version on trial and on the version
/// before -- each below the TPM's minimum, as a fault of the machine's own
/// fails both ([`on_trial_below_the_minimum_and_the_version_before`]) --
/// and what it said: the image started four times, the version on trial's
/// three tries, each ended by the check, and then the version before, which
/// counts no boots -- the update never renamed it (roadmap M9.84) -- its
/// check failing too, which `atomos-update`'s fallback says once at the
/// highest priority, the versions named and what a person can do (decision
/// 0067, amended 2026-12-27); and there the machine stays, its boot no trial
/// that anything starts it again for, and starts no more within a minute
/// after: a stable state, never a loop of restarts (decision 0067).
pub(crate) fn stayed_once_both_versions_failed(at: &Path) {
    let Lowered {
        machine,
        version,
        verified,
    } = on_trial_below_the_minimum_and_the_version_before(at);
    let below = format!("{version} runs, and this machine's TPM holds a minimum version of");
    // Said by the fallback the failed read of the minimum starts, as the
    // journal puts it on the console: under the program's name and process,
    // never the program's own line on its standard error alone.
    let who =
        format!("{version} runs, its boot counted by nothing, and a check of the boot failed");
    let stays = format!("{version} ran out of its tries here: no version on the ESP completes");
    let said = plain(&machine.waiting_for(
        &format!("{verified:?} four times, {below:?} and {stays:?} after the last"),
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            let last = after_the_last(&said, &verified);
            said.matches(&verified).count() >= 4 && last.contains(&below) && last.contains(&stays)
        },
    ));
    assert_eq!(said.matches(&verified).count(), 4, "{}", tail(&said));
    // Each start held below the minimum: the three on trial, and the last,
    // under the version before's name, as its own image says it.
    let starts = said.match_indices(&verified).map(|(at, _)| at).skip(1);
    let mut from = 0;
    for to in starts.chain([said.len()]) {
        assert!(
            has_entry(
                &said[from..to],
                "version-below-minimum",
                &[version.as_str()]
            ),
            "{}",
            tail(&said[from..to])
        );
        from = to;
    }
    // Said on the last start alone, and once, by the fallback.
    assert_eq!(said.matches(&stays).count(), 1, "{}", tail(&said));
    let last = after_the_last(&said, &verified);
    assert!(last.contains(&who), "{who}:\n{}", tail(last));
    // As the catalogue's message of it (decision 0256).
    assert!(has_entry(last, "trial-stayed", &[]), "{}", tail(last));
    // Started no more.
    let after = plain(
        &machine
            .try_waiting_for(Timeout::Start.duration(), |said| {
                plain(said).matches(&verified).count() > 4
            })
            .unwrap_or_else(|unheard| unheard.said),
    );
    let restarted = after_the_last(&after, &stays);
    assert!(
        after.matches(&verified).count() == 4
            && after.matches(&stays).count() == 1
            && !restarted.contains("reboot: Restarting system"),
        "started again after the version before's start, or said again:\n{}",
        tail(&after)
    );
}
