// SPDX-License-Identifier: Apache-2.0

//! The minimum version a machine's TPM holds, stage 3 (decision 0078): a
//! release of a day before it refused though newer than the version that
//! runs; a version on trial below it, an older UKI renamed newer -- with its
//! own manifest, or with its manifest deleted once a proven version anchored
//! the minimum -- each never marked good and started again at once; an older
//! UKI started uncounted under a name systemd-boot does not count, named no
//! version and failing its check; a check
//! failing on both versions leaving the machine where it is, said; a TPM
//! whose owner another system set named; a counter ahead of the clock
//! locking no update out, the version installed admitted by its build's
//! proof on its day and recorded as the last proven; and, beside a counter
//! ahead, a version on trial below the last version proven -- or with that
//! record taken away, taken away with the counter, or written under another
//! Secure Boot state -- never marked good and started again at once, one
//! chosen from the boot menu below it said and raising nothing, and an
//! update still taken recording itself again where the record was taken
//! away (decision 0094). Each boots a machine of `acceptance::slots`.

use atomos_testkit::qemu::workspace;

use crate::acceptance::booted::failed_as_told;
use crate::acceptance::slots::{
    BELOW_THE_RECORD, Chosen, Recorded, below_the_last_proven, below_the_minimum,
    fell_back_below_the_last_proven, fell_back_below_the_minimum, fell_back_misnamed,
    fell_back_unproven, held_with_the_updater, on_trial_below_the_minimum, on_trial_renamed_newer,
    on_trial_renamed_newer_without_its_manifest, recorded_again_by_an_update,
    refused_under_an_irregular_name, said_below_the_last_proven, said_the_owner_is_elsewhere,
    stayed_once_both_versions_failed, taken_with_the_minimum_ahead,
    uncounted_under_an_irregular_name, with_a_counter_ahead, with_the_record_taken_away,
    with_the_tpm_s_owner_elsewhere,
};

#[test]
fn an_update_of_a_day_before_the_minimum_is_refused_though_newer_than_the_version_that_runs() {
    // Decision 0078, stage 3, QA's gap (`acceptance::slots::below_the_minimum`).
    let at = workspace();
    let update = below_the_minimum(&at);
    // The version that runs is below the minimum: its record and floor
    // fail, as the test says, so the daemon is told and waits for neither.
    let below = ["updates:floor", "updates:recorded"];
    let answers = update.refused_below_the_minimum(&update.started_failing(&at, &below));
    held_with_the_updater(&answers, &["updates:slot"]);
    failed_as_told(&answers, &below);
}

#[test]
fn a_version_on_trial_below_the_minimum_is_never_marked_good_and_starts_again_at_once() {
    // Decision 0078, stage 3: a check failed for good restarts it at once.
    let at = workspace();
    let (machine, lowered) = on_trial_below_the_minimum(&at);
    fell_back_below_the_minimum(&machine, &lowered);
}

#[test]
fn an_older_uki_renamed_to_a_newer_version_is_refused_on_trial_and_starts_again_at_once() {
    // Decision 0078, stage 3: the breaker of the rename (`slots::on_trial_renamed_newer`).
    let at = workspace();
    let (machine, [signed, named]) = on_trial_renamed_newer(&at);
    fell_back_misnamed(&machine, [&signed, &named]);
}

#[test]
fn an_older_uki_renamed_newer_with_its_manifest_deleted_is_refused_once_anchored() {
    // Decision 0078, stage 3: the breaker of the manifest taken away
    // (`slots::on_trial_renamed_newer_without_its_manifest`).
    let at = workspace();
    let (machine, named) = on_trial_renamed_newer_without_its_manifest(&at);
    fell_back_unproven(&machine, &named);
}

#[test]
fn an_older_uki_started_uncounted_under_an_irregular_name_names_no_version_and_fails_its_check() {
    // Review 3's breaker: `atomos_<new>+x.efi`, loader.conf's default,
    // beside the new version's own UKI and manifest.
    let at = workspace();
    let (machine, named) = uncounted_under_an_irregular_name(&at);
    refused_under_an_irregular_name(&machine, &named);
}

#[test]
fn a_check_that_fails_on_both_versions_leaves_the_machine_on_the_version_before_said() {
    stayed_once_both_versions_failed(&workspace());
}

#[test]
fn a_tpm_whose_owner_another_system_set_is_named_and_no_update_is_written() {
    // Decision 0078, stage 3: the cause the user sees, and no update.
    let at = workspace();
    let update = with_the_tpm_s_owner_elsewhere(&at);
    let unrecorded = ["updates:floor", "updates:recorded"];
    let answers = said_the_owner_is_elsewhere(&update, &update.started_failing(&at, &unrecorded));
    failed_as_told(&answers, &unrecorded);
}

#[test]
fn a_counter_that_starts_ahead_of_the_clock_locks_no_update_out() {
    // Decision 0078, "The residual risk", stage 3.
    let at = workspace();
    let update = with_a_counter_ahead(&at);
    let unenforced = ["updates:floor"];
    let answers = taken_with_the_minimum_ahead(&update, &update.started_failing(&at, &unenforced));
    failed_as_told(&answers, &unenforced);
}

#[test]
fn beside_a_counter_ahead_a_version_on_trial_below_the_last_proven_is_never_marked_good() {
    // Decision 0094, stage 3: the rollback the record beside the counter
    // holds against while the minimum is not enforced -- the record written
    // by a start of atomos's, under the Secure Boot state it measured.
    let at = workspace();
    let (machine, lowered) = below_the_last_proven(&at, (Recorded::Today, Chosen::OnTrial));
    fell_back_below_the_last_proven(&machine, (&lowered, Recorded::Today));
}

#[test]
fn a_version_chosen_from_the_boot_menu_below_the_last_proven_is_said_and_raises_nothing() {
    // Decision 0094, stage 3, the review of 2026-12-16 (finding 5): a start
    // chosen by hand is uncounted, so only said, at the critical priority;
    // the raise never runs, and the record is today's version's still.
    let at = workspace();
    let (machine, lowered) = below_the_last_proven(&at, (Recorded::Today, Chosen::FromTheMenu));
    said_below_the_last_proven(machine, &at, &lowered);
}

#[test]
fn beside_a_counter_ahead_a_record_taken_away_is_never_read_as_none() {
    // Decision 0094, stage 3: the breaker of the record, closed.
    let at = workspace();
    let (machine, lowered) = below_the_last_proven(&at, (Recorded::TakenAway, Chosen::OnTrial));
    fell_back_below_the_last_proven(&machine, (&lowered, Recorded::TakenAway));
}

#[test]
fn with_the_counter_and_the_record_taken_away_and_a_counter_ahead_an_older_version_is_held_closed()
{
    // Decision 0094, the risk the coordinator decided on 2026-12-16: the
    // start that defines the counter again, ahead of the clock, once made
    // the record as none, and none let every version pass. A record of no
    // version is lost now, and the start makes none.
    let at = workspace();
    let (machine, lowered) =
        below_the_last_proven(&at, (Recorded::TakenAwayWithTheCounter, Chosen::OnTrial));
    fell_back_below_the_last_proven(&machine, (&lowered, Recorded::TakenAwayWithTheCounter));
}

#[test]
fn beside_a_counter_ahead_a_record_another_secure_boot_state_wrote_is_trusted_by_nothing() {
    // Decision 0094, stage 3, the review of 2026-12-16 (finding 1): a record
    // written where PCR 7 is another's -- here by the host, which measured
    // nothing, as another system the firmware starts would -- closed.
    let at = workspace();
    let (machine, lowered) =
        below_the_last_proven(&at, (Recorded::ElsewhereWritten, Chosen::OnTrial));
    fell_back_below_the_last_proven(&machine, (&lowered, Recorded::ElsewhereWritten));
}

#[test]
fn with_the_record_taken_away_beside_a_counter_ahead_an_update_still_taken_is_recorded_again() {
    // Decision 0094, stage 3, the review of 2026-12-16 (finding 2): no lock
    // out -- the update an administrator signed for this machine passes,
    // is marked good, and writes the record again.
    let at = workspace();
    let update = with_the_record_taken_away(&at);
    // There is no record on the version on the disk, of a build of two
    // days before, held closed, until the update marked good writes it
    // again.
    recorded_again_by_an_update(&update, update.started_failing(&at, &BELOW_THE_RECORD), &at);
}
