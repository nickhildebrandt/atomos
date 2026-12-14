// SPDX-License-Identifier: Apache-2.0

//! The minimum version a machine's TPM holds, stage 3 (decision 0078): a
//! release of a day before it refused though newer than the version that
//! runs; a version on trial below it, an older UKI renamed newer -- with its
//! own manifest, or with its manifest deleted once a proven version anchored
//! the minimum -- each never marked good and started again at once; an older
//! UKI started uncounted under a name systemd-boot does not count, named no
//! version and failing its check; a check
//! failing on both versions leaving the machine where it is, said; a TPM
//! whose owner another system set named; and a counter ahead of the clock
//! locking no update out. Each boots a machine of `acceptance::slots`.

use atomos_testkit::qemu::workspace;

use crate::acceptance::slots::{
    below_the_minimum, fell_back_below_the_minimum, fell_back_misnamed, fell_back_unproven,
    held_with_the_updater, on_trial_below_the_minimum, on_trial_renamed_newer,
    on_trial_renamed_newer_without_its_manifest, refused_under_an_irregular_name,
    said_the_owner_is_elsewhere, stayed_once_both_versions_failed, taken_with_the_minimum_ahead,
    uncounted_under_an_irregular_name, with_a_counter_ahead, with_the_tpm_s_owner_elsewhere,
};

#[test]
fn an_update_of_a_day_before_the_minimum_is_refused_though_newer_than_the_version_that_runs() {
    // Decision 0078, stage 3, QA's gap (`acceptance::slots::below_the_minimum`).
    let at = workspace("slot-floor");
    let update = below_the_minimum(&at);
    let said = update.refused_below_the_minimum(&update.started(&at));
    held_with_the_updater(&said, &["updates:slot"]);
}

#[test]
fn a_version_on_trial_below_the_minimum_is_never_marked_good_and_starts_again_at_once() {
    // Decision 0078, stage 3: a check failed for good restarts it at once.
    let at = workspace("slot-floor-trial");
    let (machine, lowered) = on_trial_below_the_minimum(&at);
    fell_back_below_the_minimum(&machine, &lowered);
}

#[test]
fn an_older_uki_renamed_to_a_newer_version_is_refused_on_trial_and_starts_again_at_once() {
    // Decision 0078, stage 3: the breaker of the rename (`slots::on_trial_renamed_newer`).
    let at = workspace("slot-floor-renamed");
    let (machine, [signed, named]) = on_trial_renamed_newer(&at);
    fell_back_misnamed(&machine, [&signed, &named]);
}

#[test]
fn an_older_uki_renamed_newer_with_its_manifest_deleted_is_refused_once_anchored() {
    // Decision 0078, stage 3: the breaker of the manifest taken away
    // (`slots::on_trial_renamed_newer_without_its_manifest`).
    let at = workspace("slot-floor-unproven");
    let (machine, named) = on_trial_renamed_newer_without_its_manifest(&at);
    fell_back_unproven(&machine, &named);
}

#[test]
fn an_older_uki_started_uncounted_under_an_irregular_name_names_no_version_and_fails_its_check() {
    // Review 3's breaker: `atomos_<new>+x.efi`, loader.conf's default,
    // beside the new version's own UKI and manifest.
    let at = workspace("slot-floor-irregular");
    let (machine, named) = uncounted_under_an_irregular_name(&at);
    refused_under_an_irregular_name(&machine, &named);
}

#[test]
fn a_check_that_fails_on_both_versions_leaves_the_machine_on_the_version_before_said() {
    stayed_once_both_versions_failed(&workspace("slot-floor-both"));
}

#[test]
fn a_tpm_whose_owner_another_system_set_is_named_and_no_update_is_written() {
    // Decision 0078, stage 3: the cause the user sees, and no update.
    let at = workspace("slot-floor-owner");
    let update = with_the_tpm_s_owner_elsewhere(&at);
    said_the_owner_is_elsewhere(&update, &update.started_failing(&at, &["updates:floor"]));
}

#[test]
fn a_counter_that_starts_ahead_of_the_clock_locks_no_update_out() {
    // Decision 0078, "The residual risk", stage 3.
    let at = workspace("slot-floor-ahead");
    let update = with_a_counter_ahead(&at);
    taken_with_the_minimum_ahead(&update, &update.started_failing(&at, &["updates:floor"]));
}
