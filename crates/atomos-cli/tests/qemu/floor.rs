// SPDX-License-Identifier: Apache-2.0

//! The minimum version a machine's TPM holds, stage 3 (decision 0078, as
//! amended 2026-12-23): a release of a day before it refused though newer
//! than the version that runs; a version on trial below it, and an older
//! version's entry renamed to a newer version's name -- held to the version
//! its own image says, never to its name -- each never marked good and
//! started again at once; an older version started uncounted by an entry
//! under a name systemd-boot does not count, its own older version said below the minimum and its
//! check failing; a check failing on both versions leaving the machine
//! where it is, said; a TPM whose owner another system set named, by atomos
//! Setup's act and the minimum's reader; a counter ahead of the clock
//! locking no update out, the version installed held to the record Setup
//! wrote beside it; and, beside a counter ahead, a version on trial below
//! the last version proven never marked good and started again at once,
//! one chosen from the boot menu below it said and raising nothing -- and,
//! with that record taken away or written under another Secure Boot state,
//! a version older than thirty days held closed, one of the last thirty
//! days passing with the lost record said, and an update still taken; and
//! with the counter taken away too, the minimum said missing and the check
//! failing closed. Nothing at run time defines an index, so a record or
//! counter taken away stays missing, said (decision 0094, amended
//! 2026-12-23 and 2026-12-26). Each boots a machine of `acceptance::slots`.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::booted::failed_as_told;
use crate::acceptance::slots::{
    BELOW_THE_RECORD, Chosen, Recorded, below_the_last_proven, below_the_minimum,
    fell_back_below_the_last_proven, fell_back_below_the_minimum, held_with_the_updater,
    on_trial_below_the_minimum, on_trial_renamed_newer, passed_by_its_own_moment,
    recent_with_the_record_taken_away, refused_under_an_irregular_name, said_below_the_last_proven,
    said_the_owner_is_elsewhere, stayed_once_both_versions_failed, taken_with_the_minimum_ahead,
    taken_with_the_record_missing, uncounted_under_an_irregular_name, with_a_counter_ahead,
    with_the_record_taken_away, with_the_tpm_s_owner_elsewhere,
};

#[test]
fn an_update_of_a_day_before_the_minimum_is_refused_though_newer_than_the_version_that_runs() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0078, stage 3, QA's gap (`acceptance::slots::below_the_minimum`).
    let at = workspace();
    let update = below_the_minimum(&at);
    // The version that runs is below the minimum: its record and floor
    // fail, as the test says, so the daemon is told and waits for neither;
    // and the machine is held back from its updates by it, said
    // (`updates:unheld`, decision 0067 as amended 2026-12-30).
    let below = ["updates:floor", "updates:recorded", "updates:unheld"];
    let said = update.refused_below_the_minimum(&update.started_failing(&at, &below));
    held_with_the_updater(&said, &["updates:slot"]);
    failed_as_told(&said, &below);
}

#[test]
fn a_version_on_trial_below_the_minimum_is_never_marked_good_and_starts_again_at_once() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0078, stage 3: a check failed for good restarts it at once.
    let at = workspace();
    fell_back_below_the_minimum(&on_trial_below_the_minimum(&at));
}

#[test]
fn an_older_uki_renamed_to_a_newer_version_is_held_to_its_own_on_trial_and_starts_again_at_once() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0078 as amended 2026-12-23, stage 3: the breaker of the
    // rename (`slots::on_trial_renamed_newer`). The version is the image's
    // own, in its signed `.osrel` and its verified root, below the minimum
    // whatever the UKI is named.
    let at = workspace();
    fell_back_below_the_minimum(&on_trial_renamed_newer(&at));
}

#[test]
fn an_older_uki_started_uncounted_under_an_irregular_name_says_its_own_version_and_fails_its_check()
{
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Review 3's breaker: `atomos_<new>+x.efi`, loader.conf's default,
    // started counting nothing.
    let at = workspace();
    refused_under_an_irregular_name(&uncounted_under_an_irregular_name(&at));
}

#[test]
fn a_check_that_fails_on_both_versions_leaves_the_machine_on_the_version_before_said() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    stayed_once_both_versions_failed(&workspace());
}

#[test]
fn a_tpm_whose_owner_another_system_set_is_named_and_no_update_is_written() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0078, stage 3: the cause the user sees, and no update.
    let at = workspace();
    let update = with_the_tpm_s_owner_elsewhere(&at);
    // The minimum unread and unrecorded; and, the vault shut as Setup laid
    // no device's key, every claim that starts what needs a secret of it
    // (D-20261224-0120).
    let unrecorded = [
        "updates:floor",
        "updates:recorded",
        "updates:receiver_powerless",
        "updates:receiver_unnetworked",
        "updates:receiver_unix_alone",
        "updates:receiver_sees_its_sockets",
        "updates:anchor_indices",
        "updates:writer_unreached",
        "updates:writer_alone",
        "updates:writer_dev_read_only",
        "updates:writer_clock",
        "updates:clock_wait_unprivileged",
        "vault:held_open/hypervisor",
    ];
    let said = said_the_owner_is_elsewhere(&update, &update.started_failing(&at, &unrecorded));
    failed_as_told(&said, &unrecorded);
}

#[test]
fn a_counter_that_starts_ahead_of_the_clock_locks_no_update_out() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0078, "The residual risk", stage 3; the version installed
    // held to the record Setup wrote beside the counter (decision 0094,
    // amended 2026-12-26).
    let at = workspace();
    let update = with_a_counter_ahead(&at);
    let unenforced = ["updates:floor"];
    let said = taken_with_the_minimum_ahead(&update, &update.started_failing(&at, &unenforced));
    failed_as_told(&said, &unenforced);
}

#[test]
fn beside_a_counter_ahead_a_version_on_trial_below_the_last_proven_is_never_marked_good() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0094, stage 3: the rollback the record beside the counter
    // holds against while the minimum is not enforced -- the record written
    // by a start of atomos's, under the Secure Boot state it measured.
    let at = workspace();
    let lowered = below_the_last_proven(&at, (Recorded::Today, Chosen::OnTrial));
    fell_back_below_the_last_proven(&lowered, Recorded::Today);
}

#[test]
fn a_version_chosen_from_the_boot_menu_below_the_last_proven_is_said_and_raises_nothing() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0094, stage 3, the review of 2026-12-16 (finding 5): a start
    // chosen by hand is uncounted, so only said, at the critical priority;
    // the raise never runs, and the record is today's version's still.
    let at = workspace();
    let lowered = below_the_last_proven(&at, (Recorded::Today, Chosen::FromTheMenu));
    said_below_the_last_proven(lowered, &at);
}

#[test]
fn beside_a_counter_ahead_a_record_taken_away_holds_a_version_older_than_thirty_days_closed() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0094 as amended 2026-12-23, stage 3: the breaker of the
    // record, closed past the days a version's own moment admits it by.
    let at = workspace();
    let lowered = below_the_last_proven(&at, (Recorded::TakenAway, Chosen::OnTrial));
    fell_back_below_the_last_proven(&lowered, Recorded::TakenAway);
}

#[test]
fn beside_a_counter_ahead_a_record_taken_away_admits_a_version_of_the_last_thirty_days_said() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0094 as amended 2026-12-23, stage 3: the breaker of the
    // refusal above -- a version within the thirty days passes, the record
    // lost said as a warning; as amended 2026-12-26, nothing at run time
    // makes the record again, said.
    let at = workspace();
    passed_by_its_own_moment(&recent_with_the_record_taken_away(&at));
}

#[test]
fn with_the_counter_and_the_record_taken_away_and_a_counter_ahead_an_older_version_is_held_closed()
{
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0094, the risk the coordinator decided on 2026-12-16: the
    // start that defines the counter again, ahead of the clock, once made
    // the record as none, and none let every version pass. As amended
    // 2026-12-26 nothing at run time defines the counter: said missing,
    // with the way to lay it, and the check fails closed.
    let at = workspace();
    let lowered = below_the_last_proven(&at, (Recorded::TakenAwayWithTheCounter, Chosen::OnTrial));
    fell_back_below_the_last_proven(&lowered, Recorded::TakenAwayWithTheCounter);
}

#[test]
fn beside_a_counter_ahead_a_record_another_secure_boot_state_wrote_is_trusted_by_nothing() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0094, stage 3, the review of 2026-12-16 (finding 1): a record
    // written where PCR 7 is another's -- here by the host, which measured
    // nothing, as another system the firmware starts would -- lost, and a
    // version older than thirty days held closed.
    let at = workspace();
    let lowered = below_the_last_proven(&at, (Recorded::ElsewhereWritten, Chosen::OnTrial));
    fell_back_below_the_last_proven(&lowered, Recorded::ElsewhereWritten);
}

#[test]
fn with_the_record_taken_away_beside_a_counter_ahead_an_update_is_still_taken_and_no_record_made() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    // Decision 0094, stage 3, the review of 2026-12-16 (finding 2): no lock
    // out -- the update an administrator signed for this machine passes and
    // is marked good. As amended 2026-12-26: nothing at run time defines
    // the record again, so it stays missing, said.
    let at = workspace();
    let update = with_the_record_taken_away(&at);
    // There is no record on the version on the disk, older than thirty
    // days, held closed; nor on the update, which passes by its own moment.
    taken_with_the_record_missing(&update, update.started_failing(&at, &BELOW_THE_RECORD), &at);
}
