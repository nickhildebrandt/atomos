// SPDX-License-Identifier: Apache-2.0

//! A device vault made before and missing is never made again (roadmap
//! M19.69, the owner's D-20261225-0413-3): the pooled machine's device vault
//! made at the start that created its pool, which its first import marked;
//! its file lost, the start after holds what takes from it; put back, it
//! opens again.

use std::path::Path;

use atomos_testkit::qemu::plain;
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, no_generator_failed, tail};
use super::building::started_from;
use super::kept::vault_secret;
use super::pooled::{
    AT_ERROR_LEVEL, DEVICE_VAULT_LOST, ORDINARY, a_server_that_fails_holds_the_assessment, as_root,
    asked_to_create_again, booted_on_its_pool, device_vault_file, held_without_its_device_vault,
    host_key_fingerprint, member_created_on, pooled_started, pooled_started_as,
};
use super::vm::root_logs_in;

/// Roadmap M19.69, the owner's D-20261225-0413-3 (REQ-VAULT-342,
/// REQ-VAULT-343, REQ-VAULT-344): the pooled machine built in `at`. Its
/// first start creates the pool, its import marks it created at that start,
/// and the device vault is made on it, said at info, and the SSH server
/// serves the host key kept there; the import run again within that boot
/// takes the mark away and lays it never again. Its device
/// vault's file removed while it runs and the machine started again, the
/// start -- its pool imported, unmarked, the unit that makes the device
/// vault skipped by its condition -- makes no device vault: the keyring says it lost at the error
/// level on the console, its status says it refused -- the claim
/// `vault:device_vault_kept` fails, and the SSH claims, and no other -- the
/// keyring runs, the SSH server does not start and nothing answers at its
/// port, no unit failed and the boot's assessment is reached -- the server
/// skipped, never failed, so that a version on trial is not taken for it --
/// and an SSH server that fails for a cause of its own still holds that
/// assessment back ([`a_server_that_fails_holds_the_assessment`]). The file
/// put back -- the machine's disk as it was before the loss, as a backup of
/// it puts it back --, the next start opens it: every claim holds, root
/// logs in, and the host key's fingerprint is the one before (a start
/// whose pool is not imported, keeping no device vault in memory, is
/// [`refuses_a_pool_another_host_left_imported`](super::pooled::refuses_a_pool_another_host_left_imported)'s). The breaker, the made unit without its
/// condition on the mark -- the old making, at every start that finds no
/// file --, makes a new device vault and starts the SSH server with a new
/// host key where the file was removed, and fails this.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn never_makes_anew_a_device_vault_it_lost(at: &Path) {
    let file = device_vault_file();
    let (mut machine, port, root, first) = booted_on_its_pool(at);
    let made = as_root(
        port,
        &root,
        "journalctl -b -o cat -u atomos-keyring.service; \
         systemctl is-active atomos-device-vault-made.service atomos-device-vault-kept.service \
         ssh.service",
    );
    assert!(
        made.contains(&format!(
            "atomos-keyring: the device vault at {file} is made, empty: its pool was created at \
             this start"
        )) && made.lines().filter(|line| *line == "active").count() == 3,
        "the first start did not make the device vault and keep it:\n{made}"
    );
    marked_by_its_first_import_alone(port, &root, &file);
    let fingerprint = host_key_fingerprint(port, &root);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);
    // The machine's disk as it is, kept aside: the backup that puts the
    // file back.
    let kept = at.join("before-the-loss.qcow2");
    std::fs::copy(started_from(at), &kept).expect("the disk kept aside");
    let own = vault_secret(at, "passphrase_pooled");

    // The file removed, on a start of its own; the start after holds.
    let removing = at.join("removing");
    std::fs::create_dir_all(&removing).expect("a directory for the start");
    let (mut machine, port) = pooled_started(at, &removing, &own, ORDINARY, None);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    every_claim_it_makes_about_itself(&said, &[], 20);
    root_logs_in(&machine, port, &root);
    as_root(port, &root, &format!("rm {file} && sync"));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);
    let lost = at.join("lost");
    std::fs::create_dir_all(&lost).expect("a directory for the start");
    let failing: Vec<&str> = DEVICE_VAULT_LOST.iter().map(|(id, _)| *id).collect();
    let (mut machine, port) = pooled_started_as(
        at,
        &lost,
        &own,
        (
            None,
            &atomos_testkit::qemu::failing(&failing)
                .into_iter()
                .collect::<Vec<_>>(),
        ),
    );
    let console = machine.until(&["TESTD summary"], Timeout::Boot.duration());
    let said = plain(&console);
    every_claim_it_makes_about_itself(&said, &DEVICE_VAULT_LOST, 20);
    no_generator_failed(&said);
    let refusal = format!(
        "atomos-keyring: the device vault at {file} is not there, and its pool was not created \
         at this start"
    );
    assert!(
        console
            .lines()
            .any(|line| line.contains(AT_ERROR_LEVEL) && plain(line).contains(&refusal)),
        "the lost device vault was not said at the error level ({refusal}):\n{}",
        tail(&said)
    );
    made_unit_skipped(&said);
    if let Err(why) = held_without_its_device_vault(&console, port, &root) {
        panic!("the start whose device vault is lost was not held: {why}");
    }
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);

    // Put back: the next start opens it, the host key the one before.
    std::fs::copy(&kept, started_from(at)).expect("the disk put back");
    let back = at.join("put-back");
    std::fs::create_dir_all(&back).expect("a directory for the start");
    let (machine, port) = pooled_started(at, &back, &own, ORDINARY, None);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    every_claim_it_makes_about_itself(&said, &[], 20);
    root_logs_in(&machine, port, &root);
    assert_eq!(
        host_key_fingerprint(port, &root),
        fingerprint,
        "the host key is the one the device vault kept"
    );
    unmarked_where_imported(port, &root);
    a_server_that_fails_holds_the_assessment(port, &root);
    // A pooled start whose SSH server serves, last: the creation asked as at
    // a start that let its pool go ([`asked_to_create_again`], for
    // `keeps_at_the_next_start_a_pool_whose_guid_it_could_not_keep`).
    asked_to_create_again(
        port,
        &root,
        &member_created_on(&first),
        "the pool data is created, and let go: its GUID is not kept, which the next start \
         keeps (",
    );
    drop(machine);
}

/// The start in `said`, its pool imported and not created: no mark, and the
/// unit that makes the device vault skipped by its condition.
///
/// # Panics
///
/// Where systemd did not say so.
fn made_unit_skipped(said: &str) {
    assert!(
        said.lines().any(|line| {
            line.contains("atomos-device-vault-made.service")
                && line.contains(&format!("{MADE_SKIPPED}{}", import_marks().1))
        }),
        "the unit that makes the device vault was not skipped by its condition:\n{}",
        tail(said)
    );
}

/// The pool `data` created at this start, marked so by its first import of
/// the boot, of which the device vault was made; that import run again
/// within the boot -- its dependents left running -- takes the mark away
/// as it begins and never lays it again, and the device vault, `file`,
/// stands. The run again ends well: with the pool's datasets mounted it
/// sets none of its root's properties that already holds -- set again,
/// `mountpoint` was refused (`EZFS_PERM`, this test's run of 2026-12-27).
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
fn marked_by_its_first_import_alone(port: u16, root: &Path, file: &str) {
    let (directory, created) = import_marks();
    let again = as_root(
        port,
        root,
        &format!(
            "test -e {created} && echo MARKED; \
             systemctl --job-mode=ignore-dependencies restart atomos-pool-import-data.service; \
             echo \"RESTARTED $?\"; systemctl reset-failed atomos-pool-import-data.service; \
             test -e {directory}/imported && test ! -e {created} \
             && test -s {file} && systemctl is-active atomos-device-vault-made.service \
             && echo NOT-MARKED-AGAIN"
        ),
    );
    assert!(
        again.lines().any(|line| line == "MARKED")
            && again.lines().any(|line| line == "RESTARTED 0")
            && again.lines().any(|line| line == "NOT-MARKED-AGAIN"),
        "the pool created at this start was not marked by its first import alone:\n{again}"
    );
}

/// A start of a pool it imported, its device vault there: no mark, and the
/// unit that makes the device vault skipped by its condition.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
fn unmarked_where_imported(port: u16, root: &Path) {
    let (directory, created) = import_marks();
    let unmarked = as_root(
        port,
        root,
        &format!(
            "test -d {directory} && test ! -e {created} \
             && systemctl show -P ConditionResult atomos-device-vault-made.service"
        ),
    );
    assert_eq!(
        unmarked.trim(),
        "no",
        "a start of a pool it imported marked it created, or made the device vault"
    );
}

/// The pooled machine's import's own directory under `/run`, and in it the
/// mark its first import of a boot lays where the pool `data` was created
/// at that start: the condition of the unit that makes the device vault,
/// by its one name (`atomos_pools_model::created_mark`).
fn import_marks() -> (String, String) {
    (
        format!("/run/{}", atomos_pools_model::import_directory("data")),
        format!("/run/{}", atomos_pools_model::created_mark("data")),
    )
}

/// What systemd says of a unit whose condition is not met, before the path
/// it found not there: skipped, not failed (`unit_test_condition()`,
/// systemd 257).
const MADE_SKIPPED: &str = "skipped, unmet condition check ConditionPathExists=";
