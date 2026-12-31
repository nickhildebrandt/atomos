// SPDX-License-Identifier: Apache-2.0

//! A device vault whose file went missing is not made anew at the next
//! start (roadmap M19.79; the owner's D-20261225-0413-3: "A missing
//! dataset ... is reported and its service not started, never created
//! empty"; decision 0033 as amended 2026-12-27; REQ-VAULT-342), judged by
//! the console alone: the one channel that reads the same on a machine
//! that refuses the lost device vault, whose SSH server is then held, and
//! on one that makes it anew, whose keyring says so in the same catalogue
//! message. It uses no name the refusal (roadmap M19.69) brought, so that
//! it builds and runs on a tree from before the refusal too, and is red
//! there.

use std::path::Path;

use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::plain;

use super::booted::{every_claim_it_makes_about_itself, failed_as_told, tail};
use super::pooled::{as_root, pooled_built, pooled_started_as};
use super::vm::root_logs_in;

/// The claim that says the device vault is kept at a start: failed where
/// the device vault is refused, held where one is made anew.
const DEVICE_VAULT_KEPT: &str = "vault:device_vault_kept";

/// The claims a start whose device vault is refused fails, handed to its
/// daemon on either tree so that it does not wait for them: the device
/// vault not kept, which the test asserts failed ([`DEVICE_VAULT_KEPT`]),
/// and the SSH claims, which it does not assert -- the trees differ there
/// by design, a refusal holding the SSH server and a device vault made
/// anew serving it.
const FAILING_WHERE_REFUSED: [&str; 2] = [DEVICE_VAULT_KEPT, "ssh:"];

/// What systemd's console says once the keyring, which opens the device
/// vault or refuses it, started.
const KEYRING_STARTED: &str = "Started atomos-keyring.service";

/// The beginning of the keyring's catalogue message
/// `keyring-device-vault-made` for the device vault's file `file`, as the
/// console shows it: its words after the path are the making's own.
fn made_said(file: &str) -> String {
    format!("[keyring-device-vault-made] the device vault at {file}")
}

/// The number of lines of the console `console` that say the device vault
/// at `file` made ([`made_said`]), its escape sequences gone.
fn times_made(console: &str, file: &str) -> usize {
    let said = made_said(file);
    plain(console)
        .lines()
        .filter(|line| line.contains(&said))
        .count()
}

/// Roadmap M19.79, the owner's D-20261225-0413-3 (REQ-VAULT-342): the
/// pooled machine built in `at`. Its first start makes the device vault
/// and its console says so once -- the console carries the keyring's
/// message, so that its absence later is no silence of the console's --,
/// every claim it makes holds and root logs in. Its file removed by root
/// while it runs, and the machine powered off and started again, the start
/// reads to its daemon's summary, its keyring started, and its console
/// says the device vault made not once, and the claim
/// [`DEVICE_VAULT_KEPT`] fails. That start is neither logged in to nor
/// held to every claim: a refusal holds the SSH server, which a device
/// vault made anew does not. The breaker, the old making -- a new device
/// vault, empty, at every start that finds no file, the tree before
/// roadmap M19.69's refusal -- says it made at that start, and the claim
/// holds: the escape ESC-53 of docs/escapes.md, whose instance this test
/// is.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn makes_no_device_vault_where_its_file_went_missing(at: &Path) {
    let file = format!("{}/vault", atomos_config::schema::vault::DEVICE_VAULT_MOUNT);
    let own = pooled_built(at);
    let (mut machine, port) = pooled_started_as(at, at, &own, (None, &[]));
    let first = machine.until(&["TESTD summary"], Timeout::Boot.duration());
    every_claim_it_makes_about_itself(&first, &[], 20);
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    assert_eq!(
        times_made(&first, &file),
        1,
        "the first start did not say the device vault made once ({}):\n{}",
        made_said(&file),
        tail(&plain(&first))
    );
    as_root(port, &root, &format!("rm {file} && sync"));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);

    let workspace = at.join("missing");
    std::fs::create_dir_all(&workspace).expect("a directory for the start");
    let handed: Vec<_> = atomos_testkit_machines::qemu::failing(&FAILING_WHERE_REFUSED)
        .into_iter()
        .collect();
    let (machine, _) = pooled_started_as(at, &workspace, &own, (None, &handed));
    let said = machine.until(&["TESTD summary"], Timeout::Boot.duration());
    let words = plain(&said);
    assert!(
        words.contains(KEYRING_STARTED),
        "the start after the device vault's file was removed did not start the keyring:\n{}",
        tail(&words)
    );
    assert_eq!(
        times_made(&said, &file),
        0,
        "the start after the device vault's file was removed made it anew:\n{}",
        tail(&words)
    );
    failed_as_told(&said, &[DEVICE_VAULT_KEPT]);
    drop(machine);
}
