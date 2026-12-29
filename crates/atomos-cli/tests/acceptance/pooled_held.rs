// SPDX-License-Identifier: Apache-2.0

//! The pooled machine without its pool (D-20261225-0413-3): its pool let
//! go while it runs, and a start whose device vault's dataset is not
//! mounted, refused as not open, the SSH server held and the start read at
//! its console.

use std::path::Path;

use atomos_testkit::qemu::{Said, plain};

use super::super::booted::{claim_held, tail};
use super::super::login::logged_in_as;
use super::{AT_ERROR_LEVEL, as_root};

/// The pool `data` of the machine reached through `port` as root by
/// `root`'s key let go while the machine runs, as a start whose pool is not
/// imported has it: the test's own hand-over of the journal to its harness
/// stopped -- a `journalctl --follow` that holds the journal's files on the
/// pool open, so that its dataset could not be unmounted (measured
/// 2026-12-29, folds3-p2b-q5); not started again, which would hand the
/// boot's journal over again from its first entry, and nothing of this
/// start reads it after --, the journal moved off the pool to `/run`
/// (`journalctl --relinquish-var`), the import stopped, and with it what
/// is mounted of the pool, and the pool exported. The SSH server, started
/// with its host key, serves on. Where it is not let go, what holds a mount
/// of it is said.
pub(crate) fn its_pool_let_go(port: u16, root: &Path) {
    let said = as_root(
        port,
        root,
        "cd / && systemctl stop atomos-test-journal.service && \
         journalctl --relinquish-var && \
         systemctl stop atomos-pool-import-data.service && zpool export data && \
         echo 'LET GO'; findmnt --raw --noheadings --types zfs --output SOURCE,TARGET; \
         zpool list -H -o name; \
         for mounted in $(findmnt --raw --noheadings --types zfs --output TARGET); do \
         for process in /proc/[0-9]*; do \
         if ls -l \"$process/fd\" \"$process/cwd\" \"$process/root\" 2>/dev/null \
         | grep -q -- \"-> $mounted\\(/\\|$\\)\" \
         || grep -q \" $mounted/\" \"$process/maps\" 2>/dev/null; then \
         echo \"HOLDS $mounted: ${process#/proc/} $(cat \"$process/comm\") \
         $(cut -d: -f3 \"$process/cgroup\")\"; fi; done; done",
    );
    assert!(
        said.lines().any(|line| line == "LET GO") && !said.contains("data"),
        "the pool was not let go (what holds a mount of it said as HOLDS):\n{said}"
    );
}

/// What the keyring says on the console of a start whose device vault's
/// dataset is not mounted -- its pool not imported --, as `console` has it:
/// at the error level, as its own catalogue message, the directory, that no
/// device vault is kept in memory in its place, that the SSH server is
/// held, that the console is the way in, and the way back. The device
/// vault's claim fails, the SSH server does not start, and root does not
/// log in through `port` by `root`'s key; `Ok`, or what is not so
/// (D-20261225-0413-3, the coordinator's ruling of 2026-12-29: a pool there
/// but not open is refused as not open, never as lost).
pub(crate) fn held_off_its_pool(console: &Said, port: u16, root: &Path) -> Result<(), String> {
    let said = console.plain();
    let refusal = format!(
        "[keyring-device-vault-not-open] the device vault's directory {} is not on its pool",
        atomos_config::schema::vault::DEVICE_VAULT_MOUNT
    );
    let mut wrong = Vec::new();
    let refused = console.lines().any(|line| {
        let line = plain(line);
        line.contains(&refusal)
            && line.contains("none is kept in memory in its place")
            && line
                .contains("The SSH server and what takes its keys from the device vault are held")
            && line.contains("the machine is reached at its console")
            && line.contains("Bring the pool back and start the machine again")
    }) && console
        .lines()
        .any(|line| line.contains(AT_ERROR_LEVEL) && plain(line).contains(&refusal));
    if !refused {
        wrong.push("the keyring did not say the device vault not open, at the error level");
    }
    if said.contains("[keyring-device-vault-lost]") {
        wrong.push("a device vault whose pool is not open was taken for lost");
    }
    if claim_held(&said, "vault:device_vault_kept") {
        wrong.push("a device vault was kept off its pool");
    }
    if said.contains("Started ssh.service") || logged_in_as("root", port, root, "true").0 {
        wrong.push("the SSH server started without its device vault");
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(format!("{}:\n{}", wrong.join("; "), tail(&said)))
    }
}
