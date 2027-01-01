// SPDX-License-Identifier: Apache-2.0

//! The pooled machine without its pool (D-20261225-0413-3): its pool let
//! go while it runs, a start whose device vault's dataset is not mounted,
//! refused as not open, the SSH server held and the start read at its
//! console, and the pool's creation asked again as at a start that let it
//! go.

use std::path::Path;

use atomos_testkit::qemu::{Said, plain};

use super::super::booted::{claim_held, tail};
use super::super::login::logged_in_as;
use super::{AT_ERROR_LEVEL, as_root};

/// The pool `data` of the machine reached through `port` as root by
/// `root`'s key let go while the machine runs, as a start whose pool is not
/// imported has it: the journal moved off the pool to `/run`
/// (`journalctl --relinquish-var`), the import stopped, and with it what
/// is mounted of the pool, and the pool exported. The test's own hand-over
/// of the journal to its harness runs on: its copier
/// (`atomos_test_world::JOURNAL_COPIED`) read the boot's head from the
/// journal's files once, as its connection began, and holds none of them
/// after -- it copies what journald forwards on its socket -- so it keeps
/// no dataset of the pool mounted, where the `journalctl --follow` before
/// it held the files open (measured 2026-12-29, folds3-p2b-q5). The SSH
/// server, started with its host key, serves on. Where it is not let go,
/// what holds a mount of it is said.
pub(crate) fn its_pool_let_go(port: u16, root: &Path) {
    let said = as_root(
        port,
        root,
        "cd / && journalctl --relinquish-var && \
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

/// The creation of the pooled machine reached through `port` as root by
/// `root`'s key asked again as at the start that let its pool go -- the pool
/// not imported, the record of GUIDs empty and unwritable to it -- on a
/// start whose SSH server serves, so that the same lines of the act run:
/// under a name a person took, ZFS refuses it for the name; on `member`'s
/// disk saying a physical block of none, it is refused naming the file; and
/// asked once more it creates the pool and lets it go again, saying
/// `let_go`. The creation ran at this start and remains active after it:
/// stopped, so that each start below runs the act again.
pub(crate) fn asked_to_create_again(port: u16, root: &Path, member: &str, let_go: &str) {
    its_pool_let_go(port, root);
    as_root(
        port,
        root,
        "systemctl stop atomos-pool-create-data.service && \
         rm /efi/EFI/ATOMOS/pools.id && : > /efi/EFI/ATOMOS/pools.id && \
         chmod a-w /efi/EFI/ATOMOS/pools.id",
    );
    let (failed, refused) = super::started_now(
        port,
        root,
        &format!(
            "truncate -s 128M /run/namesake && zpool create -o cachefile=none data \
             /run/namesake && node=$(readlink -f {member}) && \
             size=$(( $(cat /sys/class/block/${{node#/dev/}}/size) * 512 / 262144 )) && \
             dd if=/dev/zero of=$node bs=256K count=2 conv=fsync status=none && \
             dd if=/dev/zero of=$node bs=256K seek=$(( size - 2 )) count=2 conv=fsync \
             status=none"
        ),
        "atomos-pool-create-data.service",
    );
    as_root(port, root, "zpool destroy data && rm /run/namesake");
    assert!(
        failed
            && refused.lines().any(|line| line.contains(
                "the pool data is not created: nothing kept on it is mounted (creating the pool \
                 data: "
            ) && line.ends_with("(EZFS_EXISTS))")),
        "the creation under a name taken was not refused by ZFS's reason:\n{refused}"
    );
    // The member's disk saying a physical block of none, bound over what
    // sysfs says while the unit runs, and taken off before anything else is
    // asked: the creation reads the disks before it marks them, and the
    // block shift only then.
    let said_by_its_disk = format!(
        "node=$(readlink -f {member}) && sys=$(readlink -f /sys/class/block/${{node#/dev/}}) && \
         if [ -e $sys/partition ]; then sys=${{sys%/*}}; fi && \
         said=$sys/queue/physical_block_size"
    );
    let (failed, unread) = super::started_between(
        port,
        root,
        (
            &format!(
                "{said_by_its_disk} && printf '0\\n' > /run/no-block && \
                 mount --bind /run/no-block $said"
            ),
            &format!("{said_by_its_disk} && umount $said && rm /run/no-block"),
        ),
        "atomos-pool-create-data.service",
    );
    assert!(
        failed
            && unread
                .lines()
                .any(|line| line.contains("/queue/physical_block_size")
                    && line.contains("\"0\" is no sector size the kernel writes")),
        "the creation on a disk saying no physical block did not refuse it by the file:\n{unread}"
    );
    let (failed, again) = super::started_now(port, root, "true", "atomos-pool-create-data.service");
    assert!(
        failed && again.contains(let_go),
        "the creation asked again did not create the pool and let it go:\n{again}"
    );
}
