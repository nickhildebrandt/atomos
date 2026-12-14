// SPDX-License-Identifier: Apache-2.0

//! A machine with a pool (decision 0054, M19.2, M19.4): OpenZFS built for
//! the image's kernel and signed with the db key loads under Secure Boot,
//! and the pool the first start creates is imported and mounted by the
//! image's own units.

use std::path::Path;

use atomos_testkit::qemu::{Card, Disk, Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, tail};
use super::building::{
    built_answering, created_on_its_member, enrolled_firmware, output, signing_keys, started_from,
};
use super::kept::{vault_secret, with_ssh_forwarded};
use super::login::logged_in_as;
use super::vaulted::{PASSPHRASE, atomos_typed};
use super::vm::{changed_in_its_project, common_name, every_pool_claim_holds, root_logs_in};

/// A virtual machine with a pool, which gets OpenZFS, that root logs in to
/// by the key its build made, and whose vault its hypervisor opens.
const POOLED_CONFIGURATION: &str = "data/machines/pooled/pooled.atomos.yaml";

/// The pooled machine built in `at` and booted under Secure Boot: every claim
/// it makes about itself holds, OpenZFS loads signed by the db key and of
/// one build with its programs, nothing is tainted as unsigned, and the pool
/// its first start created is mounted, every claim about it holding.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn loads_the_openzfs_its_build_signed(at: &Path) {
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture);
    atomos_typed(
        &[
            "admin".as_ref(),
            "init".as_ref(),
            at.as_os_str(),
            "tester".as_ref(),
        ],
        &[PASSPHRASE, PASSPHRASE],
    );
    signing_keys(&at.join("keys"));
    // Built for a test: the image made from it for one is signed with the
    // same key, as the signed image's test signs its own.
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(at, "passphrase_pooled");
    let (machine, port) = with_ssh_forwarded(|netdev| {
        Machine::boot_disk_credited(
            &enrolled_firmware(&at.join("keys"), at),
            Disk::of(&started_from(at)).asked(at),
            at,
            2048,
            &[Card {
                mac: "52:54:00:00:04:03",
                netdev,
                slot: Some(0x10),
            }],
            &[("atomos.vault", own.as_str())],
        )
    });
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    assert!(
        said.contains("Secure boot enabled"),
        "the kernel did not find Secure Boot on:\n{}",
        tail(&said)
    );
    every_claim_it_makes_about_itself(&said, &[], 20);

    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    let (loaded, answered) = logged_in_as(
        "root",
        port,
        &root,
        "set -e; modprobe zfs; echo \"version $(cat /sys/module/zfs/version)\"; \
         echo \"signer $(modinfo -F signer zfs)\"; echo \"tainted $(cat /proc/sys/kernel/tainted)\"; \
         echo \"enforced $(cat /sys/module/module/parameters/sig_enforce)\"; zpool version",
    );
    assert!(
        loaded,
        "zfs did not load:\n{answered}\n{}",
        tail(&plain(&machine.said()))
    );
    let line = |name: &str| {
        answered
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name} ")))
            .unwrap_or_else(|| panic!("no {name}:\n{answered}"))
            .trim()
            .to_owned()
    };
    assert!(line("version").starts_with("2.4.5"), "{answered}");
    assert_eq!(line("enforced"), "Y", "{answered}");
    assert_eq!(
        line("signer"),
        common_name(&at.join("keys/secure-boot-db.crt").display().to_string()),
        "signed by the db key"
    );
    // TAINT_UNSIGNED_MODULE, `E`: a module that loaded without a signature
    // the kernel believes. OpenZFS taints as out of tree and by its licence,
    // which says nothing of its signature.
    let tainted: u64 = line("tainted").parse().expect("a number");
    assert_eq!(
        tainted & (1 << 13),
        0,
        "a module loaded unsigned: {tainted}"
    );
    assert!(
        answered.contains("zfs-2.4.5") && answered.contains("zfs-kmod-2.4.5"),
        "the programs and the module are not of one build:\n{answered}"
    );

    // M19.4 and Q-370: the pool created at this first start on the
    // partition the build marked, imported and mounted by the image's own
    // units under Secure Boot: every claim about it holds, its scrub and its
    // trim run under their confinement among them.
    created_on_its_member(&said, "data", &output(at, "qcow2"), "/dev/vda");
    let (mounted, answered) = logged_in_as("root", port, &root, "findmnt -n -o SOURCE,FSTYPE /srv");
    assert!(
        mounted && answered.contains("data/srv zfs"),
        "not mounted:\n{answered}"
    );
    every_pool_claim_holds(&said);
    drop(machine);
}
