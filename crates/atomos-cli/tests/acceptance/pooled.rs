// SPDX-License-Identifier: Apache-2.0

//! A machine with a pool (decision 0054, M19.2, M19.4): OpenZFS built for
//! the image's kernel and signed with the db key loads under Secure Boot,
//! and the pool the first start creates is imported and mounted by the
//! image's own units. And its journal, kept on the pool, outlives a restart
//! of journald there, and each person reads the entries of their own
//! programs (Q-557).

use std::path::{Path, PathBuf};

use atomos_qemu::machine;
use atomos_testkit::qemu::{
    Machine, asked, booted_from, card, credential, described, enclosing, plain,
};
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, tail};
use super::building::{
    built_answering, created_on_its_member, enrolled_firmware, output, signing_keys, started_from,
};
use super::kept::{vault_secret, with_ssh_forwarded};
use super::login::logged_in_as;
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::{changed_in_its_project, common_name, every_pool_claim_holds, root_logs_in};

/// A virtual machine with a pool, which gets OpenZFS, that root logs in to
/// by the key its build made, and whose vault its hypervisor opens.
const POOLED_CONFIGURATION: &str = "data/machines/pooled/pooled.atomos.yaml";

/// The pooled machine built in `at` and booted under Secure Boot, once
/// every claim it makes about itself held and root logs in: the machine,
/// the port its SSH is reached at, root's key, and what it said.
pub(crate) fn booted_on_its_pool(at: &Path) -> (Machine, u16, PathBuf, String) {
    let booted = started_on_its_pool(at, None);
    every_claim_it_makes_about_itself(&booted.3, &[], 20);
    booted
}

/// The pooled machine built in `at` and booted under Secure Boot, its
/// real-time clock starting at `clock` where one is given -- a clock that
/// ran off while the machine was off -- and at the host's moment otherwise:
/// once it answered its claims and root logs in, whether they held left to
/// the caller, which may read the machine first. The machine, the port its
/// SSH is reached at, root's key, and what it said.
pub(crate) fn started_on_its_pool(
    at: &Path,
    clock: Option<&machine::Moment>,
) -> (Machine, u16, PathBuf, String) {
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    // Built for a test: the image made from it for one is signed with the
    // same key, as the signed image's test signs its own.
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    started_again_on_its_pool(at, at, clock)
}

/// The pooled machine built in `at` started from its disk and its TPM as
/// they were left, what it says and its sockets in `workspace` -- a log of
/// its own for each start -- its real-time clock starting at `clock` where
/// one is given: once it answered its claims and root logs in, as
/// [`started_on_its_pool`].
pub(crate) fn started_again_on_its_pool(
    at: &Path,
    workspace: &Path,
    clock: Option<&machine::Moment>,
) -> (Machine, u16, PathBuf, String) {
    let own = vault_secret(at, "passphrase_pooled");
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            workspace,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                clock: clock.cloned(),
                disks: vec![booted_from(&started_from(at))],
                cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
                credentials: vec![credential("atomos.vault", &own)],
                ports: vec![asked(workspace)],
                // The TPM as it was left, in `at`: started where both are.
                tpm: described(at).tpm,
                directory: enclosing(&[at, workspace]),
                ..described(workspace)
            },
        )
    });
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root, said)
}

/// The pooled machine built in `at` and booted under Secure Boot: every claim
/// it makes about itself holds, OpenZFS loads signed by the db key and of
/// one build with its programs, nothing is tainted as unsigned, and the pool
/// its first start created is mounted, every claim about it holding.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn loads_the_openzfs_its_build_signed(at: &Path) {
    let (machine, port, root, said) = booted_on_its_pool(at);
    assert!(
        said.contains("Secure boot enabled"),
        "the kernel did not find Secure Boot on:\n{}",
        tail(&said)
    );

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

/// What `script` says, run by root on the machine through `port` with
/// `root`'s key, held to have run.
pub(crate) fn as_root(port: u16, root: &Path, script: &str) -> String {
    let (ran, said) = logged_in_as("root", port, root, script);
    assert!(ran, "root's script did not run:\n{script}\n{said}");
    said
}

/// What the machine reached through `port` as root by `root`'s key reads
/// of the lines `atomos-claim` wrote to the journal kept on its pool.
fn read_from_the_pool(port: u16, root: &Path) -> String {
    as_root(
        port,
        root,
        "journalctl --directory=/var/log/journal --quiet --output=cat --identifier=atomos-claim",
    )
}

/// Waits, within [`Timeout::Start`], until the journal kept on the pool of
/// the machine reached through `port` holds `line` -- journald reads a
/// program's stream after the program has gone on -- and fails naming what
/// it read last.
fn kept_on_the_pool(port: u16, root: &Path, line: &str) {
    let deadline = std::time::Instant::now() + Timeout::Start.duration();
    loop {
        let read = read_from_the_pool(port, root);
        if read.lines().any(|kept| kept == line) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the journal on the pool does not hold {line:?} within {:?}:\n{read}",
            Timeout::Start.duration()
        );
        // A pause between reads, the time journald takes to read a stream.
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// The pooled machine built in `at`: its journal kept on the pool, in the
/// dataset of its own (Q-136), every claim it makes about itself holding at
/// its first start -- who reads the journal among them (Q-557,
/// `journal:read_by_whom`); a line written before journald is restarted
/// still read from the pool after it, beside one written after. Nothing is
/// asked of a seal: journald seals nothing until atomos seals the journal
/// itself (Q-439 as amended 2026-12-22, roadmap M4.123).
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn keeps_its_journal_on_the_pool_across_a_restart(at: &Path) {
    let (machine, port, root, said) = booted_on_its_pool(at);
    assert!(
        super::booted::reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD ok journal:read_by_whom ")),
        "journal:read_by_whom was not answered:\n{}",
        tail(&said)
    );
    assert_eq!(
        as_root(port, &root, "findmnt -n -o SOURCE /var/log/journal").trim(),
        "data/atomos-journal"
    );
    let (before, after) = (
        "atomos-kept-before-the-restart",
        "atomos-kept-after-the-restart",
    );
    as_root(
        port,
        &root,
        &format!("echo {before} | systemd-cat -t atomos-claim && journalctl --sync"),
    );
    kept_on_the_pool(port, &root, before);
    as_root(
        port,
        &root,
        &format!(
            "systemctl restart systemd-journald && echo {after} | systemd-cat -t atomos-claim \
             && journalctl --sync"
        ),
    );
    kept_on_the_pool(port, &root, after);
    let read = read_from_the_pool(port, &root);
    assert!(
        read.lines().any(|line| line == before),
        "the line written before the restart is gone:\n{read}"
    );
    drop(machine);
}
