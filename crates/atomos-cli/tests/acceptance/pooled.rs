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

use super::booted::{
    every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start, tail,
};
use super::building::{
    built_answering, created_on_its_member, enrolled_firmware, output, signing_keys, started_from,
};
use super::kept::{vault_secret, with_ssh_forwarded};
use super::login::{handed_as, logged_in_as};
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
    let own = pooled_built(at);
    let (machine, port) = pooled_started(at, at, &own, clock);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root, said)
}

/// The pooled machine built in `at` for a test, signed with the same key
/// as the signed image's test signs its own: the passphrase of its own
/// vault, which its hypervisor is handed.
fn pooled_built(at: &Path) -> String {
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    vault_secret(at, "passphrase_pooled")
}

/// The pooled machine built in `at` ([`pooled_built`]) started under Secure
/// Boot from its disk, its own passphrase `own` handed to it, with what
/// QEMU keeps of this start in `workspace`, its real-time clock starting at
/// `clock` where one is given: the machine, and the port its SSH is
/// reached at.
fn pooled_started(
    at: &Path,
    workspace: &Path,
    own: &str,
    clock: Option<&machine::Moment>,
) -> (Machine, u16) {
    with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            workspace,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                clock: clock.cloned(),
                disks: vec![booted_from(&started_from(at))],
                cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
                credentials: vec![credential("atomos.vault", own)],
                ports: vec![asked(workspace)],
                // The TPM as it was left, in `at`: started where both are.
                tpm: described(at).tpm,
                directory: enclosing(&[at, workspace]),
                ..described(workspace)
            },
        )
    })
}

/// What the unit that creates the pool `data` says just before
/// `zpool create` runs.
const CREATING: &str = "creating the pool data on ";

/// What the kernel says as the machine starts again, once systemd has
/// stopped everything for a reboot.
const RESTARTING: &str = "reboot: Restarting system";

/// Q-370 against a reboot asked at the first start while the pool is
/// created: the pooled machine built in `at`, once it says it creates its
/// pool, told Ctrl-Alt-Del at its console -- which the kernel hands to
/// systemd, which starts `ctrl-alt-del.target`, the reboot: the way a person
/// asks for one before anything else runs -- and started again. Nothing fails
/// to start in the shutdown nor in the start after: the creation is ended
/// or finished before the ESP its GUID is kept on is unmounted, and the
/// pool's import, still to start, is cancelled rather than started with the
/// ESP gone. The pool is this machine's at the start after, imported by the
/// GUID its ESP keeps (`storage:imported/data`) -- created again where
/// nothing was committed, or kept as the one it made -- every claim about
/// it and every other holding.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn kept_as_its_own_after_a_reboot_asked_while_it_is_created(at: &Path) {
    let own = pooled_built(at);
    let (machine, _) = pooled_started(at, at, &own, None);
    let creating = plain(&machine.until(&[CREATING], Timeout::Boot.duration()));
    assert!(
        creating.contains(CREATING),
        "the first start did not create its pool:\n{}",
        tail(&creating)
    );
    machine
        .press_together(&["ctrl", "alt", "delete"])
        .unwrap_or_else(|why| panic!("Ctrl-Alt-Del: {why}"));
    let said = plain(&machine.until(&[RESTARTING, "TESTD summary"], Timeout::Boot.duration() * 2));
    assert!(
        said.contains(RESTARTING),
        "the reboot asked was not done:\n{}",
        tail(&said)
    );
    it_handed_over(&said);
    every_pool_claim_holds(&said);
    every_claim_it_makes_about_itself(&said, &[], 20);
    // Both starts, the shutdown between them included.
    nothing_failed_to_start(&said);
}

/// The pooled machine built in `at` and booted under Secure Boot: every claim
/// it makes about itself holds, OpenZFS loads signed by the db key and of
/// one build with its programs, nothing is tainted as unsigned, and the pool
/// its first start created is mounted, every claim about it holding, its
/// label carrying the host ID of the machine ID.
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
    created_on_its_member(&said, "data", &output(at, "img"), "/dev/vda");
    let (mounted, answered) = logged_in_as("root", port, &root, "findmnt -n -o SOURCE,FSTYPE /srv");
    assert!(
        mounted && answered.contains("data/srv zfs"),
        "not mounted:\n{answered}"
    );
    every_pool_claim_holds(&said);
    the_pool_s_label_carries_the_host_id_of_the_machine_id(port, &root);
    drop(machine);
}

/// Decision 0054 on a running machine: the label OpenZFS wrote on the
/// member of `data` carries the host ID `atomos-pools hostid` wrote, the
/// last group of eight digits of the machine ID that is not all noughts --
/// read off the member by OpenZFS's own `zdb`, an oracle apart from the file
/// and the module's answer the claim `storage:hostid` reads -- and `zpool`,
/// run as root's login runs it, finds the pool its own.
fn the_pool_s_label_carries_the_host_id_of_the_machine_id(port: u16, root: &Path) {
    let (read, answered) = logged_in_as(
        "root",
        port,
        root,
        "set -e; member=$(zpool status -P data | sed -n \
         's|^[[:space:]]*\\(/dev/[^[:space:]]*\\).*|\\1|p' | head -n 1); \
         echo \"id $(cat /etc/machine-id)\"; \
         echo \"label $(zdb -l \"$member\" | sed -n 's/^[[:space:]]*hostid: //p' | head -n 1)\"; \
         echo \"file $(hostid)\"; echo \"status $(zpool status -x data)\"",
    );
    assert!(read, "the label was not read:\n{answered}");
    let line = |name: &str| {
        answered
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name} ")))
            .unwrap_or_else(|| panic!("no {name}:\n{answered}"))
            .trim()
            .to_owned()
    };
    let id = line("id");
    let group = (0..4)
        .rev()
        .filter_map(|at| id.get(at * 8..at * 8 + 8))
        .find(|group| *group != "00000000")
        .unwrap_or_else(|| panic!("no machine ID:\n{answered}"));
    let hostid = u32::from_str_radix(group, 16)
        .unwrap_or_else(|why| panic!("{group}: {why}\n{answered}"))
        .to_string();
    assert_eq!(line("label"), hostid, "the label's host ID\n{answered}");
    assert_eq!(line("file"), group, "the host ID's file\n{answered}");
    assert_eq!(
        line("status"),
        "pool 'data' is healthy",
        "zpool's word of the pool\n{answered}"
    );
}

/// The test program of the testkit's `zfs_answers` target, built for the
/// host by cargo beneath `at` and not run: its bytes, to be handed to a
/// machine.
fn the_zfs_answers_tests(at: &Path) -> Vec<u8> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let out = atomos_testkit::run::command(cargo)
        .args([
            "test",
            "--locked",
            "--offline",
            "--package",
            "atomos-testkit",
            "--test",
            "zfs_answers",
            "--no-run",
            "--message-format=json",
        ])
        .env("CARGO_TARGET_DIR", at.join("zfs-answers-tests"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo runs");
    assert!(
        out.status.success(),
        "the zfs_answers tests were not built:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let built = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|message| {
            message["reason"] == "compiler-artifact"
                && message["target"]["name"] == "zfs_answers"
                && message["profile"]["test"] == true
        })
        .and_then(|message| message["executable"].as_str().map(PathBuf::from))
        .expect("cargo names the tests' executable");
    std::fs::read(&built).expect("the tests' executable")
}

/// The one test of the `zfs_answers` target that asks a machine's OpenZFS.
const OPENZFS_ASKED: &str = "openzfs_answers_as_recorded_where_a_dataset_is_handed";

/// Q-454's differential oracle on OpenZFS: each kind of call the backup's
/// programs make of `zfs` (`atomos_testkit::zfs_answers`), made by root of
/// the pooled machine's OpenZFS -- the package and the module a backup
/// hub's is, its pool made by the same unit with the same properties -- in
/// one sequence below a fresh dataset of their own beneath the pool's
/// root, as on the hub the answers were recorded on, made there and
/// destroyed again -- the root left as it was -- and answered as OpenZFS
/// answered when they were recorded: the testkit's test program built for
/// the host and handed to the machine on standard input, its one test that
/// asks OpenZFS run there with the parent `data` handed in
/// `ATOMOS_ZFS_ANSWERS_BELOW`. And
/// broken once by ZFS itself: below a parent encrypted by a key of its own,
/// the root the calls are made below is encrypted too, which the test names
/// at the line the recording says `off` at, and fails.
pub(crate) fn answers_the_backup_s_calls_as_openzfs_was_recorded(at: &Path) {
    let tests = the_zfs_answers_tests(at);
    // The calls ended by coreutils' `timeout` on the machine, a scenario's
    // bound: a call that hangs fails the test there, never the tier's.
    let limit = Timeout::Scenario.duration().as_secs();
    let (machine, port, root, _) = booted_on_its_pool(at);
    let (ran, said) = handed_as(
        "root",
        port,
        &root,
        &format!(
            "test -c /dev/zfs && echo 'ZFS DEVICE' && cat > /root/zfs-answers && \
             chmod 0700 /root/zfs-answers && ATOMOS_ZFS_ANSWERS_BELOW=data \
             timeout {limit} /root/zfs-answers --exact {OPENZFS_ASKED} --test-threads=1 && \
             zfs list -H -o name -r data"
        ),
        &tests,
    );
    assert!(
        ran && said.contains("ZFS DEVICE")
            && said.contains(&format!("test {OPENZFS_ASKED} ... ok"))
            && said.contains("test result: ok. 1 passed"),
        "the zfs_answers test did not pass on the machine with a pool:\n{said}"
    );
    // The parent handed is left as it was: the calls' own dataset gone.
    assert!(
        said.lines().any(|line| line == "data")
            && !said
                .lines()
                .any(|line| line.starts_with("data/atomos-zfs-answers-")),
        "the calls' own dataset was left below the parent handed:\n{said}"
    );
    // The breaker: the parent encrypted, the rest as before.
    let (ran, said) = logged_in_as(
        "root",
        port,
        &root,
        &format!(
            "head -c 32 /dev/urandom > /root/encrypted.key && \
             zfs create -u -o encryption=on -o keyformat=raw \
             -o keylocation=file:///root/encrypted.key data/encrypted && \
             ATOMOS_ZFS_ANSWERS_BELOW=data/encrypted \
             timeout {limit} /root/zfs-answers --exact {OPENZFS_ASKED} --test-threads=1; ended=$?; \
             zfs destroy -r data/encrypted; rm -f /root/zfs-answers /root/encrypted.key; \
             exit $ended"
        ),
    );
    assert!(
        !ran && said.contains(&format!("test {OPENZFS_ASKED} ... FAILED"))
            && said.contains(
                "zfs answered otherwise at line 28:\n  > aes-256-gcm\nwhere the answers \
                 recorded say:\n  > off\n"
            ),
        "below an encrypted parent, the root's encryption was not named:\n{said}"
    );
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
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the pool's journal read every second until it holds the line; the event it should wait on instead: the line, followed as journalctl --follow says it"
        )]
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
