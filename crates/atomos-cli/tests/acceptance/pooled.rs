// SPDX-License-Identifier: Apache-2.0

//! A machine with a pool (decision 0054, M19.2, M19.4): OpenZFS built for
//! the image's kernel and signed with the db key loads under Secure Boot,
//! and the pool the first start creates is imported and mounted by the
//! image's own units. And its journal, kept on the pool, outlives a restart
//! of journald there, and each person reads the entries of their own
//! programs (Q-557).

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_qemu::machine;
use atomos_testkit::followed::Followed;
use atomos_testkit::qemu::{
    Cut, Machine, asked, booted_from, card, credential, described, enclosing, plain,
};
use atomos_testkit::timeout::Timeout;

use super::booted::{
    claim_held, every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start,
    reported_at, tail,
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
/// the port its SSH is reached at, root's key, what it said on its serial
/// console, and what its daemon answered on its own line.
pub(crate) fn booted_on_its_pool(
    at: &Path,
) -> (
    Machine,
    u16,
    PathBuf,
    String,
    atomos_testkit::qemu::Answered,
) {
    let booted = started_on_its_pool(at, None);
    every_claim_it_makes_about_itself(&booted.4, &[], 20);
    booted
}

/// The pooled machine built in `at` and booted under Secure Boot, its
/// real-time clock starting at `clock` where one is given -- a clock that
/// ran off while the machine was off -- and at the host's moment otherwise:
/// once it answered its claims and root logs in, whether they held left to
/// the caller, which may read the machine first. The machine, the port its
/// SSH is reached at, root's key, what it said on its serial console until
/// its daemon's first summary, and what its daemon answered on its own
/// line (`Machine::answered`).
pub(crate) fn started_on_its_pool(
    at: &Path,
    clock: Option<&machine::Moment>,
) -> (
    Machine,
    u16,
    PathBuf,
    String,
    atomos_testkit::qemu::Answered,
) {
    let own = pooled_built(at);
    pooled_booted(at, at, &own, ORDINARY, clock)
}

/// The pooled machine built in `at` ([`pooled_built`]) started as
/// [`pooled_started`] starts it, once it answered its claims and root logs
/// in: the machine, the port its SSH is reached at, root's key, what it
/// said on its serial console until its daemon's first summary, and what
/// its daemon answered on its own line (`Machine::answered`).
fn pooled_booted(
    at: &Path,
    workspace: &Path,
    own: &str,
    shape: Shape,
    clock: Option<&machine::Moment>,
) -> (
    Machine,
    u16,
    PathBuf,
    String,
    atomos_testkit::qemu::Answered,
) {
    let (machine, port) = pooled_started(at, workspace, own, shape, clock);
    let answered = reported_at(&machine, 0, Timeout::Boot);
    let said = plain(&machine.said());
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root, said, answered)
}

/// How many processors and how much memory the pooled machine is started
/// with.
#[derive(Debug, Clone, Copy)]
struct Shape {
    /// Its logical processors.
    processors: u32,
    /// Its memory, in mebibytes.
    mebibytes: u64,
}

/// The pooled machine as every test of it starts it: one processor, 2 GiB.
const ORDINARY: Shape = Shape {
    processors: 1,
    mebibytes: 2048,
};

/// The pooled machine a load is measured on: eight processors, so that
/// writers and readers run at once, and 4 GiB.
const LOADED: Shape = Shape {
    processors: 8,
    mebibytes: 4096,
};

/// The pooled machine built in `at` for a test, signed with the same key
/// as the signed image's test signs its own: the passphrase of its own
/// vault, which its hypervisor is handed.
pub(crate) fn pooled_built(at: &Path) -> String {
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    vault_secret(at, "machines/pooled/passphrase")
}

/// The pooled machine built in `at` ([`pooled_built`]) started under Secure
/// Boot from its disk in `shape`, its own passphrase `own` handed to it,
/// with what QEMU keeps of this start in `workspace`, its real-time clock
/// starting at `clock` where one is given: the machine, and the port its
/// SSH is reached at.
fn pooled_started(
    at: &Path,
    workspace: &Path,
    own: &str,
    shape: Shape,
    clock: Option<&machine::Moment>,
) -> (Machine, u16) {
    started_in(at, workspace, own, shape, (clock, &[]))
}

/// [`pooled_started`], in the [`ORDINARY`] shape, its real-time clock
/// starting at `clock` where one is given -- the host's moment otherwise --
/// and `handed` handed to it beside its passphrase.
pub(crate) fn pooled_started_as(
    at: &Path,
    workspace: &Path,
    own: &str,
    started: (Option<&machine::Moment>, &[machine::Credential]),
) -> (Machine, u16) {
    started_in(at, workspace, own, ORDINARY, started)
}

/// The pooled machine built in `at` started in `shape`, its real-time clock
/// starting at `clock` where one is given and `handed` handed to it beside
/// its passphrase `own`.
fn started_in(
    at: &Path,
    workspace: &Path,
    own: &str,
    shape: Shape,
    (clock, handed): (Option<&machine::Moment>, &[machine::Credential]),
) -> (Machine, u16) {
    with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            workspace,
            &machine::Machine {
                processors: std::num::NonZeroU32::new(shape.processors)
                    .expect("a machine has a processor"),
                memory: atomos_qemu::machine::mebibytes(shape.mebibytes),
                clock: clock.cloned(),
                disks: vec![booted_from(&started_from(at))],
                cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
                credentials: std::iter::once(credential("atomos.vault", own))
                    .chain(handed.iter().cloned())
                    .collect(),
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
    let (machine, _) = pooled_started(at, at, &own, ORDINARY, None);
    let creating = plain(&machine.until(&[CREATING], Timeout::Boot));
    assert!(
        creating.contains(CREATING),
        "the first start did not create its pool:\n{}",
        tail(&creating)
    );
    machine
        .press_together(&["ctrl", "alt", "delete"])
        .unwrap_or_else(|why| panic!("Ctrl-Alt-Del: {why}"));
    let said = plain(&machine.until(&[RESTARTING], Timeout::Scenario));
    assert!(
        said.contains(RESTARTING),
        "the reboot asked was not done:\n{}",
        tail(&said)
    );
    // Its daemon answers at the start after alone, its first start by
    // index: the first start was asked to reboot while it created its
    // pool, long before the daemon starts.
    let answered = reported_at(&machine, 0, Timeout::Scenario);
    let said = plain(&machine.said());
    it_handed_over(&said);
    every_pool_claim_holds(&answered);
    every_claim_it_makes_about_itself(&answered, &[], 20);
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
    let (machine, port, root, said, answered_first) = booted_on_its_pool(at);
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
    every_pool_claim_holds(&answered_first);
    holds_its_series_feature_set(port, &root);
    the_pool_s_label_carries_the_host_id_of_the_machine_id(port, &root);
    drop(machine);
}

/// The feature set of OpenZFS's series that every pool is created with
/// (decision 0054; `atomos_config::schema::storage::POOL_PROPERTIES`), a
/// file OpenZFS ships among its feature sets.
const SERIES: &str = atomos_config::schema::storage::COMPATIBILITY;

/// Decision 0054's fallback, on the pool `data` the machine reached
/// through `port` as root by `root`'s key created at its first start: the
/// pool says it was created with [`SERIES`], and the features it has
/// enabled or active are exactly those the image's file of that set names
/// -- none a newer series brings, which the image before a change of
/// series could not import, and none of the series refused.
fn holds_its_series_feature_set(port: u16, root: &Path) {
    let said = as_root(
        port,
        root,
        &format!(
            "echo \"compatibility $(zpool get -H -o value compatibility data)\"; \
           zpool get -H -o property,value all data | while read -r property value; do \
           case $property in feature@*) [ \"$value\" = disabled ] || \
           echo \"pool ${{property#feature@}}\";; esac; done; \
           sed -n '/^[a-z]/s/^/set /p' /usr/share/zfs/compatibility.d/{SERIES}"
        ),
    );
    assert!(
        said.lines()
            .any(|line| line == format!("compatibility {SERIES}")),
        "the pool was not created with {SERIES}:\n{said}"
    );
    let named = |kind: &str| {
        said.lines()
            .filter_map(|line| line.strip_prefix(kind))
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let (enabled, set) = (named("pool "), named("set "));
    assert!(
        !set.is_empty(),
        "the image has no {SERIES} feature set:\n{said}"
    );
    assert_eq!(
        enabled, set,
        "the pool's enabled features are not {SERIES}'s:\n{said}"
    );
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

/// The test program of the testkit's target `target`, built for the host
/// by cargo beneath `at` and not run: its bytes, to be handed to a machine.
fn the_testkit_s_tests(at: &Path, target: &str) -> Vec<u8> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    // cargo builds the target where it is not built yet: as long as a build.
    let out = atomos_testkit::run::command(cargo)
        .args([
            "test",
            "--locked",
            "--offline",
            "--package",
            "atomos-testkit",
            "--test",
            target,
            "--no-run",
            "--message-format=json",
        ])
        .env("CARGO_TARGET_DIR", at.join("testkit-tests"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .timeout(Timeout::Build)
        .output()
        .expect("cargo runs");
    assert!(
        out.status.success(),
        "the {target} tests were not built:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let built = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|message| {
            message["reason"] == "compiler-artifact"
                && message["target"]["name"] == target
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
    let tests = the_testkit_s_tests(at, "zfs_answers");
    // The calls ended by coreutils' `timeout` on the machine, a scenario's
    // bound: a call that hangs fails the test there, never the tier's.
    let limit = Timeout::Scenario.duration().as_secs();
    let (machine, port, root, _, _) = booted_on_its_pool(at);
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

/// The first line `command` says, run by `user` on the machine reached
/// through `port` with `key` over one SSH session and followed as it says
/// each ([`Followed`]), that `holds` holds of, within `within`; and fails
/// saying `what` was waited for, and all it said. For a program that goes
/// on saying -- `journalctl --follow`, a monitor of a bus or a sound server
/// -- whose line is the event waited for, never asked again after a pause.
/// The command is ended on the machine at the same bound, by coreutils'
/// `timeout`: sshd signals no command of a session without a terminal as
/// the session goes, so that one stopped here would otherwise run on until
/// it next writes. SSH's options are [`logged_in_as`]'s.
pub(crate) fn line_followed_as(
    (user, port, key): (&str, u16, &Path),
    command: &str,
    (what, within): (&str, Duration),
    holds: impl FnMut(&str) -> bool,
) -> String {
    let mut ssh = atomos_testkit::run::command("ssh");
    ssh.args(["-q", "-i"]).arg(key).args([
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-p",
        &port.to_string(),
        &format!("{user}@127.0.0.1"),
        &format!("exec timeout {} {command}", within.as_secs().max(1)),
    ]);
    Followed::started(&format!("{user}'s `{command}` over SSH"), ssh).line(what, within, holds)
}

/// What `journalctl` is told to read the lines `atomos-claim` wrote to the
/// journal kept on the pool by, beside what it is told to do.
const FROM_THE_POOL: &str =
    "journalctl --directory=/var/log/journal --quiet --output=cat --identifier=atomos-claim";

/// What the machine reached through `port` as root by `root`'s key reads
/// of the lines `atomos-claim` wrote to the journal kept on its pool.
fn read_from_the_pool(port: u16, root: &Path) -> String {
    as_root(port, root, FROM_THE_POOL)
}

/// Waits, within [`Timeout::Start`], until the journal kept on the pool of
/// the machine reached through `port` holds `line` -- journald reads a
/// program's stream after the program has gone on -- followed from its
/// first line as `journalctl --follow` says each, and fails naming all it
/// said.
fn kept_on_the_pool(port: u16, root: &Path, line: &str) {
    line_followed_as(
        ("root", port, root),
        &format!("{FROM_THE_POOL} --lines=all --follow"),
        (&format!("{line:?} on the pool"), Timeout::Start.duration()),
        |kept| kept == line,
    );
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
    let (machine, port, root, _, answered) = booted_on_its_pool(at);
    assert!(
        super::booted::reported(&answered)
            .iter()
            .any(|line| line.starts_with("TESTD ok journal:read_by_whom ")),
        "journal:read_by_whom was not answered:\n{}",
        tail(&answered)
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

/// The testkit's loads that meet OpenZFS's open data-integrity defects
/// (`atomos-testkit`, `tests/openzfs_defects.rs`), in the order they are
/// measured: each its test, the name it is said by, and what root runs
/// before it in the same shell. The clones' load three times: with block
/// cloning on, as atomos ran before it turned cloning off for this defect
/// (Q-510, as amended on 2026-12-24) -- the measurement that says whether
/// a new pin still meets it; with a transaction group of a minute too, as
/// the issue's own reproducer has it, so that each clone and the writes
/// after it share one; and as atomos runs it, cloning off and the file
/// copied -- each parameter given back after its load. And the readers' load
/// twice: with the AES-GCM OpenZFS takes itself, the AVX2 code on a
/// processor with VAES, and with its AVX code, which OpenZFS's maintainers
/// asked of issue 19643's reporters: whether the defect goes with it.
const LOADS: [(&str, &str, &str); 7] = [
    (
        "writes_at_once_into_a_file_just_cloned_land_as_written",
        "19739-cloning",
        "given=$(cat /sys/module/zfs/parameters/zfs_bclone_enabled) && \
       trap 'echo $given > /sys/module/zfs/parameters/zfs_bclone_enabled' EXIT && \
       echo 1 > /sys/module/zfs/parameters/zfs_bclone_enabled && ",
    ),
    (
        "writes_at_once_into_a_file_just_cloned_land_as_written",
        "19739-minute",
        "given=$(cat /sys/module/zfs/parameters/zfs_bclone_enabled) && \
       txg=$(cat /sys/module/zfs/parameters/zfs_txg_timeout) && \
       trap 'echo $given > /sys/module/zfs/parameters/zfs_bclone_enabled; \
       echo $txg > /sys/module/zfs/parameters/zfs_txg_timeout' EXIT && \
       echo 1 > /sys/module/zfs/parameters/zfs_bclone_enabled && \
       echo 60 > /sys/module/zfs/parameters/zfs_txg_timeout && ",
    ),
    (
        "writes_at_once_into_a_file_just_cloned_land_as_written",
        "19739-copying",
        "export ATOMOS_OPENZFS_DEFECTS_COPIED=1 && ",
    ),
    (
        "small_files_rewritten_at_once_in_an_encrypted_dataset_are_written_without_an_error",
        "19235",
        "",
    ),
    (
        "blocks_read_at_once_from_an_encrypted_dataset_are_what_was_written",
        "19643",
        "",
    ),
    (
        "blocks_read_at_once_from_an_encrypted_dataset_are_what_was_written",
        "19643-avx",
        "given=$(sed -n 's/.*\\[\\(.*\\)\\].*/\\1/p' /sys/module/zfs/parameters/icp_gcm_impl) && \
       echo avx > /sys/module/zfs/parameters/icp_gcm_impl && \
       trap 'echo $given > /sys/module/zfs/parameters/icp_gcm_impl' EXIT && ",
    ),
    (
        "encrypted_blocks_are_written_and_read_back_at_a_measured_cost",
        "gcm-cost",
        "",
    ),
];

/// What a kernel says on its console where a defect has ended it or its
/// pool: an oops, a panic of the kernel's or of OpenZFS's own, and a list
/// it found corrupted.
const ENDED_BY_A_DEFECT: [&str; 5] = ["BUG: ", "Oops", "Kernel panic", "PANIC at ", "list_add"];

/// What a kernel says on its console of a task blocked for minutes: said
/// beside the load's outcome, never taken for its end -- a transaction
/// group of a minute under 32 writers may hold one that long.
const BLOCKED: &str = "blocked for more than";

/// What the machine is told to say on its console, at the error level, once
/// a load has ended: the load's name follows.
const LOAD_ENDED: &str = "atomos-openzfs-defects ended ";

/// The variable that says how many seconds each load lasts.
const LOAD_SECONDS: &str = "ATOMOS_OPENZFS_DEFECTS_FOR";

/// Measurement: OpenZFS's open defects (docs/modules/zfs.md, "Known
/// defects of the pinned release") met on the pooled machine built in
/// `at`, started with eight processors: each of [`LOADS`] run by root for
/// [`LOAD_SECONDS`]' seconds (600 where it says none) below the pool's root
/// -- the testkit's program built for the host and handed on standard
/// input -- and what ended it said, each line `MEASURED defects <load>
/// ...`: the release, the kernel and OpenZFS's choices it ran under, what
/// the load said of itself, the kernel's warnings, and where the machine
/// itself ended -- an oops, a panic or a corrupted list on its console, or
/// no end within the load's time and half an hour -- that and the console's
/// lines about it, the machine started anew for the next load; a task the
/// console says was blocked for minutes said beside, the load waited out. A load that
/// failed its own assertion is said as it failed, never hidden.
///
/// # Panics
///
/// Where a load is never started: the program not built, or the machine
/// not booted.
/// What the console of `machine` said once `enough` judges it, waited for
/// until `deadline`: a scenario at a time, and an answer at a time once
/// less is left, so that the wait ends where the deadline does; the test
/// fails naming `what` where it is not said by then.
fn said_until(
    machine: &Machine,
    deadline: std::time::Instant,
    enough: impl Fn(&str) -> bool + Copy,
    what: &str,
) -> String {
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let category = if left > Timeout::Scenario.duration() {
            Timeout::Scenario
        } else {
            Timeout::Answer
        };
        match machine.try_waiting_for(category, enough) {
            Ok(said) => return said,
            Err(unheard)
                if matches!(unheard.cut, Cut::Patience(_))
                    && std::time::Instant::now() < deadline => {}
            Err(unheard) => panic!("{}", unheard.told(what)),
        }
    }
}

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn openzfs_defects_measured(at: &Path) {
    let program = the_testkit_s_tests(at, "openzfs_defects");
    let seconds: u64 = std::env::var(LOAD_SECONDS)
        .ok()
        .and_then(|seconds| seconds.parse().ok())
        .unwrap_or(600);
    // The load's own time and half an hour: the measurement's choice
    // (LOAD_SECONDS), which no category is -- waited a scenario at a time
    // to it, and an answer at a time once less is left, so that it ends
    // where it did.
    let patience = std::time::Duration::from_secs(seconds + 1800);
    let own = pooled_built(at);
    let mut booted = None;
    let mut starts = 0_u32;
    for (load, label, before) in LOADS {
        let (machine, port, root) = if let Some(running) = booted.take() {
            running
        } else {
            starts += 1;
            let workspace = at.join(format!("start-{starts}"));
            std::fs::create_dir_all(&workspace).expect("a directory for the start");
            let (machine, port, root, _, _) = pooled_booted(at, &workspace, &own, LOADED, None);
            (machine, port, root)
        };
        // What a load a defect ended left -- its dataset, whose key went
        // with the machine, and the errors it made -- taken away first, so
        // that the next is held to its own.
        let script = format!(
            "for left in $(zfs list -H -o name -d 1 data | grep '^data/atomos-openzfs-defects-'); \
           do zfs destroy -r \"$left\"; done; zpool clear data; \
           {before}cat > /root/openzfs-defects && chmod 0700 /root/openzfs-defects && \
           echo \"under kernel $(uname -r) zfs $(cat /sys/module/zfs/version) \
           processors $(nproc) icp_gcm_impl $(cat /sys/module/zfs/parameters/icp_gcm_impl | tr ' ' ,) \
           zfs_bclone_enabled $(cat /sys/module/zfs/parameters/zfs_bclone_enabled) \
           zfs_txg_timeout $(cat /sys/module/zfs/parameters/zfs_txg_timeout)\"; \
           ATOMOS_OPENZFS_DEFECTS_BELOW=data {LOAD_SECONDS}={seconds} \
           timeout -k 60 {limit} /root/openzfs-defects --exact {load} --nocapture --test-threads=1; \
           ended=$?; echo \"<3>{LOAD_ENDED}{label} $ended\" > /dev/kmsg; echo \"exit $ended\"; \
           dmesg --level=emerg,alert,crit,err,warn | tail -n 40 | sed 's/^/kernel /'",
            limit = seconds + 900,
        );
        // The console from here on, this load's alone.
        let since = machine.said().len();
        // The load's SSH on a thread of its own, the console read here: a
        // machine a defect ended keeps the login waiting until QEMU is
        // ended, which ends the connection it forwards.
        let ssh = {
            let (root, script, program) = (root.clone(), script.clone(), program.clone());
            std::thread::spawn(move || handed_as("root", port, &root, &script, &program))
        };
        let end = format!("{LOAD_ENDED}{label} ");
        let ended_by = |said: &str| {
            said.get(since..).is_some_and(|own| {
                own.contains(&end) || ENDED_BY_A_DEFECT.iter().any(|marker| own.contains(marker))
            })
        };
        let console = said_until(
            &machine,
            std::time::Instant::now() + patience,
            ended_by,
            &format!("the load {label}'s end or a defect's line"),
        );
        let own = console.get(since..).unwrap_or_default();
        for line in own.lines().filter(|line| line.contains(BLOCKED)) {
            println!("MEASURED defects {label} console-warning {line}");
        }
        let defect: Vec<&str> = own
            .lines()
            .filter(|line| ENDED_BY_A_DEFECT.iter().any(|marker| line.contains(marker)))
            .collect();
        let ran = own.contains(&end) && defect.is_empty();
        if !ran {
            for line in &defect {
                println!("MEASURED defects {label} console {line}");
            }
            if !own.contains(&end) {
                println!("MEASURED defects {label} machine ended without the load's end");
            }
            let tail: Vec<&str> = own.lines().rev().take(80).collect();
            for line in tail.into_iter().rev() {
                println!("MEASURED defects {label} console-tail {line}");
            }
            drop(machine);
            let (_, said) = ssh.join().expect("the load's SSH");
            for line in said.lines() {
                println!("MEASURED defects {label} {line}");
            }
            continue;
        }
        let (_, said) = ssh.join().expect("the load's SSH");
        for line in said.lines() {
            println!("MEASURED defects {label} {line}");
        }
        assert!(
            ran_its_test(&said),
            "the load {label} ran no test named {load}: a name no test has runs none, and \
           ends well, measuring nothing:\n{said}"
        );
        booted = Some((machine, port, root));
    }
}

/// Where the pooled machine's switch of OpenZFS's block cloning is.
const BLOCK_CLONING_PARAMETER: &str = "/sys/module/zfs/parameters/zfs_bclone_enabled";

/// The number `said` gives after `name`, on a line of its own: `<name>
/// <number>`.
fn number_after(said: &str, name: &str) -> u64 {
    said.lines()
        .find_map(|line| line.strip_prefix(&format!("{name} ")))
        .and_then(|number| number.trim().parse().ok())
        .unwrap_or_else(|| panic!("no number after {name}:\n{said}"))
}

/// Block cloning off on the pooled machine built in `at` (the owner,
/// 2026-12-24 14:24; Q-510, as amended): booted, every claim it makes
/// about itself holds, `storage:block_cloning_off` among them -- a copy on
/// a pool that can clone shares no block, and a clone asked for by name is
/// refused. And a pool that holds blocks
/// cloned before -- by an image with cloning on, here the switch turned on
/// for a copy of eight random mebibytes by `cp`, as the claim copies, which
/// the pool counts as cloned whole, and off again -- still reads
/// them, after a reboot under cloning off, as they were written, and frees
/// them: once the clone and its original are deleted, the pool counts no
/// cloned block, and its scrub finds nothing wrong.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn reads_and_frees_what_was_cloned_before_cloning_was_off(at: &Path) {
    let (machine, port, root, _, answered) = booted_on_its_pool(at);
    assert!(
        claim_held(&answered, "storage:block_cloning_off"),
        "a copy cloned, or cloning is on:\n{}",
        tail(&answered)
    );
    let cloned = as_root(
        port,
        &root,
        &format!(
            "set -e; echo \"given $(cat {BLOCK_CLONING_PARAMETER})\"; \
           mkdir /srv/atomos-cloned; \
           head -c 8388608 /dev/urandom > /srv/atomos-cloned/original; zpool sync data; \
           if cp --reflink=always /srv/atomos-cloned/original /srv/atomos-cloned/asked 2>/dev/null; \
           then echo 'reflink cloned'; else echo 'reflink refused'; fi; \
           rm -f /srv/atomos-cloned/asked; \
           trap 'echo 0 > {BLOCK_CLONING_PARAMETER}' EXIT; echo 1 > {BLOCK_CLONING_PARAMETER}; \
           cp /srv/atomos-cloned/original /srv/atomos-cloned/clone; \
           zpool sync data; \
           echo \"cloned $(zpool get -H -p -o value bcloneused data)\"; \
           echo \"sum $(sha256sum < /srv/atomos-cloned/original | cut -c 1-64)\""
        ),
    );
    println!("{cloned}");
    assert_eq!(number_after(&cloned, "given"), 0, "{cloned}");
    // A clone asked for by name (`FICLONE`) is refused while cloning is off.
    assert!(cloned.contains("reflink refused"), "{cloned}");
    // Every block of the eight mebibytes shared, 64 records of 128 KiB, by
    // the copy `storage:block_cloning_off` makes -- `cp`, asked nothing --
    // once cloning is on, here on an encrypted dataset (the claim's own
    // pool counting a clone under its breaker is the breaking boot's of
    // `a_virtual_machine_boots_from_the_disk_the_installer_wrote`).
    assert!(number_after(&cloned, "cloned") >= 8 << 20, "{cloned}");
    let sum = cloned
        .lines()
        .find_map(|line| line.strip_prefix("sum "))
        .expect("the original's SHA-256")
        .trim()
        .to_owned();

    // Rebooted as a person asks for it, and only this start's lines read:
    // the first start's summary is said already.
    let since = machine.said().len();
    machine
        .press_together(&["ctrl", "alt", "delete"])
        .unwrap_or_else(|why| panic!("Ctrl-Alt-Del: {why}"));
    let again = machine.waiting_for("a restart", Timeout::Scenario, |said| {
        said.get(since..)
            .is_some_and(|own| own.contains(RESTARTING))
    });
    let again = plain(again.get(since..).unwrap_or_default());
    // Its daemon's answers at the start after, its second by index.
    let answered_again = reported_at(&machine, 1, Timeout::Scenario);
    assert!(
        again.contains(RESTARTING) && claim_held(&answered_again, "storage:block_cloning_off"),
        "the reboot was not done, or cloning is on after it:\n{}\n{}",
        tail(&again),
        tail(&answered_again)
    );
    root_logs_in(&machine, port, &root);
    let freed = as_root(
        port,
        &root,
        &format!(
            "set -e; echo \"given $(cat {BLOCK_CLONING_PARAMETER})\"; \
           echo \"cloned $(zpool get -H -p -o value bcloneused data)\"; \
           echo \"sum $(sha256sum < /srv/atomos-cloned/clone | cut -c 1-64)\"; \
           echo \"original $(sha256sum < /srv/atomos-cloned/original | cut -c 1-64)\"; \
           rm /srv/atomos-cloned/clone /srv/atomos-cloned/original; \
           rmdir /srv/atomos-cloned; zpool sync data; zpool sync data; \
           echo \"freed $(zpool get -H -p -o value bcloneused data)\"; \
           zpool scrub -w data; zpool status -x data"
        ),
    );
    println!("{freed}");
    assert_eq!(number_after(&freed, "given"), 0, "{freed}");
    assert!(number_after(&freed, "cloned") >= 8 << 20, "{freed}");
    for read in ["sum", "original"] {
        assert!(
            freed.lines().any(|line| line == format!("{read} {sum}")),
            "the {read} does not read as written ({sum}):\n{freed}"
        );
    }
    assert_eq!(number_after(&freed, "freed"), 0, "{freed}");
    assert!(
        freed.contains("pool 'data' is healthy"),
        "the scrub found something:\n{freed}"
    );
    drop(machine);
}

/// The sizes of the files [`copies_measured`] copies, in mebibytes: a
/// document, a photograph's raw file, a film's minutes; the largest twice
/// over in a pool of 2 GiB.
const COPIED_MEBIBYTES: [u32; 3] = [1, 16, 256];

/// Measurement 0348: what a copy costs on the pooled machine built in `at`,
/// started with eight processors, with block cloning on and off. For each
/// of [`COPIED_MEBIBYTES`], a random file in the encrypted dataset at
/// `/srv`, synced; then five rounds of `cp` -- what a person and Files
/// copy with -- each said as `MEASURED cloning <switch> <MiB> <round>
/// copied <ns> synced <ns> allocated <bytes> cloned <bytes>`: the copy's
/// time, its time until the pool synced it, and what the pool's
/// allocation and its count of cloned blocks grew by. The copy is deleted
/// and synced after each round; the switch is given back at the end.
///
/// # Panics
///
/// Where the machine does not boot, or root's script does not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn copies_measured(at: &Path) {
    let own = pooled_built(at);
    let (machine, port, root, _, _) = pooled_booted(at, at, &own, LOADED, None);
    let sizes = COPIED_MEBIBYTES.map(|size| size.to_string()).join(" ");
    let measured = as_root(
        port,
        &root,
        &format!(
            "set -e; given=$(cat {BLOCK_CLONING_PARAMETER}); trap 'echo $given > {BLOCK_CLONING_PARAMETER}' EXIT; \
           at=/srv/atomos-copies-measured; mkdir \"$at\"; \
           pool() {{ zpool get -H -p -o value \"$1\" data; }}; \
           for switch in 1 0; do echo $switch > {BLOCK_CLONING_PARAMETER}; \
           for size in {sizes}; do \
           head -c \"${{size}}M\" /dev/urandom > \"$at/original\"; zpool sync data; \
           for round in 1 2 3 4 5; do \
           allocated=$(pool allocated); cloned=$(pool bcloneused); \
           start=$(date +%s%N); cp \"$at/original\" \"$at/copy\"; copied=$(date +%s%N); \
           zpool sync data; synced=$(date +%s%N); \
           echo \"MEASURED cloning $switch $size $round copied $((copied - start)) \
           synced $((synced - start)) allocated $(( $(pool allocated) - allocated )) \
           cloned $(( $(pool bcloneused) - cloned ))\"; \
           cmp \"$at/original\" \"$at/copy\"; rm \"$at/copy\"; zpool sync data; zpool sync data; \
           done; rm \"$at/original\"; zpool sync data; done; done; rmdir \"$at\"; \
           echo \"under kernel $(uname -r) zfs $(cat /sys/module/zfs/version) \
           processors $(nproc)\""
        ),
    );
    println!("{measured}");
    drop(machine);
}

/// Whether a load's run ran its one test, passed or failed: libtest's
/// count of one. Run `--exact` with a name no test has, it runs none and
/// still ends well, which would read as a load that met no defect.
fn ran_its_test(said: &str) -> bool {
    said.lines().any(|line| {
        line.starts_with("test result: ")
            && (line.contains(" 1 passed;") || line.contains(" 1 failed;"))
    })
}

#[test]
fn a_load_that_ran_no_test_is_not_taken_for_one_that_met_no_defect() {
    let ran = "running 1 test\ntest writes ... LOAD 19739 rounds 2 seconds 2 scrub clean\nok\n\n\
               test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; \
             finished in 2.01s\n\nexit 0\n";
    assert!(ran_its_test(ran));
    let failed = "running 1 test\ntest writes ... FAILED\n\n\
                  test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 3 filtered \
                out; finished in 2.01s\n\nexit 101\n";
    assert!(ran_its_test(failed));
    // A renamed test: `--exact` finds none, and the run ends 0.
    let none = "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 \
              measured; 4 filtered out; finished in 0.00s\n\nexit 0\n";
    assert!(!ran_its_test(none));
    // Eleven passed is not the one load.
    assert!(!ran_its_test("test result: ok. 11 passed; 0 failed;\n"));
    assert!(!ran_its_test(""));
}

#[test]
fn a_number_is_read_after_its_name_on_a_line_of_its_own() {
    let said = "given 0\ncloned 8388608\nsum 0123\n";
    assert_eq!(number_after(said, "given"), 0);
    assert_eq!(number_after(said, "cloned"), 8_388_608);
    assert_eq!(number_after(said, "sum"), 123);
}

/// The pooled machine built in `at`, its pool filled from above, its
/// journal flooded for a minute by a service that journald does not hold
/// to its rate (decision 0100, as amended 2026-12-24): on a full pool the
/// journal takes entries at the rate its room is sized for, and a flood
/// beyond it may lose lines for seconds -- never in silence. Once the flood
/// ends, journald still runs, the same process, and takes a line again by
/// itself, unrestarted; and it said what it did not keep, in a line of its
/// own. The pool first freed of what the claims at the start filled it with.
///
/// # Panics
///
/// Where the pool does not fill, where journald was restarted or takes no
/// line after the flood, or where it said nothing of what it did not keep.
pub(crate) fn keeps_its_journal_through_a_flood_on_a_full_pool(at: &Path) {
    // Two minutes of what journald takes at most on a test machine (312
    // lines a second, QEMU, 2026-12-24).
    const FLOOD: u32 = 40_000;
    use atomos_config::expectations::reading;
    let (machine, port, root, _, _) = booted_on_its_pool(at);
    // The claims at the start filled the pool and freed it: `zpool wait`
    // until ZFS has freed it, then two groups synced, as OpenZFS keeps a
    // freed block from use for `TXG_DEFER_SIZE`, two, groups.
    let before = as_root(
        port,
        &root,
        "systemctl show -P MainPID systemd-journald && date +%s && zpool wait -t free data && \
       zpool sync data && zpool sync data && zfs create -o mountpoint=/run/atomos-flood -o \
       compression=off data/atomos-flood && { dd \
       if=/dev/zero of=/run/atomos-flood/fill bs=1M 2>/dev/null; sync; zfs get -Hp -o value \
       available data/atomos-flood; }",
    );
    let [pid, since, left] = before.lines().collect::<Vec<_>>()[..] else {
        panic!("the machine said no process, moment and room:\n{before}");
    };
    assert!(
        left.parse::<u64>().is_ok_and(|left| left < 1 << 20),
        "the pool was not filled: {left} bytes left"
    );
    as_root(
        port,
        &root,
        &format!(
            "systemd-run --wait --collect --quiet -p LogRateLimitIntervalSec=0 \
           --unit=atomos-flood bash -c 'seq 1 {FLOOD} | sed \"s/$/ atomos-flood, a line of a \
           service saying what it did, at some length, as services do/\"'"
        ),
    );
    let after = as_root(
        port,
        &root,
        &format!(
            "{last}; systemctl show -P MainPID systemd-journald && echo atomos-after-the-flood | \
           systemd-cat -t atomos-flood-after && {after} && journalctl -b -u systemd-journald \
           -o cat --since @{since} && journalctl --sync && journalctl -u atomos-flood -o cat \
           | grep -c '^[0-9]* atomos-flood, '",
            // The flood's last line, which journald reads minutes after the
            // flood is written where it keeps it, and never where it lost it.
            last = reading::says(
                "-u atomos-flood -o cat",
                &[&format!("'{FLOOD} atomos-flood, '")],
                300
            ),
            after = reading::says_line(
                "-t atomos-flood-after -o cat",
                "atomos-after-the-flood",
                reading::LATE
            )
        ),
    );
    let figures = as_root(
        port,
        &root,
        "zfs destroy -r data/atomos-flood && zpool wait -t free data && zfs get -Hp -o \
       property,value used,available,reservation data/atomos-journal | paste -sd ' ' && \
       journalctl --disk-usage",
    );
    drop(machine);
    let mut lines: Vec<&str> = after.lines().collect();
    let kept = lines.pop().and_then(|kept| kept.parse::<u32>().ok());
    assert_eq!(
        lines.first().copied(),
        Some(pid),
        "journald was restarted by the flood:\n{after}\n{figures}"
    );
    let journald = &lines[1..];
    // What the flood cost, beside the machine's other evidence.
    std::fs::write(
        at.join("flood"),
        format!("of {FLOOD} lines on a full pool, journald kept {kept:?}: {figures}\n"),
    )
    .expect("the flood's figures");
    assert!(
        kept == Some(FLOOD)
            || journald.iter().any(|line| {
                line.starts_with("Suppressed ")
                    || line.contains("Failed to write entry")
                    || line.contains("No space left on device")
            }),
        "journald kept {kept:?} of {FLOOD} lines, and said nothing of what it did not keep \
       from the flood on a full pool:\n{}\n{figures}",
        journald.join("\n")
    );
}
