// SPDX-License-Identifier: Apache-2.0

//! A machine with a pool (decision 0054, M19.2, M19.4): OpenZFS built for
//! the image's kernel and signed with the db key loads under Secure Boot,
//! and the pool the first start creates is imported and mounted by the
//! image's own units. And its journal, kept on the pool, outlives a restart
//! of journald there, and each person reads the entries of their own
//! programs (Q-557).

use std::path::{Path, PathBuf};

use atomos_config::requirements::{
    ARC_FLOOR, JOURNAL, KEYRING, NFTABLES, POOL, THE_REST, UPDATER, ZED,
};
use atomos_qemu::machine;
use atomos_qemu::machine::{Bus, Disk};
use atomos_testkit::qemu::{
    Machine, asked, beside, booted_from, card, credential, described, enclosing, plain,
    serial_number,
};
use atomos_testkit::timeout::Timeout;

use super::booted::{
    claim_held, every_attack_made, every_claim_it_makes_about_itself, it_handed_over,
    nothing_failed_to_start, tail,
};
use super::building::{
    built_answering, created_on_its_member, enrolled_firmware, laying, on_what_it_needs, output,
    setup_credential, signing_keys, started_from,
};
use super::kept::{vault_secret, with_ssh_forwarded};
use super::login::{handed_as, logged_in_as};
use super::shares::{every_part_held_within_its_share, its_uki};
use super::slots::on_the_esp;
use super::stop_ends::{Ended, UnitStop};
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::{changed_in_its_project, common_name, every_pool_claim_holds, root_logs_in};

#[path = "pooled_binding.rs"]
mod binding;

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
    started_on_its_pool_as(at, clock, None)
}

/// [`started_on_its_pool`], the fixture in `form`'s form where one is
/// given -- one of [`crate::common::fixtures::FORMS`] -- what it raises
/// acknowledged.
pub(crate) fn started_on_its_pool_as(
    at: &Path,
    clock: Option<&machine::Moment>,
    form: Option<&crate::common::fixtures::Form>,
) -> (Machine, u16, PathBuf, String) {
    let own = pooled_built_in(at, &[], form);
    pooled_booted(at, at, &own, ORDINARY, (clock, &[]), &[])
}

/// [`started_on_its_pool`], `beside` the disks beside its own.
fn started_on_its_pool_beside(
    at: &Path,
    clock: Option<&machine::Moment>,
    beside: &[Disk],
) -> (Machine, u16, PathBuf, String) {
    let own = pooled_built(at);
    pooled_booted(at, at, &own, ORDINARY, (clock, &[]), beside)
}

/// The pooled machine built in `at`, its start asking the attack round as
/// well (decision 0152, amended 2026-12-25): the server's effect test of the
/// attacks, a pool's filling among them -- every claim it makes about itself
/// held, each attack of the round made and held. On a start of its own, so
/// that no reading of the machine's memory meets what the round leaves
/// (measurement 0240, amended 2026-12-26).
///
/// # Panics
///
/// Where the machine does not boot, root does not log in, a claim or an
/// attack fails, or the round was not made.
pub(crate) fn withstands_the_attack_round(at: &Path) {
    let own = pooled_built(at);
    let (_machine, _, _, said) = pooled_booted(
        at,
        at,
        &own,
        ORDINARY,
        (None, &[atomos_testkit::qemu::attacked()]),
        &[],
    );
    every_claim_it_makes_about_itself(&said, &[], 20);
    every_attack_made(&said);
}

/// The pooled machine built in `at` ([`pooled_built`]) started as
/// [`started_in`] starts it, its clock and what it is handed as `started`,
/// `beside` the disks beside its own, once every claim it makes about
/// itself held and root logs in: the machine, the port its SSH is reached
/// at, root's key, and what it said.
fn pooled_booted(
    at: &Path,
    workspace: &Path,
    own: &str,
    shape: Shape,
    started: (Option<&machine::Moment>, &[machine::Credential]),
    beside: &[Disk],
) -> (Machine, u16, PathBuf, String) {
    let (machine, port) = started_in(at, workspace, own, shape, started, beside);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root, said)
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
    pooled_built_in(at, &[], None)
}

/// [`pooled_built`], its test image laying `laid` over its root at boot
/// where there is anything to lay ([`laying`]): what a test sets aside of
/// the image for itself, at every start.
pub(crate) fn pooled_built_laying(at: &Path, laid: &[atomos_test_image::fitting::Laid]) -> String {
    pooled_built_in(at, laid, None)
}

/// [`pooled_built_laying`], in `form`'s form where one is given.
fn pooled_built_in(
    at: &Path,
    laid: &[atomos_test_image::fitting::Laid],
    form: Option<&crate::common::fixtures::Form>,
) -> String {
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| {
        match form.and_then(|form| form.machine) {
            Some((_, change)) => change(&fixture),
            None => fixture,
        }
    });
    if let Some(change) = form.and_then(|form| form.project) {
        let file = at.join(atomos_config::project::FILE);
        let declared = std::fs::read_to_string(&file).expect("the project");
        std::fs::write(&file, change(&declared)).expect("the project, changed");
    }
    admitted(at.as_os_str());
    if let Some(form) = form {
        crate::common::administrator::acknowledging(at, "pooled.atomos.yaml", form.acknowledges);
    }
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    if !laid.is_empty() {
        laying(at, &configuration, laid);
    }
    vault_secret(at, "passphrase_pooled")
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
    started_in(at, workspace, own, shape, (clock, &[]), &[])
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
    started_in(at, workspace, own, ORDINARY, started, &[])
}

/// The pooled machine built in `at` started in `shape`, its real-time clock
/// starting at `clock` where one is given and `handed` handed to it beside
/// its passphrase `own`, `beside` the disks beside its own.
fn started_in(
    at: &Path,
    workspace: &Path,
    own: &str,
    shape: Shape,
    (clock, handed): (Option<&machine::Moment>, &[machine::Credential]),
    beside: &[Disk],
) -> (Machine, u16) {
    with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            workspace,
            // On the floor of its image: a plane's, where its project is
            // managed -- as a project offering a service of its own is.
            &on_what_it_needs(
                at,
                machine::Machine {
                    processors: std::num::NonZeroU32::new(shape.processors)
                        .expect("a machine has a processor"),
                    memory: atomos_qemu::machine::mebibytes(shape.mebibytes),
                    clock: clock.cloned(),
                    disks: std::iter::once(booted_from(&started_from(at)))
                        .chain(beside.iter().cloned())
                        .collect(),
                    cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
                    // Beside its passphrase, the image's key the stand-in for
                    // atomos Setup installs its vault with at the first start
                    // (D-20261224-0120).
                    credentials: [credential("atomos.vault", own), setup_credential(at, own)]
                        .into_iter()
                        .chain(handed.iter().cloned())
                        .collect(),
                    ports: vec![asked(workspace)],
                    // The TPM as it was left, in `at`: started where both are.
                    tpm: described(at).tpm,
                    directory: enclosing(&[at, workspace]),
                    ..described(workspace)
                },
            ),
        )
    })
}

/// How large each disk is that the binding's tests on pools of their own
/// are handed (`atomos-zfs`'s `tests/pooled.rs`), beside the pooled
/// machine's own: five of 4 GiB, so that a pool on one keeps a history of
/// more than the 1 MiB libzfs reads at a time (a thousandth of the pool);
/// and one of 32 MiB, below the 64 MiB ZFS takes a device of at the least.
/// Sparse on the host, which holds only what is written.
const SCRATCH_BYTES: [u64; 6] = [4 << 30, 4 << 30, 4 << 30, 4 << 30, 4 << 30, 32 << 20];

/// The disks the binding's tests may destroy, made in `at`: raw files,
/// each on virtio with a serial of its own, by which the machine names it
/// ([`scratch_named`]). Nothing of the machine's own is on them, and no
/// member's mark: atomos takes none of them.
fn scratch_disks(at: &Path) -> Vec<Disk> {
    SCRATCH_BYTES
        .iter()
        .enumerate()
        .map(|(n, bytes)| {
            let file = at.join(format!("scratch-{n}.img"));
            std::fs::File::create(&file)
                .and_then(|made| made.set_len(*bytes))
                .unwrap_or_else(|why| panic!("{}: {why}", file.display()));
            Disk {
                serial: Some(serial_number(&format!("ATOMOS-SCRATCH-{n}"))),
                ..beside(&file, Bus::Virtio, n)
            }
        })
        .collect()
}

/// Where the machine names the disks of [`scratch_disks`], a space between,
/// as the binding's tests are handed them (`ATOMOS_ZFS_SCRATCH`).
fn scratch_named() -> String {
    (0..SCRATCH_BYTES.len())
        .map(|n| format!("/dev/disk/by-id/virtio-ATOMOS-SCRATCH-{n}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A test program a machine is handed, built for the host and not run: its
/// bytes, and the variables the machine runs it with.
struct Handed {
    /// The program.
    program: Vec<u8>,
    /// `NAME=value ` for each variable it is run with: in a measured run,
    /// where it keeps its counters -- on the machine's share, as each atomos
    /// unit there does -- and nothing in any other.
    environment: String,
}

/// The test program `name` of `package`, of the target cargo's `target`
/// words name (`--lib`, `--test <name>`), built for the host by cargo and
/// not run -- in a measured run (`atomos_testkit::measured`) for measuring,
/// in the measurement's own build and environment, which the coverage stage
/// wrote there, and its cargo messages left there for the stage to read its
/// counters by; beneath `at` in any other.
fn handed_tests(at: &Path, package: &str, target: &[&str], name: &str) -> Handed {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let mut cargo_test = atomos_testkit::run::command(cargo);
    cargo_test
        .args(["test", "--locked", "--offline", "--package", package])
        .args(target)
        .args(["--no-run", "--message-format=json"])
        .current_dir(env!("CARGO_MANIFEST_DIR"));
    let measurement = atomos_testkit::measured::measurement();
    let environment = if let Some(measured) = &measurement {
        let written = std::fs::read(measured.join("environment"))
            .expect("the measurement's environment, which the coverage stage writes");
        for variable in written
            .split(|byte| *byte == 0)
            .filter(|one| !one.is_empty())
        {
            let variable = String::from_utf8_lossy(variable);
            let (key, value) = variable
                .split_once('=')
                .unwrap_or_else(|| panic!("no variable: {variable}"));
            cargo_test.env(key, value);
        }
        format!(
            "LLVM_PROFILE_FILE={}/{} ",
            atomos_engine::measured::IN_THE_SYSTEM,
            atomos_init::measurement::RECORD
        )
    } else {
        cargo_test.env("CARGO_TARGET_DIR", at.join(format!("{package}-tests")));
        String::new()
    };
    let out = cargo_test.output().expect("cargo runs");
    assert!(
        out.status.success(),
        "{package}'s tests were not built:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    if let Some(measured) = &measurement {
        let handed = measured.join("handed");
        std::fs::create_dir_all(&handed).expect("the directory of the programs handed");
        std::fs::write(
            handed.join(format!("{}-{package}-{name}.json", std::process::id())),
            &out.stdout,
        )
        .expect("cargo's messages kept for the measurement");
    }
    let built = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| atomos_json::from_str::<atomos_json::Value>(line).ok())
        .find(|message| {
            message["reason"] == "compiler-artifact"
                && message["target"]["name"] == name
                && message["profile"]["test"] == true
        })
        .and_then(|message| message["executable"].as_str().map(PathBuf::from))
        .expect("cargo names the tests' executable");
    Handed {
        program: std::fs::read(&built).expect("the tests' executable"),
        environment,
    }
}

/// The host ID `atomos-init` says the machine has, of its machine ID, as
/// it said it in `said`.
fn host_id(said: &str) -> String {
    said.lines()
        .find_map(|line| {
            let after = &line[line.find("atomos-init: the host ID is ")?..];
            after
                .strip_prefix("atomos-init: the host ID is ")?
                .split(',')
                .next()
                .map(str::to_owned)
        })
        .unwrap_or_else(|| panic!("no host ID said:\n{}", tail(said)))
}

/// The GUID of the pool `data` of the machine reached through `port` as
/// root by `root`'s key, as ZFS reads it.
fn guid_of_its_pool(port: u16, root: &Path) -> String {
    as_root(port, root, "zpool get -H -o value guid data")
        .trim()
        .to_owned()
}

/// Roadmap M19.51, the import's claim, case 2 (REQ-ZFS-10): the pooled
/// machine built in `at`, its power cut while it runs -- QEMU killed, the
/// pool imported and never exported, active under the machine's host ID --
/// starts again from the same disk and imports its own pool, of the GUID it
/// created it with, without a question and without force; its host ID is
/// the same, of the machine ID kept on its ESP, and every claim holds. And
/// before the cut, `atomos-zfs`'s own tests pass on the machine, where
/// `/dev/zfs` is ([`binding::binding_held_where_zfs_is`]).
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn imports_its_own_pool_after_its_power_is_cut(at: &Path) {
    let (machine, port, root, said) = started_on_its_pool_beside(at, None, &scratch_disks(at));
    every_claim_it_makes_about_itself(&said, &[], 20);
    created_on_its_member(&said, "data", &output(at, "img"), "/dev/vda");
    let guid = guid_of_its_pool(port, &root);
    let ours = host_id(&said);
    binding::binding_held_where_zfs_is(at, port, &root);
    // The cut: no shutdown, nothing exported -- what a machine whose power
    // goes leaves on its disks.
    drop(machine);
    let again = at.join("after-the-cut");
    std::fs::create_dir_all(&again).expect("a directory for the start after the cut");
    let own = vault_secret(at, "passphrase_pooled");
    let (machine, port) = pooled_started(at, &again, &own, ORDINARY, None);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    assert_eq!(
        host_id(&said),
        ours,
        "the machine's host ID is its own again"
    );
    every_claim_it_makes_about_itself(&said, &[], 20);
    every_pool_claim_holds(&said);
    nothing_failed_to_start(&said);
    root_logs_in(&machine, port, &root);
    assert_eq!(
        guid_of_its_pool(port, &root),
        guid,
        "the pool imported is the one the machine created"
    );
    drop(machine);
}

/// Roadmap M19.52, the import's claim, case 3 (REQ-ZFS-10): the disk of the
/// pooled machine built in `at`, its pool imported and never exported --
/// its power cut while it ran -- started as another machine: its machine
/// ID taken off its ESP, so that the start makes another and with it
/// another host ID, while the pool's GUID kept there stays. The import
/// refuses the pool at the journal's error level, naming it, its GUID and
/// the host ID that imported it last; it never forces it, the claim of the
/// pool's import fails, each mount's dependency fails with the import, and
/// the machine's mount table holds no ZFS file system. Then each act that
/// looks after the pool, asked while it is not there to look after
/// ([`acts_without_their_pool`]).
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn refuses_a_pool_another_host_left_imported(at: &Path) {
    let (machine, port, root, said) = booted_on_its_pool(at);
    let guid = guid_of_its_pool(port, &root);
    let theirs = host_id(&said);
    drop(machine);
    on_the_esp(
        &started_from(at),
        &[(
            "/usr/bin/mdel",
            vec![format!("::/{}", atomos_init::esp::ID_FILE)],
        )],
    );
    let another = at.join("another-host");
    std::fs::create_dir_all(&another).expect("a directory for the other machine's start");
    let own = vault_secret(at, "passphrase_pooled");
    let (machine, port) = pooled_started(at, &another, &own, ORDINARY, None);
    let console = machine.until(&["TESTD summary"], Timeout::Boot.duration());
    let said = plain(&console);
    assert_ne!(host_id(&said), theirs, "the machine ID was made anew");
    let refusal = format!(
        "[pool-not-imported] the pool data, {guid}, is another host's: the host of the host ID \
         {theirs} imported it last and did not export it. It is not imported -- never by force"
    );
    // At the journal's error level: in the console's error colour, which
    // systemd gives a line of that level or a worse one.
    assert!(
        console
            .lines()
            .any(|line| line.contains(AT_ERROR_LEVEL) && plain(line).contains(&refusal)),
        "the pool was not refused as another host's at the error level ({refusal}):\n{}",
        tail(&said)
    );
    assert!(
        !claim_held(&said, "storage:imported/data"),
        "the claim of the pool's import held"
    );
    let unmounted: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Dependency failed for") && line.contains("srv"))
        .collect();
    assert!(
        !unmounted.is_empty(),
        "no mount of the pool's datasets was said to have failed with its import:\n{}",
        tail(&said)
    );
    // Nothing of the pool mounted, as the machine's own mount table says:
    // no ZFS file system at all, the pool `data`'s among them.
    root_logs_in(&machine, port, &root);
    let mounted = as_root(
        port,
        &root,
        "findmnt --raw --noheadings --types zfs --output SOURCE,TARGET || true",
    );
    assert!(
        mounted.trim().is_empty(),
        "a file system of the refused pool is mounted:\n{mounted}"
    );
    acts_without_their_pool(port, &root, &guid);
    drop(machine);
}

/// What the unit `unit` of the machine reached through `port` as root by
/// `root`'s key says at the journal's error level when it is started now
/// alone -- the units it requires not started with it, so that its own act
/// runs whatever theirs did -- once it has ended, and whether it failed:
/// `script` run first. Read once journald has written all said before
/// (`journalctl --sync`): it reads a unit's lines after the unit has ended.
fn started_now(port: u16, root: &Path, script: &str, unit: &str) -> (bool, String) {
    started_between(port, root, (script, "true"), unit)
}

/// [`started_now`], `before` run first and `after` once the unit ended, in
/// the same login: what `before` changes is put back by `after` before
/// anything else is asked of the machine.
pub(crate) fn started_between(
    port: u16,
    root: &Path,
    (before, after): (&str, &str),
    unit: &str,
) -> (bool, String) {
    let said = as_root(
        port,
        root,
        &format!(
            "{before}; cursor=$(journalctl --show-cursor -n 0 -q | sed -n 's/^-- cursor: //p'); \
             if systemctl start --job-mode=ignore-requirements {unit}; then echo 'UNIT DONE'; else echo 'UNIT FAILED'; fi; \
             {after}; journalctl --sync; \
             journalctl --after-cursor=\"$cursor\" -u {unit} -p err -o cat --no-pager -q"
        ),
    );
    (said.contains("UNIT FAILED"), said)
}

/// Roadmap M0.358 on the machine whose pool `data`, of the GUID `guid`, the
/// start refused as another host's, reached through `port` as root by
/// `root`'s key: each act that looks after the pool, started by its unit
/// alone -- the scrub, the trim, the health check, the room watch and the
/// room its datasets keep -- fails while the pool is not
/// imported, saying so at the journal's error level as libzfs says why; the
/// import, asked again while a pool of its name and another GUID is
/// imported -- a namesake a person made -- refuses that pool as not the
/// one the machine created; and the room the datasets keep, asked while a
/// person imported the pool read-only to look at it, is said unkept for
/// each by ZFS's reason, the pool's being read-only, and fails, as the
/// trim of its disks does.
fn acts_without_their_pool(port: u16, root: &Path, guid: &str) {
    for (unit, opening) in [
        ("atomos-scrub-data.service", "opening the pool data: "),
        ("atomos-trim-data.service", "opening the pool data: "),
        (
            "atomos-device-errors-data.service",
            "opening the pool data: ",
        ),
        (
            "atomos-pool-room-data.service",
            "opening the dataset data: ",
        ),
        (
            "atomos-pool-reserve-data.service",
            "opening the pool data: ",
        ),
    ] {
        let (failed, said) = started_now(port, root, "true", unit);
        assert!(
            failed
                && said
                    .lines()
                    .any(|line| line.contains(opening) && line.ends_with("(EZFS_NOENT)")),
            "{unit} did not fail for the pool that is not imported:\n{said}"
        );
    }
    let (failed, said) = started_now(
        port,
        root,
        "truncate -s 128M /run/namesake && zpool create -o cachefile=none data /run/namesake",
        "atomos-pool-import-data.service",
    );
    as_root(port, root, "zpool destroy data && rm /run/namesake");
    assert!(
        failed
            && said.contains(&format!(
                "the pool data imported is not the one this machine created, {guid}: nothing \
                 kept on it is mounted"
            )),
        "the import took a namesake of another GUID:\n{said}"
    );
    let (failed, said) = started_now(
        port,
        root,
        &format!("zpool import -f -N -o readonly=on -o cachefile=none {guid} data"),
        "atomos-pool-reserve-data.service",
    );
    // The trim of a disk of a pool imported read-only: refused by OpenZFS
    // for it, and said with its reason.
    let (unwritten, refusal) = started_now(port, root, "true", "atomos-trim-data.service");
    as_root(port, root, "zpool export data");
    assert!(
        unwritten
            && refusal.lines().any(|line| {
                line.contains("trimming /dev/")
                    && line.contains(" of the pool data: ")
                    && line.contains("(EZFS_POOLREADONLY)")
            }),
        "the trim of a pool imported read-only was not refused by its reason:\n{refusal}"
    );
    // Refused by the pool's being read-only, said so, never as the pool's
    // room.
    assert!(
        failed
            && said.lines().any(|line| {
                line.contains("keeps no room of its own: its reservation of ")
                    && line.ends_with("(EZFS_POOLREADONLY))")
            })
            && !said.contains("has not "),
        "the room of a pool imported read-only was not said unkept for it:\n{said}"
    );
    refused_by_what_holds_it(port, root);
}

/// A drop-in of the unit `unit` that answers its program's every call of
/// the system calls `calls` with the error `errno` (`SystemCallFilter=~`,
/// `SystemCallErrorNumber=`): a refusal of the kernel's provoked at the
/// moment the program asks, which no limit or state of the machine gives
/// at that call alone. The script that lays it, and the one that takes it
/// away.
pub(crate) fn refusing(unit: &str, calls: &str, errno: &str) -> (String, String) {
    let directory = format!("/run/systemd/system/{unit}.d");
    (
        format!(
            "mkdir -p {directory} && printf '[Service]\\nSystemCallFilter=~{calls}\\n\
             SystemCallErrorNumber={errno}\\n' > {directory}/refusing.conf && \
             systemctl daemon-reload"
        ),
        format!("rm -r {directory} && systemctl daemon-reload"),
    )
}

/// What takes `data/srv` out of the pool's record of its datasets, as a
/// script of root's: the dataset an image names for the first time, which
/// the import makes, where one the record holds is never made again.
const UNRECORDED_SRV: &str = "zfs set atomos:made=\"$(\
     zfs get -H -o value atomos:made data | sed 's| data/srv=made||'\
     )\" data";

/// Roadmap M0.358 on the machine of [`acts_without_their_pool`], reached
/// through `port` as root by `root`'s key, its pool still another host's:
/// what holds each act up, provoked as it asks, said at the journal's
/// error level and failing its unit -- the creation that cannot hold a
/// stop off, no descriptor left for its signalfd (`EMFILE`, a filter of
/// its system calls: the loader takes the descriptor a lowered
/// `RLIMIT_NOFILE` would leave); the import without a watch over `/dev`,
/// root's inotify instances lowered to one, which systemd holds; the pool
/// taken over by a person, exported and its disk made read-only, refused
/// by ZFS's reason; imported, the dataset it makes refused for want of
/// room, a reservation holding every byte the pool has left -- a dataset
/// its record no longer holds, as one an image names for the first time:
/// one it holds is never made again (M19.68).
fn refused_by_what_holds_it(port: u16, root: &Path) {
    let create = "atomos-pool-create-data.service";
    let (lay, take) = refusing(create, "signalfd signalfd4", "EMFILE");
    let (failed, said) = started_between(
        port,
        root,
        (&format!("systemctl stop {create} && {lay}"), &take),
        create,
    );
    assert!(
        failed
            && said.lines().any(|line| {
                line.contains(
                    "the pool is not created: a stop could not be held off while it would be (",
                ) && line.contains("Too many open files")
            }),
        "the creation held a stop off without a descriptor for it:\n{said}"
    );
    let import = "atomos-pool-import-data.service";
    let (failed, said) = started_between(
        port,
        root,
        (
            "instances=$(sysctl -n fs.inotify.max_user_instances) && \
             sysctl -q -w fs.inotify.max_user_instances=1",
            "sysctl -q -w fs.inotify.max_user_instances=\"$instances\"",
        ),
        import,
    );
    assert!(
        failed
            && said.contains(
                "the disks that come and go in /dev are not watched (Too many open files (os \
                 error 24))"
            ),
        "the import did without a watch over /dev:\n{said}"
    );
    let (failed, said) = started_between(
        port,
        root,
        (
            "zpool import -f -N -o cachefile=none data && zpool export data && \
             member=$(blkid --match-token TYPE=zfs_member --output device) && \
             blockdev --setro \"$member\"",
            "blockdev --setrw \"$member\"",
        ),
        import,
    );
    assert!(
        failed
            && said.contains(
                "the pool data is not imported: nothing kept on it is mounted (importing the pool \
                 data: permission denied (EZFS_PERM))"
            ),
        "the import of a pool on a disk made read-only was not refused by ZFS's reason:\n{said}"
    );
    let (failed, said) = started_between(
        port,
        root,
        (
            &format!(
                "systemctl start --job-mode=ignore-requirements {import} && \
                 systemctl stop {import} && zfs destroy data/srv && {UNRECORDED_SRV} && \
                 zfs create -o mountpoint=none data/held && \
                 zfs set refreservation=$(zfs get -H -p -o value available data/held) data/held"
            ),
            "zfs destroy data/held",
        ),
        import,
    );
    assert!(
        failed
            && said.contains(
                "data/srv is not made: nothing is mounted from it (making the dataset data/srv: \
                 No space left on device (os error 28))"
            ),
        "the import made a dataset with no room for it:\n{said}"
    );
}

/// Roadmap M0.358 on the machine with an encrypted pool `data`, reached
/// through `port` as root by `root`'s key, its dataset `data/home` given
/// its key by the pool's key unit: the key unit asked again once the
/// dataset's key was let go loads it again; asked once a person
/// changed the dataset's key and unloaded it -- the key the unit holds no
/// longer the dataset's -- fails, said at the journal's error level by the
/// kernel's reason; and asked once the dataset was destroyed and taken out
/// of the pool's record -- as one an image names for the first time: one
/// the record holds is never made again (M19.68) -- while a reservation
/// holds every byte the pool has left, the dataset it makes with its key
/// refused for want of room. The key unit stopped first, which stops what
/// stands on it.
pub(crate) fn refuses_a_key_that_is_not_the_dataset_s(port: u16, root: &Path) {
    let key = "atomos-pool-key-data.service";
    let (failed, said) = started_between(
        port,
        root,
        (
            &format!(
                "systemctl stop {key} && {{ ! mountpoint -q /srv/home || umount /srv/home; }} && \
                 zfs unload-key data/home && \
                 zfs get -H -o value keystatus data/home | sed 's/^/LET GO /'"
            ),
            "zfs get -H -o value keystatus data/home | sed 's/^/KEY /'",
        ),
        key,
    );
    assert!(
        !failed
            && said.lines().any(|line| line == "LET GO unavailable")
            && said.lines().any(|line| line == "KEY available"),
        "the key unit asked again did not load the key it holds into its dataset:\n{said}"
    );
    let (failed, said) = started_between(
        port,
        root,
        (
            &format!(
                "systemctl stop {key} && {{ ! mountpoint -q /srv/home || umount /srv/home; }} && \
                 head -c 32 /dev/urandom > /run/another-key && \
                 zfs change-key -o keyformat=raw -o keylocation=file:///run/another-key data/home && \
                 zfs unload-key data/home && rm /run/another-key"
            ),
            "true",
        ),
        key,
    );
    assert!(
        failed
            && said.lines().any(|line| line
                .contains("loading the key of data/home: Permission denied (os error 13)")),
        "the key unit loaded a key that is not the dataset's:\n{said}"
    );
    let (failed, said) = started_between(
        port,
        root,
        (
            "zfs destroy data/home && zfs set atomos:made=\"$(zfs get -H -o value \
             atomos:made data | sed 's| data/home=made||')\" data && \
             zfs create -o mountpoint=none data/held && \
             zfs set refreservation=$(zfs get -H -p -o value available data/held) data/held",
            "zfs destroy data/held",
        ),
        key,
    );
    assert!(
        failed
            && said.lines().any(|line| line
                .contains("making the dataset data/home: No space left on device (os error 28)")),
        "the key unit made a dataset with no room for it:\n{said}"
    );
}

/// Where a machine keeps the GUID of each pool it created, on its ESP as
/// mtools names it (`atomos_pools_model::record::FILE` under `/efi`).
const RECORD_ON_THE_ESP: &str = "::/EFI/atomos/pools.id";

/// The member the creating line in `said` names: its last word.
fn member_created_on(said: &str) -> String {
    said.lines()
        .filter_map(|line| line.split_once("[pool-creating] creating the pool data on "))
        .filter_map(|(_, words)| words.split_whitespace().next_back())
        .next_back()
        .unwrap_or_else(|| panic!("no pool was created:\n{}", tail(said)))
        .to_owned()
}

/// Roadmap M0.358 and Q-370: the pooled machine built in `at`, its ESP
/// keeping the GUIDs of its pools in a record it cannot write -- an empty
/// `pools.id` marked read-only, which the creating unit, holding no right to
/// override permissions, opens to read alone. Its first start creates the
/// pool and, its GUID not kept, lets it go, failing the unit at the
/// journal's error level; asked again by its unit once a person took the
/// pool's name for a pool of their own and wrote noughts over the four
/// places of the member's labels -- `zpool labelclear` leaves what the
/// creation takes for something else, never written over --
/// the creation is refused by ZFS for the name, said at the error level, and
/// nothing is kept on the member; asked without the namesake while the
/// member's disk says a physical block of none, it is refused naming the
/// file of sysfs that says it, at the error level; asked once more, the
/// disk saying its own again, it creates the pool and lets it go again.
/// The record made writable while the machine is off, the next start
/// keeps the GUID of the pool its start before made, as this machine's,
/// says so, never creates it again, imports it, and every claim holds.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn keeps_at_the_next_start_a_pool_whose_guid_it_could_not_keep(at: &Path) {
    let own = pooled_built(at);
    let empty = at.join("pools.id");
    std::fs::write(&empty, b"").expect("an empty record");
    on_the_esp(
        &started_from(at),
        &[
            (
                "/usr/bin/mcopy",
                vec![empty.display().to_string(), RECORD_ON_THE_ESP.to_owned()],
            ),
            (
                "/usr/bin/mattrib",
                vec!["+r".to_owned(), RECORD_ON_THE_ESP.to_owned()],
            ),
        ],
    );
    let unkept = at.join("unkept");
    std::fs::create_dir_all(&unkept).expect("a directory for the first start");
    let (mut machine, port) = pooled_started(at, &unkept, &own, ORDINARY, None);
    let console = machine.until(&["TESTD summary"], Timeout::Boot.duration());
    let said = plain(&console);
    let member = member_created_on(&said);
    let let_go = "the pool data is created, and let go: its GUID is not kept, which the next \
                  start keeps (";
    assert!(
        console.lines().any(|line| line.contains(AT_ERROR_LEVEL)
            && plain(line).contains(let_go)
            && plain(line).contains("pools.id")),
        "the pool whose GUID was not kept was not let go at the error level:\n{}",
        tail(&said)
    );
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    let (failed, refused) = started_now(
        port,
        &root,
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
    as_root(port, &root, "zpool destroy data && rm /run/namesake");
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
    let (failed, unread) = started_between(
        port,
        &root,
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
    let (failed, again) = started_now(port, &root, "true", "atomos-pool-create-data.service");
    assert!(
        failed && again.contains(let_go),
        "the creation asked again did not create the pool and let it go:\n{again}"
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    on_the_esp(
        &started_from(at),
        &[(
            "/usr/bin/mattrib",
            vec!["-r".to_owned(), RECORD_ON_THE_ESP.to_owned()],
        )],
    );
    let kept = at.join("kept");
    std::fs::create_dir_all(&kept).expect("a directory for the next start");
    let (machine, port) = pooled_started(at, &kept, &own, ORDINARY, None);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    assert!(
        said.contains("[pool-guid-kept-late] the pool data, ")
            && said.contains(
                "was created at a start that ended before its GUID was kept: it is kept now, as \
                 this machine's"
            )
            && !said.contains("creating the pool data on"),
        "the next start did not keep the pool made before as this machine's:\n{}",
        tail(&said)
    );
    it_handed_over(&said);
    every_claim_it_makes_about_itself(&said, &[], 20);
    every_pool_claim_holds(&said);
    nothing_failed_to_start(&said);
    root_logs_in(&machine, port, &root);
    assert_eq!(
        as_root(port, &root, "cat /efi/EFI/atomos/pools.id")
            .lines()
            .filter(|line| line.starts_with("data "))
            .count(),
        1,
        "the GUID is not kept once"
    );
    drop(machine);
}

/// What systemd's console writes before a line of the journal's error
/// level, or a worse one: bold red (`ANSI_HIGHLIGHT_RED`).
const AT_ERROR_LEVEL: &str = "\u{1b}[0;1;31m";

/// The lines of `console` said at the error level ([`AT_ERROR_LEVEL`]):
/// each in its colour but systemd's note of a job still running, whose
/// spinner is drawn in the same colour with nothing said at any level --
/// what a creation slowed past systemd's few seconds shows.
fn at_the_error_level(console: &str) -> Vec<&str> {
    console
        .lines()
        .filter(|line| line.contains(AT_ERROR_LEVEL))
        .filter(|line| {
            let line = plain(line);
            !(line.contains("] Job ") && line.contains(" running ("))
        })
        .collect()
}

#[test]
fn a_job_still_running_is_said_at_no_level_and_an_error_is_at_the_error_level() {
    // A pooled machine's console as a stage-3 capture has it (2026-12-23,
    // backup-checked): systemd's spinner over a job still running, then a
    // line of the journal's error level, forwarded.
    let spinner = "\u{1b}M\r\r\u{1b}[K[\u{1b}[0;1;31m*\u{1b}[0m\u{1b}[0;31m*    \u{1b}[0m] \
                   Job atomos-pool-create-data.service/start running (4s / 3min 1s)\r\r";
    let erred = "[   11.101674] atomos-keyring[525]: \u{1b}[0;1;31matomos-keyring: the runtime \
                 vault at /var/lib/atomos-keyring/vault/vault: Permission denied (os error \
                 13)\u{1b}[0m";
    let console = format!("{spinner}\n[   11.1] systemd[1]: Started a unit.\r\n{erred}\r\n");
    assert_eq!(at_the_error_level(&console), [erred]);
}

/// What the kernel says as the machine starts again, once systemd has
/// stopped everything for a reboot.
pub(crate) const RESTARTING: &str = "reboot: Restarting system";

/// What the creating unit says where a stop came while the pool was made.
const WAITED: &str = "the stop asked while it was created waited for it";

/// The pace, in bytes a second, the pooled machine's disk is written at
/// while its pool is made in M19.58: `zpool_create()` writes some MiB --
/// its labels, uberblocks and first transactions -- done in about 160 ms
/// at the disk's own pace, measured on a build VM (2026-12-24), less than
/// the moment a stop takes from the console's line to the unit. At this
/// pace the creation takes seconds, well within its unit's stop timeout:
/// the pace from the first start on, until the creation is said.
const SLOWED: u64 = 512 * 1024;

/// The pace the disk is written at from the line saying the creation --
/// said once what comes before it is flushed, so nothing before is held --
/// until the stop is said to reach the unit: a byte a second, so that the
/// creation cannot end before -- it waits for the stop as an event, never
/// for a window the machine's speed decides (red twice where its programs
/// were measured, the stop arriving after the creation had ended).
const HELD: u64 = 1;

/// What the console shows of the creating unit's stop once its job runs, the
/// unit sent its `SIGTERM` as the job began: systemd says no "Stopping" line
/// of a unit stopped while it still starts, only the running job's status,
/// a few seconds in.
const CREATE_STOPPING: &str = "Job atomos-pool-create-data.service/stop running";

/// The machine's boot disk, the pool's member on it, written at no more than
/// `bytes_per_second` -- reads at their own pace -- or at its own pace again
/// where it is 0: QEMU's own throttle on the drive (`block_set_io_throttle`),
/// a disk slower than a build VM's, nothing changed in the machine.
///
/// # Panics
///
/// Where QEMU cannot be asked, or refuses.
fn writes_limited(machine: &Machine, bytes_per_second: u64) {
    machine
        .monitor()
        .and_then(|mut qmp| {
            qmp.execute(&format!(
                r#"{{"execute":"block_set_io_throttle","arguments":{{"device":"disk0","bps":0,"bps_rd":0,"bps_wr":{bytes_per_second},"iops":0,"iops_rd":0,"iops_wr":0}}}}"#
            ))
        })
        .unwrap_or_else(|why| panic!("the disk's writes limited to {bytes_per_second}: {why}"));
}

/// Roadmap M19.58: the pooled machine built in `at`, told Ctrl-Alt-Del at
/// its console the moment its first start says it creates the pool -- which
/// the kernel hands to systemd at once, which starts the reboot, a stop of
/// the creating unit, while the pool is made: the line is in the journal
/// before the creation, and the disk's writes are slowed ([`SLOWED`]) and,
/// from that line, held ([`HELD`]) until the stop is said to reach the unit,
/// so that the creation cannot end before the stop arrives, however slowly
/// the machine says what it does -- stops with nothing said at the error
/// level and no unit failed, the stop taken either way systemd 257 takes it
/// ([`UnitStop::ended`], roadmap M24.79): waited for, said at the info level,
/// or a kill; the pool's import, still to start, is cancelled rather
/// than started with the ESP its GUID is kept on unmounted (the early
/// services' shutdown pair). It starts again, hands over, and imports the
/// pool whole -- made by that start, never created again -- or made anew
/// where the kill came before `zpool_create()` began; every claim holds, and the
/// pool is given each property and feature `zpool create` of the same
/// release gives one under the same options.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn its_pool_created_during_a_stop_is_whole_or_made_anew(at: &Path) {
    let own = pooled_built(at);
    let (machine, port) = pooled_started(at, at, &own, ORDINARY, None);
    writes_limited(&machine, SLOWED);
    let creating = "[pool-creating] creating the pool data on";
    let heard = plain(&machine.until(&[creating], Timeout::Boot.duration()));
    writes_limited(&machine, HELD);
    assert!(
        heard.contains(creating),
        "the first start did not create its pool:\n{}",
        tail(&heard)
    );
    machine
        .press_together(&["ctrl", "alt", "delete"])
        .unwrap_or_else(|why| panic!("Ctrl-Alt-Del: {why}"));
    // The disk at its own pace again once the stop has reached the unit --
    // or the creation ended without one, which the assertions below say --
    // so the creation goes on to its end, and the start after is an
    // ordinary one.
    let _ = machine.until_any(
        &[
            CREATE_STOPPING,
            "atomos-pool-create-data.service: Deactivated",
            RESTARTING,
        ],
        Timeout::Boot.duration(),
    );
    writes_limited(&machine, 0);
    let said = machine.until(&["TESTD summary"], Timeout::Boot.duration() * 2);
    let Some((first, _)) = said.split_once(RESTARTING) else {
        panic!("the reboot asked was not done:\n{}", tail(&plain(&said)));
    };
    let erred = at_the_error_level(first);
    assert!(
        erred.is_empty(),
        "the stopped start said something at the error level:\n{}",
        erred.join("\n")
    );
    let (first, said) = (plain(first), plain(&said));
    nothing_failed_to_start(&said);
    // The creating line is in the journal before `zpool_create` is asked
    // (each line said as it is said), so the stop comes while the pool is
    // made: waited for, or, where Debian's systemd 257 took the creation for
    // none of its children, killed at once (roadmap M24.79) -- a cut the
    // next start finishes, never both ways: the pool found kept, or kept
    // late, or created anew where `zpool_create()` never began.
    let stop = UnitStop::of("atomos-pool-create-data.service", "atomos-pools", &first);
    let said_it = stop.ended(Some(WAITED)) == Ended::Said;
    let (_, again) = said.split_once(RESTARTING).unwrap_or_default();
    let late = again.contains("[pool-guid-kept-late] ");
    let anew = again.contains(creating);
    assert!(
        !(late && anew) && !(said_it && (late || anew)),
        "the creation, its stop said: {said_it}, kept late: {late}, created anew: {anew}:\n{}",
        tail(again)
    );
    it_handed_over(again);
    every_claim_it_makes_about_itself(again, &[], 20);
    every_pool_claim_holds(again);
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    // What `zpool create` gives a pool that libzfs does not -- its features,
    // which a pool without refuses even lz4 -- is given ours too: a pool
    // made by `zpool create` of the same release under the same options,
    // the feature set of the series among them, on a file of the pool's, is
    // given each property and feature alike.
    as_root(
        port,
        &root,
        "truncate -s 128M /srv/by-zpool && zpool create -o ashift=12 -o cachefile=none \
         -o compatibility=openzfs-2.4 by-zpool /srv/by-zpool",
    );
    let theirs = given(port, &root, "by-zpool");
    as_root(port, &root, "zpool destroy by-zpool && rm /srv/by-zpool");
    assert_eq!(
        given(port, &root, "data"),
        theirs,
        "the pool is given other properties or features than `zpool create` gives"
    );
    drop(machine);
}

/// The properties and features the pool `pool` of the machine reached
/// through `port` as root by `root`'s key is given, as `zpool get` says
/// them: each but the read-only ones, whose source is `-`, as
/// `<property>=<value>`, a feature in use counted as enabled.
fn given(port: u16, root: &Path, pool: &str) -> Vec<String> {
    as_root(
        port,
        root,
        &format!("zpool get -H -o property,value,source all {pool}"),
    )
    .lines()
    .filter_map(|line| {
        let mut fields = line.split('\t');
        let (property, value) = (fields.next()?, fields.next()?);
        let given = fields.next()? != "-";
        let value = if value == "active" { "enabled" } else { value };
        given.then(|| format!("{property}={value}"))
    })
    .collect()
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
    // An ordinary start: the attack round is its own test's
    // ([`withstands_the_attack_round`], measurement 0240).
    let (mut machine, port, root, said) = booted_on_its_pool(at);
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
    holds_its_series_feature_set(port, &root);
    // What each part of it held at most, once every claim was answered,
    // within what the requirements count it by (measurement 0240).
    let held = every_part_held_within_its_share(
        &mut machine,
        "pooled",
        &[THE_REST, NFTABLES, ZED, POOL, JOURNAL, KEYRING, UPDATER],
        its_uki(&output(at, "manifest.json")),
    );
    // The ARC's floor OpenZFS set is the one the requirements derive.
    let arc: std::collections::BTreeMap<&str, u64> = held.of("arc").collect();
    let (floor, whole) = (arc.get("c_min"), arc.get("memory_all_bytes"));
    assert_eq!(
        floor.copied(),
        whole.map(|whole| ARC_FLOOR.of(*whole)),
        "the ARC's floor: {arc:?}"
    );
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

/// The test program of the target `target` of the crate `package`, built
/// for the host by cargo beneath `at` and not run: its bytes, to be handed
/// to a machine.
pub(crate) fn a_crate_s_tests(at: &Path, package: &str, target: &str) -> Vec<u8> {
    tests_built(at, package, &["--test", target], target)
}

/// The test program of the library of the crate `package` -- its unit
/// tests -- built as [`a_crate_s_tests`] builds a target's.
pub(crate) fn a_crate_s_library_tests(at: &Path, package: &str) -> Vec<u8> {
    tests_built(at, package, &["--lib"], &package.replace('-', "_"))
}

/// The test program cargo builds of the crate `package` for `which` -- a
/// target's words or the library's -- named `target` in cargo's messages.
fn tests_built(at: &Path, package: &str, which: &[&str], target: &str) -> Vec<u8> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let out = atomos_testkit::run::command(cargo)
        .args(["test", "--locked", "--offline", "--package", package])
        .args(which)
        .args(["--no-run", "--message-format=json"])
        .env("CARGO_TARGET_DIR", at.join(format!("{package}-tests")))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo runs");
    assert!(
        out.status.success(),
        "the {target} tests were not built:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let built = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| atomos_json::from_str::<atomos_json::Value>(line).ok())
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

/// The test of atomos-syscall-process's replacement that moves a directory
/// by the fallback of a file system without `RENAME_NOREPLACE` while
/// another writer takes its place, and fills the one the fallback made.
const TAKEN_BETWEEN: &str =
    "replacement::tests::a_name_taken_between_the_fallbacks_calls_is_refused";

/// A move refused where another writer took its place, as a person's
/// replace sees it, on OpenZFS: the test of atomos-syscall-process that
/// holds it -- the fallback's rename onto the directory it made, filled
/// meanwhile, said as a name taken whether the file system answers EEXIST
/// or ENOTEMPTY -- built for the host and handed to the pooled machine,
/// run by root with its temporary directory on a dataset of its own below
/// the pool's root, made there and destroyed again. Atomos's own data lies
/// on OpenZFS; the build hosts' disks hold XFS and tmpfs.
pub(crate) fn a_move_s_place_taken_between_is_refused_on_openzfs(at: &Path) {
    let tests = a_crate_s_library_tests(at, "atomos-syscall-process");
    let limit = Timeout::Scenario.duration().as_secs();
    let (_machine, port, root, _) = booted_on_its_pool(at);
    let (ran, said) = handed_as(
        "root",
        port,
        &root,
        &format!(
            "zfs create -o mountpoint=/root/replaced data/atomos-replaced && \
             stat -f -c 'FILE SYSTEM %T' /root/replaced && \
             cat > /root/replacement-tests && chmod 0700 /root/replacement-tests && \
             TMPDIR=/root/replaced timeout {limit} /root/replacement-tests \
             --exact {TAKEN_BETWEEN} --test-threads=1; ended=$?; \
             zfs destroy -r data/atomos-replaced; rm -f /root/replacement-tests; exit $ended"
        ),
        &tests,
    );
    assert!(
        ran && said.contains("FILE SYSTEM zfs")
            && said.contains(&format!("test {TAKEN_BETWEEN} ... ok"))
            && said.contains("test result: ok. 1 passed"),
        "the replacement's test did not pass on a dataset of the machine's pool:\n{said}"
    );
}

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
    let tests = handed_tests(
        at,
        "atomos-testkit",
        &["--test", "zfs_answers"],
        "zfs_answers",
    );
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
             chmod 0700 /root/zfs-answers && {}ATOMOS_ZFS_ANSWERS_BELOW=data \
             timeout {limit} /root/zfs-answers --exact {OPENZFS_ASKED} --test-threads=1 && \
             zfs list -H -o name -r data",
            tests.environment
        ),
        &tests.program,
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
             {}ATOMOS_ZFS_ANSWERS_BELOW=data/encrypted \
             timeout {limit} /root/zfs-answers --exact {OPENZFS_ASKED} --test-threads=1; ended=$?; \
             zfs destroy -r data/encrypted; rm -f /root/zfs-answers /root/encrypted.key; \
             exit $ended",
            tests.environment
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
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn openzfs_defects_measured(at: &Path) {
    let program = handed_tests(
        at,
        "atomos-testkit",
        &["--test", "openzfs_defects"],
        "openzfs_defects",
    )
    .program;
    let seconds: u64 = std::env::var(LOAD_SECONDS)
        .ok()
        .and_then(|seconds| seconds.parse().ok())
        .unwrap_or(600);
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
            let (machine, port, root, _) =
                pooled_booted(at, &workspace, &own, LOADED, (None, &[]), &[]);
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
        let console = machine.waiting_for(
            &format!("the load {label}'s end or a defect's line"),
            patience,
            ended_by,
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
    let (machine, port, root, said) = booted_on_its_pool(at);
    assert!(
        claim_held(&said, "storage:block_cloning_off"),
        "a copy cloned, or cloning is on:\n{}",
        tail(&said)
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
    let again = machine.waiting_for(
        "a restart and its summary",
        Timeout::Boot.duration() * 2,
        |said| {
            said.get(since..)
                .is_some_and(|own| own.contains(RESTARTING) && own.contains("TESTD summary"))
        },
    );
    let again = plain(again.get(since..).unwrap_or_default());
    assert!(
        again.contains(RESTARTING) && claim_held(&again, "storage:block_cloning_off"),
        "the reboot was not done, or cloning is on after it:\n{}",
        tail(&again)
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
    let (machine, port, root, _) = pooled_booted(at, at, &own, LOADED, (None, &[]), &[]);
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

/// The pool the journal's rooms are measured on: large enough that
/// journald's files are the largest it makes -- an eighth of what it keeps
/// at most, a tenth of the pool, and never above 128 MiB (journald.conf(5),
/// `SystemMaxFileSize=`) -- as on the flagship and every larger pool.
const AT_JOURNALD_S_LARGEST_FILES: &str = "capacity: 12GiB";

/// One round of [`journal_rooms_measured`]: the journal's room above what
/// journald fills, in MiB, or the machine's own; four processes spinning
/// beside the claim or none; a service logging 200 lines a second beside
/// it or none.
struct Round {
    room: Option<u64>,
    spinning: bool,
    logging: bool,
}

/// The rounds [`journal_rooms_measured`] asks: the machine's own room,
/// [`atomos_config::schema::journal::ROOM_LEAST`] on this pool, five times
/// quiet and three times beside four spinning processes; the margin below
/// it, 96 and 64 MiB, once each way; and
/// [`atomos_config::schema::journal::ROOM_MOST`] with a service logging
/// 200 lines a second besides, three times beside the spinning processes,
/// and the least once so.
const ROUNDS: [Round; 16] = [
    Round {
        room: None,
        spinning: false,
        logging: false,
    },
    Round {
        room: None,
        spinning: false,
        logging: false,
    },
    Round {
        room: None,
        spinning: false,
        logging: false,
    },
    Round {
        room: None,
        spinning: false,
        logging: false,
    },
    Round {
        room: None,
        spinning: false,
        logging: false,
    },
    Round {
        room: None,
        spinning: true,
        logging: false,
    },
    Round {
        room: None,
        spinning: true,
        logging: false,
    },
    Round {
        room: None,
        spinning: true,
        logging: false,
    },
    Round {
        room: Some(96),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(96),
        spinning: true,
        logging: false,
    },
    Round {
        room: Some(64),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(64),
        spinning: true,
        logging: false,
    },
    Round {
        room: Some(512),
        spinning: true,
        logging: true,
    },
    Round {
        room: Some(512),
        spinning: true,
        logging: true,
    },
    Round {
        room: Some(512),
        spinning: true,
        logging: true,
    },
    Round {
        room: None,
        spinning: true,
        logging: true,
    },
];

/// Measurement 0094's rooms proven anew where journald's files are its
/// largest (decision 0094 as amended 2026-12-25): the pooled machine built
/// in `at` on a pool of [`AT_JOURNALD_S_LARGEST_FILES`], and
/// `exhaustion:disk_fill` -- the claim as the machine derives it -- asked
/// once for each of [`ROUNDS`], the journal's reservation set by hand to
/// what journald fills and the round's room above it, and given back by
/// its unit after. Each round said as `MEASURED journal room <MiB> spinning
/// <0|1> logging <lines a second> exit <the claim's>`, then what the claim
/// printed and noted: the pool's dirt in three groups, by group and by
/// dataset, and how many journal files journald rotated.
///
/// # Panics
///
/// Where the machine does not boot, or root's script does not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn journal_rooms_measured(at: &Path) {
    let (machine, port, root, reservation) =
        measured_on_a_pool_of(at, AT_JOURNALD_S_LARGEST_FILES, ORDINARY);
    for (number, round) in ROUNDS.iter().enumerate() {
        println!(
            "{}",
            measured_round(port, &root, number, round, &reservation)
        );
    }
    println!("{}", the_machine_measured(port, &root));
    drop(machine);
}

/// The pool journald keeps its largest journal on: a tenth of it is its
/// most, 4 GiB (`SystemMaxUse=`'s cap), with room to spare.
const AT_JOURNALD_S_LARGEST_JOURNAL: &str = "capacity: 42GiB";

/// The lines [`journal_at_its_largest_measured`] floods the journal with
/// for each file size: about 256 files of a mebibyte, about 32 of eight.
const FLOODED_LINES: u32 = 600_000;

/// The rounds [`journal_at_its_largest_measured`] asks at
/// [`atomos_config::schema::journal::ROOM_LEAST`], set by hand on a pool
/// whose share would give the journal more: five quiet, three beside
/// processes spinning.
const AT_THE_LEAST: [Round; 8] = [
    Round {
        room: Some(128),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: false,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: true,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: true,
        logging: false,
    },
    Round {
        room: Some(128),
        spinning: true,
        logging: false,
    },
];

/// What journald's file size costs a reader, and the least room proven at
/// journald's largest journal (decision 0094 as amended 2026-12-25): the
/// pooled machine built in `at` on a pool of
/// [`AT_JOURNALD_S_LARGEST_JOURNAL`], with eight processors. The reader's
/// cost of journald's most of 4 GiB in 256 files of
/// [`atomos_config::schema::journal::FILE_MOST`] rather than 32 of its own
/// 128 MiB, at an eighth of the scale: journald took 900 to 3 400 lines a
/// second in a guest on a loaded build machine, so 4 GiB would take hours.
/// In a unit of the system's own: for files of 8 MiB and then of 1 MiB --
/// a drop-in of journald's in `/run`, journald started again, its archives
/// removed -- the journal flooded with [`FLOODED_LINES`] lines each other
/// than the last, its archives moved to a directory of the size's, the
/// files, bytes and entries said as `MEASURED reader size <file size>
/// files <n> bytes <n> entries <n> seconds <flood's>`; then the two
/// journals read whole by turns, five times each (`journalctl -D <dir> -b
/// -o cat`), so that the machine's load falls on both alike, each said as
/// `MEASURED reader size <file size> run <n> ns <time> load <one minute's
/// load>`; then, with the
/// image's own files again, all of the pool's space but 3 GiB held by a
/// dataset of the measurement's reservation -- a full pool as OpenZFS
/// counts it, which is where its in-flight charge refuses, so that the
/// claim's own fill, bounded to a minute, fills only the rest -- and
/// `exhaustion:disk_fill` asked in each of [`AT_THE_LEAST`] as
/// [`measured_round`] asks it.
///
/// # Panics
///
/// Where the machine does not boot, or root's script does not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn journal_at_its_largest_measured(at: &Path) {
    let (machine, port, root, reservation) =
        measured_on_a_pool_of(at, AT_JOURNALD_S_LARGEST_JOURNAL, LOADED);
    let (written, said) = handed_as(
        "root",
        port,
        &root,
        "cat > /run/atomos-measured-flood",
        b"seq \"$1\" \"$2\" | sed 's/$/ atomos-flood, a line of a service saying what it did, at some length, as services do/'\n",
    );
    assert!(written, "the flood's script was not handed over: {said}");
    let (written, said) = handed_as(
        "root",
        port,
        &root,
        "cat > /run/atomos-measured-reader",
        format!(
            "id=$(cat /etc/machine-id); mkdir -p /run/systemd/journald.conf.d \
             /var/log/journal/atomos-measured; for size in 8M 1M; do printf \
             '[Journal]\\nSystemMaxFileSize=%s\\n' \"$size\" > \
             /run/systemd/journald.conf.d/zz-atomos-measured.conf && systemctl restart \
             systemd-journald && journalctl --rotate >/dev/null && journalctl --vacuum-files=1 \
             >/dev/null 2>&1; began=$(date +%s); systemd-run --quiet --wait --collect -p \
             LogRateLimitIntervalSec=0 -p RuntimeMaxSec=2400 --unit=atomos-measured-flood bash \
             /run/atomos-measured-flood 1 {FLOODED_LINES}; flooded=$(($(date +%s) - began)); \
             journalctl --rotate >/dev/null; mkdir /var/log/journal/atomos-measured/$size && mv \
             /var/log/journal/$id/system@*.journal /var/log/journal/atomos-measured/$size/; echo \
             \"MEASURED reader size $size files $(ls /var/log/journal/atomos-measured/$size | wc -l) \
             bytes $(du -sb /var/log/journal/atomos-measured/$size | cut -f1) entries $(journalctl \
             -D /var/log/journal/atomos-measured/$size -b -q -o cat | wc -l) seconds $flooded\"; \
             done; rm /run/systemd/journald.conf.d/zz-atomos-measured.conf && systemctl restart \
             systemd-journald; for run in 1 2 3 4 5; do for size in 8M 1M; do start=$(date +%s%N); \
             journalctl -D /var/log/journal/atomos-measured/$size -b -o cat > /dev/null; \
             end=$(date +%s%N); echo \"MEASURED reader size $size run $run ns $((end - start)) \
             load $(cut -d' ' -f1 /proc/loadavg)\"; done; done\n"
        )
        .as_bytes(),
    );
    assert!(written, "the reader's script was not handed over: {said}");
    // In a unit of the system's own, not root's session, which the
    // machine's memory pressure may end under a flood (M7, 2026-12-25:
    // every session closed by the machine mid-flood).
    println!(
        "{}",
        as_root(
            port,
            &root,
            "systemd-run --quiet --wait --pipe --collect -p RuntimeMaxSec=6000 \
             --unit=atomos-measured-reader bash /run/atomos-measured-reader"
        )
    );
    println!(
        "{}",
        as_root(
            port,
            &root,
            "left=$(zfs get -Hp -o value available data) && zfs create -o \
             canmount=off -o reservation=$((left - 3 * 1073741824)) data/atomos-measured-held && \
             echo \"MEASURED held $(zfs get -Hp -o value reservation data/atomos-measured-held) \
             available $(zfs get -Hp -o value available data) journal $(zfs get -Hp -o value \
             used,reservation data/atomos-journal | tr '\\n' ' ')files $(ls /var/log/journal/*/ | wc \
             -l)\""
        )
    );
    for (number, round) in AT_THE_LEAST.iter().enumerate() {
        println!(
            "{}",
            measured_round(port, &root, number, round, &reservation)
        );
    }
    println!("{}", the_machine_measured(port, &root));
    drop(machine);
}

/// The pooled machine built in `at` with its pool of `capacity` (a line of
/// its configuration), booted in `shape`, and `exhaustion:disk_fill` --
/// the claim as the machine derives it -- handed to it as
/// `/run/atomos-measured-claim`: the machine, the port its SSH is reached
/// at, root's key, and how `sh` works out the journal's reservation for the
/// machine's journals.
fn measured_on_a_pool_of(
    at: &Path,
    capacity: &str,
    shape: Shape,
) -> (Machine, u16, PathBuf, String) {
    use atomos_config::expectations::Check;
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| {
        fixture.replace("capacity: 2GiB", capacity)
    });
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(at, "passphrase_pooled");
    let assembled = super::vm::assembled(&configuration);
    let claims = atomos_config::expectations::derive(&assembled);
    let Some(Check::Attack { argv, .. }) = claims
        .iter()
        .find(|claim| claim.id == "exhaustion:disk_fill")
        .map(|claim| &claim.check)
    else {
        panic!("the machine claims its pool's filling");
    };
    let (machine, port, root, _) = pooled_booted(at, at, &own, shape, (None, &[]), &[]);
    let (written, said) = handed_as(
        "root",
        port,
        &root,
        "cat > /run/atomos-measured-claim",
        argv.last().expect("the claim's script").as_bytes(),
    );
    assert!(written, "the claim's script was not handed over: {said}");
    let reservation =
        atomos_config::schema::storage::journal_reservation_said(assembled.journals());
    (machine, port, root, reservation)
}

/// One round of a measurement of the journal's rooms, numbered `number`:
/// the journal's room set to `round`'s by hand where it names one
/// (`reservation`, as `sh` works the machine's out), four processes
/// spinning for each processor and a service logging 200 lines a second
/// where it asks them, and the claim handed over asked; then the room given
/// back by its unit. Said as `MEASURED journal round <n> room <MiB or own>
/// reservation <bytes> spinning <0|1> logging <lines a second> exit <the
/// claim's>`, then what the claim printed and noted, journald's lines and
/// the journal's files.
fn measured_round(
    port: u16,
    root: &Path,
    number: usize,
    round: &Round,
    reservation: &str,
) -> String {
    let reserving = round.room.map_or_else(String::new, |mebibytes| {
        format!(
            "size=$(zpool get -Hp -o value size data) && {reservation} && zfs set \
             reservation=$((journal - room + {mebibytes} * 1048576)) data/atomos-journal; "
        )
    });
    let spinning = if round.spinning {
        "for i in $(seq 1 $(($(nproc) * 4))); do systemd-run --quiet --collect \
         --unit=atomos-spin-$i bash -c 'while :; do :; done'; done; "
    } else {
        ""
    };
    let logging = if round.logging {
        "systemd-run --quiet --collect --unit=atomos-logging -p LogRateLimitIntervalSec=0 \
         bash -c 'while :; do for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; \
         do echo \"atomos-logging, a line of a service saying what it did, at some length, \
         as services do\"; done; sleep 0.1; done'; "
    } else {
        ""
    };
    as_root(
        port,
        root,
        &format!(
            "since=$(date +%s); {reserving}{spinning}{logging}\
             kept=$(zfs get -Hp -o value reservation data/atomos-journal); \
             said=$(timeout 120 bash /run/atomos-measured-claim 2>&1); ended=$?; \
             systemctl stop 'atomos-spin-*' atomos-logging >/dev/null 2>&1; \
             systemctl restart atomos-pool-reserve-data; \
             echo \"MEASURED journal round {number} room {room_said} reservation $kept \
             spinning {spun} logging {lines} exit $ended\"; echo \"$said\"; \
             journalctl -t atomos-layers -o cat --since @$since; journalctl -u \
             systemd-journald -o short-monotonic --since @$since; ls -l /var/log/journal/*/ | \
             tail -n 12",
            room_said = round
                .room
                .map_or_else(|| "own".to_owned(), |room| room.to_string()),
            spun = u8::from(round.spinning),
            lines = if round.logging { 200 } else { 0 },
        ),
    )
}

/// What a measurement says of the machine it ran on, reached through
/// `port` as root by `root`'s key: its kernel, OpenZFS, processors and
/// pool, and journald's word on the journal it keeps.
fn the_machine_measured(port: u16, root: &Path) -> String {
    as_root(
        port,
        root,
        "echo \"under kernel $(uname -r) zfs $(cat /sys/module/zfs/version) processors \
         $(nproc) pool $(zpool get -Hp -o value size data)\"; journalctl -b -u \
         systemd-journald -o cat | grep 'Journal (/var/log/journal' | tail -n 3",
    )
}

/// The pooled machine the attacks are asked again on: one processor and
/// 16 GiB, the shape of the machines whose fork bomb's claim failed when it
/// was asked again after its mend (the keeper of 2026-12-25 and the router
/// of 2026-12-26).
const ATTACKED: Shape = Shape {
    processors: 1,
    mebibytes: 16_384,
};

/// Where [`attacks_asked_again_measured`] hands each attack's claim, its
/// timeout, its breaker and its mend over, in a directory of the claim's.
const ASKED_AGAIN: &str = "/run/atomos-asked";

/// One step of a round of [`attacks_asked_again_measured`], run by bash as
/// root with the attack's id, the round, whether processes spin beside it
/// (`1`) and the step: `first`, the claim asked as a boot asks it, four
/// processes spinning in the workload for each processor started before it
/// where they are asked for; `broken`, systemd's count of starts forgotten
/// and the claim's breaker run, the claim asked, then the count forgotten
/// again, its mend run and NetworkManager waited for until it finished
/// starting, as the test daemon mends (`breaking::mend`); `again`, the claim
/// asked again, and the spinning processes stopped. The daemon asks a
/// broken claim until it fails and a mended one until it holds; each step
/// here asks once. Every ask runs in a unit of its own in the daemon's
/// slice, which ends only the claim's own command where it ends, so that
/// what a claim leaves running stays beside the asks after it, as it does
/// beside the daemon, whose claims' groups are its own; the claim's exit is
/// said from inside the unit, so that an ask that never ran says none.
/// While it runs, what each process of that unit waits in is read every
/// second by bash's own words, which start no program and, while the claim
/// runs, fork no subshell either: its name and the
/// first three frames of its kernel stack; and where PID 1 or journald waits
/// for a terminal's lock (`tty_lock`), every task whose kernel stack is in a
/// terminal's, the serial driver's or the console's code, with its group,
/// state, times on and waiting for a processor (`schedstat`) and the system
/// call it is in, read up to three times, each four seconds after the last
/// ended (measurement 0484). Said as `MEASURED asked <id>
/// round <n> spinning <0|1> [breaks <exit>] <step> exit <the claim's, or
/// none> took <seconds> wall <ms> stood <ms> stolen <ms> left <processes>
/// beside <processes earlier asks left, as it began> [mends <exit>]` --
/// `wall` the time the ask took by the machine's clock, `stood` the time
/// its processor was not run, by its host or its hypervisor, which the
/// kernel's accounting of the processor's time (`/proc/stat`) lacks against
/// the clock (`/proc/uptime`), the least of every processor's, and
/// `stolen` the steal time of it the hypervisor said, all read by bash's
/// own words -- with the bounds of the tasks then --
/// the kernel's `pid_max`, systemd's `DefaultTasksMax`, the workload's
/// `pids.max` and the refusals its slice counted, and when systemd last
/// loaded its units -- and on the line after it the manager's default
/// standard streams and the controllers the workload's slice enables below
/// it; then the claim's last words, what the unit's processes waited in most
/// often, each attack's unit whose group still holds processes once the ask
/// ended, with its state and four of them at most, each with its name,
/// state, `schedstat` and kernel stack (the stopped-host run of 2026-12-29,
/// measurement 0520: a group's one process outlived its stopped unit), the
/// serial line's count of bytes sent before and after the claim,
/// the tasks read at a terminal's lock, the claim's notes in the journal,
/// systemd's refusals of a start for its rate, the kernel's lines of
/// forks refused and processes killed for memory meanwhile, and as
/// `stalled:` its lines of a processor that stood still (a soft lockup, a
/// clock's long readout interval, an RCU stall or a starved RCU thread, a
/// task blocked).
const ASKED_AGAIN_STEP: &str = r#"set -u
id=$1; round=$2; spinning=$3; step=$4
dir=/run/atomos-asked/$id; work=/sys/fs/cgroup/workload.slice
slice=$(systemctl show -P ControlGroup atomos-test.slice)
[ -n "$slice" ] || { echo "atomos-test.slice has no group"; exit 1; }
unit=atomos-asked-${id#exhaustion:}-$round-$step; group=/sys/fs/cgroup$slice/$unit.service
read -r -a timed < "$dir/timed"
[ -p "$dir/pause" ] || mkfifo -m 600 "$dir/pause"
bounds() { echo "pid_max $(cat /proc/sys/kernel/pid_max) default_tasks $(systemctl show -P DefaultTasksMax) workload_pids_max $(cat $work/pids.max 2>/dev/null) workload_refused $(awk '$1 == "max" { print $2 }' $work/pids.events 2>/dev/null) loaded $(systemctl show -P UnitsLoadTimestampMonotonic)"; }
journal=$(systemctl show -P MainPID systemd-journald.service)
serial() { local line; while read -r line; do case $line in 0:*) echo "${line#0: }"; return ;; esac; done < /proc/tty/driver/serial; }
at_the_terminal() { local pid stack; for pid in 1 "$journal"; do stack=; IFS= read -r -d '' stack < "/proc/$pid/stack"; case $stack in *tty_lock*) return 0 ;; esac; done; return 1; }
terminal() { local task stack comm state group key value times call; printf 'at %ss, the serial line: ' "$SECONDS"; serial; for task in /proc/[0-9]*/task/[0-9]*; do stack=; IFS= read -r -d '' stack < "$task/stack"; case $stack in *tty*|*uart*|*serial8250*|*console*) ;; *) continue ;; esac; comm=; read -r comm < "$task/comm"; group=; read -r group < "$task/cgroup"; state=; while read -r key value; do [ "$key" = State: ] && { state=$value; break; }; done < "$task/status"; times=; read -r times < "$task/schedstat"; call=; read -r call < "$task/syscall"; stack=${stack//"[<0>] "/}; echo "${task#/proc/} $comm [$state] ${group#0::} schedstat $times syscall ${call:-none}: ${stack//$'\n'/ }"; done; } 2>/dev/null
sampled() { local pause pid comm frames line n scans=0 next=0; exec {pause}<> "$dir/pause"; while [ -e "$dir/sampling" ]; do while read -r pid; do comm=; frames=; read -r comm < "/proc/$pid/comm"; n=0; while [ "$n" -lt 3 ] && read -r line; do frames+="${line#*] } "; n=$((n + 1)); done < "/proc/$pid/stack"; echo "$comm: ${frames:-on a processor}"; done < "$group/cgroup.procs"; if [ "$scans" -lt 3 ] && [ "$SECONDS" -ge "$next" ] && at_the_terminal; then terminal >> "$dir/$1.terminal"; scans=$((scans + 1)); next=$((SECONDS + 4)); fi; read -t 1 -u "$pause"; done 2>/dev/null; }
tick=$(( 1000 / $(getconf CLK_TCK) ))
clocked() { local uptime line lost least=; read -r uptime _ < /proc/uptime; uptime=$(( 10#${uptime/./} * 10 )); while read -r -a line; do case ${line[0]} in cpu) stolen_ms=$(( line[8] * tick )) ;; cpu[0-9]*) lost=$(( uptime - (line[1] + line[2] + line[3] + line[4] + line[5] + line[6] + line[7]) * tick )); [ -n "$least" ] && [ "$least" -le "$lost" ] || least=$lost ;; esac; done < /proc/stat; wall_ms=$uptime; stood_ms=$least; }
asked() { local began=$SECONDS sampler ended left beside wall stood stolen; beside=$(cat /sys/fs/cgroup$slice/atomos-asked-*.service/cgroup.procs 2>/dev/null | wc -l); : > "$dir/sampling"; rm -f "$dir/$1.terminal"; echo "before $(serial)" > "$dir/$1.serial"; sampled "$1" > "$dir/$1.waits" & sampler=$!; clocked; wall=$wall_ms; stood=$stood_ms; stolen=$stolen_ms; systemd-run --quiet --wait --pipe --collect --slice=atomos-test.slice --unit="$unit" -p KillMode=process bash -c '"$@"; echo "atomos-asked exit $?"' asked "${timed[@]}" bash "$dir/claim" > "$dir/$1.said" 2>&1; clocked; rm -f "$dir/sampling"; wait "$sampler"; echo "after $(serial)" >> "$dir/$1.serial"; ended=$(sed -n 's/^atomos-asked exit //p' "$dir/$1.said" | tail -n 1); left=$(cat "$group/cgroup.procs" 2>/dev/null | wc -l); echo "$1 exit ${ended:-none} took $((SECONDS - began)) wall $((wall_ms - wall)) stood $((stood_ms - stood)) stolen $((stolen_ms - stolen)) left $left beside $beside"; }
since=$(date +%s)
case $step in
first) if [ "$spinning" = 1 ]; then for i in $(seq 1 $(( $(nproc) * 4 ))); do systemd-run --quiet --collect --slice=workload.slice --unit="atomos-spin-$i" bash -c 'while :; do :; done'; done; fi; said=$(asked first) ;;
broken) systemctl reset-failed; sh "$dir/breaks" > "$dir/breaks.said" 2>&1; breaks=$?; said="breaks $breaks $(asked broken)"; systemctl reset-failed; sh "$dir/mends" > "$dir/mends.said" 2>&1; mends=$?; ! systemctl is-active --quiet NetworkManager.service || nm-online --wait-for-startup --quiet --timeout=60 || mends="$mends, NetworkManager unstarted"; said="$said mends $mends" ;;
again) said=$(asked again); systemctl stop 'atomos-spin-*' > /dev/null 2>&1 ;;
esac
echo "MEASURED asked $id round $round spinning $spinning $said $(bounds)"
echo "the manager's standard streams: $(systemctl show -P DefaultStandardOutput) $(systemctl show -P DefaultStandardError); the workload's controllers below it: $(cat $work/cgroup.subtree_control)"
echo "said: $(grep -v '^atomos-asked exit ' "$dir/$step.said" | tail -n 2 | cut -c1-3000)"
echo "left: $(while read -r pid; do read -r comm < "/proc/$pid/comm"; echo "$pid $comm"; done 2>/dev/null < "$group/cgroup.procs" | paste -sd ' ')"
for unit in "$work"/atomos-attack-*.service; do [ -s "$unit/cgroup.procs" ] || continue; echo "the attack's ${unit##*/} still holds $(wc -l < "$unit/cgroup.procs") process(es), its state $(systemctl show -P ActiveState -P SubState "${unit##*/}" | paste -sd /):"; head -n 4 "$unit/cgroup.procs" | while read -r pid; do comm=; state=; stack=; read -r comm < "/proc/$pid/comm"; state=$(sed -n 's/^State:\t//p' "/proc/$pid/status"); stack=$(head -n 6 "/proc/$pid/stack" | sed 's/^\[<0>\] //' | paste -sd ' '); echo "  $pid $comm [$state] $(cat "/proc/$pid/schedstat"): $stack"; done 2>/dev/null; done
echo "waited in, of $(wc -l < "$dir/$step.waits") readings:"; sort "$dir/$step.waits" | uniq -c | sort -rn | head -n 8 | cut -c1-300
echo "the serial line: $(paste -sd ' ' "$dir/$step.serial")"
[ ! -s "$dir/$step.terminal" ] || { echo "PID 1 or journald waited for the terminal; every task in its code:"; head -c 30000 "$dir/$step.terminal"; }
journalctl --since "@$since" -o cat -t atomos-layers | cut -c1-2000 | tail -n 12
echo "starts refused for their rate: $(journalctl --since "@$since" -o cat _PID=1 | grep -c -E 'start-limit-hit|Start request repeated too quickly')"
journalctl -k --since "@$since" -o short-monotonic | grep -E 'fork rejected|invoked oom-killer|Killed process' | head -n 12
journalctl -k --since "@$since" -o short-monotonic | grep -E 'soft lockup|Long readout interval|rcu.*(stall|starved|wakeup)|blocked for more than' | sed 's/^/stalled: /' | head -n 12
"#;

/// The environment variable that names assignments [`attacks_asked_again_measured`]
/// lays as the service manager's own environment before its rounds
/// (`ManagerEnvironment=` of systemd-system.conf(5), in a drop-in under
/// `/run`, then a reload), separated by spaces, each `NAME=value` whose
/// name is an environment variable's as systemd takes it (a letter or `_`,
/// then letters, digits and `_`) and whose value is of letters, digits, `_`,
/// `-` and `.`: the measurement of which of the manager's children open the
/// console with and without them (measurement 0484).
const MANAGER_ENVIRONMENT: &str = "ATOMOS_ASKED_AGAIN_MANAGER_ENVIRONMENT";

/// The environment variable that names how many threads
/// [`attacks_asked_again_measured`] keeps spinning on the host beside the
/// machine through its rounds, a number: a known load on the host's
/// processors, which the machine's processor shares with them, read in the
/// machine as the time it was not run (`stood`, `stolen`).
const HOST_LOAD: &str = "ATOMOS_ASKED_AGAIN_HOST_LOAD";

/// The environment variable that names a standstill of the machine
/// [`attacks_asked_again_measured`] makes in every ask that should hold, in
/// whole seconds: QEMU stopped (`SIGSTOP`) as the claim's first start in the
/// base begins -- its manager's `Started atomos-layers-spawn.service` on the
/// serial line, an event of the ask -- and continued once a timer of that
/// length expired: a host that does not run the machine while the base
/// starts a process, which no steal time shows, as the build hosts'
/// standstills of 2026-12-29 did not.
const STANDSTILL: &str = "ATOMOS_ASKED_AGAIN_STANDSTILL";

/// [`STANDSTILL`]'s value, whole seconds, more than none.
fn standstill_named(value: &str) -> Option<std::time::Duration> {
    value
        .parse()
        .ok()
        .filter(|&seconds: &u64| seconds > 0)
        .map(std::time::Duration::from_secs)
}

#[test]
fn a_standstill_is_named_by_its_length() {
    assert_eq!(
        standstill_named("25").map(|length| length.as_secs()),
        Some(25)
    );
    for refused in ["0", "", "8:25", "25s", "-1", "a"] {
        assert_eq!(standstill_named(refused), None, "{refused} taken");
    }
}

/// Whether a standstill by hand is due, given what the serial line said
/// since its ask began (`after`) and whether the ask has ended: not, where
/// the ask ended first (`Some(false)`) -- a stop then would fall on the
/// asks after it, or on nothing -- due once the base's first start is said
/// (`Some(true)`), and not known yet otherwise (`None`).
fn standstill_due(after: &str, ask_ended: bool) -> Option<bool> {
    if ask_ended {
        Some(false)
    } else if after.contains("Started atomos-layers-spawn.service") {
        Some(true)
    } else {
        None
    }
}

#[test]
fn a_standstill_is_due_at_the_base_s_start_and_never_after_its_ask() {
    // The stopped run of measurement 0520: an ask that failed at once still
    // had its wait for the start's line run its whole patience. Partitions:
    // the start said while the ask runs; nothing said yet; the ask ended,
    // with the start said or not.
    let started = "[  97.1] systemd[1]: Started atomos-layers-spawn.service - /bin/true.\n";
    assert_eq!(standstill_due(started, false), Some(true));
    assert_eq!(
        standstill_due("[  97.0] systemd[1]: Starting x\n", false),
        None
    );
    assert_eq!(standstill_due("", true), Some(false));
    assert_eq!(standstill_due(started, true), Some(false));
}

/// The machine stood still for `length` as the ask whose serial line began
/// at `from` (a byte of [`Machine::said`]) starts its first process in the
/// base: QEMU's process stopped once its manager says
/// `Started atomos-layers-spawn.service` there ([`standstill_due`]) -- not
/// at all where it says none within `patience`, or where the ask `asking`
/// ended first -- and continued as a timer of `length` expires; said as how
/// each went.
///
/// # Panics
///
/// Where QEMU's process cannot be named by a descriptor, or the timer
/// cannot be made or set -- each before QEMU is stopped.
fn stood_still(
    machine: &Machine,
    from: usize,
    (length, patience): (std::time::Duration, std::time::Duration),
    asking: &std::thread::JoinHandle<String>,
) -> String {
    use std::io::Read as _;

    use atomos_syscall::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
    use atomos_syscall::time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
        timerfd_settime,
    };
    use atomos_syscall_process::process::{Pid, Signal};
    let due = |whole: &str| standstill_due(whole.get(from..).unwrap_or(""), asking.is_finished());
    let waited = machine.try_waiting_for(patience, |whole| due(whole).is_some());
    match waited.map(|whole| due(&whole)) {
        Ok(Some(true)) => {}
        Ok(_) => return "not stopped: the ask ended before the base's start was said".to_owned(),
        Err(_) => {
            return "not stopped: the base's start was not said on the serial line".to_owned();
        }
    }
    let process = Pid::from_child(machine.pid())
        .and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok())
        .expect("QEMU's process named by a descriptor");
    let timer = timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::CLOEXEC)
        .expect("a timer for the standstill");
    // The timer set before the stop, so that nothing between the stop and
    // the continuation can panic and leave the machine stopped.
    timerfd_settime(
        &timer,
        TimerfdTimerFlags::empty(),
        &Itimerspec {
            it_interval: Timespec::from(std::time::Duration::ZERO),
            it_value: Timespec::from(length),
        },
    )
    .expect("the standstill's timer set");
    let stopped = pidfd_send_signal(&process, Signal::STOP);
    let mut expired = [0_u8; 8];
    let read = std::fs::File::from(timer).read_exact(&mut expired);
    let continued = pidfd_send_signal(&process, Signal::CONT);
    format!("{length:?}: stopped {stopped:?}, its timer {read:?}, continued {continued:?}")
}

/// What [`STANDSTILL`] and [`HOST_LOAD`] name: the standstill's length, if
/// any, and the threads to spin on the host, none where it names none.
///
/// # Panics
///
/// Where either names what it does not take.
fn host_inputs() -> (Option<std::time::Duration>, usize) {
    let standstill = std::env::var(STANDSTILL).ok().map(|value| {
        standstill_named(&value).unwrap_or_else(|| {
            panic!("{STANDSTILL} names whole seconds, more than none: {value:?}")
        })
    });
    let load: usize = std::env::var(HOST_LOAD).map_or(0, |value| {
        value
            .parse()
            .unwrap_or_else(|_| panic!("{HOST_LOAD} names a number of threads: {value:?}"))
    });
    (standstill, load)
}

/// Threads spinning on the host beside the machine, a known load, until
/// they are dropped -- at the end of the rounds or as a panic unwinds --
/// which stops and joins them.
struct Spinning {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Spinning {
    /// `threads` threads spinning.
    fn started(threads: usize) -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let threads = (0..threads)
            .map(|_| {
                let stop = std::sync::Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        std::hint::spin_loop();
                    }
                })
            })
            .collect();
        Self { stop, threads }
    }
}

impl Drop for Spinning {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for spinner in self.threads.drain(..) {
            // A spinner only loads a flag: it ends once it reads it set.
            let _ended = spinner.join();
        }
    }
}

/// Who opens a terminal while five units start, one after the other, in the
/// base: the kernel's function tracer on `tty_open` for the five starts,
/// said as `MEASURED terminal opens while five units started: <command>
/// <opens>, ...` by the name of each opener -- the manager, journald, and
/// each unit's `systemd-executor`, which runs as `/proc/self/fd/<n>` and so
/// is named by that number until it names itself after its program. Said
/// as unread where the tracer cannot be set to that one function, so that
/// it never traces every function, or where a unit did not start; the
/// tracer is set back to none however the script ends.
const TERMINAL_OPENS: &str = r#"set -u
t=/sys/kernel/tracing
unread() { echo "MEASURED terminal opens unread: $*"; exit 0; }
[ -w "$t/current_tracer" ] || unread "no tracer at $t"
trap 'echo 0 > "$t/tracing_on"; echo nop > "$t/current_tracer"; echo > "$t/set_ftrace_filter"' EXIT
echo 0 > "$t/tracing_on" && echo > "$t/trace" && echo tty_open > "$t/set_ftrace_filter" || unread "tty_open cannot be traced"
echo function > "$t/current_tracer" && echo 1 > "$t/tracing_on" || unread "the function tracer did not start"
started=0
for i in 1 2 3 4 5; do systemd-run --quiet --wait --collect --slice=base-agent.slice /bin/true && started=$((started + 1)); done
echo 0 > "$t/tracing_on"
[ "$started" = 5 ] || unread "$started of five units started"
opened=$(awk '$0 ~ / tty_open / { name = $1; sub(/-[0-9]+$/, "", name); n[name]++ } END { for (name in n) printf "%s %d, ", name, n[name] }' "$t/trace")
echo "MEASURED terminal opens while five units started: ${opened%, }"
"#;

/// The exhaustion attacks `attacks`, each by its id after `exhaustion:`,
/// asked again after their mend as the breaking round breaks and mends them,
/// each ask made once, `rounds` times each in one boot of the pooled
/// machine built in `at` at the shape [`ATTACKED`]: in each round, the claim
/// asked, broken and asked, mended and asked again ([`ASKED_AGAIN_STEP`]),
/// the first half of the rounds quiet and the rest beside processes
/// spinning in the workload. Before the rounds, the service manager's own
/// environment laid where [`MANAGER_ENVIRONMENT`] names it, and who opens a
/// terminal while five units start ([`TERMINAL_OPENS`]). Through the rounds,
/// threads spinning on the host beside the machine where [`HOST_LOAD`]
/// names them, and in each ask that should hold the machine stood still
/// where [`STANDSTILL`] names a length ([`stood_still`]). Each step printed
/// as it says it, and the machine ([`the_machine_measured`]).
///
/// # Panics
///
/// Where the machine does not boot, root's script does not run, the
/// manager's environment named is not of assignments or is not laid, an attack
/// is not claimed with a breaker of commands, or, once every round was
/// asked, a claim did not hold asked or asked again, or held broken, or its
/// breaker or its mend failed -- each named with its round.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn attacks_asked_again_measured(at: &Path, attacks: &[&str], rounds: usize) {
    use atomos_config::expectations::{Breaker, Check};
    // Built after the project is laid, which a second laying would take its
    // administrator from again.
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture);
    let own = pooled_built(at);
    let claims = atomos_config::expectations::derive(&super::vm::assembled(&configuration));
    let (machine, port, root, _) = pooled_booted(at, at, &own, ATTACKED, (None, &[]), &[]);
    let (written, said) = handed_as(
        "root",
        port,
        &root,
        &format!("mkdir -p {ASKED_AGAIN} && cat > {ASKED_AGAIN}/step"),
        ASKED_AGAIN_STEP.as_bytes(),
    );
    assert!(written, "the step's script was not handed over: {said}");
    if let Ok(assignments) = std::env::var(MANAGER_ENVIRONMENT) {
        let laid = manager_environment_laid(port, &root, &assignments);
        println!("MEASURED the manager's environment laid: {laid}");
    }
    println!("{}", as_root(port, &root, TERMINAL_OPENS));
    for attack in attacks {
        let id = format!("exhaustion:{attack}");
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("the machine claims {id}"));
        let (Check::Attack { argv, .. }, Breaker::Commands { breaks, mends }) =
            (&claim.check, &claim.breaker)
        else {
            panic!("{id} is an attack broken by commands");
        };
        let [timeout, killed_after, seconds, shell, command, script] = argv.as_slice() else {
            panic!("{id} runs as timeout's bash: {argv:?}");
        };
        assert_eq!(
            (shell.as_str(), command.as_str()),
            ("bash", "-c"),
            "{id} runs as timeout's bash"
        );
        for (file, content) in [
            ("claim", script.clone()),
            ("timed", format!("{timeout} {killed_after} {seconds}\n")),
            ("breaks", breaks.clone()),
            ("mends", mends.clone()),
        ] {
            let (written, said) = handed_as(
                "root",
                port,
                &root,
                &format!("mkdir -p {ASKED_AGAIN}/{id} && cat > {ASKED_AGAIN}/{id}/{file}"),
                content.as_bytes(),
            );
            assert!(written, "{id}'s {file} was not handed over: {said}");
        }
    }
    let (standstill, load) = host_inputs();
    let spinners = Spinning::started(load);
    println!(
        "MEASURED the host: {load} threads spinning beside the machine on {} processors; \
         standstill by hand {standstill:?}",
        std::thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get)
    );
    let mut unheld = Vec::new();
    for attack in attacks {
        let id = format!("exhaustion:{attack}");
        for round in 0..rounds {
            let spinning = u8::from(round >= rounds / 2);
            for step in ["first", "broken", "again"] {
                let script = format!("bash {ASKED_AGAIN}/step {id} {round} {spinning} {step}");
                let said = asked_standing(
                    (&machine, port, &root),
                    script,
                    standstill.filter(|_| step != "broken"),
                );
                println!("{said}");
                let measured = said
                    .lines()
                    .find(|line| line.starts_with("MEASURED asked "))
                    .unwrap_or_default();
                if !as_it_should(measured, step) {
                    unheld.push(format!("{id} round {round}: {measured}"));
                }
            }
        }
    }
    drop(spinners);
    println!("{}", the_machine_measured(port, &root));
    drop(machine);
    assert!(
        unheld.is_empty(),
        "of {} rounds, these did not go as a breaking round's should:\n{}",
        rounds * attacks.len(),
        unheld.join("\n")
    );
}

/// What root's `script` says asked of the machine at `port` with `root`'s
/// key, the machine stood still `standstill` long once the base's start was
/// asked where one is named ([`stood_still`], said as it measured).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn asked_standing(
    (machine, port, root): (&Machine, u16, &Path),
    script: String,
    standstill: Option<std::time::Duration>,
) -> String {
    let Some(length) = standstill else {
        return as_root(port, root, &script);
    };
    let from = machine.said().len();
    let key = root.to_path_buf();
    let asking = std::thread::spawn(move || as_root(port, &key, &script));
    let stood = stood_still(machine, from, (length, Timeout::Boot.duration()), &asking);
    println!("MEASURED stood still by hand: {stood}");
    asking.join().expect("the ask's thread ended")
}

/// Lays `assignments`, [`MANAGER_ENVIRONMENT`]'s value, as the service
/// manager's own environment of the machine at `port` (`ManagerEnvironment=`
/// in a drop-in under `/run`, then a reload), and gives them back as laid,
/// separated by one space.
///
/// # Panics
///
/// Where `assignments` is not of assignments as [`an_environment_assignment`]
/// takes them, or the drop-in is not laid and the manager reloaded.
fn manager_environment_laid(port: u16, root: &Path, assignments: &str) -> String {
    assert!(
        assignments.split_whitespace().count() > 0
            && assignments
                .split_whitespace()
                .all(an_environment_assignment),
        "{MANAGER_ENVIRONMENT} holds NAME=value assignments, a variable's name and a value of \
         letters, digits, _, - and .: {assignments:?}"
    );
    let laid = assignments.split_whitespace().collect::<Vec<_>>().join(" ");
    let said = as_root(
        port,
        root,
        &format!(
            "mkdir -p /run/systemd/system.conf.d && printf \
             '[Manager]\\nManagerEnvironment=%s\\n' '{laid}' > \
             /run/systemd/system.conf.d/50-measured.conf && systemctl daemon-reload && echo laid"
        ),
    );
    assert!(
        said.lines().any(|line| line.trim() == "laid"),
        "the manager's environment was not laid: {said}"
    );
    laid
}

/// Whether `assignment` is one of [`MANAGER_ENVIRONMENT`]'s: `NAME=value`,
/// the name an environment variable's as systemd takes one (a letter or
/// `_`, then letters, digits and `_`), the value of letters, digits, `_`,
/// `-` and `.`, so that it needs no quoting where the drop-in is written.
fn an_environment_assignment(assignment: &str) -> bool {
    assignment.split_once('=').is_some_and(|(name, value)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
    })
}

#[test]
fn a_manager_assignment_is_a_variable_s_name_and_a_quoting_free_value() {
    for taken in ["SYSTEMD_LOG_TARGET=journal-or-kmsg", "_A=", "A1=b.c-d_e"] {
        assert!(an_environment_assignment(taken), "{taken} refused");
    }
    // A name systemd ignores, no assignment, and every value that would
    // leave the single quotes the drop-in is written between in root's
    // script, or expand in them.
    for refused in [
        "1A=b", "A", "=b", "A-B=c", "A=b'c", "A=$(x)", "A=`x`", "A=b c", "A=b\\c", "A=b\"c",
    ] {
        assert!(!an_environment_assignment(refused), "{refused} taken");
    }
}

/// Whether `line` of a shell script forks: a command substitution, a
/// pipeline or a background job -- `$((` is arithmetic, done in place.
fn forks(line: &str) -> bool {
    line.match_indices("$(")
        .any(|(at, _)| !line[at + 2..].starts_with('('))
        || line.contains('`')
        || line.contains(" | ")
        || line.contains(" & ")
}

#[test]
fn the_readings_made_while_the_base_waits_fork_nothing() {
    // The sampler and what it calls run while PID 1 may be held: a subshell
    // there is a process the base starts beside the storm it measures.
    let waiting = [
        "serial() {",
        "at_the_terminal() {",
        "terminal() {",
        "sampled() {",
        "clocked() {",
    ];
    for name in waiting {
        let line = ASKED_AGAIN_STEP
            .lines()
            .find(|line| line.starts_with(name))
            .unwrap_or_else(|| panic!("the step defines no {name}"));
        assert!(!forks(line), "{name} forks: {line}");
    }
    assert!(forks("x=$(serial)") && forks("a | b") && forks("a & b") && forks("`a`"));
    assert!(!forks("n=$((n + 1))"));
}

/// Whether a step of [`ASKED_AGAIN_STEP`], said as `measured`, went as the
/// breaking round's should: the claim asked, or asked again, held; broken,
/// its breaker and its mend ran and the claim did not hold.
fn as_it_should(measured: &str, step: &str) -> bool {
    let words: Vec<&str> = measured.split_whitespace().collect();
    let after = |key: &str, at: usize| {
        words
            .windows(at + 1)
            .find(|window| window[0] == key)
            .map(|window| window[at])
    };
    match step {
        "broken" => {
            after("breaks", 1) == Some("0")
                && after("mends", 1) == Some("0")
                && after("broken", 1) == Some("exit")
                && after("broken", 2)
                    .and_then(|exit| exit.parse::<u8>().ok())
                    .is_some_and(|exit| exit != 0)
        }
        _ => after(step, 1) == Some("exit") && after(step, 2) == Some("0"),
    }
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
    let (machine, port, root, _said) = booted_on_its_pool(at);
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
