// SPDX-License-Identifier: Apache-2.0

//! A machine with a pool (decision 0054, M19.2, M19.4): OpenZFS built for
//! the image's kernel and signed with the db key loads under Secure Boot,
//! and the pool the first start creates is imported and mounted by the
//! image's own units. And its journal, kept on the pool, outlives a restart
//! of journald there, and each person reads the entries of their own
//! programs (Q-557).

use std::path::{Path, PathBuf};

use atomos_qemu::machine;
use atomos_qemu::machine::{Bus, Disk};
use atomos_testkit::qemu::{
    Machine, asked, beside, booted_from, card, credential, described, enclosing, plain,
    serial_number,
};
use atomos_testkit::timeout::Timeout;

use super::booted::{
    claim_held, every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start, tail,
};
use super::building::{
    built_answering, created_on_its_member, enrolled_firmware, output, signing_keys, started_from,
};
use super::kept::{vault_secret, with_ssh_forwarded};
use super::login::{handed_as, logged_in_as};
use super::slots::on_the_esp;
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
    started_on_its_pool_beside(at, clock, &[])
}

/// [`started_on_its_pool`], `beside` the disks beside its own.
fn started_on_its_pool_beside(
    at: &Path,
    clock: Option<&machine::Moment>,
    beside: &[Disk],
) -> (Machine, u16, PathBuf, String) {
    built_with_its_pool(at);
    let (machine, port, said) = summed_up_on_its_pool(at, at, clock, beside);
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root, said)
}

/// The pooled machine built in `at`, its keys made there.
fn built_with_its_pool(at: &Path) {
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
}

/// The pooled machine built in `at` started from its disk under Secure
/// Boot, `beside` the disks beside it, `run` the directory of this start's
/// own -- its sockets -- its real-time clock starting at `clock` where one
/// is given, until the test daemon summed up its claims: the machine, the
/// port its SSH is reached at, and what it said.
fn summed_up_on_its_pool(
    at: &Path,
    run: &Path,
    clock: Option<&machine::Moment>,
    beside: &[Disk],
) -> (Machine, u16, String) {
    let (machine, port) = starting_on_its_pool(at, run, clock, beside);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    (machine, port, said)
}

/// The pooled machine built in `at` as [`summed_up_on_its_pool`] starts
/// it, handed over at once: the machine and the port its SSH is reached at.
/// The TPM is the one it was left with, in `at`, wherever `run` is.
fn starting_on_its_pool(
    at: &Path,
    run: &Path,
    clock: Option<&machine::Moment>,
    beside: &[Disk],
) -> (Machine, u16) {
    let own = vault_secret(at, "passphrase_pooled");
    with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            run,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                clock: clock.cloned(),
                disks: std::iter::once(booted_from(&started_from(at)))
                    .chain(beside.iter().cloned())
                    .collect(),
                cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
                credentials: vec![credential("atomos.vault", &own)],
                ports: vec![asked(run)],
                // The TPM as it was left, in `at`: started where both are.
                tpm: described(at).tpm,
                directory: enclosing(&[at, run]),
                ..described(run)
            },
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
            atomos_engine::measured::RECORD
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
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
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

/// What `tests`, handed to the machine reached through `port` as root by
/// `root`'s key where `/dev/zfs` is, said when run there with `arguments`
/// and `environment` beside its own: whether they all passed, and what
/// they said. Ended by coreutils' `timeout` on the machine, a scenario's
/// bound: a test that hangs fails there, never the tier.
fn run_where_zfs_is(
    (port, root): (u16, &Path),
    tests: &Handed,
    environment: &str,
    arguments: &str,
) -> (bool, String) {
    let limit = Timeout::Scenario.duration().as_secs();
    handed_as(
        "root",
        port,
        root,
        &format!(
            "test -c /dev/zfs && echo 'ZFS DEVICE' && cat > /root/atomos-zfs-tests && \
             chmod 0700 /root/atomos-zfs-tests && {}{environment}timeout {limit} \
             /root/atomos-zfs-tests {arguments} --test-threads=1; ended=$?; \
             rm -f /root/atomos-zfs-tests; exit $ended",
            tests.environment
        ),
        &tests.program,
    )
}

/// The tests of `atomos-zfs`'s own, run as root on the machine reached
/// through `port` by `root`'s key, where `/dev/zfs` is and the pool is
/// imported: each precondition of its binding (CONTRIBUTING §3, ZF-1 to
/// ZF-10) -- the half of ZF-2's, ZF-9's and ZF-10's oracles a host without
/// ZFS never sees, a library and an init after the lock had where ZFS
/// opens -- and the opening held to the module's release; then its tests on
/// pools of their own (`tests/pooled.rs`, roadmap M0.358), on the disks of
/// [`scratch_disks`]: every call and every refusal of OpenZFS's held to
/// what the image's own OpenZFS answers, of the build the binding is of,
/// and RAIDZ laid out as `zpool create` lays it out. Built for the host by
/// cargo, beneath `at`, and handed to the machine on standard input.
fn binding_held_where_zfs_is(at: &Path, port: u16, root: &Path) {
    let own = handed_tests(at, "atomos-zfs", &["--lib"], "atomos_zfs");
    // The address sanitiser's test is the host's: an image has no compiler,
    // so no sanitiser runtime to preload.
    let (ran, said) = run_where_zfs_is(
        (port, root),
        &own,
        "",
        "--skip raw::tests::a_list_packed_and_freed_passes_the_address_sanitiser",
    );
    assert!(
        ran && said.contains("ZFS DEVICE") && said.contains("test result: ok."),
        "atomos-zfs's tests did not pass where /dev/zfs is:\n{said}"
    );
    for held in [
        "raw::tests::a_library_is_had_only_where_zfs_opens_and_no_handle_is_copied",
        "raw::tests::an_init_waits_for_the_features_table_s_lock",
        "tests::the_libraries_open_only_beside_a_module_and_libraries_of_the_pin",
    ] {
        assert!(
            said.contains(&format!("test {held} ... ok")),
            "{held} did not pass where /dev/zfs is:\n{said}"
        );
    }
    let pooled = handed_tests(at, "atomos-zfs", &["--test", "pooled"], "pooled");
    let (ran, said) = run_where_zfs_is(
        (port, root),
        &pooled,
        &format!("ATOMOS_ZFS_SCRATCH='{}' ", scratch_named()),
        "",
    );
    assert!(
        ran && said.contains("ZFS DEVICE") && said.contains("test result: ok. 7 passed"),
        "atomos-zfs's tests on pools of their own did not pass where /dev/zfs is:\n{said}"
    );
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
/// `/dev/zfs` is ([`binding_held_where_zfs_is`]).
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
    binding_held_where_zfs_is(at, port, &root);
    // The cut: no shutdown, nothing exported -- what a machine whose power
    // goes leaves on its disks.
    drop(machine);
    let again = at.join("after-the-cut");
    std::fs::create_dir_all(&again).expect("a directory for the start after the cut");
    let (machine, port, said) = summed_up_on_its_pool(at, &again, None, &[]);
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
    let (machine, port) = starting_on_its_pool(at, &another, None, &[]);
    let console = machine.until(&["TESTD summary"], Timeout::Boot.duration());
    let said = plain(&console);
    assert_ne!(host_id(&said), theirs, "the machine ID was made anew");
    let refusal = format!(
        "atomos-pools: the pool data, {guid}, is another host's: the host of the host ID \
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
/// room, a reservation holding every byte the pool has left.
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
                 systemctl stop {import} && zfs destroy data/srv && \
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
/// kernel's reason; and asked once the dataset was destroyed while a
/// reservation holds every byte the pool has left, the dataset it makes
/// with its key refused for want of room. The key unit stopped first,
/// which stops what stands on it.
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
            "zfs destroy data/home && zfs create -o mountpoint=none data/held && \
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

/// Roadmap M0.358 on the machine with an encrypted pool `data`, `machine`,
/// reached through `port` as root by `root`'s key: the early key no longer
/// kept on the pool's root -- inherited away -- and the pool imported
/// again read-only, the journal moved off it first, the early key's unit
/// asked again cannot keep it there: it fails, the reason -- ZFS's refusal
/// of the property -- at the error level on the console, and halts the
/// machine, as a key that does not open does (decision 0031). The machine
/// is let go halted.
///
/// # Panics
///
/// Where the pool is not imported read-only, or the machine does not halt
/// saying why.
pub(crate) fn halts_where_its_early_key_cannot_be_kept(machine: &Machine, port: u16, root: &Path) {
    let readonly = as_root(
        port,
        root,
        "zfs inherit atomos:early-key data && journalctl --relinquish-var && \
         zpool export -f data && zpool import -N -o readonly=on -o cachefile=none data && \
         zpool get -H -o value readonly data | sed 's/^/READONLY /'",
    );
    assert!(
        readonly.lines().any(|line| line == "READONLY on"),
        "the pool was not imported read-only:\n{readonly}"
    );
    // The halt may end the session before it says it ran: whether the
    // restart was asked is judged by the halt below, not by the session.
    let _ = logged_in_as(
        "root",
        port,
        root,
        "systemctl restart --no-block atomos-early-key.service",
    );
    let halted = "reboot: System halted";
    let said = machine.until(&[halted], Timeout::Boot.duration());
    let refused = "setting atomos:early-key of data to ";
    assert!(
        plain(&said).contains(halted)
            && said.lines().any(|line| {
                line.contains(AT_ERROR_LEVEL)
                    && plain(line).contains(refused)
                    && plain(line).contains(READ_ONLY)
            }),
        "the early key's unit did not halt the machine saying why:\n{}",
        tail(&plain(&said))
    );
}

/// libzfs's reason for a property refused on a pool imported read-only.
const READ_ONLY: &str = "read-only";

/// Where a machine keeps the GUID of each pool it created, on its ESP as
/// mtools names it (`atomos_pools_model::record::FILE` under `/efi`).
const RECORD_ON_THE_ESP: &str = "::/EFI/atomos/pools.id";

/// The member the creating line in `said` names: its last word.
fn member_created_on(said: &str) -> String {
    said.lines()
        .filter_map(|line| line.split_once("atomos-pools: creating the pool data on "))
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
    built_with_its_pool(at);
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
    let (mut machine, port) = starting_on_its_pool(at, &unkept, None, &[]);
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
                    && line.contains("0 is no block a disk writes whole")),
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
    let (machine, port, said) = summed_up_on_its_pool(at, &kept, None, &[]);
    assert!(
        said.contains("atomos-pools: the pool data, ")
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
/// pace the creation takes seconds, well within its unit's stop timeout.
const SLOWED: u64 = 512 * 1024;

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
/// before the creation, and the disk's writes are slowed ([`SLOWED`]) until
/// the stop was waited for, so that the creation outlasts the moment the
/// stop takes to arrive -- stops with nothing said at the error level
/// and no unit failed: the stop waits for the creation and is said at the
/// info level, and the pool's import, still to start, is cancelled rather
/// than started with the ESP its GUID is kept on unmounted (the early
/// services' shutdown pair). It starts again, hands over, and imports the
/// pool that start made, never creating it again, every claim holds, and the
/// pool is given each property and feature `zpool create` of the same
/// release gives one under the same options.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn waits_for_its_pools_creation_when_it_is_stopped(at: &Path) {
    built_with_its_pool(at);
    let (machine, port) = starting_on_its_pool(at, at, None, &[]);
    writes_limited(&machine, SLOWED);
    let creating = "atomos-pools: creating the pool data on";
    let heard = plain(&machine.until(&[creating], Timeout::Boot.duration()));
    assert!(
        heard.contains(creating),
        "the first start did not create its pool:\n{}",
        tail(&heard)
    );
    machine
        .press_together(&["ctrl", "alt", "delete"])
        .unwrap_or_else(|why| panic!("Ctrl-Alt-Del: {why}"));
    // The disk at its own pace again once the creation has ended, waited
    // for or not: the start after is an ordinary one.
    let _ = machine.until_any(
        &[
            WAITED,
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
    // made, and the creation waits for it rather than being cut.
    assert!(
        first.contains(WAITED),
        "the stop did not come while the pool was created, or was not waited for:\n{}",
        tail(&first)
    );
    let (_, again) = said.split_once(RESTARTING).unwrap_or_default();
    assert!(
        !again.contains(creating),
        "the pool the stopped start made was created again:\n{}",
        tail(again)
    );
    it_handed_over(again);
    every_claim_it_makes_about_itself(again, &[], 20);
    every_pool_claim_holds(again);
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    // What `zpool create` gives a pool that libzfs does not -- its features,
    // which a pool without refuses even lz4 -- is given ours too: a pool
    // made by `zpool create` of the same release under the same options, on
    // a file of the pool's, is given each property and feature alike.
    as_root(
        port,
        &root,
        "truncate -s 128M /srv/by-zpool && zpool create -o ashift=12 -o cachefile=none by-zpool \
         /srv/by-zpool",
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
    drop(machine);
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
