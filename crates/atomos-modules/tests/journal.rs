// SPDX-License-Identifier: Apache-2.0

//! Where the journal is kept, and how long (Q-136).
//!
//! What the build writes for journald, and the mount `storage` writes for the
//! journal's dataset. Whether journald reads all of it, keeps the journal on
//! the pool and lets nothing else keep a log is the booted machine's to say:
//! the claims ask it, in every acceptance test.

mod common;

use atomos_modulekit::rootfs::Rootfs;

use common::files::text;
use common::sandboxes::Nothing;
use common::{build, build_config, build_on, on};

/// The lines of a file that are settings, comments and blank lines left out.
fn settings(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

const CONFIGURATION: &str = "/etc/systemd/journald.conf.d/atomos.conf";
const NOT_TO_SYSLOG: &str = "/etc/systemd/journald.conf.d/syslog.conf";
const CATALOGUE: &str = "/usr/lib/systemd/catalog/atomos.catalog";
const MOUNT: &str = "/etc/systemd/system/var-log-journal.mount";
const RETENTION: &str = "/etc/systemd/system/atomos-time-retain-journal.service";
const RETAINED_EVERY: &str = "/etc/systemd/system/atomos-time-retain-journal.timer";
const SYNCHRONISED: &str =
    "/etc/systemd/system/systemd-journal-flush.service.d/20-atomos-synchronised.conf";
const BACK: &str = "/etc/systemd/system/atomos-journal-back.service";
const BROUGHT_BACK: &str =
    "/etc/systemd/system/var-log-journal.mount.d/20-atomos-journal-back.conf";

/// The journal kept for `days` by `atomos-time retain-journal` (decision
/// 0295), told what keeps the machine's clock, `keeper`, and the
/// directories it is given, `directories` -- `--optional=` before one
/// that may be missing, which the unit gives before the operands, as GNU
/// reads an option in either order: its unit run hourly from its timer,
/// which `timers.target` wants, as root with no capability, allowed to
/// write those directories alone -- the one in memory shown in a `/run` of
/// its own, beside the user database's multiplexer alone, which it asks for
/// the steerer's number over the one family of sockets it may open
/// (decision 0317).
fn kept_by_the_retention(image: &Rootfs, days: u32, keeper: &str, directories: &str) {
    let unit = text(image, RETENTION);
    let (optional, required): (Vec<&str>, Vec<&str>) = directories
        .split(' ')
        .partition(|directory| directory.starts_with("--optional="));
    // journald's directory in memory is shown in its own `/run`; the pool's
    // is the one it may write beside.
    let writable: Vec<String> = required
        .iter()
        .chain(&optional)
        .map(|directory| directory.trim_start_matches("--optional="))
        .filter(|directory| !directory.starts_with("/run/"))
        .map(|directory| format!("-{directory}"))
        .collect();
    if writable.is_empty() {
        assert!(!unit.contains("ReadWritePaths="), "{unit}");
    } else {
        let line = format!("ReadWritePaths={}\n", writable.join(" "));
        assert!(unit.contains(&line), "{line:?} in:\n{unit}");
    }
    let options: String = optional.iter().flat_map(|option| [*option, " "]).collect();
    for line in [
        "Type=oneshot\n".to_owned(),
        format!(
            "ExecStart=/usr/lib/atomos/atomos-time retain-journal {options}{days} {keeper} {}\n",
            required.join(" ")
        ),
        "User=root\n".to_owned(),
        "CapabilityBoundingSet=\n".to_owned(),
        "TimeoutStartSec=10min\n".to_owned(),
        "BindPaths=/run/log/journal\n".to_owned(),
        "TemporaryFileSystem=/run\n".to_owned(),
        "BindReadOnlyPaths=/run/systemd/userdb/io.systemd.Multiplexer\n".to_owned(),
        "RestrictAddressFamilies=AF_UNIX\n".to_owned(),
    ] {
        assert!(unit.contains(&line), "{line:?} in:\n{unit}");
    }
    // Read by the time service's tree as one invocation in GNU's order and
    // in POSIX's (`POSIXLY_CORRECT`): the first operand ends the options in
    // the second, so an option after the operands would be a directory.
    let commands = atomos_testkit::command_line::unit_commands(&unit, "ExecStart")
        .unwrap_or_else(|why| panic!("{why}:\n{unit}"));
    let [(_, words)] = commands.as_slice() else {
        panic!("one start line in:\n{unit}");
    };
    let given: Vec<std::ffi::OsString> = words[1..].iter().map(Into::into).collect();
    let roles = [false, true].map(|posixly_correct| {
        let environment = atomos_arguments::Environment {
            posixly_correct,
            ..atomos_arguments::Environment::default()
        };
        match atomos_arguments::read(
            &atomos_time::command_line::COMMAND_LINE,
            &given,
            &environment,
        ) {
            Ok(atomos_arguments::Asked::Run(invocation)) => {
                atomos_time::command_line::role(&invocation)
            }
            other => panic!("{words:?} under POSIX's order {posixly_correct}: {other:?}"),
        }
    });
    assert!(
        matches!(
            &roles[0],
            Some(atomos_time::command_line::Role::RetainJournal(_))
        ),
        "{words:?}: {roles:?}"
    );
    assert_eq!(roles[0], roles[1], "{words:?}");
    let timer = text(image, RETAINED_EVERY);
    assert!(timer.contains("OnCalendar=hourly\n"), "{timer}");
    assert!(
        image.exists("/etc/systemd/system/timers.target.wants/atomos-time-retain-journal.timer")
    );
}

const WITH_A_POOL: &str = "\
pools:
  - name: system
    disks: 1
    datasets:
      - name: srv
        path: /srv
  - name: backup
    disks: 1
    datasets:
      - name: copies
        path: /var/lib/copies
";

/// A project that keeps its security evidence -- the journal among it --
/// for thirty days.
const EVIDENCE_30_DAYS: &str = "retention:\n  security_evidence: 30d\n";

/// Verifies: M7.56, decisions 0160 and 0295. Technique: boundary -- the
/// security evidence's period at a day, a week, ninety days and ten years,
/// on a pool and in memory. Oracle: specification (decision 0295: the
/// retention's first operand is the period's days, and journald keeps
/// nothing by age).
#[test]
fn the_journal_keeps_an_entry_for_the_security_evidence_s_period() {
    // Decision 0160: the journal is security evidence, kept for that class's
    // period as the project's `retention` writes it -- the one value, from
    // its bounds to the recommendation -- on a pool as in memory: the days
    // the retention keeps it by the clock as set (decision 0295), never
    // journald's own.
    for days in [1, 7, 90, 3650] {
        let blocks = format!("retention:\n  security_evidence: {days}d\n");
        for machine in ["", WITH_A_POOL] {
            let image = build_on(&blocks, machine, &Nothing);
            let retention = text(&image, RETENTION);
            // The days its first operand, after the option a pool gives.
            let operands: Vec<&str> = retention
                .lines()
                .find_map(|line| {
                    line.strip_prefix("ExecStart=/usr/lib/atomos/atomos-time retain-journal ")
                })
                .unwrap_or_default()
                .split(' ')
                .filter(|word| !word.starts_with("--"))
                .collect();
            assert!(
                operands.first() == Some(&days.to_string().as_str()),
                "{days} days, {}: {retention}",
                if machine.is_empty() {
                    "in memory"
                } else {
                    "on a pool"
                },
            );
            assert!(
                settings(&text(&image, CONFIGURATION)).contains(&"MaxRetentionSec=0"),
                "{days} days: {}",
                text(&image, CONFIGURATION)
            );
        }
    }
}

#[test]
fn a_machine_without_a_pool_keeps_its_journal_in_memory_for_ninety_days() {
    let image = build("", &Nothing);
    assert_eq!(
        settings(&text(&image, CONFIGURATION)),
        [
            "[Journal]",
            "Storage=volatile",
            "SplitMode=uid",
            "Seal=no",
            "RuntimeMaxUse=64M",
            "SystemMaxFileSize=16M",
            "Compress=yes",
            "MaxRetentionSec=0",
            "MaxFileSec=777600s",
            "SystemMaxFiles=1356",
            "RuntimeMaxFiles=1356"
        ]
    );
    // The ninety days are the retention's, over journald's directory in
    // memory, which must be there -- by the clock as it runs, as nothing
    // can set it on a machine with no way to a time server and no
    // hypervisor's clock.
    kept_by_the_retention(&image, 90, "unsettable", "/run/log/journal");
    // Debian's drop-in has journald hand every line to a syslog daemon; one
    // of the same name in /etc takes its place, and Debian's stays.
    assert_eq!(
        settings(&text(&image, NOT_TO_SYSLOG)),
        ["[Journal]", "ForwardToSyslog=no"]
    );
    assert!(!image.exists(MOUNT), "no pool, nothing to mount");
    // Every machine carries atomos's messages, as journalctl -x explains
    // them: the catalogue every program says its entries by.
    assert_eq!(
        text(&image, CATALOGUE),
        format!(
            "# Written by atomos: what atomos's messages mean and what to do about them, for \
             journalctl -x.\n# Changes here are replaced on the next build; change the \
             configuration instead.\n{}",
            atomos_journal::message::catalogue()
                .expect("every message is one the catalogue can say")
        )
    );
}

/// The journal's messages are entries of the one catalogue (decision 0154,
/// decision 0256 as amended 2026-12-29), and an identifier names one entry
/// of it: no message of the journal is named as another entry of the
/// configuration's catalogue is -- a runtime check a program says as it is
/// is that very entry (technique: equivalence over every name of both; the
/// oracle is the uniqueness of an identifier, CONTRIBUTING §6a).
#[test]
fn each_message_of_the_journal_is_named_apart_from_every_finding() {
    for (_, message) in atomos_journal::message::all() {
        assert!(
            atomos_config::warnings::entry(message.id)
                .is_none_or(|found| std::ptr::eq(found, message)),
            "{} names a finding of the configuration's catalogue too",
            message.id
        );
    }
}

/// Where a running machine sees the state a build finds, the message names
/// the finding instead of explaining it again (decision 0256 §2, as amended
/// 2026-12-25): every finding a message names is an entry of the
/// configuration's catalogue (technique: every message that names one;
/// oracle: the catalogue's own lookup).
#[test]
fn each_finding_a_message_names_is_an_entry_of_the_configuration_s_catalogue() {
    for (_, message) in atomos_journal::message::all() {
        if let Some(finding) = message.logged.and_then(|logged| logged.finding) {
            assert!(
                atomos_config::warnings::entry(finding).is_some(),
                "{} names {finding}, which is no finding of the configuration's catalogue",
                message.id
            );
        }
    }
}

#[test]
fn a_machine_with_a_pool_keeps_it_on_the_first_in_a_dataset_nothing_runs_from() {
    let image = build_on(EVIDENCE_30_DAYS, WITH_A_POOL, &Nothing);
    assert_eq!(
        settings(&text(&image, CONFIGURATION)),
        [
            "[Journal]",
            "Storage=persistent",
            "SplitMode=uid",
            "Seal=no",
            "RuntimeMaxUse=64M",
            "SystemMaxFileSize=16M",
            "Compress=yes",
            "MaxRetentionSec=0",
            "MaxFileSec=259200s",
            "SystemMaxFiles=1356",
            "RuntimeMaxFiles=1356"
        ]
    );
    kept_by_the_retention(
        &image,
        30,
        "unsettable",
        "/var/log/journal --optional=/run/log/journal",
    );
    let mount = text(&image, MOUNT);
    for line in [
        "What=system/atomos-journal\n",
        "Where=/var/log/journal\n",
        "Type=zfs\n",
        "Options=nodev,nosuid,noexec\n",
        "After=atomos-pool-import-system.service\n",
        "TimeoutSec=10s\n",
    ] {
        assert!(mount.contains(line), "{line:?} in:\n{mount}");
    }
    assert!(image.exists("/etc/systemd/system/local-fs.target.wants/var-log-journal.mount"));
}

/// Verifies: REQ-OBSERVE-391. Technique: decision-table. Oracle: specification.
///
/// The table is where the journal is kept. The specification is
/// systemd.service(5), `ExecStop=` (an empty assignment resets the list;
/// the commands run one after the other, a failing one ending the list)
/// and journalctl(1), `--sync` (returns once every record sent before it
/// is written). On a pool, the flush unit's
/// stop has journald synchronise and then leave the pool, as the package
/// asks it, nothing else of the package's unit changed; in memory, where
/// journald leaves nothing, the package's stop stands as shipped.
#[test]
fn journald_is_synchronised_before_it_leaves_the_pool_as_the_machine_stops() {
    let pooled = build_on(EVIDENCE_30_DAYS, WITH_A_POOL, &Nothing);
    assert_eq!(
        settings(&text(&pooled, SYNCHRONISED)),
        [
            "[Service]",
            "ExecStop=",
            "ExecStop=/usr/bin/journalctl --sync",
            "ExecStop=/usr/bin/journalctl --smart-relinquish-var",
            "UnsetEnvironment=JOURNAL_STREAM",
        ]
    );
    assert!(
        !build("", &Nothing).exists(SYNCHRONISED),
        "in memory: nothing to leave, the flush unit as shipped"
    );
}

/// Verifies: REQ-OBSERVE-391. Technique: decision-table. Oracle:
/// specification.
///
/// The table is where the journal is kept. The specification is
/// systemd.unit(5) -- `Wants=` pulls a unit in; `After=`, `PartOf=` and a
/// condition pull nothing in -- and journalctl(1), `--flush`, `--sync` and
/// `--smart-relinquish-var`. On a pool, the journal's mount wants the unit
/// that has journald write to the pool again, and that unit pulls nothing
/// in: no job of either keeps the other's alive in a later transaction
/// (the mount and systemd's flush that each pulled in the other did, and
/// started the early unit again after a pool that did not import). It
/// flushes, and its stop has journald synchronise and leave the pool, as
/// the flush's does; it stops with the mount and is skipped where the
/// mount is not there. In memory there is no such mount, and no such unit.
/// Escape: ESC-57.
#[test]
fn the_journal_s_mount_brought_back_has_journald_write_to_the_pool_again() {
    let pooled = build_on(EVIDENCE_30_DAYS, WITH_A_POOL, &Nothing);
    assert_eq!(
        settings(&text(&pooled, BROUGHT_BACK)),
        ["[Unit]", "Wants=atomos-journal-back.service"]
    );
    let unit = text(&pooled, BACK);
    let lines = settings(&unit);
    for wanted in [
        "DefaultDependencies=no",
        "PartOf=var-log-journal.mount",
        "ConditionPathIsMountPoint=/var/log/journal",
        "Type=oneshot",
        "RemainAfterExit=yes",
        "ExecStart=/usr/bin/journalctl --flush",
        "ExecStopPost=/usr/bin/journalctl --sync",
        "ExecStopPost=/usr/bin/journalctl --smart-relinquish-var",
        "User=root",
        "CapabilityBoundingSet=",
        "RestrictAddressFamilies=AF_UNIX",
        "BindReadOnlyPaths=/run/systemd/journal/io.systemd.journal",
    ] {
        assert!(lines.contains(&wanted), "{wanted:?} in:\n{unit}");
    }
    let after: Vec<&str> = lines
        .iter()
        .filter_map(|line| line.strip_prefix("After="))
        .flat_map(|units| units.split(' '))
        .collect();
    for first in [
        "var-log-journal.mount",
        "systemd-journald.service",
        "systemd-journal-flush.service",
    ] {
        assert!(after.contains(&first), "after {first}:\n{unit}");
    }
    // It pulls nothing in: no job of the mount's is kept by one of its own.
    for pulling in ["Requires=", "Wants=", "BindsTo=", "Requisite=", "Upholds="] {
        assert!(
            !lines.iter().any(|line| line.starts_with(pulling)),
            "{pulling} in:\n{unit}"
        );
    }
    assert!(!unit.contains("[Install]"), "{unit}");
    let memory = build("", &Nothing);
    for path in [BACK, BROUGHT_BACK] {
        assert!(!memory.exists(path), "in memory: {path}");
    }
}

/// Requirement: the unit that has journald write to the pool again starts
/// its `journalctl` in the C library's own locale
/// (`atomos_modules::journal::BACK_LOCALE`), so that it reads no file of a
/// locale, with nothing else in its environment; and its profile attaches
/// what no mount of its namespace holds beneath its own place, which
/// `journalctl` asks the kind of as it ends, in its own PID namespace and
/// its own `/run`. Technique: example-based. Oracle: the unit and the
/// profile as written.
#[test]
fn the_unit_that_brings_the_journal_back_reads_no_locale_and_attaches_what_no_mount_holds() {
    let pooled = build_on(EVIDENCE_30_DAYS, WITH_A_POOL, &Nothing);
    let unit = text(&pooled, BACK);
    let told: Vec<&str> = settings(&unit)
        .into_iter()
        .filter(|line| line.starts_with("Environment="))
        .collect();
    assert_eq!(told, ["Environment=LC_ALL=C"], "{unit}");
    let profile = text(&pooled, "/etc/apparmor.d/atomos-journal-back");
    assert!(
        profile.contains(
            "profile \"atomos-journal-back\" flags=(attach_disconnected, \
             attach_disconnected.path=/atomos-disconnected) {"
        ),
        "{profile}"
    );
}

/// Verifies: REQ-OBSERVE-391. Technique: differential. Oracle: relation.
///
/// The module's drop-in against the claim that asks it of the machine,
/// both made from one configuration with a pool: the stop the image writes
/// is the stop the machine is asked to run, command for command and in
/// order, with the package's own after it as the claim reads the package's
/// unit. A change of either that the other does not follow fails here,
/// never on every machine.
#[test]
fn the_stop_the_module_writes_is_the_stop_the_claim_asks() {
    let config = on(EVIDENCE_30_DAYS, WITH_A_POOL);
    let image = build_config(&config, &Nothing);
    let written = text(&image, SYNCHRONISED);
    let stop: Vec<&str> = written
        .lines()
        .filter_map(|line| line.strip_prefix("ExecStop="))
        .filter(|command| !command.is_empty())
        .collect();
    let claim = atomos_config::expectations::derive(&config)
        .into_iter()
        .find(|claim| claim.id == "journal:synchronised_at_stop")
        .expect("the claim of a machine with a pool");
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    let asked = format!("test \"$stop\" = '{}'", stop.join("\n"));
    assert!(argv[2].contains(&asked), "{asked} in:\n{}", argv[2]);
    let relinquish = stop.last().expect("a stop").rsplit(' ').next();
    let shipped = format!(" = 'journalctl {}'", relinquish.unwrap_or_default());
    assert!(argv[2].ends_with(&shipped), "{shipped} in:\n{}", argv[2]);
}

#[test]
fn journald_is_told_to_split_by_person_and_to_seal_nothing() {
    // Q-557, the owner, 2026-12-22: each person reads their own entries,
    // systemd's standard said rather than inherited; and no seal, which
    // journald's sealing would only pretend (Q-439 as amended, M4.123).
    let image = build(WITH_A_POOL, &Nothing);
    let configuration = text(&image, CONFIGURATION);
    for (comment, setting) in [
        (
            "# Kept on a disk, each person's entries are a file they read; administrators read all.",
            "SplitMode=uid",
        ),
        (
            "# Not sealed: not tamper-evident until atomos seals the journal itself.",
            "Seal=no",
        ),
    ] {
        assert!(
            configuration.contains(&format!("{comment}\n{setting}\n")),
            "{setting} in:\n{configuration}"
        );
    }
}

#[test]
fn a_journal_left_unsized_takes_journald_s_own_share() {
    let configuration = text(&build(WITH_A_POOL, &Nothing), CONFIGURATION);
    assert!(!configuration.contains("SystemMaxUse"), "{configuration}");
    assert!(
        configuration.contains("Storage=persistent\n"),
        "{configuration}"
    );
}

/// journald itself, reading the drop-ins this build writes (§7): it has no
/// way to check a file but to start with it, so it is started -- the
/// image's, Debian's pinned and laid over the machine's (decision 0077), in
/// a namespace of its own, `/etc/systemd`, `/run` and `/var/log` its own
/// too -- with a machine's drop-ins in its directory, and stopped two
/// seconds later. What
/// it does not understand it names, the file and the line: of a machine
/// without a pool and of one with a pool and a size, nothing; of a line
/// journald does not know, that line.
#[test]
#[ignore = "an oracle: needs the pinned systemd-journald, and unshare, and the mechanism stage runs it"]
fn journald_reads_the_drop_ins_this_build_writes_without_a_word_about_them() {
    let said = |files: &[(&str, String)]| -> String {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-journald-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let directory = temporary.path();
        for (name, text) in files {
            std::fs::write(directory.join(name), text).expect("written");
        }
        let out = atomos_testkit::run::command("unshare")
            .args([
                "--map-root-user",
                "--mount",
                "--pid",
                "--fork",
                "--kill-child",
                "--mount-proc",
                "sh",
                "-c",
            ])
            // The image's programs laid over the machine's first; /var/log
            // its own as well: a journal kept on a pool is written there,
            // and never into the build machine's.
            .arg(format!(
                "{}; mount -t tmpfs atomos /run && mount -t tmpfs atomos /var/log && mount -t \
                 tmpfs atomos /etc/systemd && mkdir /etc/systemd/journald.conf.d && cp \
                 \"$1\"/*.conf /etc/systemd/journald.conf.d/ && {{ \
                 /usr/lib/systemd/systemd-journald 2>&1 & sleep 2; kill $!; wait; }}",
                atomos_testkit::oracle::laid_over()
            ))
            .arg("sh")
            .arg(directory)
            .env("SYSTEMD_LOG_TARGET", "console")
            .env("LANG", "C")
            .output()
            .expect("unshare runs; the mechanism stage checks that it is installed");
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
    };
    let drop_ins = |image: &atomos_modulekit::rootfs::Rootfs| -> Vec<(&str, String)> {
        vec![
            ("atomos.conf", text(image, CONFIGURATION)),
            ("syslog.conf", text(image, NOT_TO_SYSLOG)),
        ]
    };
    for (what, image) in [
        ("in memory", build("", &Nothing)),
        (
            "on a pool",
            build_on(EVIDENCE_30_DAYS, WITH_A_POOL, &Nothing),
        ),
    ] {
        let read = said(&drop_ins(&image));
        assert!(
            read.contains("Received SIGTERM"),
            "{what}: journald did not start and stop as asked:\n{read}"
        );
        assert!(
            !read.contains("journald.conf.d/"),
            "{what}: journald had something to say about the files:\n{read}"
        );
    }
    // And a reader that says something when there is something to say.
    let mut broken = drop_ins(&build("", &Nothing));
    broken[0].1.push_str("NoSuchSetting=1\n");
    let read = said(&broken);
    assert!(
        read.contains("journald.conf.d/atomos.conf:") && read.contains("NoSuchSetting"),
        "{read}"
    );
}

#[test]
fn a_file_is_written_for_a_tenth_of_the_days_kept_and_as_many_kept_as_they_need() {
    // The ruling of 2026-12-23 on review 2's decision: MaxFileSec= the
    // smaller of journald's month and a tenth of the security evidence's days, so an entry
    // outlives its days by no more than that tenth; and journald's count of
    // files raised to what those days need in a hundred journals -- the
    // system's and each person's -- and to the 256 files journald's most is
    // cut into by size (decision 0094 as amended 2026-12-25), so that no
    // file goes by its count before its days. Technique: boundary value analysis -- a day, a week,
    // the last days a tenth of which is under a month, the longest keep.
    for (days, file_for, files) in [
        (1, 8_640, 1_356),
        (7, 60_480, 1_356),
        (304, 2_626_560, 1_356),
        (305, 2_629_800, 1_456),
        (3650, 2_629_800, 12_356),
    ] {
        let configuration = text(
            &build_on(
                &format!("retention:\n  security_evidence: {days}d\n"),
                "",
                &Nothing,
            ),
            CONFIGURATION,
        );
        for setting in [
            "# Kept for retention.security_evidence by the clock as the time service set it, by\n\
             # atomos-time-retain-journal: never by the clock as it read when an entry came.\n\
             MaxRetentionSec=0\n"
                .to_owned(),
            format!("MaxFileSec={file_for}s\n"),
            format!("SystemMaxFiles={files}\nRuntimeMaxFiles={files}\n"),
        ] {
            assert!(
                configuration.contains(&setting),
                "{days}: {setting:?} in:\n{configuration}"
            );
        }
    }
}

#[test]
fn the_retention_is_told_what_keeps_the_clock() {
    // Review 1's first finding: what keeps the clock decides how the
    // journal is dated. The time service keeps it on every machine that
    // can set it -- a router that serves time too, since chrony left every
    // image (decision 0295) -- by its steerer's records; one nothing can
    // set, by the clock as it runs (above).
    // The time module's own router of a network (`tests/time.rs`).
    let gateway = on(
        "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
         vlan: 10\n  - name: wan\n    internet: exposed\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: provider\n  - \
         network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    );
    kept_by_the_retention(
        &build_config(&gateway, &Nothing),
        90,
        "steered",
        "/run/log/journal",
    );
    let laptop = on(
        "networks:\n  - name: office\n    internet: outbound\n",
        "networks:\n  - network: office\n",
    );
    kept_by_the_retention(
        &build_config(&laptop, &Nothing),
        90,
        "steered",
        "/run/log/journal",
    );
}

#[test]
fn the_steerer_s_records_are_read_by_the_unit_the_account_and_the_number_the_time_module_gives() {
    // Review 1's eighth finding: the retention finds the steerer's lines by
    // journald's field of the unit they came from, and takes them by its
    // account's number (decision 0295); a unit or an account renamed in the
    // time module and not there would date every boot as never set.
    assert_eq!(
        atomos_time::retention::STEERER_UNIT,
        format!(
            "_SYSTEMD_UNIT={}",
            atomos_config::schema::time::STEERER_UNIT
        )
        .as_bytes()
    );
    assert_eq!(
        atomos_time::retention::STEERER_ACCOUNT,
        atomos_config::schema::time::STEERER_ACCOUNT
    );
    // The number the reader takes records by is the one the account module
    // gives the account: its name's, kept whatever is declared beside it.
    assert_eq!(
        atomos_time::retention::STEERER_NUMBER,
        atomos_config::accounts::derived(
            atomos_config::schema::time::STEERER_ACCOUNT,
            atomos_config::accounts::SERVICES
        )
    );
    assert_eq!(
        atomos_config::accounts::kept_numbers()
            .get(&atomos_time::retention::STEERER_NUMBER)
            .copied(),
        Some(atomos_config::schema::time::STEERER_ACCOUNT)
    );
}

/// Verifies: REQ-TIME-255, REQ-OBSERVE-111. Technique: example. Oracle:
/// `atomos_time::program::kept`, the line the retention says.
#[test]
fn the_verdict_journal_keep_reads_is_the_line_the_retention_says() {
    // Requirement (REQ-TIME-255; the study 00-earlydone, row S4):
    // `journal:keep` reads a run's own verdict, never its `Result=`, which
    // systemd 257 records a success for a run it counted done early and
    // killed. The configuration writes the verdict again, as it depends on
    // no program of the machine's; worded apart, the claim would wait for
    // a line no run says, on every machine.
    // Technique: boundary value analysis -- a day, the fewest the program
    // takes; ninety, the default; the most a `u32` holds.
    // Oracle: the program's own words behind the message's name, as its
    // stream writes the line (`atomos_journal::entry::Entry::text`) and the
    // journal keeps it.
    for days in [1, 90, u32::MAX] {
        let kept = atomos_time::program::kept(days);
        let entry = atomos_journal::entry::Entry::new(
            atomos_journal::Priority::Info,
            &atomos_journal::message::time::JOURNAL_KEPT,
            &kept,
        );
        // The line behind its priority, which the journal keeps apart.
        let text = entry.text();
        let (_, line) = text.split_once('>').expect("a priority");
        assert_eq!(
            line,
            format!(
                "{}\n",
                atomos_config::schema::journal::retention_kept(u64::from(days))
            )
        );
    }
}
