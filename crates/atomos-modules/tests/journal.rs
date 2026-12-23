// SPDX-License-Identifier: Apache-2.0

//! Where the journal is kept, and how long (Q-136).
//!
//! What the build writes for journald, and the mount `storage` writes for the
//! journal's dataset. Whether journald reads all of it, keeps the journal on
//! the pool and lets nothing else keep a log is the booted machine's to say:
//! the claims ask it, in every acceptance test.

mod common;

use common::files::text;
use common::sandboxes::Nothing;
use common::{build, build_on};

/// The lines of a file that are settings, comments and blank lines left out.
fn settings(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

const CONFIGURATION: &str = "/etc/systemd/journald.conf.d/atomos.conf";
const NOT_TO_SYSLOG: &str = "/etc/systemd/journald.conf.d/syslog.conf";
const MOUNT: &str = "/etc/systemd/system/var-log-journal.mount";

const WITH_A_POOL: &str = "\
pools:
  - name: system
    disks: 1
    mirrored: false
    datasets:
      - name: srv
        path: /srv
  - name: backup
    disks: 1
    mirrored: false
    datasets:
      - name: copies
        path: /var/lib/copies
";

/// A project that keeps its security evidence -- the journal among it --
/// for thirty days.
const EVIDENCE_30_DAYS: &str = "retention:\n  security_evidence: 30d\n";

#[test]
fn the_journal_keeps_an_entry_for_the_security_evidence_s_period() {
    // Decision 0160: the journal is security evidence, kept for that class's
    // period as the project's `retention` writes it -- the one value, from
    // its bounds to the recommendation -- on a pool as in memory.
    for days in [1, 7, 90, 3650] {
        let blocks = format!("retention:\n  security_evidence: {days}d\n");
        for machine in ["", WITH_A_POOL] {
            let image = build_on(&blocks, machine, &Nothing);
            let kept = format!("MaxRetentionSec={days}d");
            assert!(
                settings(&text(&image, CONFIGURATION)).contains(&kept.as_str()),
                "{days} days, {}: {}",
                if machine.is_empty() {
                    "in memory"
                } else {
                    "on a pool"
                },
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
            "Compress=yes",
            "MaxRetentionSec=90d"
        ]
    );
    // Debian's drop-in has journald hand every line to a syslog daemon; one
    // of the same name in /etc takes its place, and Debian's stays.
    assert_eq!(
        settings(&text(&image, NOT_TO_SYSLOG)),
        ["[Journal]", "ForwardToSyslog=no"]
    );
    assert!(!image.exists(MOUNT), "no pool, nothing to mount");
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
            "Compress=yes",
            "MaxRetentionSec=30d"
        ]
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
/// way to check a file but to start with it, so it is started -- in a
/// namespace of its own, `/etc/systemd`, `/run` and `/var/log` its own too --
/// with a
/// machine's drop-ins in its directory, and stopped two seconds later. What
/// it does not understand it names, the file and the line: of a machine
/// without a pool and of one with a pool and a size, nothing; of a line
/// journald does not know, that line.
#[test]
#[ignore = "an oracle: needs systemd-journald and unshare, and the mechanism stage runs it"]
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
                // /var/log its own as well: a journal kept on a pool is
                // written there, and never into the build machine's.
                "mount -t tmpfs atomos /run && mount -t tmpfs atomos /var/log && mount -t tmpfs \
                 atomos /etc/systemd && mkdir /etc/systemd/journald.conf.d && cp \"$1\"/*.conf \
                 /etc/systemd/journald.conf.d/ && { /usr/lib/systemd/systemd-journald 2>&1 & \
                 sleep 2; kill $!; wait; }",
                "sh",
            ])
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
