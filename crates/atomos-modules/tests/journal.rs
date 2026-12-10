// SPDX-License-Identifier: Apache-2.0

//! Where the journal is kept, and how long (Q-136).
//!
//! What the build writes for journald, and the mount `storage` writes for the
//! journal's subvolume. Whether journald reads all of it, keeps the journal on
//! the pool and lets nothing else keep a log is the booted machine's to say:
//! the claims ask it, in every acceptance test.

mod base;

use std::collections::BTreeMap;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that installs nothing.
struct Nothing;

impl Sandbox for Nothing {
    fn run(
        &self,
        _: &mut Rootfs,
        _: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        Ok(())
    }
}

fn build(source: &str) -> Rootfs {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

fn text(image: &Rootfs, path: &str) -> String {
    String::from_utf8(
        image
            .read(path)
            .unwrap_or_else(|| panic!("{path} is not a file in the image"))
            .to_vec(),
    )
    .expect("a text file")
}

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
name: gw
storage:
  pools:
    - name: system
      disks: 1
      enforce_integrity: false
      subvolumes:
        - name: srv
          path: /srv
    - name: backup
      disks: 1
      enforce_integrity: false
      subvolumes:
        - name: copies
          path: /var/lib/copies
";

#[test]
fn a_machine_without_a_pool_keeps_its_journal_in_memory_for_ninety_days() {
    let image = build("name: gw\n");
    assert_eq!(
        settings(&text(&image, CONFIGURATION)),
        [
            "[Journal]",
            "Storage=volatile",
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
fn a_machine_with_a_pool_keeps_it_on_the_first_in_a_subvolume_nothing_runs_from() {
    let image = build(&format!(
        "{WITH_A_POOL}journal:\n  keep: 30d\n  size: 2GiB\n"
    ));
    assert_eq!(
        settings(&text(&image, CONFIGURATION)),
        [
            "[Journal]",
            "Storage=persistent",
            "RuntimeMaxUse=64M",
            "Compress=yes",
            "SystemMaxUse=2G",
            "MaxRetentionSec=30d"
        ]
    );
    let mount = text(&image, MOUNT);
    for line in [
        "What=/dev/disk/by-label/system\n",
        "Where=/var/log/journal\n",
        "Type=btrfs\n",
        "Options=nodev,nosuid,subvol=/atomos-journal,noexec\n",
        "JobTimeoutSec=10s\n",
    ] {
        assert!(mount.contains(line), "{line:?} in:\n{mount}");
    }
    assert!(image.exists("/etc/systemd/system/local-fs.target.wants/var-log-journal.mount"));
}

#[test]
fn a_journal_left_unsized_takes_journald_s_own_share() {
    let configuration = text(&build(WITH_A_POOL), CONFIGURATION);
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
        let out = std::process::Command::new("unshare")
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
    let drop_ins = |source: &str| -> Vec<(&str, String)> {
        let image = build(source);
        vec![
            ("atomos.conf", text(&image, CONFIGURATION)),
            ("syslog.conf", text(&image, NOT_TO_SYSLOG)),
        ]
    };
    for (what, source) in [
        ("in memory", "name: gw\n".to_owned()),
        (
            "on a pool, sized",
            format!("{WITH_A_POOL}journal:\n  keep: 30d\n  size: 2GiB\n"),
        ),
    ] {
        let read = said(&drop_ins(&source));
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
    let mut broken = drop_ins("name: gw\n");
    broken[0].1.push_str("NoSuchSetting=1\n");
    let read = said(&broken);
    assert!(
        read.contains("journald.conf.d/atomos.conf:") && read.contains("NoSuchSetting"),
        "{read}"
    );
}
