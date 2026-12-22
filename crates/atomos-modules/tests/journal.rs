// SPDX-License-Identifier: Apache-2.0

//! Where the journal is kept, and how long (Q-136).
//!
//! What the build writes for journald, and the mount `storage` writes for the
//! journal's dataset. Whether journald reads all of it, keeps the journal on
//! the pool and lets nothing else keep a log is the booted machine's to say:
//! the claims ask it, in every acceptance test.

mod common;

use atomos_vault::administrator::PrivateKey;
use atomos_vault::sealing;

use common::files::text;
use common::sandboxes::{Nothing, Recording};
use common::{build, build_config, on};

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

#[test]
fn a_machine_without_a_pool_keeps_its_journal_in_memory_for_ninety_days() {
    let image = build("", &Nothing);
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
fn a_machine_with_a_pool_keeps_it_on_the_first_in_a_dataset_nothing_runs_from() {
    let image = build(&format!("{WITH_A_POOL}journal:\n  keep: 30d\n"), &Nothing);
    assert_eq!(
        settings(&text(&image, CONFIGURATION)),
        [
            "[Journal]",
            "Storage=persistent",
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

/// The project's blocks [`SEALABLE`] is a machine of.
const SEALABLE_PROJECT: &str = "networks:\n  - name: lan\n    internet: none\n";

/// A virtual machine with a pool and SSH, whose host key the vault keeps --
/// a vault opened at boot, and so a keyring in its image.
const SEALABLE: &str = "target: vm\nnetworks:\n  - network: lan\nusers:\n  - name: ada\n    service: false\nssh:\n  \
                        reachable_from: [lan]\n  users:\n    - user: ada\n      keys:\n        - \
                        ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n\
                        vault:\n  unlock: hypervisor\npools:\n  - name: data\n    disks: 1\n    \
                        mirrored: false\n    capacity: 8GiB\n    datasets:\n      - name: srv\n        \
                        path: /srv\n";

const SEALING_UNIT: &str = "/etc/systemd/system/atomos-journal-seal.service";
const SEALED_UNIT: &str = "/etc/systemd/system/atomos-journal-sealed.service";
const RECIPIENTS: &str = "/etc/atomos/journal-recipients";

/// A machine of [`SEALABLE`] whose project escrows to one administrator.
fn sealable() -> atomos_config::schema::Config {
    let mut config = on(SEALABLE_PROJECT, SEALABLE);
    config.recipients = vec![
        PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("public"),
    ];
    config
}

#[test]
fn a_sealed_journal_s_key_is_presented_to_journald_while_the_clock_is_trusted() {
    // Decision 0255.
    // The unit that seals: the key presented once the clock is trusted, a
    // new file begun, and at its stop the key withdrawn and a file begun
    // again -- root reaching journald's varlink socket and nothing else of
    // /run (§12b), following journald's restarts.
    let image = build_config(&sealable(), &Nothing);
    let sealed = text(&image, SEALED_UNIT);
    for line in [
        "Wants=atomos-journal-seal.service\n",
        "After=time-sync.target systemd-journald.service systemd-journal-flush.service \
         atomos-journal-seal.service\n",
        "PartOf=systemd-journald.service\n",
        "RequiresMountsFor=/var/log/journal /var/lib/atomos-journal-sealing\n",
        "Type=oneshot\n",
        "RemainAfterExit=yes\n",
        "ExecStartPre=/bin/ln -s /var/lib/atomos-journal-sealing/fss \
         /run/atomos-journal-sealing/fss\n",
        "ExecStart=/usr/bin/journalctl --flush\n",
        "User=root\n",
        "PrivatePIDs=yes\n",
        "PrivateNetwork=yes\n",
        "RestrictAddressFamilies=AF_UNIX\n",
        "TemporaryFileSystem=/run\n",
        "BindReadOnlyPaths=/run/systemd/journal/io.systemd.journal\n",
        "RuntimeDirectory=atomos-journal-sealing\n",
        "CapabilityBoundingSet=\n",
        "ProcSubset=pid\n",
        "# As root (§12b): this unit presents the journal's sealing key",
        "WantedBy=multi-user.target\n",
    ] {
        assert!(sealed.contains(line), "{line:?} in:\n{sealed}");
    }
    // Ordered after the trusted clock, never pulling it in: the time
    // service does that (systemd.special).
    assert!(
        !sealed.contains("Wants=time-sync.target"),
        "pulls the trusted clock in:\n{sealed}"
    );
    // The sealed file begun, then its beginning said in it -- the line the
    // verifier finds a boot's sealing beginning by.
    let starts: Vec<&str> = sealed
        .lines()
        .filter(|line| line.starts_with("ExecStartPost="))
        .collect();
    assert_eq!(
        starts,
        [
            "ExecStartPost=/usr/bin/journalctl --rotate",
            "ExecStartPost=/bin/echo \"The journal\\'s sealing key is presented: journald seals \
             what follows (decision 0255)\"",
        ],
        "the beginning said once the sealed file is begun"
    );
    let stops: Vec<&str> = sealed
        .lines()
        .filter(|line| line.starts_with("ExecStopPost="))
        .collect();
    assert_eq!(
        stops,
        [
            "ExecStopPost=/bin/echo \"The journal\\'s sealing key is withdrawn next: journald \
             seals nothing after this (decision 0255)\"",
            "ExecStopPost=/usr/bin/journalctl --sync",
            "ExecStopPost=/bin/rm -f /run/atomos-journal-sealing/fss",
            "ExecStopPost=/usr/bin/journalctl --rotate",
            "ExecStopPost=/usr/bin/journalctl --sync"
        ],
        "the end said and written while the key is there; the key withdrawn before journald \
         begins its next file, which is synced before journald may stop"
    );
    // Word for word the lines the verifier knows.
    for line in [
        atomos_vault::sealing::PRESENTED_LINE,
        atomos_vault::sealing::WITHDRAWN_LINE,
    ] {
        assert!(
            sealed.contains(&line.replace('\'', "\\'")),
            "{line:?} in:\n{sealed}"
        );
    }
    assert!(
        image.exists("/etc/systemd/system/multi-user.target.wants/atomos-journal-sealed.service")
    );
}

#[test]
fn a_journal_kept_where_the_keyring_escrows_its_key_is_sealed_from_the_trusted_clock_on() {
    // Q-439, decision 0255: journald told to seal, the keys escrowed to
    // listed one a line; the unit that makes the pair once the clock is
    // trusted and journald writes to the pool, linking the key through
    // /run -- as root, with no socket and no capability, the journal's
    // directory and the sealing key's alone to write; written within a
    // minute of each epoch's end; the escrow's SHA-256 on the console; and
    // whatever fails, journalctl among it, taken away.
    let keys = [
        PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("public"),
        PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("public"),
    ];
    let mut config = on(SEALABLE_PROJECT, SEALABLE);
    config.recipients = keys.to_vec();
    let image = build_config(&config, &Nothing);
    let configuration = text(&image, CONFIGURATION);
    for setting in ["Seal=yes", "SyncIntervalSec=1m", "SplitMode=none"] {
        assert!(
            settings(&configuration).contains(&setting),
            "{setting} in {configuration}"
        );
    }
    assert_eq!(
        sealing::recipients(&text(&image, RECIPIENTS)).expect("listed"),
        keys
    );
    let unit = text(&image, SEALING_UNIT);
    for line in [
        "After=time-sync.target systemd-journal-flush.service\n",
        "RequiresMountsFor=/var/log/journal /var/lib/atomos-journal-sealing\n",
        // This machine's own directory, by its ID: never another's.
        "ConditionPathExists=!/var/log/journal/%m/verification-key.vault\n",
        "Type=oneshot\n",
        "StandardError=journal+console\n",
        "User=root\n",
        "PrivatePIDs=yes\n",
        "ReadWritePaths=/var/log/journal /var/lib/atomos-journal-sealing\n",
        "RestrictAddressFamilies=none\n",
        "CapabilityBoundingSet=\n",
        "# As root (§12b): this unit makes the journal's sealing key",
        "set -o pipefail; ",
        "journalctl --setup-keys --force --interval=60s | \
         /usr/lib/atomos/atomos-keyring escrow /etc/atomos/journal-recipients \
         \\\"$$directory\\\" /var/lib/atomos-journal-sealing /run/atomos-journal-sealing\"\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    // Before the flush no longer: journald copies the boot it held in
    // memory into a sealed file without a seal of its own.
    // Nor does it pull the trusted clock in, which is the time service's.
    for line in ["DefaultDependencies=no", "Before=", "WantedBy=", "Wants="] {
        assert!(!unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(!image.exists(
        "/etc/systemd/system/systemd-journal-flush.service.wants/atomos-journal-seal.service"
    ));

    // Of the baseline the unit is spared ProcSubset alone (§15.13), and it
    // alone of the image's units: every other one the baseline confines
    // keeps it.
    assert!(!unit.contains("ProcSubset="), "{unit}");
    for line in [
        "ProtectProc=invisible\n",
        "ProtectKernelTunables=yes\n",
        "# Excepted from the baseline (§12, §5a): this unit makes the journal's key pair once",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    let units: Vec<String> = image
        .entries()
        .keys()
        .map(|path| format!("/{}", path.trim_start_matches('/')))
        .filter(|path| path.starts_with("/etc/systemd/system/") && path.ends_with(".service"))
        // A link that wants one is no unit of its own.
        .filter(|path| image.read(path).is_some())
        .collect();
    let confined = |path: &&String| text(&image, path).contains("NoNewPrivileges=yes\n");
    assert!(units.iter().filter(confined).count() > 1, "{units:?}");
    let lifted: Vec<&String> = units
        .iter()
        .filter(confined)
        .filter(|path| !text(&image, path).contains("ProcSubset=pid\n"))
        .collect();
    assert_eq!(lifted, [SEALING_UNIT]);
}

#[test]
fn the_library_journald_seals_with_comes_where_it_seals_and_nowhere_else() {
    // systemd 257 opens libgcrypt only when asked to seal or verify, so it
    // is no dependency of systemd's: measured at boot, journalctl
    // --setup-keys says "Operation not supported" without it.
    let gcrypt = |config: &atomos_config::schema::Config| {
        let sandbox = Recording::default();
        build_config(config, &sandbox);
        sandbox
            .installs()
            .iter()
            .any(|step| step.iter().any(|word| word == "libgcrypt20"))
    };
    let mut sealed = on(SEALABLE_PROJECT, SEALABLE);
    sealed.recipients = vec![
        PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("public"),
    ];
    assert!(gcrypt(&sealed));
    let mut unsealed = on(SEALABLE_PROJECT, SEALABLE);
    unsealed.recipients = Vec::new();
    assert!(!gcrypt(&unsealed));
}

#[test]
fn a_journal_with_no_keyring_or_nobody_to_escrow_to_is_kept_unsealed() {
    // Nothing escrows the key without the keyring, and nobody verifies with
    // a key escrowed to nobody: neither is sealed, and the summary says why.
    let mut nobody = on(SEALABLE_PROJECT, SEALABLE);
    nobody.recipients = Vec::new();
    for image in [
        build(WITH_A_POOL, &Nothing),
        build_config(&nobody, &Nothing),
    ] {
        for setting in ["Seal=", "SyncIntervalSec=", "SplitMode="] {
            assert!(
                !text(&image, CONFIGURATION).contains(setting),
                "{setting} in {}",
                text(&image, CONFIGURATION)
            );
        }
        assert!(!image.exists(SEALING_UNIT));
        assert!(!image.exists(SEALED_UNIT));
        assert!(!image.exists(RECIPIENTS));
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
    let drop_ins = |image: &atomos_modulekit::rootfs::Rootfs| -> Vec<(&str, String)> {
        vec![
            ("atomos.conf", text(image, CONFIGURATION)),
            ("syslog.conf", text(image, NOT_TO_SYSLOG)),
        ]
    };
    let mut sealed = on(SEALABLE_PROJECT, SEALABLE);
    sealed.recipients = vec![
        PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("public"),
    ];
    for (what, image) in [
        ("in memory", build("", &Nothing)),
        (
            "on a pool",
            build(&format!("{WITH_A_POOL}journal:\n  keep: 30d\n"), &Nothing),
        ),
        ("on a pool, sealed", build_config(&sealed, &Nothing)),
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
