// SPDX-License-Identifier: Apache-2.0

//! A machine's pools backed up (V6, M19.6): restic and the SSH client
//! installed, the target and its host key written down, each pool's datasets
//! listed, each pool's unit given the vault's two keys by the keyring and
//! the grants its snapshots take -- and nothing of it where the vault does
//! not open at boot.

mod common;

use atomos_modulekit::rootfs::Rootfs;

use common::files::text;
use common::sandboxes::Nothing;

/// The project `keeper` is a machine of, and the target it declares once.
const PROJECT: &str = "name: office\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n  - \
                       name: keeper\n    instances: one\nbackups:\n  - name: nas\n    to: \
                       sftp://restic@192.0.2.10:2222/srv/restic\n    host_key: ssh-ed25519 \
                       AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll\n";

/// A machine with a pool, its vault opened at boot by `unlock`, backing up to
/// the project's target.
fn source(unlock: &str) -> String {
    format!(
        "vault:\n  unlock: {unlock}\nstorage:\n  pools:\n    - name: data\n      disks: 1\n      \
         mirrored: false\n      subvolumes:\n        - name: srv\n          path: \
         /srv\nbackup:\n  to: nas\n  key: vault:backup-ssh\n  repository: \
         vault:backup-repository\n  every: 7d\n"
    )
}

/// `source`, the one machine of [`PROJECT`], built against the stand-in image.
fn build_machine(source: &str) -> Rootfs {
    common::build_config(&common::of_a_project(PROJECT, source), &Nothing)
}

#[test]
fn a_pool_is_backed_up_from_its_snapshots_by_a_unit_given_its_keys() {
    let image = build_machine(&source("passphrase"));
    let settings = text(&image, "/etc/atomos/backup/settings");
    for line in [
        "to=sftp://restic@192.0.2.10:2222/srv/restic\n",
        "user=restic\n",
        "host=192.0.2.10\n",
        "port=2222\n",
        "directory=/srv/restic\n",
        "machine=keeper\n",
    ] {
        assert!(settings.contains(line), "{line:?} in:\n{settings}");
    }
    // The host key, under the port it is reached on.
    let known = text(&image, "/etc/atomos/backup/known_hosts");
    assert!(
        known.contains(
            "[192.0.2.10]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll\n"
        ),
        "{known}"
    );
    // The pool's datasets, each where it is mounted: the declared one, the
    // journal's, and the runtime vault's.
    let listed = text(&image, "/etc/atomos/backup/datasets/data");
    assert!(
        listed.ends_with(
            "srv /srv\natomos-journal /var/log/journal\natomos-keyring \
             /var/lib/atomos-keyring/vault\n"
        ),
        "{listed}"
    );
    // The two keys, the vault's entries the block names, and nothing else.
    let table = text(&image, "/etc/atomos/credentials.d/backup");
    assert!(
        table.contains("give\tatomos-backup-data.service\tkey\tbackup-ssh\n"),
        "{table}"
    );
    assert!(
        table.contains("give\tatomos-backup-data.service\trepository\tbackup-repository\n"),
        "{table}"
    );
    let timer = text(&image, "/etc/systemd/system/atomos-backup-data.timer");
    assert!(timer.contains("OnCalendar=weekly\n"), "{timer}");
    // What a run cut short by a lost power left, let go as the machine starts.
    let release = text(
        &image,
        "/etc/systemd/system/atomos-backup-release-data.service",
    );
    for line in [
        "ExecStart=/usr/lib/atomos/release-a-backup data everything\n",
        "Requires=atomos-pool-import-data.service\n",
        "WantedBy=multi-user.target\n",
    ] {
        assert!(release.contains(line), "{line:?} in:\n{release}");
    }
    assert!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/atomos-backup-release-data.service")
            .is_some()
    );
}

/// The lines a unit holds, each asserted, and the ones it must not.
fn written_with(unit: &str, lines: &[&str], never: &[&str]) {
    for line in lines {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    for line in never {
        assert!(!unit.contains(line), "{line:?} in:\n{unit}");
    }
}

#[test]
fn a_backup_s_power_over_the_pool_is_a_unit_s_that_reaches_no_network_and_restic_holds_none() {
    let image = build_machine(&source("passphrase"));
    // The snapshots: taken, and let go however it stops, by the one unit
    // that may administer the system and open /dev/zfs -- reaching no
    // network, and stopped once nothing needs it.
    let taking = text(
        &image,
        "/etc/systemd/system/atomos-backup-snapshot-data.service",
    );
    written_with(
        &taking,
        &[
            "StopWhenUnneeded=yes\n",
            "Requires=atomos-pool-import-data.service\n",
            "After=atomos-pool-import-data.service atomos-backup-release-data.service\n",
            "RequiresMountsFor=/srv /var/log/journal /var/lib/atomos-keyring/vault\n",
            "Type=oneshot\n",
            "RemainAfterExit=yes\n",
            "ExecStart=/usr/lib/atomos/prepare-a-backup data\n",
            "ExecStopPost=/usr/lib/atomos/release-a-backup data snapshots\n",
            "DynamicUser=yes\n",
            "PrivateNetwork=yes\n",
            "RestrictAddressFamilies=none\n",
            "CapabilityBoundingSet=CAP_SYS_ADMIN\n",
            "DeviceAllow=/dev/zfs rw\n",
        ],
        // A snapshot belongs to nobody: taking one makes nothing a user
        // owns, so the user of the moment stays.
        &["LoadCredential=", "WantedBy=", "@mount", "User=root"],
    );
    // Each snapshot mounted read-only by systemd, bound to that unit.
    for (name, escaped) in [
        ("srv", "srv"),
        ("atomos-journal", "atomos\\x2djournal"),
        ("atomos-keyring", "atomos\\x2dkeyring"),
    ] {
        let mount = text(
            &image,
            &format!("/etc/systemd/system/run-atomos\\x2dbackup-data-{escaped}.mount"),
        );
        written_with(
            &mount,
            &[
                "BindsTo=atomos-backup-snapshot-data.service\n",
                "StopWhenUnneeded=yes\n",
                &format!("What=data/{name}@atomos-backup\n"),
                &format!("Where=/run/atomos-backup/data/{name}\n"),
                "Options=nodev,nosuid,ro,noexec\n",
                "DirectoryMode=0700\n",
            ],
            &["WantedBy="],
        );
    }
    // restic: given the keys, reaching the target, reading and nothing more
    // -- no power to administer the system, no device, no mount.
    let unit = text(&image, "/etc/systemd/system/atomos-backup-data.service");
    written_with(
        &unit,
        &[
            "ExecStart=/usr/lib/atomos/backup-a-pool data\n",
            "Type=oneshot\n",
            "DynamicUser=yes\n",
            "LoadCredential=key:/run/atomos-keyring/give\n",
            "LoadCredential=repository:/run/atomos-keyring/give\n",
            "Requires=run-atomos\\x2dbackup-data-srv.mount \
             run-atomos\\x2dbackup-data-atomos\\x2djournal.mount \
             run-atomos\\x2dbackup-data-atomos\\x2dkeyring.mount\n",
            "CapabilityBoundingSet=CAP_DAC_READ_SEARCH\n",
            "AmbientCapabilities=CAP_DAC_READ_SEARCH\n",
            "SystemCallFilter=@system-service\nSystemCallFilter=~@mount\n",
        ],
        &[
            "CAP_SYS_ADMIN",
            "DeviceAllow=",
            "ExecStopPost=",
            "ReadWritePaths=",
            "SystemCallFilter=@mount",
        ],
    );
    assert!(
        unit.contains("After=network-online.target atomos-keyring.service"),
        "{unit}"
    );
}

#[test]
fn a_pool_is_restored_by_units_nothing_starts_and_its_check_lets_go_what_it_made() {
    let image = build_machine(&source("passphrase"));
    let table = text(&image, "/etc/atomos/credentials.d/backup");
    // Its restore (Q-300): the restore itself, nothing starts but the
    // operator or the installer, writing each dataset at its place; and its
    // check, on the pool, letting go what it made after.
    for unit in [
        "atomos-restore-data.service",
        "atomos-restore-check-data.service",
    ] {
        assert!(
            table.contains(&format!("give\t{unit}\tkey\tbackup-ssh\n")),
            "{table}"
        );
        let written = text(&image, &format!("/etc/systemd/system/{unit}"));
        assert!(
            written.contains("ExecStart=/usr/lib/atomos/restore-a-pool data"),
            "{written}"
        );
        assert!(
            !written.contains("WantedBy="),
            "nothing starts it:\n{written}"
        );
    }
    // An account of its own (§12b): never root, which reaching the target
    // could reach systemd as, and never a user of the moment, whose uid the
    // next service is given with what a restore cut short left. With the
    // powers giving each file its owner takes, which restic, run by anybody
    // but root, would otherwise go on without, said by nothing.
    let restore = text(&image, "/etc/systemd/system/atomos-restore-data.service");
    written_with(
        &restore,
        &[
            "ReadWritePaths=/srv /var/log/journal /var/lib/atomos-keyring/vault\n",
            "User=atomos-restore\nGroup=atomos-restore\n",
            "CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_SYS_ADMIN CAP_FOWNER \
             CAP_FSETID\n",
        ],
        &["DynamicUser="],
    );
    // The check split as the backup is: the dataset it restores into made
    // and destroyed by a unit that reaches no network, mounted by systemd,
    // and restic writing into it with no power to administer the system.
    let staging = text(
        &image,
        "/etc/systemd/system/atomos-restore-check-staging-data.service",
    );
    written_with(
        &staging,
        &[
            "StopWhenUnneeded=yes\n",
            "ExecStart=/usr/lib/atomos/stage-a-restore-check data\n",
            "ExecStopPost=/usr/lib/atomos/release-a-backup data staging\n",
            "User=root\nGroup=root\n",
            "PrivateNetwork=yes\n",
            "CapabilityBoundingSet=CAP_SYS_ADMIN\n",
            "DeviceAllow=/dev/zfs rw\n",
        ],
        &["LoadCredential=", "WantedBy=", "DynamicUser="],
    );
    let mount = text(
        &image,
        "/etc/systemd/system/run-atomos\\x2drestore\\x2dcheck-data.mount",
    );
    written_with(
        &mount,
        &[
            "BindsTo=atomos-restore-check-staging-data.service\n",
            "What=data/atomos-restore-check\n",
            "Where=/run/atomos-restore-check/data\n",
            "Options=nodev,nosuid,noexec\n",
        ],
        &["WantedBy="],
    );
    let check = text(
        &image,
        "/etc/systemd/system/atomos-restore-check-data.service",
    );
    written_with(
        &check,
        &[
            "Requires=run-atomos\\x2drestore\\x2dcheck-data.mount\n",
            "ReadWritePaths=/run/atomos-restore-check/data\n",
            "User=atomos-restore\nGroup=atomos-restore\n",
            "CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID\n",
            "SystemCallFilter=~@mount\n",
        ],
        &[
            "DynamicUser=",
            "CAP_SYS_ADMIN",
            "DeviceAllow=",
            "ExecStopPost=",
            "SystemCallFilter=@mount",
        ],
    );
}

#[test]
fn the_restore_s_account_is_made_and_the_keyring_is_asked_by_systemd_alone() {
    let image = build_machine(&source("passphrase"));
    // Made through the account module: a service account, no way in.
    let passwd = text(&image, "/etc/passwd");
    let line = passwd
        .lines()
        .find(|line| line.starts_with("atomos-restore:"))
        .unwrap_or_else(|| panic!("no account in:\n{passwd}"));
    let fields: Vec<&str> = line.split(':').collect();
    assert_eq!(
        (fields[4], fields[5], fields[6]),
        ("atomos-restore", "/nonexistent", "/usr/sbin/nologin"),
        "{line}"
    );
    let uid: u32 = fields[2].parse().expect("a number");
    assert!((100..1000).contains(&uid), "{line}");
    // Every unit the keyring gives a credential to is one whose own program
    // cannot ask it again as root -- the keyring's assumption about who
    // asks (atomos-keyring's give) -- and no user of the moment leaves
    // anything behind: the image's audit of who its services run as.
    atomos_engine::audit::who_the_services_run_as(&image)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    // A restore given back to root is what that audit refuses.
    let path = "/etc/systemd/system/atomos-restore-check-data.service";
    let mut rooted = image;
    let unit = text(&rooted, path).replace("User=atomos-restore\nGroup=atomos-restore\n", "");
    rooted.write(path, unit.as_bytes(), 0o644).expect("written");
    let Err(atomos_engine::audit::Carries::RootAsksTheKeyring { unit, socket, .. }) =
        atomos_engine::audit::who_the_services_run_as(&rooted)
    else {
        panic!("a restore of root's that reaches the network is refused");
    };
    assert_eq!((unit.as_str(), socket), (path, "/run/atomos-keyring/give"));
}

#[test]
fn the_backup_s_programs_are_written_whole() {
    let image = build_machine(&source("passphrase"));
    let program = text(&image, "/usr/lib/atomos/backup-a-pool");
    assert!(program.starts_with("#!/bin/sh\n"), "{program}");
    assert!(!program.contains("zfs snapshot"), "{program}");
    assert!(!program.contains("zfs destroy"), "{program}");
    assert!(!program.contains("@REACHED@"), "{program}");
    assert!(!program.contains("@ON_TOP@"), "{program}");
    let preparing = text(&image, "/usr/lib/atomos/prepare-a-backup");
    assert!(preparing.contains("zfs snapshot \"$@\""), "{preparing}");
    assert!(!preparing.contains("restic"), "{preparing}");
    // Taking snapshots and making a dataset are two programs: the one that
    // takes them runs as a user of the moment, which never makes a dataset.
    assert!(!preparing.contains("zfs create"), "{preparing}");
    let staging = text(&image, "/usr/lib/atomos/stage-a-restore-check");
    assert!(
        staging.contains("zfs create -u -o encryption=aes-256-gcm"),
        "{staging}"
    );
    assert!(!staging.contains("zfs snapshot"), "{staging}");
    assert!(!staging.contains('@'), "{staging}");
    let restoring = text(&image, "/usr/lib/atomos/restore-a-pool");
    assert!(
        restoring.contains("--delete --overwrite always"),
        "{restoring}"
    );
    assert!(restoring.contains("--verify"), "{restoring}");
    let releasing = text(&image, "/usr/lib/atomos/release-a-backup");
    assert!(releasing.contains("@atomos-backup)"), "{releasing}");
}

#[test]
fn each_device_of_a_class_backs_up_to_a_repository_of_its_own() {
    // Rule 5: a class's data is each device's. Its settings name the
    // repository as the build writes the device's name, and both programs
    // take the name the device filled from its machine ID at boot.
    let class = common::of_a_project(
        &PROJECT.replace("instances: one", "instances: many"),
        &source("passphrase"),
    );
    let image = common::build_config(&class, &Nothing);
    let settings = text(&image, "/etc/atomos/backup/settings");
    assert!(settings.contains("machine=keeper-????????\n"), "{settings}");
    let named = "case $machine in *'?'*) machine=$(cat /etc/hostname) ;; esac\n";
    for program in [
        "/usr/lib/atomos/backup-a-pool",
        "/usr/lib/atomos/restore-a-pool",
    ] {
        let written = text(&image, program);
        let read = written.find(". /etc/atomos/backup/settings").expect("read");
        let filled = written
            .find(named)
            .unwrap_or_else(|| panic!("{program}:\n{written}"));
        let used = written.find("RESTIC_REPOSITORY=").expect("used");
        assert!(read < filled && filled < used, "{program}:\n{written}");
    }
    // A single machine's is its own name, which has nothing to fill.
    let single = text(
        &build_machine(&source("passphrase")),
        "/etc/atomos/backup/settings",
    );
    assert!(single.contains("machine=keeper\n"), "{single}");
}

#[test]
fn a_backup_every_few_days_starts_on_the_first_of_the_month_and_so_many_days_after() {
    // A day and a week are systemd's own words; any other number of days
    // counts from each month's first, so that two backups are never further
    // apart than written.
    let image = build_machine(&source("passphrase").replace("every: 7d", "every: 3d"));
    let timer = text(&image, "/etc/systemd/system/atomos-backup-data.timer");
    assert!(timer.contains("OnCalendar=*-*-1/3\n"), "{timer}");
    assert!(
        timer.contains("Description=Back the pool data up on the days *-*-1/3\n"),
        "{timer}"
    );
    let daily = build_machine(&source("passphrase").replace("  every: 7d\n", ""));
    let timer = text(&daily, "/etc/systemd/system/atomos-backup-data.timer");
    assert!(timer.contains("OnCalendar=daily\n"), "{timer}");
    assert!(
        timer.contains("Description=Back the pool data up daily\n"),
        "{timer}"
    );
}

#[test]
fn where_the_vault_does_not_open_at_boot_nothing_of_it_is_written() {
    let image = build_machine(&source("tpm"));
    for path in [
        "/etc/atomos/backup/settings",
        "/etc/atomos/credentials.d/backup",
        "/etc/systemd/system/atomos-backup-data.service",
        "/etc/systemd/system/atomos-backup-release-data.service",
        "/etc/systemd/system/atomos-backup-snapshot-data.service",
        "/usr/lib/atomos/backup-a-pool",
        "/usr/lib/atomos/prepare-a-backup",
        "/usr/lib/atomos/stage-a-restore-check",
        "/usr/lib/atomos/release-a-backup",
        "/etc/atomos/backup/datasets/data",
    ] {
        assert!(image.read(path).is_none(), "{path} is written");
    }
}

#[test]
fn postgresql_writes_out_what_it_holds_before_its_pool_is_snapshotted() {
    let image = build_machine(&format!(
        "{}postgres:\n  databases:\n    - name: notes\n",
        source("passphrase")
    ));
    let checkpoint = text(
        &image,
        "/etc/systemd/system/atomos-backup-checkpoint.service",
    );
    for line in [
        "Type=oneshot\n",
        "User=postgres\n",
        "Requires=atomos-postgresql.service\n",
        "--command=CHECKPOINT",
    ] {
        assert!(checkpoint.contains(line), "{line:?} in:\n{checkpoint}");
    }
    // Wanted by what takes the databases' pool's snapshots, and ordered
    // before it -- not required: a server that does not answer leaves a
    // power cut's snapshot.
    let unit = text(
        &image,
        "/etc/systemd/system/atomos-backup-snapshot-data.service",
    );
    assert!(
        unit.contains("Wants=atomos-backup-checkpoint.service\n"),
        "{unit}"
    );
    assert!(
        unit.contains("atomos-backup-release-data.service atomos-backup-checkpoint.service\n"),
        "{unit}"
    );
    assert!(
        !unit.contains("Requires=atomos-backup-checkpoint"),
        "{unit}"
    );
    // And nothing pulls it in but the backup.
    assert!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/atomos-backup-checkpoint.service")
            .is_none()
    );
}
