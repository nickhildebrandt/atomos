// SPDX-License-Identifier: Apache-2.0

//! A machine's pools backed up (V6): restic and the SSH client installed, the
//! target and its host key written down, each pool's unit given the vault's
//! two keys by the keyring, its top level mounted for its snapshots -- and
//! nothing of it where the vault does not open at boot.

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
fn a_pool_is_backed_up_by_a_unit_given_its_keys_on_its_top_level() {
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
    let unit = text(&image, "/etc/systemd/system/atomos-backup-data.service");
    for line in [
        "ExecStart=/usr/lib/atomos/backup-a-pool data\n",
        "Type=oneshot\n",
        "DynamicUser=yes\n",
        "LoadCredential=key:/run/atomos-keyring/give\n",
        "LoadCredential=repository:/run/atomos-keyring/give\n",
        "ReadWritePaths=/run/atomos-pools/data\n",
        "RequiresMountsFor=/run/atomos-pools/data\n",
        "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_SYS_ADMIN CAP_FOWNER\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    let timer = text(&image, "/etc/systemd/system/atomos-backup-data.timer");
    assert!(timer.contains("OnCalendar=weekly\n"), "{timer}");
    // The pool's top level, mounted by the storage module with its others.
    let top = text(
        &image,
        "/etc/systemd/system/run-atomos\\x2dpools-data.mount",
    );
    assert!(
        top.contains("Options=nodev,nosuid,subvolid=5,noexec\n"),
        "{top}"
    );
    // In directories root's alone: below the top level a subvolume is
    // guarded by its own mode, not by those above where it is mounted.
    assert!(top.contains("DirectoryMode=0700\n"), "{top}");
    // And its restore (Q-300): the restore itself, nothing starts but the
    // operator or the installer, and its check, each given the two keys.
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
    let restore = text(&image, "/usr/lib/atomos/restore-a-pool");
    assert!(restore.contains("--delete --overwrite always"), "{restore}");
    assert!(restore.contains("--verify"), "{restore}");
    let program = text(&image, "/usr/lib/atomos/backup-a-pool");
    assert!(program.starts_with("#!/bin/sh\n"), "{program}");
    assert!(program.contains("btrfs subvolume snapshot -r"), "{program}");
    assert!(program.contains("trap gone EXIT"), "{program}");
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
        "/usr/lib/atomos/backup-a-pool",
        "/etc/systemd/system/run-atomos\\x2dpools-data.mount",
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
    // Wanted by the databases' pool's backup, and ordered before it -- not
    // required: a server that does not answer leaves a power cut's snapshot.
    let unit = text(&image, "/etc/systemd/system/atomos-backup-data.service");
    assert!(
        unit.contains("Wants=network-online.target atomos-backup-checkpoint.service\n"),
        "{unit}"
    );
    assert!(
        unit.contains("atomos-backup-checkpoint.service\n"),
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
