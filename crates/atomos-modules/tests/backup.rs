// SPDX-License-Identifier: Apache-2.0

//! A site's machines backed up by ZFS raw sends, pulled by the hub (Q-454):
//! each pulled machine's endpoint, snapshots and restore units, each hub's
//! pulls and thinning, every part an account of its own given exactly its
//! powers over ZFS -- and nothing of it where the vault does not open at
//! boot.

mod common;

use atomos_config::schema::Config;
use atomos_modulekit::rootfs::Rootfs;

use common::files::text;
use common::sandboxes::Nothing;

/// The site: `keeper`, whose pool `backups` holds the backups, and `files`,
/// which it pulls.
const PROJECT: &str = "name: office\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - \
                       name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - \
                       name: keeper\n    instances: one\n  - name: files\n    instances: one\n";

/// An OpenSSH public key, as the build reads one from beside the project.
const PUBLIC: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/// `keeper`, the hub, its vault opened at boot.
const KEEPER: &str = "networks:\n  - network: lab\n    address: 10.9.0.2\nvault:\n  unlock: \
                      passphrase\npools:\n  - name: backups\n    disks: 2\n    holds: backups\n";

/// `files`, its vault opened at boot by `unlock`, with `more` at its end.
fn files(unlock: &str, more: &str) -> String {
    format!(
        "networks:\n  - network: lab\n    address: 10.9.0.20\nvault:\n  unlock: {unlock}\npools:\n  \
         - name: data\n    disks: 1\n    mirrored: false\n    encrypted: true\n    datasets:\n      \
         - name: srv\n        path: /srv\n{more}"
    )
}

/// The site's two machines, assembled, the project's `backup` settings
/// `settings`, and every public half of the backup's keys read as the build
/// reads them.
fn site(files: &str, settings: &str) -> (Config, Config) {
    let mut machines = common::projects::every(&format!("{PROJECT}{settings}"), &[KEEPER, files])
        .expect("assembled");
    for config in &mut machines {
        if let Some(backup) = config.backup.as_mut() {
            if let Some(hub) = backup.to.as_mut() {
                hub.key = Some(PUBLIC.to_owned());
                hub.host_key = Some(PUBLIC.to_owned());
                backup.signer = Some(PUBLIC.to_owned());
            }
            if let Some(holding) = backup.holding.as_mut() {
                for source in &mut holding.sources {
                    source.key = Some(PUBLIC.to_owned());
                    source.host_key = Some(PUBLIC.to_owned());
                }
            }
        }
    }
    let files = machines.swap_remove(1);
    (machines.swap_remove(0), files)
}

/// `config` built against the stand-in image.
fn imaged(config: &Config) -> Rootfs {
    common::build_config(config, &Nothing)
}

/// The lines a file holds, each asserted, and the ones it must not.
fn written_with(file: &str, lines: &[&str], never: &[&str]) {
    for line in lines {
        assert!(file.contains(line), "{line:?} in:\n{file}");
    }
    for line in never {
        assert!(!file.contains(line), "{line:?} in:\n{file}");
    }
}

#[test]
fn the_endpoint_is_reached_from_its_hub_alone_and_never_through_the_syn_proxy() {
    // On a network the internet does not reach: the hub's IPv4 address,
    // counted, and nothing of IPv6.
    let (_, files_config) = site(&files("passphrase", ""), "");
    let ruleset = common::files::rules(&imaged(&files_config));
    let accepted: Vec<&str> = ruleset
        .lines()
        .filter(|line| line.contains("dport 2022") && line.contains("accept"))
        .collect();
    assert_eq!(accepted.len(), 1, "{ruleset}");
    assert!(
        accepted[0].starts_with("\t\tiifname \"lab\" ip saddr 10.9.0.2 tcp dport 2022 update @"),
        "{ruleset}"
    );
    // On a network the internet reaches into, the same one address, and
    // no SYN proxy: a SYN forged from anyone else is dropped untracked.
    let exposed = PROJECT.replacen("internet: none", "internet: exposed", 1);
    let routed = |machine: &str, address: &str| {
        machine.replacen(
            &format!("address: {address}\n"),
            &format!(
                "address: {address}\n    gateway: 10.9.0.1\ndns:\n  upstream: [10.9.0.1, \
                 9.9.9.9]\n  tls_name: none\n"
            ),
            1,
        )
    };
    let mut machines = common::projects::every(
        &exposed,
        &[
            &routed(KEEPER, "10.9.0.2"),
            &routed(&files("passphrase", ""), "10.9.0.20"),
        ],
    )
    .expect("assembled");
    for config in &mut machines {
        if let Some(hub) = config.backup.as_mut().and_then(|backup| backup.to.as_mut()) {
            hub.key = Some(PUBLIC.to_owned());
            hub.host_key = Some(PUBLIC.to_owned());
        }
        if let Some(backup) = config.backup.as_mut() {
            backup.signer = Some(PUBLIC.to_owned());
        }
    }
    let ruleset = common::files::rules(&imaged(&machines[1]));
    let accepted: Vec<&str> = ruleset
        .lines()
        .filter(|line| line.contains("dport 2022") && line.contains("accept"))
        .collect();
    assert_eq!(
        accepted,
        [
            "\t\tiifname \"lab\" ip saddr 10.9.0.2 tcp dport 2022 accept\t# the backup's endpoint, \
          for 10.9.0.2 alone"
        ],
        "{ruleset}"
    );
    assert!(!ruleset.contains("synproxy"), "{ruleset}");
    assert!(!ruleset.contains("tcp2022"), "{ruleset}");
}

#[test]
fn a_pulled_machine_admits_its_hub_s_key_alone_from_its_address_to_its_own_datasets() {
    let (_, files) = site(&files("passphrase", ""), "");
    let image = imaged(&files);
    written_with(
        &text(&image, "/etc/atomos/backup/settings"),
        &["machine=files\n", "keep=90\n", "hub=10.9.0.2\n"],
        &["holding="],
    );
    assert!(
        text(&image, "/etc/atomos/backup/authorized_keys").ends_with(&format!(
            "restrict,from=\"10.9.0.2\",command=\"own\" {PUBLIC}\n"
        )),
        "{}",
        text(&image, "/etc/atomos/backup/authorized_keys")
    );
    assert!(
        text(&image, "/etc/atomos/backup/known_hosts")
            .ends_with(&format!("[10.9.0.2]:2022 {PUBLIC}\n")),
        "{}",
        text(&image, "/etc/atomos/backup/known_hosts")
    );
    // The pool's datasets, each with where it is mounted and its key: the
    // declared one the pool's, the journal's and the runtime vault's the
    // early key's.
    let listed = text(&image, "/etc/atomos/backup/datasets/data");
    written_with(
        &listed,
        &["srv /srv pool\n", "atomos-journal /var/log/journal early\n"],
        &[],
    );
    // Its keys, each to the one unit that uses it: the pool's to the
    // check alone, which reaches no network.
    written_with(
        &text(&image, "/etc/atomos/credentials.d/backup"),
        &[
            "give\tatomos-backup-endpoint.service\thost\tbackup_host_files\n",
            "give\tatomos-backup-snapshot-data.service\tkey\tbackup_signer_files\n",
            "give\tatomos-restore-fetch-data.service\tkey\tbackup_restore_files\n",
            "pool\tatomos-restore-check-data.service\tkey\tdata\n",
        ],
        &["backup_pull_", "atomos-restore-data.service", "order"],
    );
    // Whose signature its snapshots carry: its own key's.
    assert_eq!(
        text(&image, "/etc/atomos/backup/allowed_signers")
            .lines()
            .last(),
        Some(format!("files namespaces=\"atomos-backup\" {PUBLIC}").as_str())
    );
    // No restore order: none carried, and none of its units.
    assert!(image.entry("/etc/atomos/backup/restore/data").is_none());
    assert!(
        image
            .entry("/etc/systemd/system/atomos-restore-data.service")
            .is_none()
    );
}

#[test]
fn the_endpoint_is_an_ssh_server_of_keys_alone_run_as_its_account_whose_shell_sends() {
    let (_, files) = site(&files("passphrase", ""), "");
    let image = imaged(&files);
    written_with(
        &text(&image, "/etc/atomos/backup/sshd_config"),
        &[
            "Port 2022\n",
            "HostKey /run/credentials/atomos-backup-endpoint.service/host\n",
            "AuthorizedKeysFile /etc/atomos/backup/authorized_keys\n",
            "AllowUsers atomos-backup\n",
            "AuthenticationMethods publickey\n",
            "PasswordAuthentication no\n",
            "PermitTTY no\n",
            "AllowTcpForwarding no\n",
            "UsePAM no\n",
        ],
        &[],
    );
    written_with(
        &text(&image, "/etc/systemd/system/atomos-backup-endpoint.service"),
        &[
            "ExecStart=/usr/sbin/sshd -D -e -f /etc/atomos/backup/sshd_config\n",
            "User=atomos-backup\n",
            "DeviceAllow=/dev/zfs rw\n",
            "Requires=atomos-backup-delegation.service\n",
        ],
        &["User=root", "CAP_SYS_ADMIN", "DynamicUser=yes"],
    );
    let accounts = text(&image, "/etc/passwd");
    assert!(
        accounts
            .lines()
            .any(|line| line.starts_with("atomos-backup:")
                && line.ends_with(":/usr/lib/atomos/send-a-backup")),
        "the endpoint's one program is its account's shell:\n{accounts}"
    );
    for account in ["atomos-snapshot", "atomos-thin", "atomos-restore"] {
        assert!(
            accounts
                .lines()
                .any(|line| line.starts_with(&format!("{account}:"))
                    && line.ends_with(":/usr/sbin/nologin")),
            "{account}:\n{accounts}"
        );
    }
}

#[test]
fn a_pool_is_snapshotted_by_its_account_reaching_no_network_with_no_capability() {
    let (_, files) = site(&files("passphrase", ""), "backup:\n  every: 3d\n");
    let image = imaged(&files);
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-backup-snapshot-data.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/snapshot-a-pool data\n",
            "User=atomos-snapshot\n",
            "PrivateNetwork=yes\n",
            "DeviceAllow=/dev/zfs rw\n",
            "Requires=atomos-backup-delegation.service atomos-backup-mark-data.service\n",
            // The key it signs each snapshot with.
            "LoadCredential=key:",
            // Where it writes the moment marker, and nowhere else.
            "RequiresMountsFor=/srv\n",
            "ReadWritePaths=/srv/.atomos-backup\n",
        ],
        &["CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE", "User=root"],
    );
    // What makes the marker's directory its own first: as its account,
    // past the permissions of the dataset's root alone, with no network and
    // nothing of ZFS's.
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-backup-mark-data.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/mark-a-pool data\n",
            "User=atomos-snapshot\n",
            "PrivateNetwork=yes\n",
            "CapabilityBoundingSet=CAP_DAC_OVERRIDE\n",
            "AmbientCapabilities=CAP_DAC_OVERRIDE\n",
            "RequiresMountsFor=/srv\n",
            "ReadWritePaths=/srv\n",
        ],
        &[
            "User=root",
            "DeviceAllow=/dev/zfs",
            "LoadCredential",
            "WantedBy",
        ],
    );
    let timer = text(
        &image,
        "/etc/systemd/system/atomos-backup-snapshot-data.timer",
    );
    written_with(&timer, &["OnCalendar=*-*-1/3\n"], &[]);
    // The one unit of root's: no network, granting the powers at boot.
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-backup-delegation.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/delegate-the-backup machine data\n",
            "PrivateNetwork=yes\n",
            "Requires=atomos-pool-import-data.service atomos-pool-key-data.service\n",
            "After=atomos-pool-import-data.service atomos-pool-key-data.service \
             atomos-early-key.service\n",
        ],
        &["LoadCredential"],
    );
}

#[test]
fn a_pool_is_checked_by_units_nothing_starts_but_a_person_and_its_check_reaches_no_network() {
    let (_, files) = site(&files("passphrase", ""), "");
    let image = imaged(&files);
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-restore-fetch-data.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/fetch-a-restore data newest\n",
            "User=atomos-restore\n",
            "SystemCallFilter=~@mount\n",
        ],
        &[
            "WantedBy=",
            "PrivateNetwork=yes",
            "User=root",
            "@mount\nPrivateMounts",
        ],
    );
    // The check, root's: it loads the pool's key and mounts what it reads,
    // in a mount namespace of its own, and reaches no network.
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-restore-check-data.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/check-a-restore data asked\n",
            "User=root\n",
            "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH\n",
            "PrivateNetwork=yes\n",
            "SystemCallFilter=@mount\n",
            "PrivateMounts=yes\n",
            "After=atomos-restore-fetch-data.service atomos-keyring.service\n",
        ],
        &["WantedBy=", "SuccessAction", "~@mount"],
    );
    // What a fetch left, taken away as the machine starts.
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-restore-release-data.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/release-a-restore data\n",
            "WantedBy=multi-user.target\n",
        ],
        &[],
    );
}

#[test]
fn a_restore_order_is_carried_out_as_the_machine_starts_and_put_in_place_before_the_pool_mounts() {
    let (_, mut files) = site(&files("passphrase", ""), "");
    files.backup.as_mut().expect("backed up").orders.push(
        atomos_config::schema::backup::Order::Restore {
            pool: "data".to_owned(),
            order: "20261215T103000Z".parse().expect("a moment"),
            moment: Some("20261214T020000Z".parse().expect("a moment")),
        },
    );
    let image = imaged(&files);
    assert!(
        text(&image, "/etc/atomos/backup/restore/data")
            .ends_with("restore 20261215T103000Z 20261214T020000Z\n")
    );
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-restore-order-fetch-data.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/fetch-a-restore data ordered\n",
            "User=atomos-restore\n",
            "After=atomos-backup-delegation.service network-online.target \
             atomos-keyring.service atomos-restore-release-data.service\n",
            "WantedBy=multi-user.target\n",
        ],
        &["PrivateNetwork=yes"],
    );
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-restore-order-check-data.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/check-a-restore data ordered\n",
            "User=root\n",
            "RemainAfterExit=yes\n",
            "RuntimeDirectory=atomos-restore\n",
            "Requires=atomos-restore-order-fetch-data.service\n",
        ],
        &["SuccessAction"],
    );
    // The restart: no command at all, which the unit module refuses one of
    // that starts the machine again; the check's mark, a condition of
    // systemd's, decides.
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-restore-order-restart-data.service",
        ),
        &[
            "SuccessAction=reboot\n",
            "ConditionPathExists=/run/atomos-restore/data\n",
            "After=atomos-restore-order-check-data.service\n",
            "Type=oneshot\n",
        ],
        &["ExecCondition", "ExecStartPre"],
    );
    // Put in place early, after the pool's import and before its key.
    written_with(
        &text(&image, "/etc/systemd/system/atomos-restore-data.service"),
        &[
            "DefaultDependencies=no\n",
            "ExecStart=/usr/lib/atomos/restore-a-pool data\n",
            "After=atomos-pool-import-data.service\n",
            "Before=atomos-pool-key-data.service shutdown.target\n",
            "User=root\n",
            "PrivateNetwork=yes\n",
            "WantedBy=local-fs.target\n",
        ],
        &["LoadCredential"],
    );
    written_with(
        &text(&image, "/etc/atomos/credentials.d/backup"),
        &[
            "give\tatomos-restore-order-fetch-data.service\tkey\tbackup_restore_files\n",
            "pool\tatomos-restore-order-check-data.service\tkey\tdata\n",
        ],
        &["atomos-restore-data.service", "order-restart"],
    );
    // A confirmation: the early unit alone.
    files.backup.as_mut().expect("backed up").orders =
        vec![atomos_config::schema::backup::Order::Confirm {
            pool: "data".to_owned(),
            order: "20261215T103000Z".parse().expect("a moment"),
        }];
    let image = imaged(&files);
    assert!(
        text(&image, "/etc/atomos/backup/restore/data").ends_with("confirm 20261215T103000Z\n")
    );
    assert!(
        image
            .entry("/etc/systemd/system/atomos-restore-data.service")
            .is_some()
    );
    assert!(
        image
            .entry("/etc/systemd/system/atomos-restore-order-fetch-data.service")
            .is_none()
    );
}

#[test]
fn a_hub_pulls_each_machine_as_its_receiving_account_and_thins_with_another() {
    let (keeper, _) = site(
        &files("passphrase", ""),
        "backup:\n  every: 7d\n  keep: 180d\n",
    );
    let image = imaged(&keeper);
    written_with(
        &text(&image, "/etc/atomos/backup/settings"),
        &["machine=keeper\n", "keep=180\n", "holding=backups\n"],
        &["hub="],
    );
    assert!(
        text(&image, "/etc/atomos/backup/sources/files")
            .ends_with("address=10.9.0.20\npools=\"data\"\naccount=atomos-receive-1\n"),
        "{}",
        text(&image, "/etc/atomos/backup/sources/files")
    );
    assert!(
        text(&image, "/etc/atomos/backup/authorized_keys").ends_with(&format!(
            "restrict,from=\"10.9.0.20\",command=\"returned files\" {PUBLIC}\n"
        )),
        "{}",
        text(&image, "/etc/atomos/backup/authorized_keys")
    );
    assert!(
        text(&image, "/etc/atomos/backup/known_hosts")
            .ends_with(&format!("[10.9.0.20]:2022 {PUBLIC}\n")),
        "{}",
        text(&image, "/etc/atomos/backup/known_hosts")
    );
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-backup-pull-files.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/pull-a-backup files\n",
            "User=atomos-receive-1\n",
            "DeviceAllow=/dev/zfs rw\n",
            // A receive holds ZFS's power to mount; the unit never can.
            "SystemCallFilter=~@mount\n",
        ],
        &["CAP_SYS_ADMIN", "User=root", "PrivateNetwork=yes"],
    );
    written_with(
        &text(&image, "/etc/systemd/system/atomos-backup-pull-files.timer"),
        &["OnCalendar=Mon *-*-* 02:00:00\n"],
        &[],
    );
    written_with(
        &text(&image, "/etc/systemd/system/atomos-backup-thin.service"),
        &[
            "ExecStart=/usr/lib/atomos/thin-the-backups\n",
            "User=atomos-thin\n",
            "PrivateNetwork=yes\n",
        ],
        &["LoadCredential"],
    );
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-backup-delegation.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/delegate-the-backup hub backups\n",
            "Requires=atomos-pool-import-backups.service\n",
        ],
        &[],
    );
    written_with(
        &text(&image, "/etc/atomos/credentials.d/backup"),
        &[
            "give\tatomos-backup-endpoint.service\thost\tbackup_host_keeper\n",
            "give\tatomos-backup-pull-files.service\tkey\tbackup_pull_keeper\n",
        ],
        // The hub holds no key of the data it keeps.
        &["pool\t"],
    );
    // Each machine received as an account of its own, which logs in nowhere.
    assert!(
        text(&image, "/etc/passwd")
            .lines()
            .any(|line| line.starts_with("atomos-receive-1:")
                && line.ends_with(":/usr/sbin/nologin"))
    );
    // A hub's own data never goes to itself.
    assert!(image.entry("/etc/atomos/backup/datasets/backups").is_none());
    assert!(
        image
            .entry("/etc/systemd/system/atomos-backup-snapshot-backups.service")
            .is_none()
    );
}

#[test]
fn the_backup_s_programs_are_written_whole() {
    let (keeper, files) = site(&files("passphrase", ""), "");
    for image in [imaged(&keeper), imaged(&files)] {
        for program in [
            "snapshot-a-pool",
            "send-a-backup",
            "pull-a-backup",
            "thin-the-backups",
            "fetch-a-restore",
            "check-a-restore",
            "restore-a-pool",
            "release-a-restore",
            "delegate-the-backup",
        ] {
            let text = text(&image, &format!("/usr/lib/atomos/{program}"));
            assert!(
                text.starts_with("#!/bin/sh\n# Written by atomos"),
                "{program}"
            );
            for placeholder in [
                "@SETTINGS@",
                "@DATASETS@",
                "@REACHED@",
                "@PORT@",
                "@PREFIX@",
                "@SENDS@",
                "@ACCOUNTS@",
            ] {
                assert!(!text.contains(placeholder), "{placeholder} in {program}");
            }
        }
    }
}

#[test]
fn where_the_tpm_opens_the_vault_the_backup_is_written_as_under_any_other_way() {
    // The TPM opens the vault at boot (decision 0258), and with it the
    // backup's keys.
    let (_, files) = site(&files("tpm", ""), "");
    let image = imaged(&files);
    for path in [
        "/etc/atomos/backup/settings",
        "/usr/lib/atomos/send-a-backup",
        "/etc/systemd/system/atomos-backup-endpoint.service",
        "/etc/atomos/credentials.d/backup",
    ] {
        assert!(image.entry(path).is_some(), "{path}");
    }
}

#[test]
fn a_hub_that_pulls_nobody_admits_no_key_and_knows_no_host() {
    let alone = "name: office\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: \
                 lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: keeper\n    \
                 instances: one\n";
    let keeper = common::projects::every(alone, &[KEEPER])
        .expect("assembled")
        .swap_remove(0);
    let image = imaged(&keeper);
    for file in [
        "/etc/atomos/backup/authorized_keys",
        "/etc/atomos/backup/known_hosts",
    ] {
        assert!(
            text(&image, file).ends_with("# Nothing: no key logs in here.\n"),
            "{file}: {}",
            text(&image, file)
        );
    }
}

#[test]
fn a_second_pool_lists_its_own_datasets_and_none_of_the_first_s() {
    let second = "  - name: media\n    disks: 1\n    mirrored: false\n    encrypted: true\n    \
                  datasets:\n      - name: photos\n        path: /var/lib/photos\n";
    let (keeper, files) = site(&files("passphrase", second), "");
    let image = imaged(&files);
    written_with(
        &text(&image, "/etc/atomos/backup/datasets/media"),
        &["photos /var/lib/photos pool\n"],
        &["atomos-journal", "atomos-keyring"],
    );
    written_with(
        &text(&image, "/etc/atomos/backup/datasets/data"),
        &[
            "srv /srv pool\n",
            "atomos-keyring /var/lib/atomos-keyring/vault early\n",
        ],
        &["photos"],
    );
    // The hub pulls both.
    assert!(
        text(&imaged(&keeper), "/etc/atomos/backup/sources/files")
            .ends_with("pools=\"data media\"\naccount=atomos-receive-1\n")
    );
}

#[test]
fn a_tree_that_refuses_a_program_a_setting_or_the_keyring_s_table_says_which() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::sources::Sources;

    // A directory where the module writes a file: what it was writing is
    // said, rather than that something went wrong.
    let (_, files) = site(&files("passphrase", ""), "");
    let registry = atomos_modules::registry().expect("it registers");
    let plan =
        atomos_engine::plan::derive(&files, &registry, &atomos_engine::plan::Auxiliary::new())
            .expect("a plan");
    let step = &plan
        .steps
        .iter()
        .find(|planned| planned.module == atomos_modules::backup::ID)
        .expect("the backup's step")
        .step;
    for (in_the_way, said) in [
        (
            "/usr/lib/atomos/snapshot-a-pool/x",
            "a program of the backup's",
        ),
        (
            "/etc/atomos/backup/settings/x",
            "/etc/atomos/backup/settings",
        ),
        (
            "/etc/atomos/credentials.d/backup/x",
            "its part of the keyring's table",
        ),
    ] {
        let mut image = common::image();
        image
            .write(in_the_way, b"in the way", 0o644)
            .expect("a directory in the way");
        let mut build = Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Nothing,
            written: &atomos_modulekit::written::Written::default(),
        };
        let error = atomos_modules::backup::Backup
            .run(step, &mut build)
            .map(drop)
            .expect_err(in_the_way);
        let told = atomos_error::said(&error);
        assert!(told.contains(said), "{in_the_way}: {told}");
    }
}

/// The calls the backup's programs make of `zfs`, made of the model their
/// own tests run against, and what OpenZFS answered to them, recorded on a
/// test's hub (`crates/atomos-cli/data/machines/backup`, whose `keeper`
/// makes them of OpenZFS as a test of its own).
const ANSWERS: [&str; 2] = [
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../atomos-cli/data/machines/backup/zfs-answers"
    ),
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../atomos-cli/data/machines/backup/zfs-answers.txt"
    ),
];

/// `zfs-answers`, made of the model of `zfs` (tests/fixtures/backup/zfs)
/// in a state of the test's own, below a pool `backups`: held to `answers`
/// where it is given.
fn zfs_answers(answers: Option<&std::path::Path>) -> std::process::Output {
    let state = tempfile::Builder::new()
        .prefix("atomos-zfs-answers-")
        .tempdir()
        .expect("a directory of the test's own");
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/backup");
    let path = format!("{fixtures}:{}", std::env::var("PATH").unwrap_or_default());
    atomos_testkit::run::command("sh")
        .arg("-c")
        .arg("zfs create backups >/dev/null && sh \"$0\" backups/atomos-zfs-answers \"$@\"")
        .arg(ANSWERS[0])
        .args(answers)
        .env("PATH", path)
        .env("S", state.path())
        .output()
        .expect("sh runs")
}

#[test]
fn the_model_of_zfs_answers_each_call_the_programs_make_as_openzfs_answered_it() {
    // Differential oracle (Q-454, decision 0058): the model of `zfs` the
    // programs' tests run against (tests/fixtures/backup/zfs) answers each
    // kind of call the programs make -- what it prints, complains of and
    // ends with, what a pool makes its own said by what it equals -- as
    // OpenZFS answered the same calls on a test's hub, recorded beside
    // the calls. A model that drifts from OpenZFS fails here, not on a
    // machine.
    let recorded = std::fs::read_to_string(ANSWERS[1]).expect("the answers recorded");
    let transcript = zfs_answers(None);
    assert!(
        transcript.status.success(),
        "{}",
        String::from_utf8_lossy(&transcript.stderr)
    );
    let answered = String::from_utf8_lossy(&transcript.stdout);
    let differs = answered
        .lines()
        .zip(recorded.lines())
        .position(|(answered, recorded)| answered != recorded);
    assert_eq!(
        (differs, answered.lines().count()),
        (None, recorded.lines().count()),
        "the model answered otherwise at line {:?}:\n{}",
        differs.map(|line| line + 1),
        answered
    );
    // Held to them, it says nothing and ends well.
    let held = zfs_answers(Some(std::path::Path::new(ANSWERS[1])));
    assert_eq!(
        (held.status.code(), held.stdout.len(), held.stderr.len()),
        (Some(0), 0, 0),
        "{}",
        String::from_utf8_lossy(&held.stderr)
    );
}

#[test]
fn zfs_answers_held_to_other_answers_says_the_first_line_that_differs_and_that_alone() {
    // Technique: error guessing, one recorded line changed. Oracle: the
    // script's own words -- what a failed `tests:zfs-answers` says is
    // what testd's claim keeps of it, its first 240 characters, so the
    // difference comes first and alone: no transcript before it.
    let recorded = std::fs::read_to_string(ANSWERS[1]).expect("the answers recorded");
    let changed = recorded.replacen("exit 0", "exit 9", 1);
    let line = recorded
        .lines()
        .position(|line| line == "exit 0")
        .expect("a call that ended well")
        + 1;
    let other = tempfile::NamedTempFile::new().expect("a file of the test's own");
    std::fs::write(other.path(), changed).expect("written");
    let held = zfs_answers(Some(other.path()));
    let complained = String::from_utf8_lossy(&held.stderr);
    assert_eq!(held.status.code(), Some(1), "{complained}");
    assert!(
        held.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&held.stdout)
    );
    assert!(
        complained.starts_with(&format!(
            "zfs answered otherwise at line {line}:\n  exit 0\nwhere {} says:\n  exit 9\n",
            other.path().display()
        )),
        "{complained}"
    );
}
