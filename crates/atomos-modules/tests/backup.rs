// SPDX-License-Identifier: Apache-2.0

//! A site's machines backed up by ZFS raw sends, pulled by the hub (Q-454):
//! each pulled machine's endpoint, snapshots and restore units, each hub's
//! pulls and thinning, every part an account of its own given exactly its
//! powers over ZFS -- and nothing of it where the vault does not open at
//! boot.

mod common;

use atomos_config::schema::Config;
use atomos_modulekit::module::Legacy;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::backup::Backup;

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
                      passphrase\npools:\n  - name: backups\n    disks: 2\n    holds: [backups]\n";

/// `files`, its vault opened at boot by `unlock`, with `more` at its end.
fn files(unlock: &str, more: &str) -> String {
    format!(
        "networks:\n  - network: lab\n    address: 10.9.0.20\nvault:\n  unlock: {unlock}\npools:\n  \
         - name: data\n    disks: 1\n    encrypted: true\n    datasets:\n      \
         - name: srv\n        path: /srv\n{more}"
    )
}

/// The site's two machines, assembled, the project's `backup` settings
/// `settings`, and every public half of the backup's keys read as the build
/// reads them.
fn site(files: &str, settings: &str) -> (Config, Config) {
    let mut machines = common::projects::every(&format!("{PROJECT}{settings}"), &[KEEPER, files])
        .expect("assembled");
    given_the_backup_s_keys(&mut machines);
    let files = machines.swap_remove(1);
    (machines.swap_remove(0), files)
}

/// `machines` given every public half of the backup's keys, read as the
/// build reads them.
fn given_the_backup_s_keys(machines: &mut [Config]) {
    for config in machines {
        if let Some(backup) = config.backup.as_mut() {
            if let Some(hub) = backup.to.as_mut() {
                hub.key = Some(PUBLIC.to_owned());
                hub.host_key = Some(PUBLIC.to_owned());
                backup.signer = Some(PUBLIC.to_owned());
                backup.deposit = Some(PUBLIC.to_owned());
            }
            if let Some(holding) = backup.holding.as_mut() {
                for source in &mut holding.sources {
                    source.key = Some(PUBLIC.to_owned());
                    source.host_key = Some(PUBLIC.to_owned());
                }
            }
        }
    }
}

/// `machine`, whose address on `lab` is `address`, with `lab` its way out:
/// the router at `10.9.0.1`, whose resolver it asks first.
fn behind_the_router(machine: &str, address: &str) -> String {
    machine.replacen(
        &format!("address: {address}\n"),
        &format!(
            "address: {address}\n    gateway: 10.9.0.1\ndns:\n  upstream: [10.9.0.1, 9.9.9.9]\n  \
             tls_name: none\n"
        ),
        1,
    )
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
    let mut machines = common::projects::every(
        &exposed,
        &[
            &behind_the_router(KEEPER, "10.9.0.2"),
            &behind_the_router(&files("passphrase", ""), "10.9.0.20"),
        ],
    )
    .expect("assembled");
    given_the_backup_s_keys(&mut machines);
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

/// Verifies: REQ-FIREWALL-39, REQ-BACKUP-122. Technique: partition, metamorphic. Oracle: reference.
///
/// The backup's endpoint on a network the internet is behind and does not
/// reach into (realuse-r26-1), its hub pulling two machines: every claim
/// of an accept within the subnet, or of none from beyond it, of the hub
/// and of each machine it pulls -- the endpoint's from each one peer among
/// them -- asked of nft's own listing of the ruleset its image loads: held,
/// failed once broken by its own breaker, held again once mended.
#[test]
#[ignore = "an oracle: needs the pinned nft, and unshare, and the mechanism stage runs it"]
fn a_hub_and_the_machines_it_pulls_hold_their_claims_of_the_endpoint_on_the_loaded_ruleset() {
    let project = format!(
        "{}  - name: books\n    instances: one\n",
        PROJECT.replacen("internet: none", "internet: outbound", 1)
    );
    let mut machines = common::projects::every(
        &project,
        &[
            &behind_the_router(KEEPER, "10.9.0.2"),
            &behind_the_router(&files("passphrase", ""), "10.9.0.20"),
            &behind_the_router(
                &files("passphrase", "").replacen("10.9.0.20", "10.9.0.21", 1),
                "10.9.0.21",
            ),
        ],
    )
    .expect("assembled");
    given_the_backup_s_keys(&mut machines);
    for (config, peers) in machines.iter().zip([
        &["10.9.0.20", "10.9.0.21"][..],
        &["10.9.0.2"],
        &["10.9.0.2"],
    ]) {
        let claims: Vec<_> = atomos_config::expectations::derive(config)
            .into_iter()
            .filter(|claim| {
                claim.id.starts_with("firewall:within")
                    || claim.id.starts_with("firewall:not_beyond")
            })
            .collect();
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        for peer in peers {
            let id = format!("firewall:within/lab/tcp/2022/{peer}");
            assert!(ids.contains(&id.as_str()), "{id}: {ids:?}");
        }
        assert!(ids.contains(&"firewall:not_beyond/lab/tcp/2022"), "{ids:?}");
        let said =
            common::oracle::held_broken_mended(&common::files::rules(&imaged(config)), &claims);
        assert_eq!(
            said.lines().collect::<Vec<_>>(),
            common::oracle::each_held_broken_mended(&claims),
            "{}: {said}",
            config.name.value
        );
    }
}

#[test]
fn a_pulled_machine_admits_its_hub_s_key_alone_from_its_address_to_its_own_datasets() {
    let (_, files) = site(&files("passphrase", ""), "");
    let image = imaged(&files);
    written_with(
        &text(&image, "/etc/atomos/backup/settings"),
        &[
            "machine=files\n",
            "keep=90\n",
            "every=1\n",
            "hub=10.9.0.2\n",
        ],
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
    // The pool's datasets the backup sends, each with where it is mounted
    // and its key: the declared one the pool's, the journal's the early
    // key's.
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

/// Verifies: Q-454 and decision 0362 -- the configuration's default backup
/// and what the backup keeps agree by type, never by a figure said twice
/// (coretech-r102 D-3; the coordinator, 2026-12-30 23:48): the settings and
/// the pool's list the default lays, at the paths `keeping` names, read by
/// the keeping's one reader as a dataset taken, every one the list names,
/// and none it does not. The days each snapshot stays are
/// `keeping::LOCAL_KEEP_DAYS` alone; the configuration holds no figure of
/// its own to compare. Technique: partition (a dataset declared, the
/// journal's, one not listed). Oracle: `atomos_backup_moment::keeping::of`,
/// the reader Files says a dataset's versions by.
#[test]
fn the_keeping_reads_what_a_default_backup_lays_as_each_listed_dataset_taken() {
    use std::path::Path;

    use atomos_backup_moment::keeping::{self, Keeping};

    let (_, files) = site(&files("passphrase", ""), "");
    let image = imaged(&files);
    let laid = tempfile::tempdir().expect("a directory");
    let list = format!("{}/data", keeping::DATASETS);
    for path in [keeping::SETTINGS, list.as_str()] {
        let below = Path::new(path)
            .strip_prefix(keeping::DIRECTORY)
            .expect("below the backup's directory");
        let at = laid.path().join(below);
        std::fs::create_dir_all(at.parent().expect("a directory above")).expect("made");
        std::fs::write(&at, text(&image, path)).expect("written");
    }
    for dataset in ["data/srv", "data/atomos-journal"] {
        let kept = keeping::of(dataset, laid.path());
        assert!(
            matches!(kept, Ok(Keeping::Taken { .. })),
            "{dataset}: {kept:?}"
        );
    }
    let kept = keeping::of("data/elsewhere", laid.path());
    assert!(matches!(kept, Ok(Keeping::Untaken)), "{kept:?}");
}

/// Verifies: REQ-SEC-17. Technique: partition. Oracle: specification.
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
    // The endpoint's sshd is OpenSSH's server, which the machine has no
    // `ssh` block for: the package's own configuration lets nobody in, and
    // nothing starts its unit.
    assert!(
        text(&image, "/etc/ssh/sshd_config").ends_with("\nDenyUsers *\n"),
        "OpenSSH's own server is closed"
    );
    assert!(!image.exists("/etc/systemd/system/multi-user.target.wants/ssh.service"));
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
            "ReadWritePaths=-/srv/.atomos-backup\n",
        ],
        &["CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE", "User=root"],
    );
    // What makes the marker's directory first, once, immutable: as its
    // account, past the permissions of the dataset's root, and marking it
    // immutable, with no network and nothing of ZFS's.
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-backup-mark-data.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/atomos-backup mark data\n",
            "User=atomos-snapshot\n",
            "PrivateNetwork=yes\n",
            "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_LINUX_IMMUTABLE\n",
            "AmbientCapabilities=CAP_DAC_OVERRIDE CAP_LINUX_IMMUTABLE\n",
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
    written_with(&timer, &["OnCalendar=*-*-01/3 00:00:00 UTC\n"], &[]);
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
            "ExecStart=/usr/lib/atomos/atomos-backup check data asked\n",
            "User=root\n",
            "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH\n",
            "PrivateNetwork=yes\n",
            "SystemCallFilter=@mount\n",
            "PrivateMounts=yes\n",
            "After=atomos-restore-fetch-data.service\n",
            // The pool's key the keyring gives: the vault opened waited for,
            // and nothing started without it (Q-499).
            "Requires=atomos-vault-opened.service\nAfter=atomos-vault-opened.service\nConditionPathExists=/run/atomos-keyring/give\n",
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

/// The order's restart -- no command at all, which the unit module refuses
/// one of that starts the machine again -- run on the check's mark, a
/// condition of systemd's, and started by the check's word: the path unit
/// on the file the check writes last reaches the order's target, wanted by
/// `paths.target`, and the target -- never `multi-user.target` -- wants the
/// restart (earlydone S3).
fn started_by_the_check_s_word(image: &Rootfs) {
    written_with(
        &text(
            image,
            "/etc/systemd/system/atomos-restore-order-restart-data.service",
        ),
        &[
            "SuccessAction=reboot\n",
            "ConditionPathExists=/run/atomos-restore/data\n",
            "DefaultDependencies=no\n",
            "After=basic.target atomos-restore-order-check-data.service\n",
            "Type=oneshot\n",
            "WantedBy=atomos-restore-order-checked-data.target\n",
        ],
        &["ExecCondition", "ExecStartPre", "multi-user.target"],
    );
    written_with(
        &text(
            image,
            "/etc/systemd/system/atomos-restore-order-checked-data.path",
        ),
        &[
            "PathExists=/run/atomos-restore/data\n",
            "Unit=atomos-restore-order-checked-data.target\n",
            "WantedBy=paths.target\n",
        ],
        &[],
    );
    for (link, target) in [
        (
            "paths.target.wants/atomos-restore-order-checked-data.path",
            "../atomos-restore-order-checked-data.path",
        ),
        (
            "atomos-restore-order-checked-data.target.wants/\
             atomos-restore-order-restart-data.service",
            "../atomos-restore-order-restart-data.service",
        ),
    ] {
        assert_eq!(
            image
                .entry(&format!("/etc/systemd/system/{link}"))
                .map(|entry| entry.content.clone()),
            Some(atomos_modulekit::rootfs::Content::Symlink(
                target.to_owned()
            )),
            "{link}"
        );
    }
    assert!(
        image
            .entry(
                "/etc/systemd/system/multi-user.target.wants/\
                 atomos-restore-order-restart-data.service"
            )
            .is_none()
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
    // The order and nothing else: the restore's programs read its first
    // line as the order (M10.43: a header above it left every order of an
    // image unread on a booted machine).
    assert_eq!(
        text(&image, "/etc/atomos/backup/restore/data"),
        "restore 20261215T103000Z 20261214T020000Z\n"
    );
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-restore-order-fetch-data.service",
        ),
        &[
            "ExecStart=/usr/lib/atomos/fetch-a-restore data ordered\n",
            "User=atomos-restore\n",
            // Waited for by no target: a hub that cannot be reached holds
            // no start of the machine.
            "DefaultDependencies=no\n",
            "After=basic.target atomos-backup-delegation.service network-online.target \
             atomos-restore-release-data.service\n",
            "Requires=atomos-vault-opened.service\nAfter=atomos-vault-opened.service\nConditionPathExists=/run/atomos-keyring/give\n",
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
            "ExecStart=/usr/lib/atomos/atomos-backup check data ordered\n",
            "User=root\n",
            "RemainAfterExit=yes\n",
            "RuntimeDirectory=atomos-restore\n",
            "DefaultDependencies=no\n",
            "Requires=basic.target atomos-restore-order-fetch-data.service\n",
        ],
        &["SuccessAction"],
    );
    started_by_the_check_s_word(&image);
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
    assert_eq!(
        text(&image, "/etc/atomos/backup/restore/data"),
        "confirm 20261215T103000Z\n"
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
    // The hub thins by the project's one period for backups, written in its
    // `retention` beside decision 0160's classes (the owner's answer of
    // 2026-12-22 to evening item 15.3): the days written there are the days
    // the image's thinning reads. Oracle: the written line.
    let (keeper, _) = site(
        &files("passphrase", ""),
        "backup:\n  every: 7d\nretention:\n  backups: 180d\n",
    );
    let image = imaged(&keeper);
    written_with(
        &text(&image, "/etc/atomos/backup/settings"),
        &[
            "machine=keeper\n",
            "keep=180\n",
            "every=7\n",
            "holding=backups\n",
        ],
        &["hub="],
    );
    let holding = keeper
        .backup_carried()
        .and_then(|backup| backup.holding.as_ref())
        .expect("the hub's");
    assert!(
        text(&image, "/etc/atomos/backup/sources/files").ends_with(&format!(
            "address=10.9.0.20\npools=\"data\"\ntree=\"{}\"\naccount=atomos-receive-1\n",
            holding.machine_tree(&holding.sources[0]).join(" ")
        )),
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
        &["OnCalendar=Mon *-*-* 02:00:00 UTC\n"],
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

/// Verifies: D-20261225-0413-3 (item 3). Technique: integration, the
/// hub built from its configuration. Oracle: the owner's decision -- the
/// tree a hub receives below made once, by what gives the pool its
/// datasets as its record says -- and the coordinator's decisions 5 and 6
/// of 2026-12-30 on madeonce and the review's finding 7: each of its
/// datasets, a backed-up dataset's parent among them, named from the
/// project to the import of the hub's pool, each before those below it and
/// made apart; the pull and the delegation told the machine's part; and
/// the machine's unit of undecided breaks wanted by its pull.
#[test]
fn a_hub_s_tree_is_made_once_by_the_import_of_its_pool_from_the_project() {
    let (keeper, _) = site(
        &files("passphrase", ""),
        "backup:\n  every: 7d\nretention:\n  backups: 180d\n",
    );
    let holding = keeper
        .backup_carried()
        .and_then(|backup| backup.holding.as_ref())
        .expect("the hub's");
    // Each dataset the machine's backup takes has its parent there, from
    // the machine's own configuration.
    let tree = holding.tree();
    assert_eq!(
        tree[..3],
        [
            "backups/atomos-backups",
            "backups/atomos-backups/files",
            "backups/atomos-backups/files/data",
        ]
    );
    assert!(
        tree.iter()
            .any(|one| one == "backups/atomos-backups/files/data/srv"),
        "{tree:?}"
    );
    let image = imaged(&keeper);
    let import = text(
        &image,
        &format!(
            "/etc/systemd/system/{}",
            atomos_config::schema::storage::import_unit("backups")
        ),
    );
    let start = import
        .lines()
        .find_map(|line| line.strip_prefix("ExecStart="))
        .expect("the import's start");
    let apart: Vec<&str> = start
        .split(' ')
        .filter_map(|word| word.strip_suffix(atomos_pools_model::acts::APART))
        .collect();
    assert_eq!(apart, holding.tree(), "{start}");
    let source = text(&image, "/etc/atomos/backup/sources/files");
    assert!(
        source.contains(&format!(
            "tree=\"{}\"\n",
            holding.machine_tree(&holding.sources[0]).join(" ")
        )),
        "{source}"
    );
    let pull = text(
        &image,
        &format!(
            "/etc/systemd/system/{}",
            atomos_config::schema::backup::pull_unit("files")
        ),
    );
    let undecided = atomos_config::schema::backup::undecided_unit("files");
    assert!(
        pull.lines()
            .any(|line| line.starts_with("Wants=") && line.contains(&undecided)),
        "{pull}"
    );
    let watch = text(&image, &format!("/etc/systemd/system/{undecided}"));
    assert!(
        watch.contains("ExecStart=/usr/lib/atomos/pull-a-backup files undecided\n"),
        "{watch}"
    );
    assert!(
        watch.contains(&format!(
            "After={} {}\n",
            atomos_config::schema::backup::DELEGATION_UNIT,
            atomos_config::schema::backup::pull_unit("files")
        )),
        "{watch}"
    );
}

/// The accounts the backup's legacy part declares for `config`, each by
/// its name and its shell.
fn backup_accounts(config: &Config) -> Vec<(String, String)> {
    common::accounts::declared_accounts(&Backup, config)
}

/// Verifies: roadmap M3.207. Technique: partition (a machine pulled, its
/// hub, the machine without a vault). Oracle: specification -- the accounts
/// the step made before, each by its name and its shell.
#[test]
fn the_backup_s_accounts_are_declared_where_its_image_carries_it_and_nowhere_else() {
    let (keeper, files) = site(&files("passphrase", ""), "");
    let nologin = "/usr/sbin/nologin";
    let mut expected = vec![
        ("atomos-backup", "/usr/lib/atomos/send-a-backup"),
        ("atomos-restore", nologin),
        ("atomos-snapshot", nologin),
        ("atomos-thin", nologin),
    ];
    let owned = |accounts: &[(&str, &str)]| -> Vec<(String, String)> {
        let mut owned: Vec<(String, String)> = accounts
            .iter()
            .map(|(name, shell)| ((*name).to_owned(), (*shell).to_owned()))
            .collect();
        owned.sort();
        owned
    };
    assert_eq!(backup_accounts(&files), owned(&expected));
    // The hub receives each machine it pulls as an account of its own.
    expected.push(("atomos-receive-1", nologin));
    assert_eq!(backup_accounts(&keeper), owned(&expected));
    // Nothing of the backup where the vault does not open at boot.
    let mut locked = files;
    locked.vault = None;
    assert_eq!(backup_accounts(&locked), owned(&[]));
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

/// Verifies: M21.33 (research pppoe-experience section 4.2) -- the units a
/// machine's vetoes name for its backup are units its image carries, each
/// with the timer it runs on: on a machine backed up each pool's snapshot,
/// on its hub each machine's pull; and none where the vault does not open,
/// as nothing of the backup is written there. Technique: partition (a hub,
/// a machine of two pools, a machine without a vault). Oracle: the image
/// the backup module writes.
#[test]
fn every_unit_a_backup_vetoes_a_renewal_by_is_one_its_image_carries() {
    let second = "  - name: media\n    disks: 1\n    encrypted: true\n    \
                  datasets:\n      - name: photos\n        path: /var/lib/photos\n";
    let (keeper, files) = site(&files("passphrase", second), "");
    for (config, expected) in [
        (&keeper, vec!["atomos-backup-pull-files.service"]),
        (
            &files,
            vec![
                "atomos-backup-snapshot-data.service",
                "atomos-backup-snapshot-media.service",
            ],
        ),
    ] {
        let units: Vec<String> = config.vetoes().into_iter().map(|veto| veto.unit).collect();
        assert_eq!(units, expected);
        let image = imaged(config);
        for unit in &units {
            let timer = unit.replace(".service", ".timer");
            for path in [unit, &timer] {
                assert!(
                    image
                        .entry(&format!("/etc/systemd/system/{path}"))
                        .is_some(),
                    "{path}"
                );
            }
        }
    }
    let mut locked = files;
    locked.vault = None;
    assert_eq!(
        locked
            .vetoes()
            .into_iter()
            .map(|veto| veto.unit)
            .collect::<Vec<_>>(),
        [] as [String; 0]
    );
    assert!(
        imaged(&locked)
            .entry("/etc/systemd/system/atomos-backup-snapshot-data.service")
            .is_none()
    );
}

#[test]
fn a_second_pool_lists_its_own_datasets_and_none_of_the_first_s() {
    let second = "  - name: media\n    disks: 1\n    encrypted: true\n    \
                  datasets:\n      - name: photos\n        path: /var/lib/photos\n";
    let (keeper, files) = site(&files("passphrase", second), "");
    let image = imaged(&files);
    written_with(
        &text(&image, "/etc/atomos/backup/datasets/media"),
        &["photos /var/lib/photos pool\n"],
        &["atomos-journal"],
    );
    written_with(
        &text(&image, "/etc/atomos/backup/datasets/data"),
        &["srv /srv pool\n", "atomos-journal /var/log/journal early\n"],
        &["photos"],
    );
    // The hub pulls both.
    let source = text(&imaged(&keeper), "/etc/atomos/backup/sources/files");
    assert!(
        source.contains("pools=\"data media\"\n")
            && source.contains(" backups/atomos-backups/files/media/photos")
            && source.ends_with("\"\naccount=atomos-receive-1\n"),
        "{source}"
    );
}

#[test]
fn a_tree_that_refuses_a_program_a_setting_or_the_keyring_s_table_says_which() {
    use atomos_modulekit::build::Build;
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

/// Verifies: REQ-BACKUP-214, REQ-BACKUP-215. Requirement: a pool that
/// holds no dataset of its own key, its datasets the early key's alone, is
/// backed up with no key unit of its own -- beside a pool that has one:
/// the delegation is started once both are imported and the second's key
/// loaded, after the early key; and the first has no unit that fetches,
/// checks, releases or carries out a restore -- a restore puts back the
/// datasets of the pool's own key alone (REQ-BACKUP-162), and there are
/// none -- while the second has each. Technique: partition -- a pool of
/// the early key's datasets alone and one with a dataset of its own key,
/// on one machine. Oracle: specification (Q-399, Q-369; systemd.unit(5): a
/// unit `Requires=` names that is not there fails the start).
#[test]
fn a_pool_of_the_early_key_s_datasets_alone_is_backed_up_without_a_key_unit_of_its_own() {
    const KEY_UNIT: &str = "atomos-pool-key-data.service";
    let early_alone = "networks:\n  - network: lab\n    address: 10.9.0.20\nvault:\n  unlock: \
                       passphrase\npools:\n  - name: data\n    disks: 1\n    encrypted: true\n    \
                       holds: [state]\n  - name: tank\n    disks: 1\n    encrypted: true\n    \
                       datasets:\n      - name: srv\n        path: /srv\n";
    let (_, mut files) = site(early_alone, "");
    assert_eq!(files.pool_key_unit("data"), None);
    assert_eq!(
        files.pool_key_unit("tank").as_deref(),
        Some("atomos-pool-key-tank.service")
    );
    files.backup.as_mut().expect("backed up").orders =
        vec![atomos_config::schema::backup::Order::Confirm {
            pool: "tank".to_owned(),
            order: "20261215T103000Z".parse().expect("a moment"),
        }];
    let image = imaged(&files);
    assert!(
        image
            .entry(&format!("/etc/systemd/system/{KEY_UNIT}"))
            .is_none()
    );
    // The pool with a key of its own: its restore before that key.
    written_with(
        &text(&image, "/etc/systemd/system/atomos-restore-tank.service"),
        &["Before=atomos-pool-key-tank.service shutdown.target\n"],
        &[],
    );
    written_with(
        &text(&image, "/etc/atomos/backup/datasets/data"),
        &["atomos-journal /var/log/journal early\n"],
        &[" pool\n"],
    );
    written_with(
        &text(
            &image,
            "/etc/systemd/system/atomos-backup-delegation.service",
        ),
        &[
            "Requires=atomos-pool-import-data.service atomos-pool-import-tank.service \
             atomos-pool-key-tank.service\n",
            "After=atomos-pool-import-data.service atomos-pool-import-tank.service \
             atomos-pool-key-tank.service atomos-early-key.service\n",
        ],
        &[KEY_UNIT],
    );
    for unit in [
        "atomos-restore-data.service",
        "atomos-restore-fetch-data.service",
        "atomos-restore-check-data.service",
        "atomos-restore-release-data.service",
    ] {
        let tank = unit.replace("-data.", "-tank.");
        assert!(
            image
                .entry(&format!("/etc/systemd/system/{tank}"))
                .is_some(),
            "{tank}"
        );
        assert!(
            image
                .entry(&format!("/etc/systemd/system/{unit}"))
                .is_none(),
            "{unit}"
        );
    }
    let table = text(&image, "/etc/atomos/credentials.d/backup");
    written_with(
        &table,
        &["atomos-restore-check-tank.service"],
        &[
            "atomos-restore-check-data.service",
            "atomos-restore-fetch-data.service",
        ],
    );
}

/// Verifies: REQ-BACKUP-214, REQ-BUILD-794. Requirement: the studio's
/// router, whose state pool keeps the journal and the services' places
/// alone, all of the early key, is backed up with no need of a key unit
/// its image does not have -- its delegation, and so its endpoint and its
/// snapshots, start -- and its units need nothing its image lacks but
/// systemd's own targets and its socket of `systemd-pcrextend`, which the
/// stand-in, holding no package, lacks.
/// Technique: scenario (`examples/studio/router.atomos.yaml`, built in
/// process), and its breaker -- the delegation's need as it stood before
/// the one answer (assurance-r14-1), laid again, is the one need the
/// image's audit names beyond those. Oracle: the image's audit
/// (`audit::unheld_needs`), systemd.special(7) for the targets, and the
/// router's journal of round 9 ("Unit atomos-pool-key-state.service not
/// found").
#[test]
fn the_studio_s_router_is_backed_up_with_no_need_of_a_key_unit_its_pool_has_none_of() {
    use atomos_engine::audit::{Carries, unheld_needs};

    const KEY_UNIT: &str = "atomos-pool-key-state.service";
    const DELEGATION: &str = "/etc/systemd/system/atomos-backup-delegation.service";
    let (config, image) = common::example("studio/router.atomos.yaml");
    assert_eq!(config.pool_key_unit("state"), None);
    assert!(
        image
            .entry(&format!("/etc/systemd/system/{KEY_UNIT}"))
            .is_none()
    );
    let delegation = text(&image, DELEGATION);
    written_with(
        &delegation,
        &["Requires=atomos-pool-import-state.service\n"],
        &[KEY_UNIT],
    );
    let named = |image: &Rootfs| -> Vec<(String, String, String)> {
        unheld_needs(image)
            .into_iter()
            .map(|carried| match carried {
                Carries::Unheld {
                    file, said, name, ..
                } => (file, said, name),
                other => panic!("{}", atomos_error::said(&other)),
            })
            .collect()
    };
    let unheld = named(&image);
    let lacking: std::collections::BTreeSet<&str> =
        unheld.iter().map(|(_, _, name)| name.as_str()).collect();
    assert_eq!(
        lacking,
        std::collections::BTreeSet::from([
            "basic.target",
            "sysinit.target",
            "systemd-pcrextend.socket",
        ]),
        "{unheld:?}"
    );
    // The breaker: the delegation as it was, needing the pool's key unit.
    let mut broken = image;
    broken
        .place_unit(
            DELEGATION,
            atomos_modulekit::rootfs::Entry::file(
                delegation.replace(
                    "Requires=atomos-pool-import-state.service\n",
                    &format!("Requires=atomos-pool-import-state.service {KEY_UNIT}\n"),
                ),
                0o644,
            ),
            common::granted(),
        )
        .expect("placed as the unit builder places");
    let more: Vec<(String, String, String)> = named(&broken)
        .into_iter()
        .filter(|need| !unheld.contains(need))
        .collect();
    assert_eq!(
        more,
        [(
            DELEGATION.to_owned(),
            "Requires=".to_owned(),
            KEY_UNIT.to_owned()
        )]
    );
}

/// Verifies: M19.76. Technique: partition -- both parts of a backup, the
/// machine its hub pulls and the hub, built. Oracle: specification -- the
/// coordinator's ruling of 2026-12-31, about 00:55: "no mode that breaks a
/// backup".
///
/// No rule of atomos's over ZFS's device where the backup's accounts act on
/// the pools as themselves, until they act through a service of root's
/// (00-backupzfsright): each account opens it as OpenZFS's rule leaves it,
/// as its endpoint's unit is given it.
#[test]
fn zfs_s_device_is_left_as_openzfs_lays_it_where_the_backup_s_accounts_open_it() {
    use atomos_config::schema::storage::{ZFS_DEVICE_RULE, ZfsDevice};
    let (keeper, files) = site(&files("passphrase", ""), "backup:\n  every: 3d\n");
    for config in [&keeper, &files] {
        assert_eq!(
            config.zfs_device(),
            Some(ZfsDevice::OpenForTheBackup),
            "{}",
            config.name.value
        );
        let image = imaged(config);
        assert!(
            image.entry(ZFS_DEVICE_RULE).is_none(),
            "{}",
            config.name.value
        );
        // Its endpoint's account opens it as itself.
        written_with(
            &text(&image, "/etc/systemd/system/atomos-backup-endpoint.service"),
            &["User=atomos-backup\n", "DeviceAllow=/dev/zfs rw\n"],
            &[],
        );
    }
}
