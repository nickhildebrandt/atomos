// SPDX-License-Identifier: Apache-2.0

//! `backup` — the machine's pools backed up, from a read-only snapshot, with
//! nothing stopped (round 15, [V6]).
//!
//! restic, Debian's, backs each pool up to the target the configuration
//! names, over SFTP: every subvolume snapshotted read-only into a directory of
//! atomos's on the pool's top level -- outside every subvolume, so that
//! nothing backed up holds its own snapshot -- restic run over the snapshots,
//! and the snapshots taken away again, whatever the run did. The system runs
//! on throughout.
//!
//! ## What this module decides, and no configuration can
//!
//! - **The target is checked by its host key**, pinned from the
//!   configuration: the first connection trusts nobody who answers.
//! - **A key, never a password**, to reach the target, and the repository's
//!   own key, both from the vault, given to the unit by the keyring as it
//!   starts (decision 0033) -- written nowhere on the machine.
//! - **One repository per machine** under the target's directory, each
//!   encrypted with its own key -- for a class, one per device, under the
//!   name the device made itself at boot (rule 5). What else the machine's
//!   account may reach on an SFTP target is the target's to confine -- a
//!   chroot, or `restrict` in its `authorized_keys` -- and not atomos's to
//!   promise; the atomos target confines each machine to its own repository
//!   (step 4).
//! - **The backup runs under the baseline**, as a user of the moment, keeping
//!   of root's power what a snapshot takes -- `CAP_SYS_ADMIN` to take one
//!   away, `CAP_FOWNER` to take one of a subvolume a service keeps -- and
//!   reading everything, which is what backing up is: `CAP_DAC_OVERRIDE`.
//!   It may write the pool's top level alone, where the snapshots are.
//! - **Where the vault does not open at boot, nothing is written**: nothing
//!   would give the unit its keys, and the claims say the backup is not built.
//!
//! [V6]: ../../../docs/planning/backup.md

use std::fmt::Write as _;

use atomos_config::schema::backup::sftp_parts;
use atomos_config::schema::vault::{CREDENTIAL_TABLES, GIVE};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{self, Capability, Kind, Network, Restart, Service, Timer};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "backup";

/// What backs up, and what it reaches an SFTP target through.
const PACKAGES: [&str; 2] = ["restic", "openssh-client"];

/// Where the backup's settings are kept: names, never a secret.
pub const SETTINGS: &str = "/etc/atomos/backup/settings";

/// The target's host key, as the SSH client checks it.
pub const KNOWN_HOSTS: &str = "/etc/atomos/backup/known_hosts";

/// Where a test image is told the host key the test world's target answers
/// with, beside the one the configuration pins: read after it, and in an
/// image that ships, not there (V6).
pub const KNOWN_HOSTS_IN_A_TEST: &str = "/etc/atomos/backup/known_hosts.test";

/// What backs one pool up, given the pool's name.
pub const PROGRAM: &str = "/usr/lib/atomos/backup-a-pool";

/// Where each pool's top level is mounted: root's, under `/run`.
pub const POOLS: &str = "/run/atomos-pools";

/// The directory of atomos's on a pool's top level its snapshots are taken
/// into, for the run alone.
pub const SNAPSHOTS: &str = "atomos-snapshots";

/// The two credentials each pool's unit is given: the key the target lets it
/// in by, and the repository's.
const KEY: &str = "key";
const REPOSITORY: &str = "repository";

/// What backs a pool up: every subvolume of its top level snapshotted
/// read-only -- a subvolume's root is inode 256, whatever it holds -- restic
/// run over the snapshots into the machine's repository, made where there is
/// none, and what the repository holds said after; the snapshots taken away
/// again however the run ends, and first what a run stopped half way left.
const BACKS_UP: &str = r#"#!/bin/sh
# Written by atomos: backs one pool up from read-only snapshots of its
# subvolumes, with restic, to the target the configuration names (V6).
# Changes here are replaced on the next build; change the configuration instead.
set -eu
pool=$1
. /etc/atomos/backup/settings
# A class's device backs up to a repository of its own, under the name it
# made itself at boot: its class's and its machine ID's (rule 5).
case $machine in *'?'*) machine=$(cat /etc/hostname) ;; esac
top="/run/atomos-pools/$pool"
snapshots="$top/atomos-snapshots"
gone() {
    for snapshot in "$snapshots"/*; do
        [ -d "$snapshot" ] || continue
        btrfs subvolume delete "$snapshot" >/dev/null
    done
}
gone
trap gone EXIT
mkdir -p "$snapshots"
for subvolume in "$top"/*; do
    name=${subvolume##*/}
    [ "$name" = atomos-snapshots ] && continue
    [ "$(stat -c %i "$subvolume")" = 256 ] || continue
    btrfs subvolume snapshot -r "$subvolume" "$snapshots/$name" >/dev/null
done
export RESTIC_REPOSITORY="sftp:$user@$host:$directory/$machine"
export RESTIC_PASSWORD_FILE="$CREDENTIALS_DIRECTORY/repository"
export RESTIC_CACHE_DIR="$CACHE_DIRECTORY"
ssh="ssh -F /dev/null -p $port -i $CREDENTIALS_DIRECTORY/key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o 'UserKnownHostsFile=/etc/atomos/backup/known_hosts /etc/atomos/backup/known_hosts.test' -o GlobalKnownHostsFile=/dev/null $user@$host -s sftp"
restic -o sftp.command="$ssh" cat config >/dev/null 2>&1 || restic -o sftp.command="$ssh" init
restic -o sftp.command="$ssh" backup --quiet --host "$machine" --tag "pool=$pool" "$snapshots"
held=$(restic -o sftp.command="$ssh" snapshots --json --host "$machine" | tr '{' '\n' | grep -c '"short_id"' || true)
echo "the repository holds $held snapshots of $machine; the pool $pool is backed up"
"#;

/// Whether the machine is backed up: a backup written, and a vault that opens
/// at boot to give it its keys -- nothing else would, and where nothing does,
/// nothing of it is written and its claims say it is not built. The pool's
/// top level is mounted for it where it runs, with the pool's other mounts
/// ([`storage`](crate::storage)).
#[must_use]
pub fn runs(config: &Config) -> bool {
    config.backup.is_some()
        && config
            .vault
            .as_ref()
            .is_some_and(|vault| vault.value.unlock.value.opens_at_boot())
}

/// The machine's repository under the target's directory, as the settings
/// name it: a single machine's name, and a class's device's as the build
/// writes it -- `kiosk-????????` -- which the programs fill from the host
/// name the device made itself at boot, so that each device of a class backs
/// up to a repository of its own and none to one all write into (round 15, a
/// single machine or a class, rule 5).
fn repository_of(config: &Config) -> &str {
    if config.device_of().is_some() {
        return config.hostname_or_default();
    }
    &config.name.value
}

/// What restores one pool, given the pool's name, and `--check` to restore it
/// into a staging directory beside its subvolumes and verify it rather than
/// into them.
pub const RESTORES: &str = "/usr/lib/atomos/restore-a-pool";

/// What restores a pool (Q-300): each subvolume of its top level given the
/// files of the newest snapshot of it this machine's repository holds, and
/// nothing else -- `--delete`, so that the subvolume is what it was. Its
/// services are stopped first, by the operator or the installer, which starts
/// it before them; `--check` restores into a directory of atomos's beside the
/// subvolumes instead, has restic verify every file it wrote, and takes it
/// away again: what the claims ask, touching nothing the machine runs on.
const RESTORE: &str = r#"#!/bin/sh
# Written by atomos: restores one pool's subvolumes from the newest backup of
# them, with restic, from the target the configuration names (V6, Q-300).
# Changes here are replaced on the next build; change the configuration instead.
set -eu
pool=$1
check=${2:-}
. /etc/atomos/backup/settings
# A class's device restores from its own repository, under the name it made
# itself at boot (rule 5).
case $machine in *'?'*) machine=$(cat /etc/hostname) ;; esac
top="/run/atomos-pools/$pool"
snapshots="$top/atomos-snapshots"
staging="$top/atomos-restored"
gone() { rm -rf "$staging"; }
gone
trap gone EXIT
export RESTIC_REPOSITORY="sftp:$user@$host:$directory/$machine"
export RESTIC_PASSWORD_FILE="$CREDENTIALS_DIRECTORY/repository"
export RESTIC_CACHE_DIR="$CACHE_DIRECTORY"
ssh="ssh -F /dev/null -p $port -i $CREDENTIALS_DIRECTORY/key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o 'UserKnownHostsFile=/etc/atomos/backup/known_hosts /etc/atomos/backup/known_hosts.test' -o GlobalKnownHostsFile=/dev/null $user@$host -s sftp"
for subvolume in "$top"/*; do
    name=${subvolume##*/}
    case "$name" in atomos-snapshots|atomos-restored) continue ;; esac
    [ "$(stat -c %i "$subvolume")" = 256 ] || continue
    if [ "$check" = --check ]; then
        mkdir -p "$staging/$name"
        restic -o sftp.command="$ssh" restore "latest:$snapshots/$name" --host "$machine" --tag "pool=$pool" --target "$staging/$name" --verify --quiet
        echo "the subvolume $name of $pool restores from the newest backup, every file verified"
    else
        restic -o sftp.command="$ssh" restore "latest:$snapshots/$name" --host "$machine" --tag "pool=$pool" --target "$subvolume" --delete --overwrite always --quiet
        echo "the subvolume $name of $pool is restored from the newest backup"
    fi
done
"#;

/// The module.
#[derive(Debug)]
pub struct Backup;

impl Module for Backup {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(backup) = config.backup.as_ref().filter(|_| runs(config)) else {
            return Ok(Vec::new());
        };
        // The project's target `to` names, which the check step found.
        let Some(target) = &backup.target else {
            return Ok(Vec::new());
        };
        let pools: Vec<&str> = config
            .storage
            .iter()
            .flat_map(|storage| &storage.pools)
            .map(|pool| pool.name.value.as_str())
            .collect();
        let step = apt::installing(
            Step::new(
                ID,
                format!("Back up the pools: {}", pools.join(", ")),
                crate::limits::INSTALLS,
            ),
            PACKAGES,
        )
        .declared("backup.to", at(&backup.to))
        .with("machine", repository_of(config).to_owned())
        .with("to", target.to.value.clone())
        .with("host_key", target.host_key.value.clone())
        .with("key", backup.key.value.entry().to_owned())
        .with("repository", backup.repository.value.entry().to_owned())
        .with("every", backup.calendar())
        .with("pools", pools.join(" "));
        // The databases' pool is snapshotted once the server has written out
        // what it holds.
        let step = match config.postgres_pool() {
            Some(pool) => step.with("checkpointed", pool.name.value.clone()),
            None => step,
        };
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let input = |key: &str| {
            step.inputs
                .get(key)
                .map(String::as_str)
                .ok_or_else(|| Error::Unsupported {
                    module: ID,
                    problem: format!("a step without its {key}, which the planner does not make"),
                })
        };
        let (machine, to, host_key) = (input("machine")?, input("to")?, input("host_key")?);
        let Some((user, host, port, directory)) = sftp_parts(to) else {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!("{to:?} is not an SFTP address, which the check step refuses"),
            });
        };
        apt::install(
            build,
            &Request {
                packages: PACKAGES.map(str::to_owned).to_vec(),
            },
        )?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: SETTINGS.to_owned(),
                contents: format!(
                    "to={to}\nuser={user}\nhost={host}\nport={port}\ndirectory={directory}\n\
                     machine={machine}\n"
                ),
                because: "where the machine's pools are backed up (backup)".to_owned(),
            },
        )?;
        let known = if port == 22 {
            host.to_owned()
        } else {
            format!("[{host}]:{port}")
        };
        systemfile::install(
            build.image,
            &SystemFile {
                path: KNOWN_HOSTS.to_owned(),
                contents: format!("{known} {host_key}\n"),
                because: "the backup target's host key, which it is checked by (backup)".to_owned(),
            },
        )?;
        build
            .image
            .write(PROGRAM, BACKS_UP.as_bytes(), 0o755)
            .and_then(|()| build.image.write(RESTORES, RESTORE.as_bytes(), 0o755))
            .map_err(|error| Error::tree(ID, "the program that backs a pool up", error))?;
        let pools: Vec<&str> = input("pools")?.split(' ').collect();
        let mut table = String::from(
            "# Written by atomos: each pool's backup is given the key the target lets it\n\
             # in by, and the repository's, the vault's entries the backup block names.\n",
        );
        let (key, repository) = (input("key")?, input("repository")?);
        for pool in &pools {
            for unit in [
                format!("atomos-backup-{pool}.service"),
                format!("atomos-restore-{pool}.service"),
                format!("atomos-restore-check-{pool}.service"),
            ] {
                let _ = writeln!(table, "give\t{unit}\t{KEY}\t{key}");
                let _ = writeln!(table, "give\t{unit}\t{REPOSITORY}\t{repository}");
            }
        }
        build
            .image
            .write(
                &format!("{CREDENTIAL_TABLES}/backup"),
                table.as_bytes(),
                0o600,
            )
            .map_err(|error| Error::tree(ID, "its part of the keyring's table", error))?;
        let checkpointed = step.inputs.get("checkpointed").map(String::as_str);
        for pool in pools {
            backed_up(build, pool, input("every")?, checkpointed == Some(pool))?;
        }
        Ok(())
    }
}

/// The unit that backs one pool up, on its top level the storage module
/// mounts, and the timer that starts it.
fn backed_up(
    build: &mut Build<'_>,
    pool: &str,
    every: &str,
    checkpointed: bool,
) -> Result<(), Error> {
    let top = format!("{POOLS}/{pool}");
    let name = format!("atomos-backup-{pool}");
    let mut service = Service::new(&name, format!("Back the pool {pool} up"))
        .running(&[PROGRAM, pool])
        .reaching(Network::Internet);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    service.capabilities = vec![
        Capability::Administer,
        Capability::ActAsOwner,
        Capability::OverridePermissions,
    ];
    service.writable = vec![top.clone()];
    service.directories.cache = vec![name.clone()];
    service.mounts = vec![top];
    service.credentials = vec![
        (KEY.to_owned(), GIVE.to_owned()),
        (REPOSITORY.to_owned(), GIVE.to_owned()),
    ];
    service.after = vec![
        "network-online.target".to_owned(),
        "atomos-keyring.service".to_owned(),
    ];
    service.wants = vec!["network-online.target".to_owned()];
    // PostgreSQL's pool: its server writes out what it holds first. Wanted,
    // not required: a server that does not answer leaves a snapshot as a
    // power cut would, which it recovers from, and better that than none.
    if checkpointed {
        let checkpoint = format!("{}.service", crate::postgres::CHECKPOINT);
        service.wants.push(checkpoint.clone());
        service.after.push(checkpoint);
    }
    systemd::install(build.image, &service)?;
    systemd::timer(
        build.image,
        &Timer {
            service: &name,
            description: &format!("Back the pool {pool} up {}", how_often(every)),
            calendar: every,
            spread: "1h",
        },
    )?;
    restored(build, pool)
}

/// How often a timer of this calendar starts a backup, as its description
/// says it: `daily`, `weekly`, or the days of a month it starts on.
fn how_often(calendar: &str) -> String {
    match calendar {
        "daily" | "weekly" => calendar.to_owned(),
        days => format!("on the days {days}"),
    }
}

/// The two units that restore one pool (Q-300): the restore itself, which
/// nothing starts but the operator or the installer, and its check, which
/// restores beside the subvolumes and verifies.
fn restored(build: &mut Build<'_>, pool: &str) -> Result<(), Error> {
    let top = format!("{POOLS}/{pool}");
    for (name, description, argv) in [
        (
            format!("atomos-restore-{pool}"),
            format!("Restore the pool {pool} from the newest backup"),
            vec![RESTORES, pool],
        ),
        (
            format!("atomos-restore-check-{pool}"),
            format!("Restore the pool {pool} beside itself, and verify it"),
            vec![RESTORES, pool, "--check"],
        ),
    ] {
        let mut service = Service::new(&name, description)
            .running(&argv)
            .reaching(Network::Internet);
        service.kind = Kind::Oneshot;
        service.restart = Restart::Never;
        // What restoring takes: the files' owners and modes as they were.
        service.capabilities = vec![
            Capability::Administer,
            Capability::ActAsOwner,
            Capability::OverridePermissions,
            Capability::ChangeOwner,
            Capability::KeepSetId,
        ];
        service.writable = vec![top.clone()];
        service.directories.cache = vec![name.clone()];
        service.mounts = vec![top.clone()];
        service.credentials = vec![
            (KEY.to_owned(), GIVE.to_owned()),
            (REPOSITORY.to_owned(), GIVE.to_owned()),
        ];
        service.after = vec![
            "network-online.target".to_owned(),
            "atomos-keyring.service".to_owned(),
        ];
        service.wants = vec!["network-online.target".to_owned()];
        systemd::install(build.image, &service)?;
    }
    Ok(())
}
