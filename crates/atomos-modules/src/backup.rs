// SPDX-License-Identifier: Apache-2.0

//! `backup` — the machine's pools backed up from ZFS's snapshots, with
//! nothing stopped (round 15, [V6], M19.6).
//!
//! restic, Debian's, backs each pool up to the target the configuration
//! names, over SFTP: every dataset of the pool snapshotted by one `zfs
//! snapshot`, which takes them all at one moment; each snapshot mounted
//! read-only at a fixed place of its own, by systemd; restic run over those
//! places alone; and the snapshots let go again, however the run ended. The
//! system runs on throughout.
//!
//! ## What this module decides, and no configuration can
//!
//! - **One moment for every dataset of a pool.** ZFS takes the snapshots one
//!   command names atomically, so each service's data -- the databases',
//!   the journal's, a declared dataset's -- is as it stood together with
//!   every other's. A dataset atomos makes holds no other (the name grammar
//!   has no `/`), so a service's data is one dataset, whole.
//! - **What reaches the target holds no power over the pool.** A backup is
//!   three parts, each a unit: `atomos-backup-snapshot-<pool>` takes the
//!   snapshots -- `CAP_SYS_ADMIN` and `/dev/zfs`, and no network; systemd
//!   mounts each at `/run/atomos-backup/<pool>/<dataset>`, a mount unit each
//!   bound to it, in a directory root's alone; and `atomos-backup-<pool>`
//!   runs restic over those places with no capability but reading
//!   (`CAP_DAC_READ_SEARCH`), no device, and `@mount` refused by name.
//!   restic parses what a remote sends; it can read the snapshots and
//!   nothing on the pool besides, and change nothing there.
//! - **restic reads the snapshots, never the live data**, at the same places
//!   at every run, so that restic finds what it read the last time and reads
//!   only what changed. The run checks that what is mounted at each place
//!   is the snapshot, read-only, that it holds no power to administer the
//!   system, and that the backup restic made names those places alone.
//! - **The snapshots never outlive the run**: the mounts and the snapshot
//!   unit are stopped by systemd once nothing that needs them runs
//!   (`StopWhenUnneeded=`), the unit letting the snapshots go as it stops or
//!   fails (`ExecStopPost=`); before the next run where the machine lost its
//!   power in the middle of one; and as the machine starts again.
//! - **The target is checked by its host key**, pinned from the
//!   configuration: the first connection trusts nobody who answers.
//! - **A key, never a password**, to reach the target, and the repository's
//!   own key, both from the vault, given to the unit by the keyring as it
//!   starts (decision 0033) -- written nowhere on the machine.
//! - **One repository per machine** under the target's directory, each
//!   encrypted with its own key -- for a class, one per device, under the
//!   name the device made itself at boot (rule 5).
//! - **A restore's check restores beside the data, on the pool**, split the
//!   same way: a unit that makes a dataset of its own, encrypted with a key
//!   of the moment that is never written, and destroys it again; systemd
//!   mounting it; and restic restoring into it with the powers writing
//!   owners and modes takes, and none to administer the system. What a
//!   check cut short leaves there, nobody can read.
//! - **Where the vault does not open at boot, nothing is written**: nothing
//!   would give the unit its keys, and the claims say the backup is not built.
//!
//! [V6]: ../../../docs/planning/backup.md

use std::fmt::Write as _;

use atomos_config::schema::backup::{
    ACCOUNT, DATASETS, FROM_SNAPSHOTS, MOUNTED, RELEASES, SNAPSHOT, STAGING, backup_unit,
    release_unit, sftp_parts, snapshot_unit,
};
use atomos_config::schema::storage::{ENCRYPTION, import_unit};
use atomos_config::schema::vault::{CREDENTIAL_TABLES, GIVE};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{
    self, Capability, Device, Held, Kind, Network, Restart, Root, Service, SystemCalls, Timer, User,
};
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

/// What takes the snapshots of a pool's datasets its backup reads, given the
/// pool's name.
pub const PREPARES: &str = "/usr/lib/atomos/prepare-a-backup";

/// What makes on a pool the dataset a restore's check writes, given the
/// pool's name: a program of its own, as it makes a dataset and runs as root
/// for it, where taking snapshots does not.
pub const STAGES: &str = "/usr/lib/atomos/stage-a-restore-check";

/// Where systemd mounts the dataset a restore's check restores a pool into,
/// `<pool>` below it, in a directory root's alone.
const STAGED: &str = "/run/atomos-restore-check";

/// The input a pool's datasets are under: `datasets:<pool>`, a line each,
/// its name, a space, and where it is mounted.
const LISTED: &str = "datasets:";

/// The two credentials each pool's unit is given: the key the target lets it
/// in by, and the repository's.
const KEY: &str = "key";
const REPOSITORY: &str = "repository";

/// The repository, the target and the SSH client every program of the
/// backup reaches it with: the settings read, a class's device's name
/// filled, and restic told where, with what key, and where its cache is.
const REACHED: &str = r#". /etc/atomos/backup/settings
# A class's device backs up to a repository of its own, under the name it
# made itself at boot: its class's and its machine ID's (rule 5).
case $machine in *'?'*) machine=$(cat /etc/hostname) ;; esac
list="/etc/atomos/backup/datasets/$pool"
at="/run/atomos-backup/$pool"
export RESTIC_REPOSITORY="sftp:$user@$host:$directory/$machine"
export RESTIC_PASSWORD_FILE="$CREDENTIALS_DIRECTORY/repository"
export RESTIC_CACHE_DIR="$CACHE_DIRECTORY"
ssh="ssh -F /dev/null -p $port -i $CREDENTIALS_DIRECTORY/key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o 'UserKnownHostsFile=/etc/atomos/backup/known_hosts /etc/atomos/backup/known_hosts.test' -o GlobalKnownHostsFile=/dev/null $user@$host -s sftp"
"#;

/// What is mounted at a place, as the kernel's mount table says it: the
/// last mount there -- its options, and from the separator on its type and
/// source. Read, never changed: what reaches the target mounts nothing.
const ON_TOP: &str = r#"on_top() {
    found=
    while read -r _ _ _ _ point options rest; do
        [ "$point" = "$1" ] && found="$options $rest"
    done < /proc/self/mountinfo
    printf '%s' "$found"
}"#;

/// What takes on a pool what its backup reads (M19.6), given the pool's
/// name: what a run cut short left let go first; then every dataset the
/// pool's list names snapshotted by one `zfs snapshot`, at one moment. The
/// one part of a backup that holds the power to administer the system, and
/// it reaches no network; systemd mounts what it took.
const PREPARE: &str = r#"#!/bin/sh
# Written by atomos: takes on a pool what its backup reads -- its datasets'
# snapshots, all at one moment -- once what one cut short left is let go
# (V6, M19.6).
# Changes here are replaced on the next build; change the configuration instead.
set -eu
pool=$1
@RELEASES@ "$pool" snapshots
set --
while read -r name place; do
    case $name in '#'*|'') continue ;; esac
    set -- "$@" "$pool/$name@@SNAPSHOT@"
done < "/etc/atomos/backup/datasets/$pool"
[ "$#" -gt 0 ] || { echo "<3>the pool $pool lists no dataset to back up"; exit 1; }
# Every dataset at one moment: ZFS takes the snapshots one command
# names atomically, each service's data as it stood together with
# every other's.
zfs snapshot "$@"
echo "the datasets of $pool are snapshotted at one moment: $*"
"#;

/// What makes on a pool the dataset a restore's check writes (M19.6), given
/// the pool's name: what a check cut short left let go first; then the
/// dataset made, encrypted with a key of the moment written nowhere, and
/// never mounted by ZFS -- systemd mounts it.
const STAGE: &str = r#"#!/bin/sh
# Written by atomos: makes on a pool the dataset a restore's check writes,
# once what one cut short left is let go (V6, M19.6).
# Changes here are replaced on the next build; change the configuration instead.
set -eu
pool=$1
@RELEASES@ "$pool" staging
# On the pool, which has the room, under a key of the moment written
# nowhere: what a check cut short leaves there, nobody reads.
head -c 32 /dev/urandom | zfs create -u -o encryption=@ENCRYPTION@ -o keyformat=raw -o keylocation=prompt -o mountpoint=legacy "$pool/@STAGING@"
echo "the dataset $pool/@STAGING@ is made, under a key of the moment"
"#;

/// What backs a pool up (M19.6), once systemd has mounted its datasets'
/// snapshots: the run refused where it holds the power to administer the
/// system, or where what is mounted at a dataset's place is not its
/// snapshot, read-only; restic run over the places into the machine's
/// repository, made where there is none; the backup it made held to naming
/// the places alone; and what the repository holds said.
const BACKS_UP: &str = r#"#!/bin/sh
# Written by atomos: backs one pool up with restic, to the target the
# configuration names, from the read-only snapshots of its datasets systemd
# mounted for it, all taken at one moment (V6, M19.6).
# Changes here are replaced on the next build; change the configuration instead.
set -eu
pool=$1
@REACHED@
@ON_TOP@
# No power to administer the system, CAP_SYS_ADMIN, the 21st: what taking
# a snapshot and mounting one take, and reading one does not.
bounding=$(sed -n 's/^CapBnd:[[:space:]]*//p' /proc/self/status)
if [ "$(( 0x$bounding & 0x200000 ))" -ne 0 ]; then
    echo "<3>the backup of the pool $pool holds the power to administer the system, which reading its snapshots does not need"
    exit 1
fi
mounted=
while read -r name place; do
    case $name in '#'*|'') continue ;; esac
    case "$(on_top "$at/$name")" in
        "ro,"*" - zfs $pool/$name@@SNAPSHOT@ "*) ;;
        *) echo "<3>what is mounted at $at/$name is not the snapshot of $pool/$name, read-only"; exit 1 ;;
    esac
    mounted="$mounted $name"
done < "$list"
[ -n "$mounted" ] || { echo "<3>the pool $pool lists no dataset to back up"; exit 1; }
restic -o sftp.command="$ssh" cat config >/dev/null 2>&1 || restic -o sftp.command="$ssh" init
summary=$(restic -o sftp.command="$ssh" backup --json --host "$machine" --tag "pool=$pool" "$at")
made=$(printf '%s\n' "$summary" | sed -n 's/.*"snapshot_id":"\([0-9a-f]*\)".*/\1/p')
[ -n "$made" ] || { echo "<3>restic made no backup of the pool $pool"; exit 1; }
# What restic read: the snapshots' places, and nothing beside them.
case "$(restic -o sftp.command="$ssh" snapshots --json "$made")" in
    *"\"paths\":[\"$at\"]"*) ;;
    *) echo "<3>the backup $made of the pool $pool names more than $at"; exit 1 ;;
esac
held=$(restic -o sftp.command="$ssh" snapshots --json --host "$machine" | tr '{' '\n' | grep -c '"short_id"' || true)
echo "the pool $pool is backed up as $made, @FROM_SNAPSHOTS@, each mounted read-only at $at:$mounted; the repository holds $held snapshots of $machine"
"#;

/// What takes away what a backup run or a restore's check made on a pool
/// (M19.6): the snapshots a run takes, the dataset a check restores into,
/// or both -- and what one cut short left. A snapshot whose last mount was
/// just taken away is let go a moment later: tried again for ten seconds.
const RELEASE: &str = r#"#!/bin/sh
# Written by atomos: takes away what a backup run or a restore's check made
# on a pool, and what one cut short left (V6, M19.6).
# Changes here are replaced on the next build; change the configuration instead.
set -eu
pool=$1
what=$2
case $what in
    snapshots|staging|everything) ;;
    *) echo "<3>$what is none of snapshots, staging and everything"; exit 2 ;;
esac
destroyed() {
    tries=0
    until zfs destroy "$@" 2>/dev/null; do
        tries=$((tries + 1))
        if [ "$tries" -ge 10 ]; then zfs destroy "$@"; return; fi
        sleep 1
    done
}
case $what in snapshots|everything)
    snapshots=$(zfs list -H -t snapshot -o name -r "$pool")
    for snapshot in $snapshots; do
        case $snapshot in
            "$pool"/*@@SNAPSHOT@)
                destroyed "$snapshot"
                echo "the snapshot $snapshot is let go" ;;
        esac
    done ;;
esac
case $what in staging|everything)
    if zfs list -H -o name "$pool/@STAGING@" >/dev/null 2>&1; then
        destroyed -r "$pool/@STAGING@"
        echo "the dataset $pool/@STAGING@ is destroyed"
    fi ;;
esac
"#;

/// What restores one pool, given the pool's name, and `--check` to restore it
/// beside its datasets and check it rather than into them.
pub const RESTORES: &str = "/usr/lib/atomos/restore-a-pool";

/// What restores a pool (Q-300, M19.6): each dataset the pool's list names
/// given the files of the newest backup of it this machine's repository
/// holds, and nothing else -- `--delete`, so that the dataset is what it
/// was. Its services are stopped first, by the operator or the installer,
/// which starts it before them. `--check` restores into a dataset of its own
/// on the pool instead, which [`PREPARE`] made and systemd mounted: the
/// repository checked whole by restic, every file restic wrote
/// read back and held to the hashes the backup names for it, and the
/// restored tree held to the backup's own list of it -- nothing missing,
/// nothing more. What the claims ask, touching nothing the machine runs on.
const RESTORE: &str = r#"#!/bin/sh
# Written by atomos: restores one pool's datasets from the newest backup of
# them, with restic, from the target the configuration names -- or, with
# --check, beside them, and checks it (V6, Q-300, M19.6).
# Changes here are replaced on the next build; change the configuration instead.
set -eu
pool=$1
check=${2:-}
@REACHED@
newest="--host $machine --tag pool=$pool --path $at"
if [ "$check" != --check ]; then
    while read -r name place; do
        case $name in '#'*|'') continue ;; esac
        restic -o sftp.command="$ssh" restore "latest:$at/$name" $newest --target "$place" --delete --overwrite always --quiet
        echo "the dataset $name of $pool is restored from the newest backup"
    done < "$list"
    exit 0
fi
staging="@STAGED@/$pool"
@ON_TOP@
# Where it restores: the dataset made for it, which systemd mounted.
case "$(on_top "$staging")" in
    "rw,"*" - zfs $pool/@STAGING@ "*) ;;
    *) echo "<3>what is mounted at $staging is not the dataset $pool/@STAGING@ a check restores into"; exit 1 ;;
esac
listed=$(mktemp)
restored=$(mktemp)
trap 'rm -f "$listed" "$restored"' EXIT
restic -o sftp.command="$ssh" check --quiet
echo "the repository of $machine is whole: its index, its packs and its trees"
while read -r name place; do
    case $name in '#'*|'') continue ;; esac
    # Every file read back once restic wrote it, and held to the hashes of
    # its contents the backup names.
    restic -o sftp.command="$ssh" restore "latest:$at/$name" $newest --target "$staging/$name" --verify --quiet
    # Nothing missing and nothing more: every path the restore wrote, and
    # every one the backup lists below the dataset's place.
    restic -o sftp.command="$ssh" ls --quiet --recursive latest "$at/$name" $newest | sed -n "s|^$at/$name/|/|p" | sort > "$listed"
    (cd "$staging/$name" && find . -mindepth 1) | sed 's|^\./|/|' | sort > "$restored"
    if ! cmp -s "$listed" "$restored"; then
        echo "<3>the dataset $name of $pool restores other paths than its newest backup lists"
        exit 1
    fi
    echo "the dataset $name of $pool restores from the newest backup, every file verified and every path the backup lists there"
done < "$list"
"#;

/// A program of the backup's, its placeholders filled.
fn program(text: &str) -> String {
    text.replace("@REACHED@", REACHED.trim_end())
        .replace("@ON_TOP@", ON_TOP)
        .replace("@RELEASES@", RELEASES)
        .replace("@SNAPSHOT@", SNAPSHOT)
        .replace("@STAGING@", STAGING)
        .replace("@STAGED@", STAGED)
        .replace("@ENCRYPTION@", ENCRYPTION)
        .replace("@FROM_SNAPSHOTS@", FROM_SNAPSHOTS)
}

/// Whether the machine is backed up: a backup written, and a vault that opens
/// at boot to give it its keys -- nothing else would, and where nothing does,
/// nothing of it is written and its claims say it is not built.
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
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(backup) = config.backup.as_ref().filter(|_| runs(config)) else {
            return Ok(Vec::new());
        };
        // The project's target `to` names, which the check step found.
        let Some(target) = &backup.target else {
            return Ok(Vec::new());
        };
        // Every pool holds a dataset: the first the journal's, and any other
        // one the configuration mounts, or the check step refuses it.
        let pools: Vec<&str> = config
            .storage
            .iter()
            .flat_map(|storage| &storage.pools)
            .map(|pool| pool.name.value.as_str())
            .collect();
        let mut step = apt::installing(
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
        for pool in &pools {
            let listed: Vec<String> = config
                .backed_up(pool)
                .into_iter()
                .map(|(name, path)| format!("{name} {path}"))
                .collect();
            step = step.with(format!("{LISTED}{pool}"), listed.join("\n"));
        }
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
        // Each pool's datasets, read before anything is written.
        let mut pools = Vec::new();
        for pool in input("pools")?.split(' ') {
            pools.push(Listed::read(pool, input(&format!("{LISTED}{pool}"))?)?);
        }
        apt::install(build, &Request::of(PACKAGES)?)?;
        // The account a restore runs as, once the packages have made theirs.
        account::install(build.image, &Account::service(ACCOUNT))?;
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
        for (path, text) in [
            (PREPARES, PREPARE),
            (STAGES, STAGE),
            (PROGRAM, BACKS_UP),
            (RESTORES, RESTORE),
            (RELEASES, RELEASE),
        ] {
            build
                .image
                .write(path, program(text).as_bytes(), 0o755)
                .map_err(|error| Error::tree(ID, "a program of the backup's", error))?;
        }
        let table = credential_table(&pools, input("key")?, input("repository")?);
        build
            .image
            .write(
                &format!("{CREDENTIAL_TABLES}/backup"),
                table.as_bytes(),
                0o600,
            )
            .map_err(|error| Error::tree(ID, "its part of the keyring's table", error))?;
        let checkpointed = step.inputs.get("checkpointed").map(String::as_str);
        for Listed {
            pool,
            text,
            datasets,
        } in pools
        {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: format!("{DATASETS}/{pool}"),
                    contents: format!("{text}\n"),
                    because: format!(
                        "the datasets of the pool {pool} its backup takes, and where each is \
                         mounted (backup)"
                    ),
                },
            )?;
            backed_up(
                build,
                pool,
                &datasets,
                input("every")?,
                checkpointed == Some(pool),
            )?;
        }
        Ok(())
    }
}

/// A pool's datasets as its step says them: a line each, the dataset's name
/// and where it is mounted.
struct Listed<'a> {
    /// The pool's name.
    pool: &'a str,
    /// The lines, as the step says them.
    text: &'a str,
    /// Each dataset's name and where it is mounted.
    datasets: Vec<(&'a str, &'a str)>,
}

impl<'a> Listed<'a> {
    /// The datasets `text` says of the pool `pool`: refused where a line is
    /// not a name and a path, or there is none.
    fn read(pool: &'a str, text: &'a str) -> Result<Self, Error> {
        let datasets: Vec<(&str, &str)> = text
            .lines()
            .filter_map(|line| line.split_once(' '))
            .collect();
        if datasets.is_empty() || datasets.len() != text.lines().count() {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "the pool {pool}'s datasets said as {text:?}, which the planner does not \
                     make"
                ),
            });
        }
        Ok(Self {
            pool,
            text,
            datasets,
        })
    }
}

/// The backup's part of the keyring's table: every unit of each pool's that
/// reaches the target given the vault's entries `key` and `repository`.
fn credential_table(pools: &[Listed<'_>], key: &str, repository: &str) -> String {
    let mut table = String::from(
        "# Written by atomos: each pool's backup is given the key the target lets it\n\
         # in by, and the repository's, the vault's entries the backup block names.\n",
    );
    for Listed { pool, .. } in pools {
        for unit in [
            backup_unit(pool),
            format!("atomos-restore-{pool}.service"),
            format!("atomos-restore-check-{pool}.service"),
        ] {
            let _ = writeln!(table, "give\t{unit}\t{KEY}\t{key}");
            let _ = writeln!(table, "give\t{unit}\t{REPOSITORY}\t{repository}");
        }
    }
    table
}

/// What every unit of the backup's that reaches the target is: a oneshot run
/// once, given the two keys by the keyring, reaching the network, with a
/// cache of its own, and after its pool is imported and the keyring has
/// started.
fn reaching_the_target(name: &str, description: String, argv: &[&str], pool: &str) -> Service {
    let mut service = Service::new(name, description)
        .running(argv)
        .reaching(Network::Internet);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    service.directories.cache = vec![name.to_owned()];
    service.credentials = vec![
        (KEY.to_owned(), GIVE.to_owned()),
        (REPOSITORY.to_owned(), GIVE.to_owned()),
    ];
    service.after = vec![
        "network-online.target".to_owned(),
        "atomos-keyring.service".to_owned(),
        import_unit(pool),
        release_unit(pool),
    ];
    service.wants = vec!["network-online.target".to_owned()];
    service
}

/// The units that back one pool up, from snapshots of `datasets` -- each
/// its name and where it is mounted: the one that takes the snapshots, a
/// mount each, and restic's, which the timer starts; the unit that lets go,
/// as the machine starts, what one cut short left; and the units that
/// restore it.
fn backed_up(
    build: &mut Build<'_>,
    pool: &str,
    datasets: &[(&str, &str)],
    every: &str,
    checkpointed: bool,
) -> Result<(), Error> {
    // The snapshots: taken, and let go as the unit stops or fails, once
    // nothing that needs them runs. No network.
    let snapshots = snapshot_unit(pool);
    let mut service = Service::new(
        snapshots.trim_end_matches(".service"),
        format!("Take the snapshots of the pool {pool} its backup reads"),
    )
    .running(&[PREPARES, pool]);
    service.kind = Kind::Held;
    service.restart = Restart::Never;
    service.stop_after = vec![vec![
        RELEASES.to_owned(),
        pool.to_owned(),
        "snapshots".to_owned(),
    ]];
    service.capabilities = vec![Capability::Administer];
    service.devices = vec![Device::Zfs];
    service.leaves_nothing =
        Some("it takes snapshots, which own no directory, and lets them go as it stops".to_owned());
    service.requires = vec![import_unit(pool)];
    service.after = vec![import_unit(pool), release_unit(pool)];
    // Every dataset mounted, its key loaded where it has one: what its
    // snapshot is mounted from has to be.
    service.mounts = datasets
        .iter()
        .map(|(_, path)| (*path).to_owned())
        .collect();
    // PostgreSQL's pool: its server writes out what it holds first. Wanted,
    // not required: a server that does not answer leaves a snapshot as a
    // power cut would, which it recovers from, and better that than none.
    if checkpointed {
        let checkpoint = format!("{}.service", crate::postgres::CHECKPOINT);
        service.wants.push(checkpoint.clone());
        service.after.push(checkpoint);
    }
    systemd::install(build.image, &service)?;
    // Each mounted read-only at its place, by systemd, for as long as the
    // backup needs it.
    let mut places = Vec::new();
    for (name, _) in datasets {
        places.push(systemd::held(
            build.image,
            &Held {
                name: format!("{pool}/{name}@{SNAPSHOT}"),
                path: format!("{MOUNTED}/{pool}/{name}"),
                options: vec!["ro".to_owned(), "noexec".to_owned()],
                holder: snapshots.clone(),
                because: format!("The snapshot of {pool}/{name} its backup reads"),
            },
        )?);
    }
    // restic: reading, and nothing more.
    let name = format!("atomos-backup-{pool}");
    let mut service = reaching_the_target(
        &name,
        format!("Back the pool {pool} up, from its snapshots"),
        &[PROGRAM, pool],
        pool,
    );
    service.capabilities = vec![Capability::ReadEverything];
    service.refused_calls = vec![SystemCalls::Mount];
    service.requires.clone_from(&places);
    service.after.extend(places);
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
    released(build, pool)?;
    restored(build, pool, datasets)
}

/// How often a timer of this calendar starts a backup, as its description
/// says it: `daily`, `weekly`, or the days of a month it starts on.
fn how_often(calendar: &str) -> String {
    match calendar {
        "daily" | "weekly" => calendar.to_owned(),
        days => format!("on the days {days}"),
    }
}

/// The unit that lets go, as the machine starts, what a backup run or a
/// restore's check of the pool left when the machine lost its power in the
/// middle of one: once the pool is imported, before either can start again.
fn released(build: &mut Build<'_>, pool: &str) -> Result<(), Error> {
    let unit = release_unit(pool);
    let mut service = Service::new(
        unit.trim_end_matches(".service"),
        format!("Let go what a backup of the pool {pool} cut short left"),
    )
    .running(&[RELEASES, pool, "everything"])
    .wanted_by("multi-user.target");
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    service.capabilities = vec![Capability::Administer];
    service.devices = vec![Device::Zfs];
    service.leaves_nothing =
        Some("it destroys snapshots and a check's dataset, and makes nothing".to_owned());
    service.requires = vec![import_unit(pool)];
    service.after = vec![import_unit(pool)];
    systemd::install(build.image, &service)
}

/// The units that restore one pool (Q-300): the restore itself, which
/// nothing starts but the operator or the installer, into each dataset at
/// its place; and its check, which restores beside them, on the pool, into
/// a dataset another unit makes and systemd mounts, and checks.
fn restored(build: &mut Build<'_>, pool: &str, datasets: &[(&str, &str)]) -> Result<(), Error> {
    // What restoring takes: the files' owners and modes as they were. As
    // its own account, writing where others own -- and restic, run by
    // anybody but root, goes on past an owner it could not give (the
    // module's notes): CAP_CHOWN gives it, and CAP_FOWNER then sets the
    // mode, the times and the attributes of a file that is another's.
    let capabilities = vec![
        Capability::ActAsOwner,
        Capability::OverridePermissions,
        Capability::ChangeOwner,
        Capability::KeepSetId,
    ];
    let paths: Vec<String> = datasets
        .iter()
        .map(|(_, path)| (*path).to_owned())
        .collect();
    let name = format!("atomos-restore-{pool}");
    let mut service = reaching_the_target(
        &name,
        format!("Restore the pool {pool} from the newest backup"),
        &[RESTORES, pool],
        pool,
    );
    service.capabilities.clone_from(&capabilities);
    // And the extended attributes of the system's namespaces as they were.
    service.capabilities.push(Capability::Administer);
    service.user = User::Fixed(ACCOUNT.to_owned());
    service.writable.clone_from(&paths);
    service.mounts = paths;
    systemd::install(build.image, &service)?;

    // The dataset the check restores into: made, and destroyed as the unit
    // stops or fails, once nothing that needs it runs. No network.
    let staging = format!("atomos-restore-check-staging-{pool}");
    let mut service = Service::new(
        &staging,
        format!("Make the dataset a check of the pool {pool}'s backup restores into"),
    )
    .running(&[STAGES, pool]);
    service.kind = Kind::Held;
    service.restart = Restart::Never;
    service.stop_after = vec![vec![
        RELEASES.to_owned(),
        pool.to_owned(),
        "staging".to_owned(),
    ]];
    // The dataset's root, which ZFS gives to whoever makes it, is root's.
    service.user = User::Root(Root::Storage);
    service.capabilities = vec![Capability::Administer];
    service.devices = vec![Device::Zfs];
    service.requires = vec![import_unit(pool)];
    service.after = vec![import_unit(pool), release_unit(pool)];
    systemd::install(build.image, &service)?;
    let staged = format!("{STAGED}/{pool}");
    let place = systemd::held(
        build.image,
        &Held {
            name: format!("{pool}/{STAGING}"),
            path: staged.clone(),
            options: vec!["noexec".to_owned()],
            holder: format!("{staging}.service"),
            because: format!("The dataset a check of the pool {pool}'s backup restores into"),
        },
    )?;

    let name = format!("atomos-restore-check-{pool}");
    let mut service = reaching_the_target(
        &name,
        format!("Restore the pool {pool} beside itself, and check it"),
        &[RESTORES, pool, "--check"],
        pool,
    );
    service.capabilities = capabilities;
    service.refused_calls = vec![SystemCalls::Mount];
    service.user = User::Fixed(ACCOUNT.to_owned());
    service.writable = vec![staged];
    service.requires = vec![place.clone()];
    service.after.push(place);
    systemd::install(build.image, &service)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::os::unix::process::CommandExt as _;
    use std::path::Path;
    use std::process::{Command, Output};

    use atomos_config::schema::backup::FROM_SNAPSHOTS;

    use super::{BACKS_UP, PREPARE, RELEASE, RESTORE, STAGE, program};

    /// Stand-ins for what the programs ask -- `zfs`, `restic` and `sleep` --
    /// keeping what they make in the directory `$S`: each snapshot a file,
    /// the staging dataset a file, each call a line of `calls`, and a mount
    /// table the programs read in place of the kernel's, which the tests
    /// write as systemd would mount. The change numbered `$CRASH_AT` is
    /// where the run is cut short, the whole of it at once, as the machine
    /// losing its power or systemd killing it would.
    const MACHINE: &str = r#"#!/bin/sh
echo "${0##*/} $*" >> "$S/calls"
changed() {
  n=$(( $(cat "$S/changes" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$S/changes"
  [ "$n" != "$CRASH_AT" ] || kill -9 0
}
named() { echo "$1" | tr '/@' '__'; }
[ "${0##*/}" = restic ] && [ "$1" = -o ] && shift 2
case "${0##*/} $1" in
  'zfs snapshot')
    shift; changed
    for one; do [ ! -e "$S/snapshots/$(named "$one")" ] || { echo 'dataset already exists' >&2; exit 1; }; done
    for one; do echo "$WRITTEN" > "$S/snapshots/$(named "$one")"; done ;;
  'zfs list')
    case "$*" in
      *'-t snapshot'*) for one in "$S"/snapshots/*; do [ ! -e "$one" ] || basename "$one" | sed 's/_/\//; s/_/@/'; done ;;
      *) [ -e "$S/staging" ] ;;
    esac ;;
  'zfs destroy')
    changed; shift; [ "$1" != -r ] || shift
    case "$1" in
      *@*) ! grep -q " $1 " "$S/mountinfo" || { echo 'dataset is busy' >&2; exit 1; }
           rm -f "$S/snapshots/$(named "$1")" ;;
      *) rm -f "$S/staging" ;;
    esac ;;
  'zfs create') changed; cat > "$S/staging-key"; : > "$S/staging" ;;
  'restic cat') exit 1 ;;
  'restic init') : ;;
  'restic backup')
    changed
    for one; do last=$one; done
    echo "${READ_INSTEAD:-$last}" > "$S/read"; cat "$last"/*/seen > "$S/backed-up"
    echo '{"message_type":"summary","snapshot_id":"'"$SNAPSHOT_ID"'"}' ;;
  'restic snapshots')
    case "$*" in
      *--host*) echo '[{"short_id":"1"},{"short_id":"2"}]' ;;
      *) echo '[{"paths":["'"$(cat "$S/read")"'"],"short_id":"1"}]' ;;
    esac ;;
  'restic check') [ -z "$BROKEN" ] ;;
  'restic restore')
    changed
    for one; do [ "$prev" != --target ] || target=$one; prev=$one; done
    mkdir -p "$target"; echo restored > "$target/file" ;;
  'restic ls')
    for one; do [ "$prev" != latest ] || where=$one; prev=$one; done
    printf '%s\n%s/file\n%s\n' "$where" "$where" "$LISTED_MORE" ;;
  'sleep '*) : ;;
  *) echo "asked ${0##*/} $*" >&2; exit 2 ;;
esac
"#;

    /// The bounding set of a process that may read everything and nothing
    /// more, `CAP_DAC_READ_SEARCH`, as the kernel's status of it says it.
    const READING: &str = "CapBnd:\t0000000000000004\n";

    /// A machine of stand-ins at `at`, its pool `data` listing `srv` and
    /// `atomos-journal`, each with a place of its own below `at`.
    fn stood_in(at: &Path) {
        for directory in [
            "snapshots",
            "credentials",
            "cache",
            "bin",
            "etc",
            "run/data",
        ] {
            std::fs::create_dir_all(at.join(directory)).expect("made");
        }
        for name in ["zfs", "restic", "sleep"] {
            atomos_testkit::executable::write(at.join("bin").join(name), MACHINE, 0o755);
        }
        std::fs::write(
            at.join("etc/settings"),
            "user=restic\nhost=192.0.2.10\nport=22\ndirectory=/srv/restic\nmachine=keeper\n",
        )
        .expect("written");
        std::fs::write(
            at.join("etc/data"),
            format!(
                "# Written by atomos.\nsrv {}\natomos-journal {}\n",
                at.join("places/srv").display(),
                at.join("places/journal").display()
            ),
        )
        .expect("written");
        std::fs::write(at.join("mountinfo"), "").expect("written");
        std::fs::write(at.join("status"), READING).expect("written");
        atomos_testkit::executable::write(
            at.join("bin/release-a-backup"),
            moved(at, &program(RELEASE)),
            0o755,
        );
    }

    /// What systemd mounts once the snapshots are taken: each read-only at
    /// its place, which then holds what the snapshot does.
    fn mounted_by_systemd(at: &Path) {
        let mut table = String::new();
        for name in ["srv", "atomos-journal"] {
            let place = at.join("run/data").join(name);
            let snapshot = format!("data/{name}@atomos-backup");
            let _ = writeln!(
                table,
                "1 2 0:1 / {} ro,nosuid,nodev,noexec shared:1 - zfs {snapshot} ro",
                place.display()
            );
            std::fs::create_dir_all(&place).expect("a place");
            let held = std::fs::read_to_string(
                at.join("snapshots").join(snapshot.replace(['/', '@'], "_")),
            )
            .expect("a snapshot taken");
            std::fs::write(place.join("seen"), held).expect("its contents");
        }
        std::fs::write(at.join("mountinfo"), table).expect("written");
    }

    /// A program's text with every path it reads on the machine moved below
    /// `at`.
    fn moved(at: &Path, text: &str) -> String {
        let shown = |below: &str| at.join(below).display().to_string();
        text.replace("/etc/atomos/backup/settings", &shown("etc/settings"))
            .replace("/etc/atomos/backup/datasets/", &shown("etc/"))
            .replace("/run/atomos-backup/", &shown("run/"))
            .replace("/run/atomos-restore-check/", &shown("staged/"))
            // The tables the program reads, where the stand-in keeps its own.
            .replace("done < /proc/self/", &format!("done < {}/", at.display()))
            .replace("/proc/self/status", &shown("status"))
            .replace(
                "/usr/lib/atomos/release-a-backup",
                &shown("bin/release-a-backup"),
            )
    }

    /// One of the programs, `text`, run with `arguments` on the machine at
    /// `at` -- in a process group of its own, which a cut kills whole -- the
    /// change `crash_at` cutting it short, with `environment` beside the
    /// machine's own.
    fn ran(
        at: &Path,
        text: &str,
        arguments: &[&str],
        crash_at: Option<u32>,
        environment: &[(&str, &str)],
    ) -> Output {
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg(moved(at, &program(text)))
            .arg("sh")
            .args(arguments)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", at.join("bin").display()),
            )
            .env("S", at)
            .env("CREDENTIALS_DIRECTORY", at.join("credentials"))
            .env("CACHE_DIRECTORY", at.join("cache"))
            .env("SNAPSHOT_ID", "5eed")
            .env("WRITTEN", "the moment of the snapshot")
            .env("BROKEN", "")
            .env("LISTED_MORE", "")
            .env(
                "CRASH_AT",
                crash_at.map_or_else(String::new, |n| n.to_string()),
            )
            .process_group(0);
        for (name, value) in environment {
            command.env(name, value);
        }
        command.output().expect("sh runs")
    }

    /// What the stand-ins were asked, a line each.
    fn calls(at: &Path) -> String {
        std::fs::read_to_string(at.join("calls")).unwrap_or_default()
    }

    /// How many snapshots the stand-in pool holds.
    fn snapshots(at: &Path) -> usize {
        std::fs::read_dir(at.join("snapshots")).map_or(0, Iterator::count)
    }

    /// What a program said on its standard output.
    fn said(output: &Output) -> String {
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    #[test]
    fn every_dataset_is_snapshotted_at_once_and_what_a_run_cut_short_left_let_go_first() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        std::fs::write(at.join("snapshots/data_srv_atomos-backup"), "old\n").expect("left");
        let output = ran(at, PREPARE, &["data"], None, &[]);
        assert!(output.status.success(), "{output:?}");
        let asked = calls(at);
        // One command, every dataset: ZFS takes them at one moment.
        assert!(
            asked.contains(
                "zfs snapshot data/srv@atomos-backup data/atomos-journal@atomos-backup\n"
            ),
            "{asked}"
        );
        assert_eq!(asked.matches("zfs snapshot").count(), 1, "{asked}");
        assert_eq!(
            said(&output),
            "the snapshot data/srv@atomos-backup is let go\nthe datasets of data are \
             snapshotted at one moment: data/srv@atomos-backup \
             data/atomos-journal@atomos-backup\n"
        );
        assert_eq!(snapshots(at), 2);
        // Nothing of restic's, and no network.
        assert!(!asked.contains("restic"), "{asked}");
    }

    #[test]
    fn a_run_reads_the_snapshots_systemd_mounted_and_nothing_else_and_changes_no_dataset() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        assert!(ran(at, PREPARE, &["data"], None, &[]).status.success());
        mounted_by_systemd(at);
        let before = calls(at);
        let output = ran(at, BACKS_UP, &["data"], None, &[]);
        assert!(output.status.success(), "{output:?}");
        let asked = calls(at);
        // restic given the places alone, which held the snapshots' contents.
        let places = at.join("run/data");
        let read = std::fs::read_to_string(at.join("read")).expect("restic read");
        assert_eq!(read.trim_end(), places.display().to_string());
        assert_eq!(
            std::fs::read_to_string(at.join("backed-up")).expect("read"),
            "the moment of the snapshot\nthe moment of the snapshot\n"
        );
        assert!(
            said(&output).contains(&format!(
                "the pool data is backed up as 5eed, {FROM_SNAPSHOTS}, each mounted read-only at \
                 {}: srv atomos-journal; the repository holds 2 snapshots of keeper\n",
                places.display()
            )),
            "{output:?}"
        );
        // Nothing of ZFS's: the snapshots are another unit's to take and to
        // let go.
        assert!(!asked[before.len()..].contains("zfs"), "{asked}");
        assert_eq!(snapshots(at), 2);
        // systemd takes the mounts away, and then the snapshot unit stops.
        std::fs::write(at.join("mountinfo"), "").expect("unmounted");
        let output = ran(at, RELEASE, &["data", "snapshots"], None, &[]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(snapshots(at), 0);
    }

    #[test]
    fn a_run_that_holds_the_power_to_administer_the_system_is_refused_before_restic_reads() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        assert!(ran(at, PREPARE, &["data"], None, &[]).status.success());
        mounted_by_systemd(at);
        // CAP_SYS_ADMIN beside reading.
        std::fs::write(at.join("status"), "CapBnd:\t0000000000200004\n").expect("written");
        let output = ran(at, BACKS_UP, &["data"], None, &[]);
        assert!(!output.status.success());
        assert!(
            said(&output).contains(
                "<3>the backup of the pool data holds the power to administer the system, which \
                 reading its snapshots does not need"
            ),
            "{output:?}"
        );
        assert!(!calls(at).contains("restic"), "{}", calls(at));
    }

    #[test]
    fn a_place_that_does_not_hold_its_snapshot_read_only_is_refused_before_restic_reads() {
        // Nothing mounted there; and the live dataset, writable, bound where
        // its snapshot belongs.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        let place = at.join("run/data/srv");
        for table in [
            String::new(),
            format!(
                "1 2 0:1 / {} rw shared:1 - zfs data/srv rw\n",
                place.display()
            ),
        ] {
            std::fs::write(at.join("mountinfo"), table).expect("written");
            let output = ran(at, BACKS_UP, &["data"], None, &[]);
            assert!(!output.status.success());
            assert!(
                said(&output).contains(&format!(
                    "<3>what is mounted at {} is not the snapshot of data/srv, read-only",
                    place.display()
                )),
                "{output:?}"
            );
        }
        assert!(!calls(at).contains("restic"), "{}", calls(at));
    }

    #[test]
    fn a_backup_restic_made_of_another_place_or_none_at_all_fails_the_run() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        assert!(ran(at, PREPARE, &["data"], None, &[]).status.success());
        mounted_by_systemd(at);
        let output = ran(at, BACKS_UP, &["data"], None, &[("READ_INSTEAD", "/srv")]);
        assert!(!output.status.success());
        assert!(
            said(&output).contains(&format!(
                "<3>the backup 5eed of the pool data names more than {}",
                at.join("run/data").display()
            )),
            "{output:?}"
        );
        let output = ran(at, BACKS_UP, &["data"], None, &[("SNAPSHOT_ID", "")]);
        assert!(!output.status.success());
        assert!(
            said(&output).contains("<3>restic made no backup of the pool data"),
            "{output:?}"
        );
    }

    #[test]
    fn a_pool_that_lists_no_dataset_is_refused_and_so_is_a_word_none_of_the_programs_knows() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        std::fs::write(at.join("etc/data"), "# Written by atomos.\n").expect("written");
        for text in [PREPARE, BACKS_UP] {
            let output = ran(at, text, &["data"], None, &[]);
            assert!(!output.status.success());
            assert!(
                said(&output).contains("<3>the pool data lists no dataset to back up"),
                "{output:?}"
            );
        }
        assert!(!calls(at).contains("zfs snapshot"), "{}", calls(at));
        assert!(!calls(at).contains("restic"), "{}", calls(at));
        let output = ran(at, RELEASE, &["data", "all"], None, &[]);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(
            said(&output).contains("<3>all is none of snapshots, staging and everything"),
            "{output:?}"
        );
    }

    #[test]
    fn a_run_cut_short_at_any_change_leaves_nothing_the_next_does_not_let_go() {
        // Every change the making of a backup's snapshots, or of a check's
        // dataset, makes -- what one before it left let go, then its own --
        // the moment it is cut short; then what systemd runs after it, and
        // the next start.
        for (text, what, left, cuts) in [
            (PREPARE, "snapshots", "snapshots/data_srv_atomos-backup", 2),
            (STAGE, "staging", "staging", 2),
        ] {
            let mut cut = 0;
            for crash_at in 1.. {
                let directory = tempfile::tempdir().expect("a directory");
                let at = directory.path();
                stood_in(at);
                std::fs::write(at.join(left), "left\n").expect("left");
                let output = ran(at, text, &["data"], Some(crash_at), &[]);
                if output.status.success() {
                    break;
                }
                cut += 1;
                let after = ran(at, RELEASE, &["data", what], None, &[]);
                assert!(after.status.success(), "{what} {crash_at}: {after:?}");
                assert_eq!(snapshots(at), 0, "{what} left after the change {crash_at}");
                assert!(!at.join("staging").exists(), "{what} {crash_at}");
                let again = ran(at, text, &["data"], None, &[]);
                assert!(again.status.success(), "{what} {crash_at}: {again:?}");
                let after = ran(at, RELEASE, &["data", "everything"], None, &[]);
                assert!(after.status.success(), "{what} {crash_at}: {after:?}");
                assert_eq!(
                    snapshots(at),
                    0,
                    "{what} left by the start after {crash_at}"
                );
                assert!(!at.join("staging").exists(), "{what} {crash_at}");
            }
            assert_eq!(cut, cuts, "{what}");
        }
    }

    #[test]
    fn a_snapshot_still_held_is_tried_again_for_ten_seconds_and_its_last_refusal_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        std::fs::write(at.join("snapshots/data_srv_atomos-backup"), "held\n").expect("made");
        std::fs::write(
            at.join("mountinfo"),
            "1 2 0:1 / /elsewhere ro - zfs data/srv@atomos-backup ro\n",
        )
        .expect("written");
        let output = ran(at, RELEASE, &["data", "everything"], None, &[]);
        assert!(!output.status.success());
        let asked = calls(at);
        assert_eq!(asked.matches("zfs destroy").count(), 11, "{asked}");
        assert_eq!(asked.matches("sleep 1").count(), 9, "{asked}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("dataset is busy"),
            "{output:?}"
        );
        assert_eq!(snapshots(at), 1);
    }

    /// The check's dataset made, and mounted as systemd mounts it: written
    /// at `<at>/staged/data`.
    fn staged(at: &Path) {
        assert!(ran(at, STAGE, &["data"], None, &[]).status.success());
        std::fs::create_dir_all(at.join("staged/data")).expect("its place");
        std::fs::write(
            at.join("mountinfo"),
            format!(
                "1 2 0:1 / {} rw,nosuid,nodev,noexec shared:1 - zfs data/atomos-restore-check \
                 rw\n",
                at.join("staged/data").display()
            ),
        )
        .expect("written");
    }

    #[test]
    fn a_restore_s_check_restores_into_the_dataset_made_for_it_and_checks_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        staged(at);
        let asked = calls(at);
        assert!(
            asked.contains(
                "zfs create -u -o encryption=aes-256-gcm -o keyformat=raw -o keylocation=prompt \
                 -o mountpoint=legacy data/atomos-restore-check\n"
            ),
            "{asked}"
        );
        // A key of the moment, 32 bytes of the kernel's randomness.
        assert_eq!(
            std::fs::metadata(at.join("staging-key"))
                .expect("a key")
                .len(),
            32
        );
        let output = ran(at, RESTORE, &["data", "--check"], None, &[]);
        assert!(output.status.success(), "{output:?}");
        let asked = calls(at);
        assert!(asked.contains(" check --quiet\n"), "{asked}");
        let (places, staged) = (at.join("run/data"), at.join("staged/data"));
        for name in ["srv", "atomos-journal"] {
            assert!(
                asked.contains(&format!(
                    " restore latest:{}/{name} --host keeper --tag pool=data --path {} --target \
                     {}/{name} --verify --quiet\n",
                    places.display(),
                    places.display(),
                    staged.display()
                )),
                "{name}: {asked}"
            );
        }
        let said = said(&output);
        assert!(said.contains("the repository of keeper is whole"), "{said}");
        assert!(
            said.contains(
                "the dataset atomos-journal of data restores from the newest backup, every file \
                 verified and every path the backup lists there\n"
            ),
            "{said}"
        );
        // The check makes and destroys nothing: another unit's to.
        assert_eq!(asked.matches("zfs").count(), 2, "{asked}");
        let output = ran(at, RELEASE, &["data", "staging"], None, &[]);
        assert!(output.status.success(), "{output:?}");
        assert!(!at.join("staging").exists(), "the staging dataset is left");
    }

    #[test]
    fn a_restore_s_check_elsewhere_of_a_tree_unlike_its_backup_or_a_broken_repository_fails() {
        // Its dataset not mounted where it restores.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        let output = ran(at, RESTORE, &["data", "--check"], None, &[]);
        assert!(!output.status.success());
        assert!(
            said(&output).contains(&format!(
                "<3>what is mounted at {} is not the dataset data/atomos-restore-check a check \
                 restores into",
                at.join("staged/data").display()
            )),
            "{output:?}"
        );
        assert!(!calls(at).contains("restic"), "{}", calls(at));
        // Something the backup lists that the restore did not write.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        staged(at);
        let gone = at.join("run/data/srv/gone").display().to_string();
        let output = ran(
            at,
            RESTORE,
            &["data", "--check"],
            None,
            &[("LISTED_MORE", &gone)],
        );
        assert!(!output.status.success());
        assert!(
            said(&output).contains(
                "<3>the dataset srv of data restores other paths than its newest backup lists"
            ),
            "{output:?}"
        );
        // A repository restic finds broken: nothing restored.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        staged(at);
        let output = ran(at, RESTORE, &["data", "--check"], None, &[("BROKEN", "1")]);
        assert!(!output.status.success());
        assert!(!calls(at).contains(" restore "), "{}", calls(at));
    }

    #[test]
    fn a_restore_gives_each_dataset_at_its_place_the_newest_backup_of_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        stood_in(at);
        let output = ran(at, RESTORE, &["data"], None, &[]);
        assert!(output.status.success(), "{output:?}");
        let asked = calls(at);
        let places = at.join("run/data");
        for (name, place) in [("srv", "places/srv"), ("atomos-journal", "places/journal")] {
            assert!(
                asked.contains(&format!(
                    " restore latest:{}/{name} --host keeper --tag pool=data --path {} --target \
                     {} --delete --overwrite always --quiet\n",
                    places.display(),
                    places.display(),
                    at.join(place).display()
                )),
                "{name}: {asked}"
            );
            assert!(at.join(place).join("file").is_file(), "{place}");
        }
        assert!(!asked.contains("zfs"), "{asked}");
    }
}
