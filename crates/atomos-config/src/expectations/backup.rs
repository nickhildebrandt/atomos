// SPDX-License-Identifier: Apache-2.0

//! The claims a machine's backup makes (round 15, V6, M19.6): every pool's
//! timer on the interval written; a backup of it run to its end, from its
//! datasets' snapshots alone, by what holds no power over the pool, and no
//! snapshot left after; its newest backup
//! restored beside it and checked, by an account of its own with no
//! network of root's; the target and its host key the settings
//! name; and the two secrets each pool's unit is given. Where the vault does
//! not open at boot nothing would give the unit its keys, nothing of it is
//! written, and each claim is said to be not built.

use super::{Breaker, Check, Expectation, Level, Origin, Why, quoted, started};
use crate::schema::Config;
use crate::schema::backup::{
    ACCOUNT, Backup, FROM_SNAPSHOTS, MOUNTED, SNAPSHOT, backup_unit, snapshot_unit,
};

/// Where the backup's settings are kept: names, never a secret.
const SETTINGS: &str = "/etc/atomos/backup/settings";

/// The target's host key, as the SSH client checks it.
const KNOWN_HOSTS: &str = "/etc/atomos/backup/known_hosts";

/// Why each claim is not built, where it is not.
const UNBUILT: &str = "the backup is given its keys from the vault, which a TPM opens, and the \
                       installer that seals it to the machine is not built";

/// What a machine's backup claims: a timer per pool, the target, its host
/// key, and the secrets.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(backup) = &config.backup else {
        return Vec::new();
    };
    let built = config
        .vault
        .as_ref()
        .is_some_and(|vault| vault.value.unlock.value.opens_at_boot());
    // Every pool that holds a dataset: one that holds none has nothing to
    // back up, and no unit.
    let pools = config
        .pools
        .iter()
        .map(|pool| (pool.name.value.as_str(), config.backed_up(&pool.name.value)))
        .filter_map(|(pool, datasets)| Some((pool, datasets.first().copied()?)));
    let mut out: Vec<Expectation> = pools
        .flat_map(|(pool, first)| {
            let mut each = vec![
                scheduled(backup, pool),
                ran(backup, pool),
                released(backup, pool),
                from_snapshots(backup, pool, first),
                unprivileged(backup, pool),
                restorable(backup, pool),
                restorer(backup, pool),
            ];
            each.extend(given(backup, pool));
            each
        })
        .collect();
    out.extend(the_target(backup));
    if config.postgres.is_some() {
        out.extend(the_databases(backup));
    }
    // Not built where the vault does not open at boot.
    if !built {
        for claim in &mut out {
            claim.check = unbuilt(
                UNBUILT,
                std::mem::replace(
                    &mut claim.check,
                    Check::CommandSucceeds { argv: Vec::new() },
                ),
            );
        }
    }
    out
}

/// A pool backed up, once, under the unit's confinement, to its end: its
/// snapshots taken, restic's run into the repository, the snapshots gone.
fn ran(backup: &Backup, pool: &str) -> Expectation {
    let unit = backup_unit(pool);
    Expectation {
        // A backup that cannot run, as one its confinement stopped would.
        breaker: super::dropped_in(
            &unit,
            super::Section::Service,
            "ExecStart=\nExecStart=/bin/false",
        ),
        id: format!("backup:ran/{pool}"),
        level: Level::Three,
        origin: Origin::declared("backup.to", backup.to.defined.line()),
        check: Check::CommandSucceeds {
            argv: vec!["systemctl".to_owned(), "start".to_owned(), unit],
        },
    }
}

/// A pool's backup timer, active, on the interval written.
fn scheduled(backup: &Backup, pool: &str) -> Expectation {
    let timer = format!("atomos-backup-{pool}.timer");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("systemctl stop {}", quoted(&timer)),
            mends: started(&quoted(&timer)),
        },
        id: format!("backup:scheduled/{pool}"),
        level: Level::Three,
        origin: Origin::written(
            "backup.every",
            backup.every.as_ref().map(|every| every.defined.line()),
        ),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "systemctl is-active --quiet {timer} && systemctl show \
                     --property=TimersCalendar --value {timer} | grep -qF {}",
                    quoted(&format!("OnCalendar={}", normalised(backup.days())))
                ),
            ],
        },
    }
}

/// The two secrets a pool's backup unit is given, from the keyring.
fn given(backup: &Backup, pool: &str) -> Vec<Expectation> {
    [
        ("backup.login_key", "key", &backup.login_key),
        (
            "backup.repository_key",
            "repository",
            &backup.repository_key,
        ),
    ]
    .into_iter()
    .map(|(field, name, written)| Expectation {
        breaker: Breaker::Unbreakable(
            Why::Said,
            "what the keyring said as it gave the unit the vault's entry: a line of this \
             boot's journal, which nothing on a running machine takes back",
        ),
        id: format!("backup:{name}/{pool}"),
        level: Level::Three,
        // Said where it is written, or at `to` where atomos makes it.
        origin: Origin::declared(
            field,
            written.as_ref().map_or_else(
                || backup.to.defined.line(),
                |written| written.defined.line(),
            ),
        ),
        // A oneshot's credentials are gone once it has run; the keyring says
        // each one it gave, and to whom, as it gives it.
        check: Check::CommandOutputContains {
            argv: vec![
                "journalctl".to_owned(),
                "--boot".to_owned(),
                "--quiet".to_owned(),
                "--output=cat".to_owned(),
                "--unit=atomos-keyring.service".to_owned(),
            ],
            needle: format!("atomos-backup-{pool}.service was given its credential {name}"),
        },
    })
    .collect()
}

/// PostgreSQL's databases, as a snapshot of their dataset holds them
/// whole: written out by a `CHECKPOINT` before the snapshot, and nothing of
/// the server's elsewhere -- its write-ahead log inside its data directory,
/// no tablespace of its own -- which is what round 15 asks of a backup that
/// stops nothing. The schema has no field that would put either elsewhere,
/// so the build cannot make a machine that breaks it; the claim asks the
/// running server.
fn the_databases(backup: &Backup) -> Vec<Expectation> {
    let line = backup.to.defined.line();
    let psql = format!(
        "runuser -u postgres -- /usr/lib/postgresql/{}/bin/psql --no-psqlrc --quiet \
         --no-align --tuples-only --dbname=postgres --command",
        super::postgres::MAJOR
    );
    vec![
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Said,
                "what systemd said of this boot's checkpoint as it finished: a line of the \
                 journal, which nothing on a running machine takes back",
            ),
            id: "backup:checkpointed".to_owned(),
            level: Level::Three,
            origin: Origin::declared("backup.to", line),
            check: Check::CommandOutputContains {
                argv: vec![
                    "journalctl".to_owned(),
                    "--boot".to_owned(),
                    "--quiet".to_owned(),
                    "--output=cat".to_owned(),
                    "--unit=atomos-backup-checkpoint.service".to_owned(),
                ],
                needle: "Finished atomos-backup-checkpoint.service".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Data,
                "where the server keeps its write-ahead log and its tablespaces, which only \
                 making its cluster again moves",
            ),
            id: "backup:postgres_whole".to_owned(),
            level: Level::Three,
            origin: Origin::declared("backup.to", line),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "data=$({psql} 'SHOW data_directory') && [ -d \"$data/pg_wal\" ] && \
                         [ ! -L \"$data/pg_wal\" ] && [ \"$({psql} {})\" = 0 ]",
                        quoted(
                            "SELECT count(*) FROM pg_tablespace WHERE spcname NOT IN \
                             ('pg_default', 'pg_global')"
                        )
                    ),
                ],
            },
        },
    ]
}

/// A backup run of the pool `pool` leaves no snapshot behind (M19.6): run,
/// and once the unit that took the snapshots has stopped -- which systemd
/// does as soon as nothing that needs them runs -- no snapshot of the
/// backup's on the pool, and nothing mounted where they were.
fn released(backup: &Backup, pool: &str) -> Expectation {
    let unit = backup_unit(pool);
    let snapshots = snapshot_unit(pool);
    Expectation {
        // A unit that takes the snapshots and lets nothing go after them.
        breaker: super::dropped_in(&snapshots, super::Section::Service, "ExecStopPost="),
        id: format!("backup:released/{pool}"),
        level: Level::Three,
        origin: Origin::declared("backup.to", backup.to.defined.line()),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "systemctl start {unit} && waited=0 && until state=$(systemctl show \
                     --property=ActiveState --value {snapshots}) && [ \"$state\" = inactive ] || \
                     [ \"$state\" = failed ] || [ \"$waited\" -ge 30 ]; do \
                     waited=$((waited + 1)); sleep 1; done && [ \"$state\" = inactive ] && \
                     left=$(zfs list -H -t snapshot -o name -r {}) && \
                     ! printf '%s\\n' \"$left\" | grep -q '@{SNAPSHOT}$' && \
                     ! grep -q ' {MOUNTED}/{pool}/' /proc/self/mountinfo",
                    quoted(pool)
                ),
            ],
        },
    }
}

/// What reads the pool `pool`'s snapshots and reaches the target holds no
/// power over the pool (M19.6): restic's unit keeps no `CAP_SYS_ADMIN`,
/// opens no `/dev/zfs` and may make no call of `@mount`, as systemd reads
/// its unit -- and its run, which refuses to read where its bounding set
/// holds the power to administer the system, runs.
fn unprivileged(backup: &Backup, pool: &str) -> Expectation {
    let unit = backup_unit(pool);
    Expectation {
        // The power to administer the system, and to mount, given back.
        breaker: super::dropped_in(
            &unit,
            super::Section::Service,
            "CapabilityBoundingSet=CAP_SYS_ADMIN\nAmbientCapabilities=CAP_SYS_ADMIN\n\
             SystemCallFilter=@mount",
        ),
        id: format!("backup:unprivileged/{pool}"),
        level: Level::Three,
        origin: Origin::declared("backup.to", backup.to.defined.line()),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "shown() {{ systemctl show --property=\"$1\" --value {unit}; }} && \
                     ! printf '%s %s\\n' \"$(shown CapabilityBoundingSet)\" \
                     \"$(shown AmbientCapabilities)\" | grep -qiw cap_sys_admin && \
                     ! shown DeviceAllow | grep -q /dev/zfs && \
                     ! shown SystemCallFilter | tr ' ' '\\n' | \
                     grep -qxE '{MOUNTING}' && systemctl start {unit}"
                ),
            ],
        },
    }
}

/// The system calls of systemd's `@mount`, each of which mounts, takes a
/// mount away or moves one.
const MOUNTING: &str = "mount|umount|umount2|move_mount|fsmount|fsopen|fsconfig|fspick|open_tree|mount_setattr|pivot_root|chroot";

/// A backup of the pool `pool` reads its datasets' snapshots and nothing
/// else (M19.6): run, and its run says so -- which it does once it has seen
/// each snapshot mounted read-only at its place and the backup restic made
/// naming those places alone, and only then. `first` a dataset of the pool,
/// its name and where it is mounted.
fn from_snapshots(backup: &Backup, pool: &str, (name, path): (&str, &str)) -> Expectation {
    let unit = backup_unit(pool);
    Expectation {
        // The live dataset where its snapshot belongs, for the run to read.
        breaker: super::dropped_in(
            &unit,
            super::Section::Service,
            &format!("BindReadOnlyPaths={path}:{MOUNTED}/{pool}/{name}"),
        ),
        id: format!("backup:from_snapshots/{pool}"),
        level: Level::Three,
        origin: Origin::declared("backup.to", backup.to.defined.line()),
        // What this run said, by its invocation, and no run before it.
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "systemctl start {unit} && run=$(systemctl show --property=InvocationID \
                     --value {unit}) && journalctl --quiet --output=cat \
                     \"_SYSTEMD_INVOCATION_ID=$run\" | grep -qF {}",
                    quoted(&format!(
                        "{FROM_SNAPSHOTS}, each mounted read-only at {MOUNTED}/{pool}:"
                    ))
                ),
            ],
        },
    }
}

/// Where it backs up, and the host key it checks there.
fn the_target(backup: &Backup) -> Vec<Expectation> {
    let mut out = Vec::new();
    // The target the project declares under the name `to` says: a machine
    // whose name nothing declares is refused before anything is derived.
    // Its address and its host key are the target's, each said of its line
    // in the project file.
    if let Some(target) = &backup.target {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "backup:target".to_owned(),
            level: Level::Three,
            origin: Origin::in_the_project("backups.url", Some(target.url.defined.line())),
            check: Check::FileContains {
                path: SETTINGS.to_owned(),
                needle: format!("to={}\n", target.url.value),
            },
        });
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "backup:host_key".to_owned(),
            level: Level::Three,
            origin: Origin::in_the_project(
                "backups.host_key",
                Some(target.host_key.defined.line()),
            ),
            check: Check::FileContains {
                path: KNOWN_HOSTS.to_owned(),
                needle: target.host_key.value.clone(),
            },
        });
    }
    out
}

/// A pool's newest backup restored beside the pool, on it, and checked,
/// under the restore's confinement, to its end (Q-300, M19.6): the
/// repository whole, every file read back and held to the hashes the backup
/// names for it, and every path the backup lists restored and no other --
/// what a restore is, touching nothing the machine runs on.
fn restorable(backup: &Backup, pool: &str) -> Expectation {
    let unit = format!("atomos-restore-check-{pool}.service");
    Expectation {
        // A restore that cannot run, as one its confinement stopped would.
        breaker: super::dropped_in(
            &unit,
            super::Section::Service,
            "ExecStart=\nExecStart=/bin/false",
        ),
        id: format!("backup:restorable/{pool}"),
        level: Level::Three,
        origin: Origin::declared("backup.to", backup.to.defined.line()),
        check: Check::CommandSucceeds {
            argv: vec!["systemctl".to_owned(), "start".to_owned(), unit],
        },
    }
}

/// Both units that restore the pool `pool` run as the restore's account of
/// its own (§12b), as systemd reads them, and the account is one with no
/// way in: never root, whose process that reaches systemd or D-Bus -- as one
/// reaching the target may -- is an administrator, and never a user of the
/// moment, whose uid the next service is given with what a restore cut
/// short left.
fn restorer(backup: &Backup, pool: &str) -> Expectation {
    let units = [
        format!("atomos-restore-{pool}.service"),
        format!("atomos-restore-check-{pool}.service"),
    ];
    Expectation {
        // The restore given back to root.
        breaker: super::dropped_in(&units[0], super::Section::Service, "User=root\nGroup=root"),
        id: format!("backup:restorer/{pool}"),
        level: Level::Three,
        origin: Origin::declared("backup.to", backup.to.defined.line()),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "for unit in {}; do \
                     [ \"$(systemctl show --property=User --value \"$unit\")\" = {ACCOUNT} ] && \
                     [ \"$(systemctl show --property=DynamicUser --value \"$unit\")\" = no ] \
                     || exit 1; done && \
                     getent passwd {ACCOUNT} | grep -qx '{ACCOUNT}:x:[0-9]*:[0-9]*:{ACCOUNT}:/nonexistent:/usr/sbin/nologin'",
                    units.join(" ")
                ),
            ],
        },
    }
}

/// The calendar of a backup every `days` days as systemd shows a timer's
/// calendar back: normalised, as `systemd-analyze calendar` says it
/// ([`crate::schema::backup::calendar`]).
fn normalised(days: u64) -> String {
    match days {
        1 => "*-*-* 00:00:00".to_owned(),
        7 => "Mon *-*-* 00:00:00".to_owned(),
        _ => format!("*-*-01/{days} 00:00:00"),
    }
}

/// A claim of the backup's, said to be not built, and why.
fn unbuilt(why: &str, claim: Check) -> Check {
    Check::Unbuilt {
        why: why.to_owned(),
        claim: Box::new(claim),
    }
}

#[cfg(test)]
mod tests {
    use super::{normalised, the_target};
    use crate::schema::backup::{Backup, LONGEST_DAYS, calendar};

    #[test]
    #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
    fn systemd_analyze_calendar_reads_every_interval_as_its_claim_expects() {
        // Every interval a backup may be made at, its timer's calendar read by
        // systemd itself: what the claim looks for in the timer is what
        // systemd shows back.
        for days in 1..=LONGEST_DAYS {
            let written = calendar(days);
            let out = std::process::Command::new("systemd-analyze")
                .args(["calendar", &written])
                .output()
                .expect("systemd-analyze runs");
            let said = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(out.status.success(), "{written}: {said}");
            let read = said
                .lines()
                .find_map(|line| line.trim().strip_prefix("Normalized form: "))
                .unwrap_or_default();
            assert_eq!(read, normalised(days), "{days} days, {written}");
        }
    }

    #[test]
    fn a_backup_every_few_days_starts_on_the_first_and_every_so_many_days_after() {
        assert_eq!(calendar(1), "daily");
        assert_eq!(calendar(7), "weekly");
        assert_eq!(calendar(3), "*-*-1/3");
        assert_eq!(normalised(1), "*-*-* 00:00:00");
        assert_eq!(normalised(7), "Mon *-*-* 00:00:00");
        assert_eq!(normalised(14), "*-*-01/14 00:00:00");
    }

    #[test]
    fn a_target_not_yet_found_is_claimed_by_neither_its_address_nor_its_host_key() {
        // Read as written, before the project finds the target it names: the
        // name is no address, and there is no host key to pin. The check
        // refuses such a machine; nothing is claimed of a target it lacks.
        let backup: Backup = serde_saphyr::from_str("to: nas\n").expect("a backup");
        let claims = the_target(&backup);
        assert!(claims.is_empty(), "{claims:?}");
    }
}
