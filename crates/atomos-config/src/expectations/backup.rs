// SPDX-License-Identifier: Apache-2.0

//! The claims a machine's backup makes (round 15, V6): every pool's timer on
//! the interval written, and a backup of it run to its end; the target and
//! its host key the settings name; and the two secrets each pool's unit is
//! given. Where the vault does not open at boot nothing would give the unit
//! its keys, nothing of it is written, and each claim is said to be not
//! built.

use super::{Breaker, Check, Expectation, Level, Origin, Why, quoted, started};
use crate::schema::Config;
use crate::schema::backup::Backup;

/// Where the backup's settings are kept: names, never a secret.
const SETTINGS: &str = "/etc/atomos/backup/settings";

/// The target's host key, as the SSH client checks it.
const KNOWN_HOSTS: &str = "/etc/atomos/backup/known_hosts";

/// Why each claim is not built, where it is not.
const UNBUILT: &str = "the backup is given its keys from the vault, which a TPM opens, and the \
                       installer that seals it to the machine is not built";

/// Why each claim is not built on a machine whose pools are ZFS's (decision
/// 0054): the backup snapshots a pool's top level as btrfs does, and ZFS's
/// own snapshots are not built (M19.6).
const UNBUILT_ON_ZFS: &str = "the backup takes btrfs's snapshots of a pool's top level, and the \
                              pools are ZFS's, whose own snapshots the backup does not take yet \
                              (M19.6)";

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
    let pools = config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .map(|pool| pool.name.value.as_str());
    let mut out: Vec<Expectation> = pools
        .flat_map(|pool| {
            let mut each = vec![
                scheduled(backup, pool),
                ran(backup, pool),
                restorable(backup, pool),
            ];
            each.extend(given(backup, pool));
            each
        })
        .collect();
    out.extend(the_target(backup));
    if config.postgres.is_some() {
        out.extend(the_databases(backup));
    }
    // Not built where the vault does not open at boot; and, until the
    // backup takes ZFS's snapshots, nowhere.
    let why = if built { UNBUILT_ON_ZFS } else { UNBUILT };
    for claim in &mut out {
        claim.check = unbuilt(
            why,
            std::mem::replace(
                &mut claim.check,
                Check::CommandSucceeds { argv: Vec::new() },
            ),
        );
    }
    out
}

/// A pool backed up, once, under the unit's confinement, to its end: its
/// snapshots taken, restic's run into the repository, the snapshots gone.
fn ran(backup: &Backup, pool: &str) -> Expectation {
    let unit = format!("atomos-backup-{pool}.service");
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
        ("backup.key", "key", &backup.key),
        ("backup.repository", "repository", &backup.repository),
    ]
    .into_iter()
    .map(|(field, name, reference)| Expectation {
        breaker: Breaker::Unbreakable(
            Why::Said,
            "what the keyring said as it gave the unit the vault's entry: a line of this \
             boot's journal, which nothing on a running machine takes back",
        ),
        id: format!("backup:{name}/{pool}"),
        level: Level::Three,
        origin: Origin::declared(field, reference.defined.line()),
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

/// PostgreSQL's databases, as a snapshot of their subvolume holds them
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

/// Where it backs up, and the host key it checks there -- and the pools' top
/// levels its snapshots are taken on, root's alone.
fn the_target(backup: &Backup) -> Vec<Expectation> {
    let to_line = backup.to.defined.line();
    let mut out = vec![Expectation {
        // Opened to everybody, and closed again.
        breaker: Breaker::Commands {
            breaks: "chmod 755 /run/atomos-pools".to_owned(),
            mends: "chmod 700 /run/atomos-pools".to_owned(),
        },
        id: "backup:pools_private".to_owned(),
        level: Level::Three,
        origin: Origin::declared("backup.to", to_line),
        // Below a pool's top level every subvolume is guarded by its own mode
        // alone, not by the directories above where it is mounted: so the
        // directory the top levels are mounted in is root's alone.
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "[ \"$(stat -c '%a %U' /run/atomos-pools)\" = '700 root' ]".to_owned(),
            ],
        },
    }];
    // The target the project declares under the name `to` says: a machine
    // whose name nothing declares is refused before anything is derived.
    // Its address and its host key are the target's, each said of its line
    // in the project file.
    if let Some(target) = &backup.target {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "backup:target".to_owned(),
            level: Level::Three,
            origin: Origin::in_the_project("backups.to", Some(target.to.defined.line())),
            check: Check::FileContains {
                path: SETTINGS.to_owned(),
                needle: format!("to={}\n", target.to.value),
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

/// A pool's newest backup restored beside the pool and every file of it
/// verified, under the restore's confinement, to its end (Q-300): what a
/// restore is, touching nothing the machine runs on.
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
    use super::{KNOWN_HOSTS, normalised, the_target};
    use crate::expectations::Check;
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
        let backup: Backup =
            serde_saphyr::from_str("to: nas\nkey: vault:backup-ssh\nrepository: vault:repo\n")
                .expect("a backup");
        let claims = the_target(&backup);
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(ids, ["backup:pools_private"]);
        assert!(
            claims.iter().all(|claim| !matches!(
                &claim.check,
                Check::FileContains { path, .. }
                    if path == KNOWN_HOSTS || path == super::SETTINGS
            )),
            "{claims:?}"
        );
    }
}
