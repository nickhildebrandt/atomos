// SPDX-License-Identifier: Apache-2.0

//! The claims a machine's backup makes (round 15, V6): every pool's timer on
//! the interval written, and a backup of it run to its end; the target and
//! its host key the settings name; and the two secrets each pool's unit is
//! given. Where the vault does not open at boot nothing would give the unit
//! its keys, nothing of it is written, and each claim is said to be not
//! built.

use super::{Breaker, Check, Expectation, Level, Origin, quoted, started};
use crate::schema::Config;
use crate::schema::backup::{Backup, Every};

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
    let pools = config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .map(|pool| pool.name.value.as_str());
    let mut out: Vec<Expectation> = pools
        .flat_map(|pool| {
            let mut each = vec![scheduled(backup, pool), ran(backup, pool)];
            each.extend(given(backup, pool));
            each
        })
        .collect();
    out.extend(the_target(backup));
    if !built {
        for claim in &mut out {
            claim.check = unbuilt(std::mem::replace(
                &mut claim.check,
                Check::CommandSucceeds { argv: Vec::new() },
            ));
        }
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
                    quoted(&format!("OnCalendar={}", normalised(backup.every())))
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

/// Where it backs up, and the host key it checks there.
fn the_target(backup: &Backup) -> Vec<Expectation> {
    let to_line = backup.to.defined.line();
    let mut out = vec![Expectation {
        breaker: Breaker::OfItsKind,
        id: "backup:target".to_owned(),
        level: Level::Three,
        origin: Origin::declared("backup.to", to_line),
        check: Check::FileContains {
            path: SETTINGS.to_owned(),
            needle: format!(
                "to={}\n",
                backup
                    .sftp()
                    .map_or(backup.to.value.as_str(), |(address, _)| address)
            ),
        },
    }];
    if let Some((_, host_key)) = backup.sftp() {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "backup:host_key".to_owned(),
            level: Level::Three,
            origin: Origin::written(
                "backup.host_key",
                backup.host_key.as_ref().map(|key| key.defined.line()),
            ),
            check: Check::FileContains {
                path: KNOWN_HOSTS.to_owned(),
                needle: host_key.to_owned(),
            },
        });
    }
    out
}

/// The interval as systemd shows a timer's calendar back: normalised, as
/// `systemd-analyze calendar` says it.
fn normalised(every: Every) -> &'static str {
    match every {
        Every::Daily => "*-*-* 00:00:00",
        Every::Weekly => "Mon *-*-* 00:00:00",
    }
}

/// A claim of the backup's, said to be not built.
fn unbuilt(claim: Check) -> Check {
    Check::Unbuilt {
        why: UNBUILT.to_owned(),
        claim: Box::new(claim),
    }
}
