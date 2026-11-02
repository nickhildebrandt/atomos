// SPDX-License-Identifier: Apache-2.0

//! The claims a machine's backup makes (round 15, V6), each said to be not
//! built: what the backup is to be once its snapshot and its run are -- every
//! pool's timer on the interval written, the target and its host key the
//! settings name, and the two secrets the unit is given -- asked today and
//! answered as not built, so that the day it is built they hold, and the
//! fields are claimed from the day they are settled.

use super::{Breaker, Check, Expectation, Level, Origin, quoted, started};
use crate::schema::Config;
use crate::schema::backup::Backup;

/// Where the backup's settings are kept: names, never a secret.
const SETTINGS: &str = "/etc/atomos/backup/settings";

/// The target's host key, as the SSH client checks it.
const KNOWN_HOSTS: &str = "/etc/atomos/backup/known_hosts";

/// Why each claim is not built.
const UNBUILT: &str = "the backup is checked and not run yet: its snapshot and its run are the \
                       backup phase's next step";

/// What a machine's backup claims: a timer per pool, the target, its host
/// key, and the secrets.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(backup) = &config.backup else {
        return Vec::new();
    };
    let pools = config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .map(|pool| pool.name.value.as_str());
    let mut out: Vec<Expectation> = pools
        .flat_map(|pool| {
            let mut each = vec![scheduled(backup, pool)];
            each.extend(given(backup, pool));
            each
        })
        .collect();
    out.extend(the_target(backup));
    out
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
        check: unbuilt(Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "systemctl is-active --quiet {timer} && systemctl show \
                     --property=TimersCalendar --value {timer} | grep -qF {}",
                    quoted(&format!("OnCalendar={}", backup.every().as_str()))
                ),
            ],
        }),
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
            "a credential systemd gives the unit as it starts, from the keyring: what it is \
             given is the unit's line, which nothing on a running machine rewrites",
        ),
        id: format!("backup:{name}/{pool}"),
        level: Level::Three,
        origin: Origin::declared(field, reference.defined.line()),
        check: unbuilt(Check::CommandOutputContains {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=LoadCredential".to_owned(),
                "--value".to_owned(),
                format!("atomos-backup-{pool}.service"),
            ],
            needle: format!("{name}:"),
        }),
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
        check: unbuilt(Check::FileContains {
            path: SETTINGS.to_owned(),
            needle: format!(
                "to={}\n",
                backup
                    .sftp()
                    .map_or(backup.to.value.as_str(), |(address, _)| address)
            ),
        }),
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
            check: unbuilt(Check::FileContains {
                path: KNOWN_HOSTS.to_owned(),
                needle: host_key.to_owned(),
            }),
        });
    }
    out
}

/// A claim of the backup's, said to be not built.
fn unbuilt(claim: Check) -> Check {
    Check::Unbuilt {
        why: UNBUILT.to_owned(),
        claim: Box::new(claim),
    }
}
