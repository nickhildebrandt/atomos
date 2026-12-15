// SPDX-License-Identifier: Apache-2.0

//! The claims the backup makes (Q-454): on a machine backed up, each pool's
//! snapshots taken on the interval, bookmarked, by an account that holds
//! ZFS's powers by delegation and reaches no network; the endpoint the hub
//! pulls through, which may send a dataset raw and nothing else; and the
//! pool's newest backups fetched back from the hub and opened by the pool's
//! key. On a hub, each machine pulled, its newest backup no older than the
//! interval allows, received by an account that can add and never roll back
//! or destroy, and thinned. Where the vault does not open at boot nothing
//! would give the units their keys, nothing of it is written, and each claim
//! is said to be not built.

use super::{Breaker, Check, Expectation, Level, Origin, Section, Why, quoted};
use crate::schema::Config;
use crate::schema::backup::{
    ALLOWED_SIGNERS, Backup, DATASETS, DELEGATION_UNIT, ENDPOINT_ACCOUNT, ENDPOINT_UNIT, Holding,
    MARKED_MOMENT, NAMESPACE, PORT, READ_WHOLE, RECEIVED, RECEIVED_AT, RECEIVES, SENDS, SETTINGS,
    SIGNED, SNAPSHOT_ACCOUNT, SNAPSHOT_PREFIX, SNAPSHOTS, SNAPSHOTTED, Source, THIN_UNIT,
    check_unit, fetch_unit, pull_unit, release_unit, snapshot_unit,
};

/// Why each claim is not built, where it is not.
const UNBUILT: &str = "the backup is given its keys from the vault, which a TPM opens, and the \
                       installer that seals it to the machine is not built";

/// What the machine's backup claims: as a machine backed up, and as a hub.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(backup) = &config.backup else {
        return Vec::new();
    };
    let built = config
        .vault
        .as_ref()
        .is_some_and(|vault| vault.value.unlock.value.opens_at_boot());
    let mut out = vec![endpoint(backup)];
    if backup.to.is_some() {
        for pool in &config.pools {
            let pool = pool.name.value.as_str();
            out.extend([
                scheduled(backup, pool),
                snapshotted(backup, pool),
                raw_only(backup, pool),
                restorable(backup, pool),
                moment(backup, pool),
            ]);
        }
        if config.postgres.is_some() {
            out.extend(the_databases(backup));
        }
    }
    if let Some(holding) = &backup.holding {
        out.push(thinned(backup, holding));
        for source in &holding.sources {
            out.push(append_only(holding, source));
            out.push(bounded(holding, source));
            out.push(pulled(holding, &source.name));
            out.push(current(backup, holding, &source.name));
        }
    }
    // Not built where the vault does not open at boot.
    if !built {
        for claim in &mut out {
            claim.check = Check::Unbuilt {
                why: UNBUILT.to_owned(),
                claim: Box::new(std::mem::replace(
                    &mut claim.check,
                    Check::CommandSucceeds { argv: Vec::new() },
                )),
            };
        }
    }
    out
}

/// Where a machine backed up is said to be: its entry in the project file,
/// whose site is its hub's.
fn sent(backup: &Backup) -> Origin {
    Origin::in_the_project("machines.site", Some(backup.entered.line))
}

/// Where a hub is said to be: its pool's `holds`.
fn held(holding: &Holding) -> Origin {
    Origin::declared("pools.holds", holding.at.line)
}

/// A script, as `sh -c` runs it.
fn script(text: String) -> Check {
    Check::CommandSucceeds {
        argv: vec!["sh".to_owned(), "-c".to_owned(), text],
    }
}

/// The endpoint a hub reaches the machine through, up: its own SSH server,
/// running as its account with no capability, listening on [`PORT`], and
/// given its host key by the keyring.
fn endpoint(backup: &Backup) -> Expectation {
    let origin = backup
        .holding
        .as_ref()
        .filter(|_| backup.to.is_none())
        .map_or_else(|| sent(backup), held);
    Expectation {
        // The endpoint given back to root.
        breaker: super::dropped_in_sections(
            ENDPOINT_UNIT,
            &[(Section::Service, "User=root\nGroup=root")],
            Some((
                &format!("systemctl restart {ENDPOINT_UNIT}"),
                &format!("systemctl restart {ENDPOINT_UNIT}"),
            )),
        ),
        id: "backup:endpoint".to_owned(),
        level: Level::Three,
        origin,
        check: script(format!(
            "shown() {{ systemctl show --property=\"$1\" --value {ENDPOINT_UNIT}; }} && \
             [ \"$(shown ActiveState)\" = active ] && [ \"$(shown User)\" = {ENDPOINT_ACCOUNT} ] \
             && [ -z \"$(shown CapabilityBoundingSet)\" ] && \
             ss -H -l -t -n \"sport = :{PORT}\" | grep -q . && \
             journalctl --boot --quiet --output=cat --unit=atomos-keyring.service | grep -qF \
             {}",
            quoted(&format!("{ENDPOINT_UNIT} was given its credential host"))
        )),
    }
}

/// A pool's snapshots' timer, active, on the interval the project says.
fn scheduled(backup: &Backup, pool: &str) -> Expectation {
    let timer = snapshot_unit(pool).replace(".service", ".timer");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("systemctl stop {}", quoted(&timer)),
            mends: format!("systemctl start {}", quoted(&timer)),
        },
        id: format!("backup:scheduled/{pool}"),
        level: Level::Three,
        origin: Origin::in_the_project("backup.every", backup.every_at.map(|at| at.line)),
        check: script(format!(
            "systemctl is-active --quiet {timer} && systemctl show --property=TimersCalendar \
             --value {timer} | grep -qF {}",
            quoted(&format!("OnCalendar={}", normalised(backup.every)))
        )),
    }
}

/// A pool snapshotted, by its unit, under its confinement: the run says so,
/// and every dataset its list names holds a snapshot of the backup's taken
/// by that run, the bookmark of it, and the machine's signature over its
/// name and GUID, which OpenSSH verifies against the machine's own key.
fn snapshotted(backup: &Backup, pool: &str) -> Expectation {
    let unit = snapshot_unit(pool);
    Expectation {
        // Snapshots that cannot be taken, as a confinement too tight would.
        breaker: super::dropped_in(&unit, Section::Service, "ExecStart=\nExecStart=/bin/false"),
        id: format!("backup:snapshotted/{pool}"),
        level: Level::Three,
        origin: sent(backup),
        check: script(format!(
            "systemctl start {unit} && run=$(systemctl show --property=InvocationID --value \
             {unit}) && said=$(journalctl --quiet --output=cat \"_SYSTEMD_INVOCATION_ID=$run\") \
             && taken=$(printf '%s\\n' \"$said\" | sed -n 's/.*@\\({SNAPSHOT_PREFIX}[0-9TZ]*\\) \
             {SNAPSHOTTED}.*/\\1/p') && [ -n \"$taken\" ] && while read -r name _; do \
             case $name in '#'*|'') continue ;; esac; \
             zfs list -H -o name {pool}/$name@$taken >/dev/null && \
             zfs list -H -o name -t bookmark {pool}/$name#$taken >/dev/null && \
             guid=$(zfs get -H -p -o value guid {pool}/$name@$taken) && \
             signature=$(mktemp) && {{ echo '-----BEGIN SSH SIGNATURE-----'; zfs get -H -o value \
             {SIGNED} {pool}/$name@$taken | fold -w 70; echo '-----END SSH SIGNATURE-----'; }} \
             > \"$signature\" && machine=$(sed -n 's/^machine=//p' {SETTINGS}) && printf '%s\\n' \
             \"{NAMESPACE} $machine {pool}/$name@$taken $guid\" | ssh-keygen -q -Y verify -f \
             {ALLOWED_SIGNERS} -I \"$machine\" -n {NAMESPACE} -s \"$signature\" >/dev/null || exit 1; \
             done < {DATASETS}/{pool}"
        )),
    }
}

/// What the endpoint's account may do with a pool's datasets, as the kernel
/// holds it: send a snapshot raw, and nothing that is not -- a stream in
/// the clear refused by ZFS itself (`send:encrypted`), whatever a receiver
/// asks, a resume token it crafted among it (OpenZFS #14153).
fn raw_only(backup: &Backup, pool: &str) -> Expectation {
    Expectation {
        // A plain send given to the endpoint's account besides.
        breaker: super::dropped_in_sections(
            DELEGATION_UNIT,
            &[(
                Section::Service,
                &format!("ExecStartPost=/usr/sbin/zfs allow -u {ENDPOINT_ACCOUNT} send {pool}"),
            )],
            Some((
                &format!("systemctl restart {DELEGATION_UNIT}"),
                &format!(
                    "zfs unallow -u {ENDPOINT_ACCOUNT} send {pool}; systemctl restart \
                     {DELEGATION_UNIT}"
                ),
            )),
        ),
        id: format!("backup:raw_only/{pool}"),
        level: Level::Three,
        origin: sent(backup),
        // Each step that fails says which, and what ZFS holds there. A
        // stream is counted, not matched: its first record's type is 0, a
        // NUL, which no `grep` takes for a character.
        check: script(format!(
            "while read -r name _; do case $name in '#'*|'') continue ;; esac; \
             newest=$(zfs list -H -o name -t snapshot -s createtxg {pool}/$name | tail -n 1); \
             [ -n \"$newest\" ] || {{ echo \"{pool}/$name has no snapshot\" >&2; exit 1; }}; \
             sent=$(runuser -u {ENDPOINT_ACCOUNT} -- zfs send -w \"$newest\" 2>/dev/null | \
             head -c 16 | wc -c); [ \"$sent\" -eq 16 ] || {{ echo \"$newest is not sent raw by \
             {ENDPOINT_ACCOUNT}: $(runuser -u {ENDPOINT_ACCOUNT} -- zfs send -w \"$newest\" 2>&1 \
             >/dev/null | head -n 1)\" >&2; exit 1; }}; \
             if runuser -u {ENDPOINT_ACCOUNT} -- zfs send \"$newest\" >/dev/null 2>&1; then \
             echo \"$newest is sent in the clear by {ENDPOINT_ACCOUNT}\" >&2; exit 1; fi; \
             granted=$(zfs allow {pool}/$name | tr '\\n\\t' '  '); \
             zfs allow {pool}/$name | grep -qE '^[[:space:]]+user {ENDPOINT_ACCOUNT} {SENDS}$' && \
             zfs allow {pool}/$name | grep -qE '^[[:space:]]+user {SNAPSHOT_ACCOUNT} {SNAPSHOTS}$' \
             || {{ echo \"{pool}/$name grants other powers: $granted\" >&2; exit 1; }}; \
             done < {DATASETS}/{pool}"
        )),
    }
}

/// A pool's newest backups, all of one moment, fetched back from the hub
/// beside the pool by the restore's own account -- the pool snapshotted
/// first, twice, a second apart, as a snapshot is named for its second: a
/// hub that pulls as it is asked then holds a step from the snapshot before
/// whatever the claims before took; each held to being a snapshot this machine took and read
/// whole with the key that opens the live dataset -- by root, with no
/// network, in a mount namespace of its own -- and taken away again: what a
/// restore is, touching nothing the machine runs on.
fn restorable(backup: &Backup, pool: &str) -> Expectation {
    let fetch = fetch_unit(pool);
    let drop_in = format!("/run/systemd/system/{fetch}.d/{TAMPERED_DROP_IN}");
    Expectation {
        // What the hub sends altered on its way: the fetch's `ssh` one that
        // turns a byte of every stream it is sent -- 4 KiB in, past its
        // header -- which ZFS refuses to receive.
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {TAMPERED} /run/systemd/system/{fetch}.d && printf '%s\\n' {} > \
                 {TAMPERED}/ssh && chmod 0755 {TAMPERED}/ssh && printf '%s\\n' '[Service]' {} > \
                 {drop_in} && systemctl daemon-reload",
                quoted(TAMPERING),
                quoted(&format!(
                    "Environment=PATH={TAMPERED}:/usr/sbin:/usr/bin:/sbin:/bin"
                )),
            ),
            mends: format!("rm -f {drop_in} {TAMPERED}/ssh && systemctl daemon-reload"),
        },
        id: format!("backup:restorable/{pool}"),
        level: Level::Three,
        origin: sent(backup),
        check: fetched_and_checked(pool, READ_WHOLE),
    }
}

/// The pool snapshotted twice, a second apart, its newest backups fetched
/// back and checked as [`restorable`] has them, the check saying `said` of
/// them, and what the fetch left released. What the check said is read
/// from the journal after a cursor taken before it ran, once the journal
/// has written all it was given: a run's invocation is not what its lines
/// carry once it has ended.
fn fetched_and_checked(pool: &str, said: &str) -> Check {
    script(format!(
        "cursor=$(journalctl --quiet --show-cursor -n 1 --output=cat | \
         sed -n 's/^-- cursor: //p') && [ -n \"$cursor\" ] && \
         systemctl start {snapshot} && sleep 1 && systemctl start {snapshot} && \
         systemctl start {fetch} && systemctl start {check} && journalctl --sync && \
         said=$(journalctl --quiet --output=cat --unit={check} --after-cursor=\"$cursor\") && \
         {{ printf '%s\\n' \"$said\" | grep -qF {} || {{ printf 'the check said: %s\\n' \
         \"$said\" >&2; exit 1; }}; }} && systemctl start {}",
        quoted(said),
        release_unit(pool),
        snapshot = snapshot_unit(pool),
        fetch = fetch_unit(pool),
        check = check_unit(pool),
    ))
}

/// What a pool's backups fetched back are of: each dataset of the pool's
/// key at exactly the moment asked, as the moment marker it took with its
/// data says -- under ZFS's MACs, which a hub without the key can neither
/// forge nor alter -- never as the name or the GUID the hub sent it under.
fn moment(backup: &Backup, pool: &str) -> Expectation {
    let unit = snapshot_unit(pool);
    let drop_in = format!("/run/systemd/system/{unit}.d/{REPLAYED_DROP_IN}");
    let replaying = REPLAYING
        .replace("@POOL@", pool)
        .replace("@DATASETS@", DATASETS)
        .replace("@PREFIX@", SNAPSHOT_PREFIX);
    Expectation {
        // A hub that hands an older backup back under the newest's name: the
        // prober holds streams, not datasets, so the rename a hub does is
        // done where ZFS is -- each new snapshot replaced, as soon as it is
        // taken, by the one before under its name, which is what the hub is
        // then sent, holds and lists, its GUID one a bookmark has.
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {REPLAYED} /run/systemd/system/{unit}.d && printf '%s\\n' {} > \
                 {REPLAYED}/replay && printf '%s\\n' '[Service]' {} > {drop_in} && \
                 systemctl daemon-reload",
                quoted(&replaying),
                quoted(&format!("ExecStartPost=+/bin/sh {REPLAYED}/replay")),
            ),
            mends: format!("rm -f {drop_in} {REPLAYED}/replay && systemctl daemon-reload"),
        },
        id: format!("backup:moment/{pool}"),
        level: Level::Three,
        origin: sent(backup),
        check: fetched_and_checked(pool, MARKED_MOMENT),
    }
}

/// Where the breaking run keeps what replays an older snapshot.
const REPLAYED: &str = "/run/atomos-replayed";

/// The drop-in that runs it after each snapshot of the pool's.
const REPLAYED_DROP_IN: &str = "atomos-replayed.conf";

/// What replays it: of each dataset of the pool's key, the newest snapshot
/// of the backup's destroyed and the one before renamed to its name.
const REPLAYING: &str = r#"set -eu
while read -r name _ key; do
    case $name in '#'*|'') continue ;; esac
    [ "$key" = pool ] || continue
    set -- $(zfs list -H -o name -t snapshot -s createtxg -d 1 "@POOL@/$name" | grep -F "@@PREFIX@" | tail -n 2)
    [ "$#" -eq 2 ] || continue
    zfs destroy "$2"
    zfs rename "$1" "$2"
done < @DATASETS@/@POOL@"#;

/// Where the breaking run keeps the `ssh` that alters what the hub sends.
const TAMPERED: &str = "/run/atomos-tampered";

/// The drop-in that puts it before the fetch's own.
const TAMPERED_DROP_IN: &str = "atomos-tampered.conf";

/// That `ssh`: what it is sent for `send` with a byte turned 4 KiB in, past
/// the stream's header; everything else as it is.
const TAMPERING: &str = r#"#!/bin/sh
case "$*" in
    *" send "*) /usr/bin/ssh "$@" | { head -c 4096; head -c 1 | tr '\000-\377' '\377\000-\376'; cat; } ;;
    *) exec /usr/bin/ssh "$@" ;;
esac"#;

/// PostgreSQL's databases, as a snapshot of their dataset holds them
/// whole: written out by a `CHECKPOINT` before the snapshot, and nothing of
/// the server's elsewhere -- its write-ahead log inside its data directory,
/// no tablespace of its own -- which is what a backup that stops nothing
/// asks. The schema has no field that would put either elsewhere, so the
/// build cannot make a machine that breaks it; the claim asks the running
/// server.
fn the_databases(backup: &Backup) -> Vec<Expectation> {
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
            origin: sent(backup),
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
            origin: sent(backup),
            check: script(format!(
                "data=$({psql} 'SHOW data_directory') && [ -d \"$data/pg_wal\" ] && [ ! -L \
                 \"$data/pg_wal\" ] && [ \"$({psql} {})\" = 0 ]",
                quoted(
                    "SELECT count(*) FROM pg_tablespace WHERE spcname NOT IN ('pg_default', \
                     'pg_global')"
                )
            )),
        },
    ]
}

/// What the account a hub receives `source` as may do below that machine's
/// part of [`RECEIVED`], as `zfs allow` lists it: add, and never roll back
/// or destroy -- so a machine it pulls, whatever it sends, can append to its
/// history and never rewrite it -- and nothing at all of another machine's.
fn append_only(holding: &Holding, source: &Source) -> Expectation {
    let pool = &holding.pool;
    let below = format!("{pool}/{RECEIVED}");
    let part = format!("{below}/{}", source.name);
    let account = &source.account;
    Expectation {
        // A receive that may roll back, given besides.
        breaker: super::dropped_in_sections(
            DELEGATION_UNIT,
            &[(
                Section::Service,
                &format!("ExecStartPost=/usr/sbin/zfs allow -u {account} receive {part}"),
            )],
            Some((
                &format!("systemctl restart {DELEGATION_UNIT}"),
                &format!(
                    "zfs unallow -u {account} receive {part}; systemctl restart {DELEGATION_UNIT}"
                ),
            )),
        ),
        id: format!("backup:append_only/{}", source.name),
        level: Level::Three,
        origin: held(holding),
        check: script(format!(
            "zfs allow {part} | grep -qE '^[[:space:]]+user {account} {RECEIVES}$' && \
             [ \"$(zfs allow {below} | grep -c {account})\" = 0 ] && \
             [ \"$(zfs get -H -o value readonly {below})\" = on ]"
        )),
    }
}

/// The part of what a hub holds `source`'s backups may take: bounded by a
/// quota, its share of the pool, so that a machine that sends without end
/// fills its own share and stops nobody else's backups.
fn bounded(holding: &Holding, source: &Source) -> Expectation {
    let part = format!("{}/{RECEIVED}/{}", holding.pool, source.name);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("zfs set quota=none {part}"),
            mends: format!("systemctl restart {DELEGATION_UNIT}"),
        },
        id: format!("backup:bounded/{}", source.name),
        level: Level::Three,
        origin: held(holding),
        check: script(format!(
            "quota=$(zfs get -H -p -o value quota {part}) && [ \"$quota\" -gt 0 ] && [ \
             \"$quota\" -lt \"$(( $(zfs get -H -p -o value used {pool}) + $(zfs get -H -p -o \
             value available {pool}) ))\" ]",
            pool = holding.pool
        )),
    }
}

/// What a hub received thinned, by its unit, to its end.
fn thinned(backup: &Backup, holding: &Holding) -> Expectation {
    Expectation {
        breaker: super::dropped_in(
            THIN_UNIT,
            Section::Service,
            "ExecStart=\nExecStart=/bin/false",
        ),
        id: format!("backup:thinned/{}", holding.pool),
        level: Level::Three,
        // How long it keeps a backup is the project's `backup.keep`, which
        // the settings the thinning reads say.
        origin: Origin::in_the_project("backup.keep", backup.keep_at.map(|at| at.line)),
        check: script(format!(
            "grep -qx {} {SETTINGS} && systemctl start {}",
            quoted(&format!("keep={}", backup.keep)),
            quoted(THIN_UNIT)
        )),
    }
}

/// The machine `source` pulled, by the hub's unit, to its end: every one of
/// its datasets brought up to date below [`RECEIVED`].
fn pulled(holding: &Holding, source: &str) -> Expectation {
    let unit = pull_unit(source);
    Expectation {
        breaker: super::dropped_in(&unit, Section::Service, "ExecStart=\nExecStart=/bin/false"),
        id: format!("backup:pulled/{source}"),
        level: Level::Four,
        origin: held(holding),
        check: Check::CommandSucceeds {
            argv: vec!["systemctl".to_owned(), "start".to_owned(), unit],
        },
    }
}

/// The age of the newest backup of each of `source`'s datasets the hub
/// holds, by the hub's own clock as it received it: none older than the
/// interval and a day -- what monitoring asks of a backup, and what a hub
/// that stopped pulling, or a machine that stopped answering, fails.
fn current(backup: &Backup, holding: &Holding, source: &str) -> Expectation {
    let below = format!("{}/{RECEIVED}/{source}", holding.pool);
    let seconds = (backup.every + 1) * 86_400;
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::Data,
            "the age of what a hub holds, which only time or a backup destroyed changes",
        ),
        id: format!("backup:current/{source}"),
        level: Level::Three,
        origin: held(holding),
        check: script(format!(
            "now=$(date +%s) && found=0 && for dataset in $(zfs list -H -o name -t filesystem \
             -d 2 {below} | awk -F/ 'NF == {depth}'); do newest=$(zfs get -H -p -o value -s \
             local -r -t snapshot {RECEIVED_AT} \"$dataset\" | sort -n | tail -n 1); [ -z \
             \"$newest\" ] && continue; found=1; [ $((now - newest)) -le {seconds} ] || exit 1; \
             done; [ \"$found\" = 1 ]",
            depth = below.split('/').count() + 2
        )),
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

#[cfg(test)]
mod tests {
    use super::normalised;
    use crate::schema::backup::{LONGEST_DAYS, calendar};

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
    fn a_backup_s_calendar_is_claimed_as_systemd_normalises_it() {
        assert_eq!(normalised(1), "*-*-* 00:00:00");
        assert_eq!(normalised(7), "Mon *-*-* 00:00:00");
        assert_eq!(normalised(14), "*-*-01/14 00:00:00");
    }
}
