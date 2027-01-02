// SPDX-License-Identifier: Apache-2.0

//! The claims the backup makes (Q-454): on a machine backed up, each pool's
//! snapshots taken on the interval, bookmarked, by an account that holds
//! ZFS's powers by delegation and reaches no network; the endpoint the hub
//! pulls through, which may send a dataset raw and nothing else; and the
//! pool's newest backups fetched back from the hub and opened by the pool's
//! key. On a hub, each machine pulled, its newest backup no older than the
//! interval allows, received by an account that can add and never roll back
//! or destroy, and thinned. The vault, which opens at boot however it opens,
//! gives the units their keys.

use atomos_backup_endpoint_interface::RECEIVED;
use atomos_backup_moment::SNAPSHOT_PREFIX;
use atomos_backup_moment::keeping::{
    ALLOWED_SIGNERS, DATASETS, MARKED_MOMENT, MOMENT, NAMESPACE, READ_WHOLE, SETTINGS, SIGNED,
    STAGING,
};

use super::{
    Breaker, Check, DropIn, Expectation, Level, Origin, Outcome, Scripted, Section, fresh_run,
    quoted, reading,
};
use crate::schema::Config;
use crate::schema::backup::{
    Backup, DATASETS_SENT, DELEGATION_UNIT, ENDPOINT_ACCOUNT, ENDPOINT_UNIT, HEADROOM, Holding,
    NOTHING_TO_FETCH, PORT, PULLED, RECEIVED_AT, RECEIVES, SENDS, SNAPSHOT_ACCOUNT, SNAPSHOTS,
    SNAPSHOTTED, Source, THIN_UNIT, check_unit, fetch_unit, pull_unit, release_unit, snapshot_unit,
};
use crate::schema::vault::KEYRING_UNIT;

/// What the machine's backup claims: as a machine backed up, and as a hub.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(backup) = &config.backup else {
        return Vec::new();
    };
    let mut out = vec![endpoint(backup)];
    if backup.to.is_some() {
        for pool in &config.pools {
            let pool = pool.name.value.as_str();
            out.extend([
                scheduled(backup, pool),
                snapshotted(backup, pool),
                raw_only(backup, pool),
            ]);
            // What a restore puts back, where it has something to: the
            // datasets of the pool's own key (REQ-BACKUP-162).
            if !config.restored(pool).is_empty() {
                out.extend([restorable(backup, pool), moment(backup, pool)]);
            }
            out.push(headroom(backup, pool));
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
    out
}

/// Where a machine backed up is said to be: its entry in the project file,
/// whose site is its hub's.
fn sent(backup: &Backup) -> Origin {
    Origin::in_the_project("machines.site", Some(backup.entered))
}

/// Where a hub is said to be: its pool's `holds`.
fn held(holding: &Holding) -> Origin {
    Origin::at("pools.holds", holding.at)
}

/// A script, as `sh -c` runs it: the claim of `family`, `variable` its id's
/// variable part -- its id and its check.
fn script(family: Scripted, variable: &str, text: String) -> (String, Check) {
    let (id, argv) = family.claim(variable, vec!["sh".to_owned(), "-c".to_owned(), text]);
    (id, Check::CommandSucceeds { argv })
}

/// A script that starts a backup unit for a run of its own
/// ([`fresh_run::started`]) and reads the run's lines, under a `timeout` of
/// its own -- the step's [`RUNS_WITHIN`], [`reading::LATE`] for the lines
/// and [`REST_WITHIN`] for the rest -- which the test daemon gives that and
/// ten seconds more (`atomos_test_world::patience`): the step's deadline
/// said by the step, never cut off by the daemon's minute. The claim of
/// `family`, `variable` its id's variable part: its id and its check.
fn started_script(family: Scripted, variable: &str, text: String) -> (String, Check) {
    let (id, argv) = family.claim(
        variable,
        vec![
            "timeout".to_owned(),
            (RUNS_WITHIN + reading::LATE + REST_WITHIN).to_string(),
            "sh".to_owned(),
            "-c".to_owned(),
            text,
        ],
    );
    (id, Check::CommandSucceeds { argv })
}

/// What a script that starts a backup unit does besides the run and its
/// lines, in seconds: a few calls of `zfs` and `ssh-keygen` for each
/// dataset of a pool, each well under a second on a loaded host.
const REST_WITHIN: u32 = 30;

/// The endpoint a hub reaches the machine through, up: its own SSH server,
/// running as its account with no capability, listening on [`PORT`], and
/// given its host key by the keyring.
fn endpoint(backup: &Backup) -> Expectation {
    let origin = backup
        .holding
        .as_ref()
        .filter(|_| backup.to.is_none())
        .map_or_else(|| sent(backup), held);
    let (id, check) = script(
        Scripted::BackupEndpoint,
        "",
        format!(
            "shown() {{ systemctl show --property=\"$1\" --value {ENDPOINT_UNIT}; }} && \
             [ \"$(shown ActiveState)\" = active ] && [ \"$(shown User)\" = {ENDPOINT_ACCOUNT} ] \
             && [ -z \"$(shown CapabilityBoundingSet)\" ] && \
             ss -H -l -t -n \"sport = :{PORT}\" | grep -q . && {}",
            reading::says(
                &format!("--boot --quiet --output=cat --unit={KEYRING_UNIT}"),
                &[&quoted(&format!(
                    "{ENDPOINT_UNIT} was given its credential host"
                ))],
                reading::LATE
            )
        ),
    );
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
        id,
        level: Level::Three,
        origin,
        check,
    }
}

/// A pool's snapshots' timer, active, on the schedule's snapshot time as
/// systemd shows it back -- the very text the timer was written with
/// ([`crate::schema::backup::schedule::Calendar::on_calendar`]).
fn scheduled(backup: &Backup, pool: &str) -> Expectation {
    let timer = snapshot_unit(pool).replace(".service", ".timer");
    let (id, check) = script(
        Scripted::BackupScheduled,
        pool,
        format!(
            "systemctl is-active --quiet {timer} && systemctl show --property=TimersCalendar \
             --value {timer} | grep -qF {}",
            quoted(&format!(
                "OnCalendar={}",
                backup.schedule.snapshot().on_calendar()
            ))
        ),
    );
    Expectation {
        breaker: super::stopped(timer.clone(), Outcome::Otherwise),
        id,
        level: Level::Three,
        origin: Origin::in_the_project("backup.every", Some(backup.every_at)),
        check,
    }
}

/// A pool snapshotted, by its unit, under its confinement: the run says so,
/// and every dataset its list names holds a snapshot of the backup's taken
/// by that run, the bookmark of it, and the machine's signature over its
/// name and GUID, which OpenSSH verifies against the machine's own key.
fn snapshotted(backup: &Backup, pool: &str) -> Expectation {
    let unit = snapshot_unit(pool);
    // A run of its own, begun after any the timer began, and its lines
    // waited for, as journald reads them from its stream after the run has
    // ended, and read whole: the unit's after the cursor the step took
    // before the start ([`run`]).
    let (id, check) = started_script(
        Scripted::BackupSnapshotted,
        pool,
        format!(
            "{started} && {said} && said=$({read}) \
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
             done < {DATASETS}/{pool}",
            started = fresh_run::started(&unit, RUNS_WITHIN),
            said = reading::says(&run(&unit), &[&quoted(SNAPSHOTTED)], reading::LATE),
            read = reading::read(&run(&unit)),
        ),
    );
    Expectation {
        // Snapshots that cannot be taken, as a confinement too tight would.
        breaker: super::dropped_in(&unit, Section::Service, "ExecStart=\nExecStart=/bin/false"),
        id,
        level: Level::Three,
        origin: sent(backup),
        check,
    }
}

/// The lines of `unit`'s run that a script started for a run of its own
/// ([`fresh_run::started`], which holds the journal's end it took before
/// the start in `$cursor`), as it asks the journal for them: its
/// processes' lines after the cursor ([`reading::run_of`]), never the run's
/// invocation, which a stream journald takes up once the run has ended
/// does not carry (measurement 0523).
fn run(unit: &str) -> String {
    format!("--quiet --output=cat {}", reading::run_of(unit))
}

/// How long a claim waits, in seconds, for a backup unit's run of its own
/// ([`fresh_run::started`]): a run its timer began, waited out, and the
/// claim's own -- a snapshot, a pull, a thinning or a check of a test's
/// pool. As measured on the machines of the backup's QEMU test on a loaded
/// build host (2026-12-27, the guest's systemd from start to end of each
/// run): a pull up to 23.5 s (most of 105 under a second, some 7 to 12 s),
/// a snapshot up to 1.0 s, a thinning and a check up to 0.4 s -- the
/// slowest given more than twice its time.
const RUNS_WITHIN: u32 = 60;

/// What the endpoint's account may do with a pool's datasets, as the kernel
/// holds it: send a snapshot raw, and nothing that is not -- a stream in
/// the clear refused by ZFS itself (`send:encrypted`), whatever a receiver
/// asks, a resumed send among it (OpenZFS #14153).
fn raw_only(backup: &Backup, pool: &str) -> Expectation {
    // Each step that fails says which, and what ZFS holds there. A stream is
    // counted, not matched: its first record's type is 0, a NUL, which no
    // `grep` takes for a character.
    let (id, check) = script(
        Scripted::BackupRawOnly,
        pool,
        format!(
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
        ),
    );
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
        id,
        level: Level::Three,
        origin: sent(backup),
        check,
    }
}

/// A pool's newest backups, all of one moment, fetched back from the hub
/// beside the pool by the restore's own account -- the pool snapshotted
/// first, and fetched once the hub holds that moment, which it has pulled
/// as it pulls on its own clock: a test's hub pulls the machine as often as
/// the test asks it to; each held to being a snapshot this machine took and
/// read whole with the key that opens the live dataset -- by root, with no
/// network, in a mount namespace of its own -- and taken away again: what a
/// restore is, touching nothing the machine runs on.
fn restorable(backup: &Backup, pool: &str) -> Expectation {
    let fetch = fetch_unit(pool);
    let drop_in = DropIn::new(&fetch, TAMPERED_DROP_IN);
    let (id, check) = fetched_and_checked(Scripted::BackupRestorable, pool, READ_WHOLE);
    Expectation {
        // What the hub sends altered on its way: the fetch's `ssh` one that
        // turns a byte of every stream it is sent -- 4 KiB in, past its
        // header -- which ZFS refuses to receive.
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {TAMPERED} && printf '%s\\n' {} > {TAMPERED}/ssh && chmod 0755 \
                 {TAMPERED}/ssh && {}",
                quoted(TAMPERING),
                drop_in.laid(&[(
                    Section::Service,
                    &format!("Environment=PATH={TAMPERED}:/usr/sbin:/usr/bin:/sbin:/bin\n")
                )]),
            ),
            mends: format!("rm -f {TAMPERED}/ssh && {}", drop_in.taken()),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: sent(backup),
        check,
    }
}

/// How long a fetch waits for the hub to hold the moment the pool was just
/// snapshotted at, in seconds: a test's hub pulls the machine every few
/// seconds once its own claims are answered, which on a loaded host takes
/// minutes after both machines started.
const HUB_CATCHES_UP: u32 = 240;

/// The pool snapshotted once, its backups fetched back as of that moment
/// once the hub holds it -- every fetch the machine's own newest that the
/// hub holds of every dataset, fetched again until it is the one taken or
/// one taken after it, by the order of the machine's own bookmarks, never
/// by their names (the pool's own timer may have taken one since), or until
/// [`HUB_CATCHES_UP`] seconds have passed by the machine's clock; a fetch
/// that failed otherwise than by finding nothing to fetch yet
/// ([`NOTHING_TO_FETCH`]) -- its program refused, or the unit failed before
/// its program ran, which leaves the program's status 0 -- fails at once,
/// saying why -- and checked as [`restorable`] has them, the check saying
/// `said` of them, and what the fetch left released. What the check said,
/// or refused, is waited for in the journal by its unit after the cursor
/// its run of its own was started after ([`fresh_run::started`]), as
/// journald reads it from the check's stream: a run's invocation is not
/// what its lines carry once it has ended. Under a `timeout` of its own,
/// which is how long the daemon gives it. The claim of `family`, of the
/// pool `pool`: its id and its check.
fn fetched_and_checked(family: Scripted, pool: &str, said: &str) -> (String, Check) {
    let after =
        |unit: &str| format!("--quiet --output=cat --unit={unit} --after-cursor=\"$cursor\"");
    let checked = run(&check_unit(pool));
    let own_error = format!("{} --priority=err", run(&check_unit(pool)));
    let fetch = fetch_unit(pool);
    let text = format!(
        "cursor=$({cursor}) && systemctl start {snapshot} && \
         first=$(awk '!/^#/ && $3 == \"pool\" {{ print $1; exit }}' {DATASETS}/{pool}) && \
         [ -n \"$first\" ] && taken=$(zfs list -H -o name -t snapshot -s createtxg -d 1 \
         {pool}/$first | sed -n 's/^[^@]*@\\({SNAPSHOT_PREFIX}[0-9TZ]*\\)$/\\1/p' | tail -n 1) && \
         [ -n \"$taken\" ] && deadline=$(( $(date +%s) + {HUB_CATCHES_UP} )) && \
         until fetched=$(systemctl start {fetch} 2>/dev/null && zfs get -H -o value -s local \
         {MOMENT} \
         {pool}/{STAGING}) && [ -n \"$fetched\" ] && marks=$(zfs list -H -o name -t bookmark \
         -s createtxg -d 1 {pool}/$first) && at=$(printf '%s\\n' \"$marks\" | grep -nxF \
         \"{pool}/$first#$fetched\" | cut -d: -f1) && since=$(printf '%s\\n' \"$marks\" | grep \
         -nxF \"{pool}/$first#$taken\" | cut -d: -f1) && [ -n \"$at\" ] && [ -n \"$since\" ] && \
         [ \"$at\" -ge \"$since\" ]; do \
         status=\"$(systemctl show --property=Result --value {fetch}) \
         $(systemctl show --property=ExecMainStatus --value {fetch})\"; \
         case $status in 'success '*|'exit-code {NOTHING_TO_FETCH}') ;; *) printf 'the fetch of %s \
         was refused (%s):\\n%s\\n' \"$taken\" \"$status\" \"$({fetched_said} 2>/dev/null | \
         tail -n 5)\" >&2; exit 1 ;; esac; \
         [ \"$(date +%s)\" -lt \"$deadline\" ] || {{ printf 'the hub held no backup of {pool} \
         as of %s within {HUB_CATCHES_UP} s, the newest fetched: %s\\n' \"$taken\" \
         \"${{fetched:-none}}\" >&2; exit 1; }}; sleep 3; done && \
         {{ {started} || {{ case $step in *InvocationID=*) ;; *) exit 1 ;; esac; {refused} \
         2>/dev/null; printf 'the check refused it: %s\\n' \"$({refusal} | head -n 1)\" >&2; \
         exit 1; }}; }} && \
         {{ {said} || {{ printf 'the check said: %s\\n' \"$({read})\" >&2; exit 1; }}; }} && \
         systemctl start {}",
        release_unit(pool),
        cursor = reading::cursor(),
        said = reading::says(&checked, &[&quoted(said)], reading::LATE),
        read = reading::read(&checked),
        // What the check refused, its error alone, once journald has read
        // it from the check's stream: its own lines (`_SYSTEMD_UNIT`), never
        // systemd's word that it failed, which `--unit` matches as well and
        // which is an error too.
        refused = reading::says(&own_error, &["''"], reading::LATE),
        refusal = reading::read(&own_error),
        fetched_said = reading::read(&after(&fetch)),
        snapshot = snapshot_unit(pool),
        started = fresh_run::started(&check_unit(pool), RUNS_WITHIN),
    );
    let (id, argv) = family.claim(
        pool,
        vec![
            "timeout".to_owned(),
            (HUB_CATCHES_UP + RUNS_WITHIN + 3 * reading::LATE + 120).to_string(),
            "sh".to_owned(),
            "-c".to_owned(),
            text,
        ],
    );
    (id, Check::CommandSucceeds { argv })
}

/// What a pool's backups fetched back are of: each dataset of the pool's
/// key at exactly the moment asked, as the moment marker it took with its
/// data says -- under ZFS's MACs, which a hub without the key can neither
/// forge nor alter -- never as the name or the GUID the hub sent it under.
fn moment(backup: &Backup, pool: &str) -> Expectation {
    let unit = snapshot_unit(pool);
    let drop_in = DropIn::new(&unit, REPLAYED_DROP_IN);
    let replaying = REPLAYING
        .replace("@POOL@", pool)
        .replace("@DATASETS@", DATASETS)
        .replace("@PREFIX@", SNAPSHOT_PREFIX);
    let (id, check) = fetched_and_checked(Scripted::BackupMoment, pool, MARKED_MOMENT);
    Expectation {
        // A hub that hands an older backup back under the newest's name, as
        // the machine's own snapshots hand it to the hub: each new snapshot
        // replaced, as soon as it is taken, by the oldest under its name, and
        // everything else -- snapshots and bookmarks -- destroyed, the
        // replaced one bookmarked under the newest's name, so that the hub,
        // which holds none of what is left to go on from, pulls it whole as
        // a generation of its own and lists it as the newest, and the
        // machine's own bookmarks -- the chain a fetch takes its newest by --
        // confirm it: its moment marker alone tells. The endpoint is stopped
        // from before the snapshot to after the replay, however the run
        // ends, so that no pull sends the new snapshot before it is
        // replaced.
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {REPLAYED} && printf '%s\\n' {} > {REPLAYED}/replay && {}",
                quoted(&replaying),
                drop_in.laid(&[(
                    Section::Service,
                    &format!(
                        "ExecStartPre=+/usr/bin/systemctl stop {ENDPOINT_UNIT}\n\
                         ExecStartPost=+/bin/sh {REPLAYED}/replay\n\
                         ExecStopPost=+/usr/bin/systemctl start {ENDPOINT_UNIT}\n"
                    )
                )]),
            ),
            mends: format!("rm -f {REPLAYED}/replay && {}", drop_in.taken()),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: sent(backup),
        check,
    }
}

/// Each dataset of the pool backed up bounded by a quota that leaves the
/// pool [`HEADROOM`] free, so that a service that fills its dataset never
/// fills the pool, and the snapshot and the other datasets' markers are
/// still written (the review's finding 1).
fn headroom(backup: &Backup, pool: &str) -> Expectation {
    let first = format!("$(awk '!/^#/ && NF {{ print $1; exit }}' {DATASETS}/{pool})");
    let (id, argv) = Scripted::BackupHeadroom.sh(
        pool,
        format!(
            "size=$(( $(zfs get -H -p -o value used {pool}) + $(zfs get -H -p -o value \
                 available {pool}) )) && while read -r name _ _; do case $name in '#'*|'') \
                 continue ;; esac; quota=$(zfs get -H -p -o value quota {pool}/$name) && {{ \
                 [ \"$quota\" -gt 0 ] && [ \"$quota\" -le $(( size - {HEADROOM} )) ] || {{ \
                 echo \"{pool}/$name is bounded by no quota that leaves the pool of $size \
                 bytes {HEADROOM} free: $quota\" >&2; exit 1; }}; }}; done < {DATASETS}/{pool}"
        ),
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("zfs set quota=none {pool}/{first}"),
            mends: format!("systemctl restart {DELEGATION_UNIT}"),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: sent(backup),
        check: Check::CommandSucceeds { argv },
    }
}

/// Where the breaking run keeps what replays an older snapshot.
const REPLAYED: &str = "/run/atomos-replayed";

/// The drop-in that runs it after each snapshot of the pool's.
const REPLAYED_DROP_IN: &str = "atomos-replayed";

/// What replays it: of each dataset of the pool's key, every bookmark of the
/// backup's and every snapshot of the backup's but the oldest destroyed,
/// the oldest renamed to the newest's name and bookmarked under it.
const REPLAYING: &str = r##"set -eu
while read -r name _ key; do
    case $name in '#'*|'') continue ;; esac
    [ "$key" = pool ] || continue
    dataset="@POOL@/$name"
    set -- $(zfs list -H -o name -t snapshot -s createtxg -d 1 "$dataset" | grep -F "@@PREFIX@")
    [ "$#" -ge 2 ] || continue
    oldest=$1
    shift
    for newest; do :; done
    for mark in $(zfs list -H -o name -t bookmark -d 1 "$dataset" | grep -F "#@PREFIX@"); do
        zfs destroy "$mark"
    done
    for snapshot; do zfs destroy "$snapshot"; done
    zfs rename "$oldest" "$newest"
    zfs bookmark "$newest" "$dataset#${newest#*@}"
done < @DATASETS@/@POOL@"##;

/// Where the breaking run keeps the `ssh` that alters what the hub sends.
const TAMPERED: &str = "/run/atomos-tampered";

/// The drop-in that puts it before the fetch's own.
const TAMPERED_DROP_IN: &str = "atomos-tampered";

/// That `ssh`: what it is sent for `send` with a byte turned 4 KiB in, past
/// the stream's header; everything else as it is.
const TAMPERING: &str = r#"#!/bin/sh
case "$*" in
    *" send "*) /usr/bin/ssh "$@" | { head -c 4096; head -c 1 | tr '\000-\377' '\377\000-\376'; cat; } ;;
    *) exec /usr/bin/ssh "$@" ;;
esac"#;

/// The powers that would let a receiving account rewrite what a hub holds:
/// roll a dataset back, destroy a snapshot.
const REWRITES: &str = "rollback,destroy";

/// What the account a hub receives `source` as may do below that machine's
/// part of [`RECEIVED`], as `zfs allow` lists it: add, and never roll back
/// or destroy -- so a machine it pulls, whatever it sends, can append to its
/// history and never rewrite it -- and nothing at all of another machine's;
/// and as the kernel holds it: a rollback by that account to the newest
/// snapshot the hub received of the machine, which would change nothing,
/// refused as one it has no permission for.
fn append_only(holding: &Holding, source: &Source) -> Expectation {
    let pool = &holding.pool;
    let below = format!("{pool}/{RECEIVED}");
    let part = format!("{below}/{}", source.name);
    let account = &source.account;
    let (id, check) = script(
        Scripted::BackupAppendOnly,
        &source.name,
        format!(
            "newest=$(zfs list -H -o name -t snapshot -s createtxg -r {part} | tail -n 1) && \
             [ -n \"$newest\" ] && if refused=$(runuser -u {account} -- zfs rollback \
             \"$newest\" 2>&1); then echo \"{account} may roll back to $newest\" >&2; exit 1; fi \
             && case $refused in *'permission denied'*) ;; *) echo \"{account} was refused a \
             rollback to $newest for another reason: $refused\" >&2; exit 1 ;; esac && \
             zfs allow {part} | grep -qE '^[[:space:]]+user {account} {RECEIVES}$' && \
             [ \"$(zfs allow {below} | grep -c {account})\" = 0 ] && \
             [ \"$(zfs get -H -o value readonly {below})\" = on ]"
        ),
    );
    Expectation {
        // The powers to roll back and destroy, given besides.
        breaker: super::dropped_in_sections(
            DELEGATION_UNIT,
            &[(
                Section::Service,
                &format!("ExecStartPost=/usr/sbin/zfs allow -u {account} {REWRITES} {part}"),
            )],
            Some((
                &format!("systemctl restart {DELEGATION_UNIT}"),
                &format!(
                    "zfs unallow -u {account} {REWRITES} {part}; systemctl restart \
                     {DELEGATION_UNIT}"
                ),
            )),
        ),
        id,
        level: Level::Three,
        origin: held(holding),
        check,
    }
}

/// The part of what a hub holds `source`'s backups may take: bounded by a
/// quota, its share of the pool, so that a machine that sends without end
/// fills its own share and stops nobody else's backups.
fn bounded(holding: &Holding, source: &Source) -> Expectation {
    let part = format!("{}/{RECEIVED}/{}", holding.pool, source.name);
    let (id, check) = script(
        Scripted::BackupBounded,
        &source.name,
        format!(
            "quota=$(zfs get -H -p -o value quota {part}) && size=$(( $(zfs get -H -p -o \
             value used {pool}) + $(zfs get -H -p -o value available {pool}) )) && {{ [ \
             \"$quota\" -gt 0 ] && [ \"$quota\" -lt \"$size\" ] || {{ echo \"{part} is bounded \
             by no quota below the pool's $size bytes: $quota\" >&2; exit 1; }}; }}",
            pool = holding.pool
        ),
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("zfs set quota=none {part}"),
            mends: format!("systemctl restart {DELEGATION_UNIT}"),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: held(holding),
        check,
    }
}

/// Where below [`RECEIVED`] the thinning claim lays what the thinning must
/// remove: a machine's part of its own, under a name no machine can have --
/// a machine's is of `a-z`, `0-9` and `-` alone, as the hub's endpoint
/// holds its scope to -- so that no machine's backups are ever its.
const THINNING: &str = "atomos_thinning";

/// What a hub received thinned, by its unit, to its end -- and thinned as
/// its keeping says, asked of a part of the claim's own below [`RECEIVED`]
/// ([`THINNING`]): an earlier generation and the current one, each sealed
/// as a pull leaves what it received -- a filesystem encrypted under a raw
/// key of its own, which the thinning holds the one pulled onto to and
/// takes away whatever else stands in a generation's place --, a snapshot
/// each, both received, by the hub's clock, at the epoch's first second,
/// and before the current one's another with no received time -- each
/// generation, and each snapshot of the current one, named against the
/// order they were made in, so that the thinning holds to that order, the
/// chain's, never to a name. Once the unit ran, the earlier generation is
/// gone, its snapshot past keeping and then the generation holding
/// nothing; the current one's newest stays, however old: what the next
/// pull continues from; and the one with no received time stays, dated by
/// the trusted time it ran by -- by the power to set a property the hub's
/// thinning is given. The part is taken away again however the claim
/// ends; nothing the hub received of a machine is touched.
fn thinned(backup: &Backup, holding: &Holding) -> Expectation {
    let part = format!("{}/{RECEIVED}/{THINNING}/pool/data", holding.pool);
    // Made in the order earlier, current, the names the other way round.
    let (earlier, current) = (
        format!("{part}/{SNAPSHOT_PREFIX}2"),
        format!("{part}/{SNAPSHOT_PREFIX}1"),
    );
    let probe = format!("{}/{RECEIVED}/{THINNING}", holding.pool);
    // The generations' own key: raw, 32 bytes, in /run, gone with the part.
    let key = format!("/run/{THINNING}.key");
    let sealed = format!("-o encryption=on -o keyformat=raw -o keylocation=file://{key}");
    let (id, check) = started_script(
        Scripted::BackupThinned,
        &holding.pool,
        format!(
            "grep -qx {keep} {SETTINGS} && {{ zfs destroy -r {probe} 2>/dev/null || true; }} && \
             head -c 32 /dev/urandom > {key} && zfs create -u -p {part} && zfs create -u \
             {sealed} {earlier} && zfs create -u {sealed} {current} && zfs snapshot \
             {current}@{SNAPSHOT_PREFIX}2 && zfs snapshot {earlier}@{SNAPSHOT_PREFIX}1 \
             {current}@{SNAPSHOT_PREFIX}0 && zfs set {RECEIVED_AT}=1 {earlier}@{SNAPSHOT_PREFIX}1 \
             {current}@{SNAPSHOT_PREFIX}0 && {started}; ran=$?; left=$(zfs list -H \
             -o name -t all -r {part} | tr '\\n' ' '); dated=$(zfs get -H -p -o value -s local \
             {RECEIVED_AT} {current}@{SNAPSHOT_PREFIX}2 2>/dev/null); zfs destroy -r {probe}; rm -f \
             {key}; [ \
             \"$ran\" = 0 ] || exit 1; case $left in *{earlier}*) echo \"the thinning left what is \
             past keeping: $left\" >&2; exit 1 ;; esac; case $left in \
             *{current}@{SNAPSHOT_PREFIX}0*) ;; *) echo \"the thinning took the newest of the \
             current generation: $left\" >&2; exit 1 ;; esac; case $dated in ''|*[!0-9]*) echo \
             \"the thinning dated nothing it received with no time: $dated\" >&2; exit 1 ;; esac",
            keep = quoted(&format!("keep={}", backup.keep)),
            started = fresh_run::started(&quoted(THIN_UNIT), RUNS_WITHIN),
        ),
    );
    Expectation {
        // A thinning that runs and removes nothing.
        breaker: super::dropped_in(
            THIN_UNIT,
            Section::Service,
            "ExecStart=\nExecStart=/bin/true",
        ),
        id,
        level: Level::Three,
        // How long it keeps a backup is the project's `retention.backups`,
        // which the settings the thinning reads say.
        origin: Origin::in_the_project("retention.backups", Some(backup.keep_at)),
        check,
    }
}

/// The machine `source` pulled, by the hub's unit, to its end: its datasets
/// brought up to date below [`RECEIVED`], as the run says of each -- a
/// machine that lists no snapshot yet is not pulled. A test asks it of a hub
/// it boots beside the machine as often as the hub is to pull it, back to
/// back, which systemd's limit of five starts in ten seconds would refuse:
/// the unit's count of starts is reset before each ask (`reset-failed`), as
/// the asks are the test's and not the product's. Never in silence: the
/// unit's state and its last result are read first and said where the pull
/// then fails, and a unit that hit its start limit before the first ask of
/// a start of the machine -- the claim's mark in `/run` not yet there -- is
/// the product's own failure, refused and never reset.
fn pulled(holding: &Holding, source: &str) -> Expectation {
    let unit = pull_unit(source);
    let mark = format!("/run/atomos-pulled-{source}");
    let before = "before the ask it was $was, its last result $result";
    let (id, check) = started_script(
        Scripted::BackupPulled,
        source,
        format!(
            "was=$(systemctl show --property=ActiveState --value {unit}) && \
             result=$(systemctl show --property=Result --value {unit}) && \
             if [ ! -e {mark} ]; then : > {mark}; [ \"$result\" != start-limit-hit ] || {{ echo \
             \"{unit} hit its start limit before this start's first ask of the claim, by \
             itself: $was, its last result $result\" >&2; exit 1; }}; fi && {{ systemctl \
             reset-failed {unit} && {started} || {{ echo \"{unit} did not pull; {before}\" >&2; \
             exit 1; }}; }} && {{ {} || {{ echo \"{unit} pulled nothing it said; {before}\" >&2; \
             exit 1; }}; }}",
            reading::says(&run(&unit), &[&quoted(PULLED)], reading::LATE),
            started = fresh_run::started(&unit, RUNS_WITHIN),
        ),
    );
    Expectation {
        breaker: super::dropped_in(&unit, Section::Service, "ExecStart=\nExecStart=/bin/false"),
        id,
        level: Level::Four,
        origin: held(holding),
        check,
    }
}

/// The age of the newest backup of each dataset `source` sends, as its
/// last pull read its list ([`DATASETS_SENT`]), by the hub's own clock as
/// it received it: none older than the interval and a day -- what
/// monitoring asks of a backup, and what a hub that stopped pulling, or a
/// machine that stopped answering, fails. A dataset listed that the hub
/// holds no backup of fails it, and so does a machine whose list the hub
/// holds none of; what the hub holds of a dataset the machine no longer
/// lists is said kept since the day it received it last, and fails nothing
/// (the coordinator, 2026-12-30, on the review of backedupset). What it
/// prints, a line each, is what a test reads the hub's holding by: each
/// dataset listed, in the list's order, then each kept.
fn current(backup: &Backup, holding: &Holding, source: &str) -> Expectation {
    let below = format!("{}/{RECEIVED}/{source}", holding.pool);
    let seconds = (backup.schedule.days() + 1) * 86_400;
    let stale = format!("/run/atomos-stale-{source}");
    let (id, check) = script(
        Scripted::BackupCurrent,
        source,
        format!(
            "now=$(date +%s) && newest() {{ zfs get -H -p -o value -s local -r -t snapshot \
             {RECEIVED_AT} \"$1\" 2>/dev/null | sort -n | tail -n 1; }} && listed=$(zfs get -H \
             -o value -s local {DATASETS_SENT} {below} 2>/dev/null || true) && {{ [ -n \
             \"$listed\" ] || {{ echo \"the hub holds no list of the datasets {source} sends: no \
             pull of it read one\" >&2; exit 1; }}; }} && for dataset in $listed; do [ -n \"$(zfs \
             list -H -o name -t snapshot -r {below}/$dataset 2>/dev/null)\" ] || {{ echo \"{source} \
             lists $dataset, of which the hub holds no backup\" >&2; exit 1; }}; received=$(newest \
             {below}/$dataset); [ -n \"$received\" ] || {{ echo \"no backup of {below}/$dataset \
             is dated by a trusted time yet: its age cannot be judged\" >&2; exit 1; }}; [ $((now \
             - received)) -le {seconds} ] || {{ echo \"the newest backup of {below}/$dataset was \
             received $((now - received)) s ago, past {seconds}\" >&2; exit 1; }}; echo \"the hub \
             holds $dataset of {source}\"; done && for dataset in $(zfs list -H -o name \
             -t filesystem -d 2 {below} | awk -F/ 'NF == {depth}'); do case \" $listed \" in *\" \
             ${{dataset#{below}/}} \"*) continue ;; esac; received=$(newest \"$dataset\"); since=\"a \
             day no trusted time dated\"; [ -z \"$received\" ] || since=$(date -u -d \
             \"@$received\" +%F); echo \"the hub keeps ${{dataset#{below}/}} of {source}, which \
             it no longer sends, since $since\"; done",
            depth = below.split('/').count() + 2
        ),
    );
    Expectation {
        // The newest backups made stale: the time the hub received each of
        // the machine's snapshots set to the epoch's first second, as a hub
        // that stopped pulling long ago would hold them -- and set back.
        breaker: Breaker::Commands {
            breaks: format!(
                "zfs get -H -p -o name,value -s local -r -t snapshot {RECEIVED_AT} {below} > \
                 {stale} && [ -s {stale} ] && while read -r snapshot _; do zfs set \
                 {RECEIVED_AT}=1 \"$snapshot\"; done < {stale}"
            ),
            mends: format!(
                "while read -r snapshot received; do zfs set \"{RECEIVED_AT}=$received\" \
                 \"$snapshot\"; done < {stale} && rm -f {stale}"
            ),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: held(holding),
        check,
    }
}
