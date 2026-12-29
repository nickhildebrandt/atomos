// SPDX-License-Identifier: Apache-2.0

//! Q-454 on real ZFS and a real sshd at both ends: a hub, `keeper`, pulls
//! the machine beside it, `files`, raw, and `files` restores from it read
//! whole -- each tested with the other booted beside it. And Q-300 across
//! a machine's starts (M10.43): a restore order the next image of `files`
//! carries, published to it or laid with it on a disk made anew, carried
//! out against the real hub -- and carried out exactly once where a stop
//! cut it around its record. And ZFS's device left open on both, said,
//! while the backup's accounts open it as themselves (roadmap M19.76).

use std::collections::BTreeSet;

use atomos_backup_moment::SNAPSHOT_PREFIX;
use atomos_config::expectations::{quoted, reading};
use atomos_config::schema::backup::{
    MOMENT, ORDERED, READ_WHOLE, REPLACED, RESTORED, STAGING, check_unit, fetch_unit,
    order_check_unit, order_checked_target, order_fetch_unit, order_restart_unit, pull_unit,
    release_unit, restore_unit,
};
use atomos_config::schema::journal;
use atomos_config::schema::storage::key_unit;
use atomos_journal::message::pools::POOL_ACT_FAILED;
use atomos_modules::backup::programs::{CHECK_PROGRAM, MARKED, RESTORE_PROGRAM, UNLOADED_FIRST};
use atomos_qemu::machine::Display;
use atomos_test_world::answer::Said;
use atomos_testkit::qemu::{self, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{
    atomos_test_told, broken_because, held_when_first_told, image_at_most, prober,
    told_when_first_answered,
};
use crate::acceptance::booted::tail;
use crate::acceptance::entries;
use crate::acceptance::projects::{BACKED_UP, with_its_vault};
use crate::acceptance::restored::{
    BACKED_UP_WITNESS, CHANGED_WITNESS, Condition, FILES, MEMORY, NEVER_TAKEN, POOL, Site, Stop,
    finished_at, own_lines,
};
use crate::acceptance::slots::starting;
use crate::acceptance::stop_ends::{Ended, UnitStop};
use crate::acceptance::vaulted::PASSPHRASE;
use crate::clocked::as_the_clock_starts;
use crate::common::value_of;

/// The memory the machine that runs the project's Management Plane is
/// given: the plane's floor, which its image carries and `atomos test`
/// raises it to (Q-513).
const THE_PLANE_S: std::num::NonZeroU64 = crate::acceptance::atomos_test::PLANE;

/// The restart's condition in a start that has nothing marked: never
/// checked, as the restart is never started -- only the check's word, the
/// file it writes last, reaches the target that starts it, never systemd's
/// account that the check ended (the earlydone study, row S3).
const NOTHING_MARKED: Condition = Condition {
    checked: false,
    held: false,
};

#[test]
fn a_hub_pulls_its_machine_raw_and_the_machine_restores_from_it_read_whole() {
    // The hub, which runs the plane, and the machine it pulls, held to no
    // floor, each tested with the other beside it, and the prober.
    let _machines = qemu::declared(
        Machines::of(1, THE_PLANE_S, Display::OF_A_MACHINE)
            .and(Machines::of(1, image_at_most(), Display::OF_A_MACHINE))
            .and(prober()),
    );
    // Q-454 on real ZFS and a real sshd at both ends: the project of a hub,
    // `keeper`, and the machine it pulls, `files`, its pool encrypted --
    // each tested with the other booted beside it, nothing standing for
    // either. Tested, `keeper` pulls `files` through the machine's endpoint
    // -- an sshd run as its own account whose one program sends raw --
    // as the account it receives `files` as, which may append and never
    // roll back: the kernel refuses that account a rollback, its part is
    // bounded by a quota, and the newest backup it holds is current. Tested,
    // `files` is pulled by `keeper` as the test goes on, as a hub pulls on
    // its own clock: `backup:restorable` snapshots, fetches the pool back
    // from `keeper` as of that moment once `keeper` holds it, holds each
    // dataset to a bookmark of its own and reads every file with the pool's
    // key; `backup:moment` holds each to the moment marker it carries.
    // The breaking runs ask each claim broken: on `keeper`, a pull that
    // never runs, a receiving account given the powers to roll back and
    // destroy, which the kernel then lets it use, a part without
    // a quota, a thinning that never runs and its newest backups made
    // stale; on `files`, the stream a fetch receives with a byte turned,
    // which ZFS refuses, the oldest snapshot handed to `keeper` under the
    // newest's name -- which `keeper` pulls as a generation of its own, and
    // whose marker names its own moment, which the check refuses -- a plain
    // send granted to the endpoint's account, which `send:encrypted`
    // refuses otherwise.
    let at = workspace();
    let project = with_its_vault(
        BACKED_UP,
        &[
            "atomos.project.yaml",
            "keeper.atomos.yaml",
            "files.atomos.yaml",
        ],
        &at.join("backed-up"),
    );
    // One test at a time, as asked (M0.146): the number a person gives
    // reaches the plan, which says it is theirs.
    let (said, passed) = atomos_test_told(
        &project,
        &at,
        &["--yes", "--leave-out", "disturbing", "--parallel", "1"],
        &[PASSPHRASE],
    );
    let plan = said
        .lines()
        .find_map(|line| line.strip_prefix("note: The machines' tests run "))
        .unwrap_or_else(|| panic!("the plan, said:\n{said}"));
    assert!(
        [
            "one at a time, the longest first: keeper, then files -- --parallel 1 asks for no more",
            "one at a time, the longest first: files, then keeper -- --parallel 1 asks for no more"
        ]
        .contains(&plan),
        "{plan}"
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    assert_eq!(said.matches("Breaking passed").count(), 2, "{said}");
    for (claim, times) in [
        // Each machine's own endpoint, the hub's for the machine's fetch.
        ("backup:endpoint", 2),
        // The hub's, on `keeper`.
        ("backup:pulled/files", 1),
        ("backup:append_only/files", 1),
        ("backup:bounded/files", 1),
        ("backup:current/files", 1),
        ("backup:thinned/backups", 1),
        // The machine's, on `files`: its snapshots' timer on the schedule's
        // time, as systemd shows it back.
        ("backup:scheduled/data", 1),
        ("backup:snapshotted/data", 1),
        ("backup:raw_only/data", 1),
        ("backup:restorable/data", 1),
        ("backup:moment/data", 1),
    ] {
        assert_eq!(
            held_when_first_told(&said, claim),
            times,
            "{claim}:\n{said}"
        );
    }
    // Nobody runs `lab`, its way out to nothing, and each holds a fixed
    // address on it: told no name server, it asks nobody.
    let claim = "dns:the_machine_asks_nobody";
    assert_eq!(held_when_first_told(&said, claim), 2, "{claim}:\n{said}");
    // ZFS's device on both left as OpenZFS's rule lays it, which the
    // backup's accounts open as themselves, until they act through a
    // service of root's (00-backupzfsright; attack-r35-1, roadmap M19.76):
    // said by every command, and by each machine's report as not built --
    // and the push and the pull above hold through it.
    zfs_s_device_said_open_on_both(&said);
    // Each breaker broke what its claim is about, as the reason the claim
    // failed while broken says -- never merely by stalling the hub until a
    // wait ran out.
    for (claim, because) in [
        // The hub's, on `keeper`.
        (
            "backup:pulled/files",
            &["atomos-backup-pull-files.service"][..],
        ),
        ("backup:append_only/files", &["may roll back"]),
        ("backup:bounded/files", &["is bounded by no quota"]),
        ("backup:current/files", &["was received", "s ago, past"]),
        (
            "backup:thinned/backups",
            &["the thinning left what is past keeping"],
        ),
        // The machine's, on `files`: ZFS refuses the stream turned, the
        // check the older snapshot by its marker, the endpoint's account a
        // send in the clear.
        (
            "backup:snapshotted/data",
            &["atomos-backup-snapshot-data.service"],
        ),
        ("backup:restorable/data", &["was refused"]),
        ("backup:moment/data", &["as a snapshot of another moment"]),
        ("backup:raw_only/data", &["in the clear"]),
    ] {
        let said_why = broken_because(&said, claim);
        assert!(
            !said_why.is_empty()
                && said_why
                    .iter()
                    .all(|why| because.iter().all(|needle| why.contains(needle))),
            "{claim} failed while broken for another reason than {because:?}: {said_why:?}\n{said}"
        );
    }
}

/// Verifies: Q-300, REQ-BACKUP-50, REQ-OBSERVE-391. Technique: state-transition, scenario. Oracle: specification.
///
/// Decision 0058 as amended (every release proves the backups
/// restorable), M10.31's scenario, M10.43.
#[test]
fn a_published_restore_order_puts_the_backup_in_place_across_two_starts_and_its_confirmation_destroys_what_was_kept_aside()
 {
    // The site: the hub and `files` beside it, `files` never started anew.
    let _machines = qemu::declared(Machines::of(2, MEMORY, Display::OF_A_MACHINE));
    // The states -- backed up, changed, ordered, fetched and checked,
    // restarted, put in place, confirmed -- each read beside the restore,
    // by root over SSH; the order's steps also by what their own units
    // said in the start before, beside PID 1's records of their jobs, and
    // by what the next start said -- the records a restart's stop keeps
    // (REQ-OBSERVE-391). The specification is that of `atomos restore`
    // (the command reference): the datasets
    // are the backup's moment after the start that puts them in place, the
    // live ones replaced are kept aside until `--confirm`, then destroyed;
    // the machine starts again once, and only after the check marked what
    // it read whole (01-restoreorderboot, merged here). Identity is ZFS's
    // own: a snapshot received raw keeps the GUID it was taken with.
    // Before it, REQ-STORAGE-57 and REQ-BACKUP-162 on the hub, read through
    // `keeper`'s own claim of what it holds of `files`: exactly the set the
    // pool sends.
    let at = workspace();
    let (mut site, backed_up) = Site::backed_up(&at);
    // The pool sends its declared dataset and the journal's (the
    // coordinator's K7 (a), D-20261230-0806-14) -- no place of the
    // machine's own state and not the device vault, which `files` keeps on
    // the same pool -- and the hub's claim that its backups are current
    // held, judging each of them and holding nothing else: a line of each
    // dataset listed, none of a dataset kept.
    let sent = site.sent();
    assert_eq!(
        sent,
        BTreeSet::from([
            format!("{POOL}/srv"),
            format!("{POOL}/{}", journal::DATASET)
        ])
    );
    let held: Vec<String> = sent
        .iter()
        .map(|dataset| format!("the hub holds {dataset} of {FILES}\n"))
        .collect();
    assert_eq!(
        site.current(),
        Some(Said::content(
            held.concat().as_bytes(),
            atomos_cryptography::digest::content
        ))
    );
    let (live, snapshot) = Site::witnessed(&backed_up);
    let taken = site.guid(&snapshot).expect("the backup's snapshot");
    let changed = site.changed();
    assert_eq!(site.witness().as_deref(), Some(CHANGED_WITNESS));
    let replaced = site.guid(&live).expect("the live dataset");

    // The next image, ordered to restore the moment the hub holds, and
    // published: its first start fetches and checks, its second puts in
    // place.
    let ordered = site.ordered(&site.first(), "ordered", &["--at", &backed_up]);
    let said = site.published(&ordered, 2);
    assert_eq!(
        said.matches(&starting(&ordered.version)).count(),
        2,
        "started more often than the order's one restart:\n{said}"
    );
    // The start before: the fetch and the check started and ended, and only
    // then the restart, as systemd said each unit finished on the console
    // ([`finished_at`]) -- its first start of the order's version, the
    // second's fetch and check finding no order any more.
    let done = |unit: &str| {
        finished_at(&said, unit).unwrap_or_else(|| {
            panic!(
                "{unit} did not finish in the start before:\n{}",
                tail(&said)
            )
        })
    };
    let fetched = done(&order_fetch_unit(POOL));
    let checked = done(&order_check_unit(POOL));
    let restarted = done(&order_restart_unit(POOL));
    assert!(
        fetched < checked && checked < restarted,
        "fetched at {fetched}, checked at {checked}, restarted at {restarted} of:\n{}",
        tail(&said)
    );
    // The order, as the pool records it carried out.
    let order = site
        .own_property(POOL, RESTORED)
        .unwrap_or_else(|| panic!("the restore was not recorded carried out:\n{}", site.held()));
    the_order_ran_in_the_start_before(&site, &order, &backed_up);
    // This start, as the restore said it: this order in place.
    said_in_place(&site, &order);
    // This start: nothing marked any more, nothing restarts again.
    assert_eq!(site.restart_condition(), NOTHING_MARKED);
    // The restart came by the check's word, through its path unit, and by
    // nothing else (the earlydone study, row S3): the path unit stopped,
    // the word starts nothing; started, the word starts the restart.
    super::installed_by_setup::restarted_by_its_mark_alone(
        &|script: &str| site.root(script),
        (
            &order_checked_target(POOL),
            &order_restart_unit(POOL),
            &format!("{MARKED}/{POOL}"),
        ),
    );
    // The backup's moment, read whole: the witness as it was taken, the
    // live dataset another than the one that took the change, holding the
    // snapshot taken as the backup's and none of the change's.
    assert_eq!(site.witness().as_deref(), Some(BACKED_UP_WITNESS));
    assert_ne!(site.guid(&live), Some(replaced.clone()), "{}", site.held());
    assert_eq!(site.guid(&snapshot), Some(taken), "{}", site.held());
    assert_eq!(
        site.guid(&Site::witnessed(&changed).1),
        None,
        "{}",
        site.held()
    );
    // What it replaced, kept aside by its GUID: the dataset that took the
    // change.
    let aside = site.kept_aside();
    assert!(
        aside
            .iter()
            .any(|line| line.ends_with(&format!("\t{replaced}"))),
        "the dataset the change was made in is not kept aside: {aside:?}"
    );

    // Confirmed by the image after: what was kept aside destroyed at its
    // one start, the backup's moment kept.
    let confirmed = site.ordered(&ordered.at, "confirmed", &["--confirm"]);
    let said = site.published(&confirmed, 1);
    assert_eq!(
        said.matches(&starting(&confirmed.version)).count(),
        1,
        "{said}"
    );
    assert_eq!(site.kept_aside(), Vec::<String>::new(), "{}", site.held());
    assert_eq!(site.witness().as_deref(), Some(BACKED_UP_WITNESS));
}

/// While a restore is stopped right before its record, the pool's key
/// reads the restore's own result, never systemd's account of it, which
/// 257 may give while the restore still runs, and then kill it (the
/// earlydone study, row D8; REQ-ZFS-21): the order begun, a dataset moved
/// aside and the order not recorded carried out, the key's unit started
/// loads and makes nothing, says the pool and the order at the error
/// level -- the catalogue's `pool-act-failed`, found by its identity --,
/// and fails. Its breaker: the same unit's act without the check
/// -- the early key's word, which no restore holds back, written over its
/// command by a drop-in of `/run` -- loads all the same. Each start is
/// told by its own run, a new invocation, and not by a `Result=` that a
/// start which ran nothing leaves as `reset-failed` set it.
fn the_key_waits_for_the_restore(site: &Site, order: &str) {
    let key = key_unit(POOL);
    let due = format!(
        "the pool {POOL}'s restore {order} has moved datasets aside and is not recorded \
         carried out: nothing of the pool's key is loaded or made"
    );
    let started = |script: &str| {
        let shown = format!("systemctl show --property=InvocationID --value {key}");
        let ran = site.root(&format!(
            "{script}systemctl reset-failed {key}; before=$({shown}); systemctl start {key} \
             >/dev/null 2>&1; if [ \"$({shown})\" != \"$before\" ]; then systemctl show \
             --property=Result --value {key}; else echo 'no run of its own'; fi"
        ));
        ran.trim().to_owned()
    };
    assert_eq!(started(""), "exit-code", "{}", site.refused(&key));
    // The unit's lines of this start: a line said after systemd counted the
    // run done carries no `_SYSTEMD_INVOCATION_ID` (seen 2026-12-30).
    let written = site.root(&format!(
        "journalctl --sync; {}",
        entries::command(&format!("-b _SYSTEMD_UNIT={key}"), &[])
    ));
    let refused = entries::texts(&written, &[&POOL_ACT_FAILED]);
    assert!(
        refused.iter().any(|text| text.starts_with(&due)),
        "the key's unit does not say the restore due: {refused:?}\n{written}"
    );
    let unchecked = format!("/run/systemd/system/{key}.d");
    assert_eq!(
        started(&format!(
            "mkdir -p {unchecked} && {{ echo '[Service]'; echo 'ExecStart='; sed -n \
             's|^ExecStart=\\(.*/atomos-pools\\) key |ExecStart=\\1 early-key |p' \
             /etc/systemd/system/{key}; }} > {unchecked}/unchecked.conf && grep -q \
             '^ExecStart=.*/atomos-pools early-key ' {unchecked}/unchecked.conf && systemctl \
             daemon-reload && "
        )),
        "success",
        "the key loaded nothing without its check either, or the breaker was not laid: the \
         breaker broke nothing"
    );
    site.root(&format!(
        "rm -r {unchecked} && systemctl daemon-reload && systemctl reset-failed {key}"
    ));
}

/// That the restore said, in this start, that the order `order` is in
/// place and what it replaced is kept aside until it is confirmed.
fn said_in_place(site: &Site, order: &str) {
    let restored = site.said(&restore_unit(POOL), "info");
    let in_place = format!(
        "the restore {order} of {POOL} is in place; what it replaced is kept in \
         {POOL}/{REPLACED} until it is confirmed"
    );
    assert!(
        restored.lines().any(|line| line == in_place),
        "{} did not say {in_place:?} in this start:\n{restored}",
        restore_unit(POOL)
    );
}

/// The start before the restore's, as the order's own units said it in
/// the journal that start kept through the restart it ended with
/// (REQ-OBSERVE-391): the fetch fetched the backup's moment `backed_up`,
/// and the check checked it for the order `order` and said the machine
/// starts again.
fn the_order_ran_in_the_start_before(site: &Site, order: &str, backed_up: &str) {
    let journal = site.order_journal(-1);
    said_in_the_start_before(
        &journal,
        &order_fetch_unit(POOL),
        &format!("the datasets of {POOL} are fetched from the hub as of {backed_up}"),
    );
    said_in_the_start_before(
        &journal,
        &order_check_unit(POOL),
        &format!(
            "the backups of {POOL} as of {backed_up} are fetched and checked for the restore \
             {order}: the machine starts again to put them in place"
        ),
    );
}

/// That `unit` said `line` in the start whose journal of the order's units
/// is `journal`, among its own lines (`own_lines`).
fn said_in_the_start_before(journal: &str, unit: &str, line: &str) {
    let said = own_lines(journal, unit);
    assert!(
        said.iter().any(|said| said == line),
        "{unit} did not say {line:?} in the start before: {said:?}\n{journal}"
    );
}

#[test]
fn a_restore_stopped_right_after_its_record_is_left_alone_at_the_next_start_and_one_stopped_right_before_it_is_recorded_then()
 {
    // The site: the hub and `files` beside it, `files` never started anew.
    let _machines = qemu::declared(Machines::of(2, MEMORY, Display::OF_A_MACHINE));
    // Requirement: Q-300 -- a restore is put in place at the start after
    // its check, and taken up where a start cut short left it
    // (docs/modules/backup.md); a stop ends the restore's unit by SIGKILL
    // (its program is the first process of a PID namespace of its own,
    // which the kernel gives no SIGTERM), wherever the program is.
    // Technique: fault injection on real ZFS and a real start. Once the
    // order is put in place, root lays again the state the restore is in
    // when its last dataset is in place and it has recorded nothing -- the
    // check's mark as ZFS's history of the pool records the check setting
    // it, the fetch's moment, an empty staging -- and runs the image's own
    // restore program with a SIGKILL of itself written right after, or
    // right before, its record that the order is carried out: the stop
    // where the brief asks it, landing between the same two commands every
    // run. Then the machine starts again. The breaker: the former order of
    // the records -- the mark and the moment taken away before the record
    // -- under the same stop right before the record. Oracle: the order is
    // carried out exactly once. Stopped right after the record, the next
    // start finds it carried out and the restore says nothing; stopped
    // right before, the next start records it and says once that it is in
    // place; either way the witness is as backed up, the dataset in place
    // and what is kept aside keep their GUIDs, and nothing restarts the
    // machine. Under the former order the same stop leaves the order
    // unrecorded and unmarked, and the restore waits for a check each time
    // it runs (the programs' model tests follow it further: fetched and
    // checked again, it is refused at every start).
    let at = workspace();
    let (mut site, backed_up) = Site::backed_up(&at);
    let (live, snapshot) = Site::witnessed(&backed_up);
    site.changed();
    let ordered = site.ordered(&site.first(), "ordered", &["--at", &backed_up]);
    site.published(&ordered, 2);
    assert_eq!(site.witness().as_deref(), Some(BACKED_UP_WITNESS));
    let order = site
        .own_property(POOL, RESTORED)
        .unwrap_or_else(|| panic!("the restore was not recorded carried out:\n{}", site.held()));
    let mark = site.marked();
    assert!(
        mark.starts_with(&format!("{order} {SNAPSHOT_PREFIX}{backed_up} ")),
        "the check's mark is of another order or moment: {mark}"
    );
    let in_place = site.guid(&live).expect("the live dataset");
    let taken = site.guid(&snapshot).expect("the backup's snapshot");
    let aside = site.kept_aside();
    let staging = format!("{POOL}/{STAGING}");
    let moment = format!("{SNAPSHOT_PREFIX}{backed_up}");
    // The state the restore is in once its last dataset is in place, before
    // any of its records: the check's mark on the pool, the fetch's moment
    // on its staging, which holds no dataset any more -- each was renamed
    // into its place -- and the order not recorded. What the daemon's own
    // claims fetched into the staging since is taken away first, by the
    // restore's own release.
    let in_place_unrecorded = format!(
        "systemctl start {} && zfs set '{ORDERED}={mark}' {POOL} && \
         zfs set '{MOMENT}={moment}' {staging} && zfs inherit {RESTORED} {POOL}",
        release_unit(POOL)
    );
    let staged = |site: &Site| {
        site.held()
            .lines()
            .filter(|line| line.starts_with(&format!("{staging}/")))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    // The image's restore run from that state, as root, its stop written
    // at `stop`: stopped there, by SIGKILL (128 + 9), which root's shell
    // says too, on its own output.
    let own = site.restore_program();
    let stopped = |site: &Site, stop: Stop| {
        site.root(&in_place_unrecorded);
        assert_eq!(staged(site), Vec::<String>::new());
        let said = site.restore_run_from(&stop.written_into(&own));
        assert!(said.lines().any(|line| line == "ended 137"), "{said}");
    };
    // The same start, the same dataset in place, the same kept aside.
    let unchanged = |site: &Site| {
        assert_eq!(site.witness().as_deref(), Some(BACKED_UP_WITNESS));
        assert_eq!(site.guid(&live), Some(in_place.clone()), "{}", site.held());
        assert_eq!(site.guid(&snapshot), Some(taken.clone()), "{}", site.held());
        assert_eq!(site.kept_aside(), aside, "{}", site.held());
        assert_eq!(site.restart_condition(), NOTHING_MARKED);
        assert_eq!(site.result(&restore_unit(POOL)), "success");
    };

    // Stopped right after its record: the mark and the moment are left
    // beside it, and the next start finds the order carried out -- the
    // restore says nothing and does nothing.
    stopped(&site, Stop::AfterTheRecord);
    assert_eq!(site.own_property(POOL, RESTORED), Some(order.clone()));
    assert_eq!(site.own_property(POOL, ORDERED), Some(mark.clone()));
    let said = site.restarted(&ordered.version);
    assert_eq!(
        said.matches(&starting(&ordered.version)).count(),
        1,
        "{said}"
    );
    unchanged(&site);
    assert_eq!(site.said(&restore_unit(POOL), "debug"), "");
    assert_eq!(site.own_property(POOL, RESTORED), Some(order.clone()));

    // Stopped right before its record: the next start takes the order up
    // there, records it and says once that it is in place, and takes the
    // mark away.
    stopped(&site, Stop::BeforeTheRecord);
    assert_eq!(site.own_property(POOL, RESTORED), None);
    assert_eq!(site.own_property(POOL, ORDERED), Some(mark.clone()));
    the_key_waits_for_the_restore(&site, &order);
    let said = site.restarted(&ordered.version);
    assert_eq!(
        said.matches(&starting(&ordered.version)).count(),
        1,
        "{said}"
    );
    unchanged(&site);
    // Carried out at this start, the key loaded after it.
    assert_eq!(site.result(&key_unit(POOL)), "success");
    assert_eq!(
        site.said(&restore_unit(POOL), "debug"),
        format!(
            "the restore {order} of {POOL} is in place; what it replaced is kept in \
             {POOL}/{REPLACED} until it is confirmed\n"
        )
    );
    assert_eq!(site.own_property(POOL, RESTORED), Some(order.clone()));
    assert_eq!(site.own_property(POOL, ORDERED), None);

    // The breaker: the former order, under the same stop right before the
    // record -- the mark taken away already, and nothing recorded. The
    // image's restore, run again as it is, waits for a check each time; a
    // start would run the order's fetch and check, and restart the machine
    // once more, which the model tests follow.
    stopped(&site, Stop::BeforeTheRecordRecordedLast);
    assert_eq!(site.own_property(POOL, RESTORED), None);
    assert_eq!(site.own_property(POOL, ORDERED), None);
    for _ in 0..2 {
        assert_eq!(
            site.root(&format!("{RESTORE_PROGRAM} {POOL}")),
            format!(
                "<5>the restore {order} of {POOL} waits: its backups are not fetched and \
                 checked for it yet\n"
            )
        );
    }

    refused_before_it_moved_anything(&mut site, (&ordered.version, &order, &mark));
}

/// A restore that refused before it moved anything holds the pool's key
/// back nowhere (the coordinator's ruling D1 of 2026-12-30, REQ-ZFS-21):
/// root lays the state of an order checked and not carried out whose
/// fetched datasets are gone -- the check's mark of `order` (`mark`) on
/// the pool, nothing below the staging, nothing kept aside, the order not
/// recorded -- and the machine starts again, as `version`. The restore
/// marks the order begun on `atomos-replaced`, as it does before it checks
/// what it puts in place, and refuses, nothing fetched; the key, which
/// held while a dataset was moved aside ([`the_key_waits_for_the_restore`]),
/// loads the live datasets as they are. Its breaker, in the same state:
/// one dataset of the key moved aside below `atomos-replaced` -- laid by
/// root, as a restore cut after its first rename leaves it -- and the key
/// holds back ([`the_key_waits_for_the_restore`]); so the mark alone, the
/// key's former rule, which held it here at every start, is no longer
/// what holds it.
fn refused_before_it_moved_anything(site: &mut Site, (version, order, mark): (&str, &str, &str)) {
    let replaced = format!("{POOL}/{REPLACED}");
    site.root(&format!(
        "zfs destroy -r {replaced} && zfs set '{ORDERED}={mark}' {POOL} && \
         zfs inherit {RESTORED} {POOL}"
    ));
    assert_eq!(site.kept_aside(), Vec::<String>::new(), "{}", site.held());
    let said = site.restarted(version);
    assert_eq!(said.matches(&starting(version)).count(), 1, "{said}");
    assert_eq!(site.result(&restore_unit(POOL)), "exit-code");
    let refused = site.refused(&restore_unit(POOL));
    assert!(
        refused
            .lines()
            .any(|line| line.starts_with(&format!("nothing of {POOL}/"))
                && line.ends_with(&format!(" was fetched for the restore {order}"))),
        "the restore refused for another reason than nothing fetched: {refused:?}"
    );
    assert_eq!(
        site.own_property(&replaced, ORDERED).as_deref(),
        Some(order)
    );
    assert_eq!(site.own_property(POOL, RESTORED), None);
    assert_eq!(site.kept_aside(), Vec::<String>::new(), "{}", site.held());
    assert_eq!(
        site.result(&key_unit(POOL)),
        "success",
        "{}",
        site.refused(&key_unit(POOL))
    );
    assert_eq!(site.witness().as_deref(), Some(BACKED_UP_WITNESS));
    // The breaker, run: the same state, the witness's dataset moved aside.
    let (live, _) = Site::witnessed("");
    let name = live
        .strip_prefix(&format!("{POOL}/"))
        .expect("the witness's dataset is the pool's");
    let aside = format!("{replaced}/{name}");
    site.root(&format!(
        "zfs create -u -o canmount=off -o mountpoint=none {aside}"
    ));
    the_key_waits_for_the_restore(site, order);
    site.root(&format!("zfs destroy {aside}"));
}

#[test]
fn a_pool_without_a_bookmark_is_restored_by_its_signature_and_an_order_the_hub_cannot_carry_restarts_nothing()
 {
    // The site: the hub and `files` -- and `files` started anew, whose memory
    // is held as it starts while the one before it, powered off, is let go
    // of only once it stands in its place: three at once.
    let _machines = qemu::declared(Machines::of(3, MEMORY, Display::OF_A_MACHINE));
    // Requirement: Q-454 as amended by Q-468 (the hub is keyless; the pool's
    // key is the installation's, D-20261224-0120), Q-300, M10.31's
    // scenario, M10.43; and 01-restoreorderboot's case, merged here: a
    // failed fetch or check restarts nothing and is said. Technique: state
    // transition, on disks made anew for the breakers and on the
    // installation that made the backup for the restore, and a breaker of
    // each step before the restart -- the fetch ordered a moment the hub
    // never held, the check handed an older backup under a newer moment's
    // name. Oracle: the specification of `atomos restore` (the command
    // reference, docs/modules/backup.md): a pool that keeps no bookmark of
    // its backups -- whether or not it has taken snapshots of its own since
    // -- has only the machine's signature to make one its own, and opens it
    // with its installation's key; an order the hub cannot carry is refused
    // naming the moment, and one it carries under another name is refused
    // by the check, both before anything is marked, so that the machine
    // never starts again for either. A machine installed anew opens no
    // backup of the installation before it (the coordinator's ruling of
    // 2026-12-29, until the escrow of 47-keyescrow, roadmap M10.16):
    // [`a_machine_installed_anew_opens_no_backup_of_the_installation_before_and_changes_nothing`].
    let at = workspace();
    let (mut site, backed_up) = Site::backed_up(&at);
    let replayed = site.replayed();
    let unheld = site.ordered(&site.first(), "unheld", &["--at", NEVER_TAKEN]);
    let renamed = site.ordered(&site.first(), "renamed", &["--at", &replayed]);
    let later = site.ordered(&site.first(), "later", &["--at", &backed_up]);
    assert!(
        later.version > renamed.version,
        "{} is not newer than {}, which it is published over",
        later.version,
        renamed.version
    );

    // The fetch's breaker: a pool made anew, ordered a moment the hub never
    // held -- refused naming it.
    let said = site.started_anew(&unheld, 1);
    assert_eq!(
        said.matches(&starting(&unheld.version)).count(),
        1,
        "started again for an order it could not fetch:\n{said}"
    );
    let refused = site.refused(&order_fetch_unit(POOL));
    assert!(
        refused.contains(NEVER_TAKEN),
        "the fetch's refusal does not name the moment ordered, {NEVER_TAKEN}: {refused:?}"
    );
    assert_eq!(site.fetched_and_checked().0, "exit-code");
    assert_eq!(site.restart_condition(), NOTHING_MARKED);
    assert_eq!(site.witness(), None, "{}", site.held());
    assert_eq!(site.kept_aside(), Vec::<String>::new(), "{}", site.held());

    // The check's breaker: a pool made anew, ordered the moment the hub
    // holds an older backup under -- received below the pool's staging, as
    // ZFS's history of the pool records it, and refused by the check naming
    // that moment, for no snapshot of that
    // moment the machine took is what the hub sent.
    let said = site.started_anew(&renamed, 1);
    assert_eq!(
        said.matches(&starting(&renamed.version)).count(),
        1,
        "started again for an order its check refused:\n{said}"
    );
    assert_eq!(
        site.fetched_and_checked(),
        ("success".to_owned(), "exit-code".to_owned())
    );
    // The pool was made in this start, and the daemon's own claims fetch
    // only moments of its own: what of the renamed moment the pool received
    // is the order's fetch, the check's to read.
    assert!(
        site.received().contains(&replayed),
        "the snapshot the hub holds under {replayed} was not received for the check: {:?}",
        site.received()
    );
    let refused = site.refused(&order_check_unit(POOL));
    assert!(
        refused.contains(&replayed),
        "the check's refusal does not name the moment ordered, {replayed}: {refused:?}"
    );
    assert_eq!(site.restart_condition(), NOTHING_MARKED);
    assert_eq!(site.witness(), None, "{}", site.held());
    assert_eq!(site.kept_aside(), Vec::<String>::new(), "{}", site.held());

    // Back on the installation that made the backup -- its disk as it left
    // it, its pool and its key its own -- every snapshot and bookmark of
    // its pool taken away, as a pool that lost its history keeps none, so
    // that no GUID of the backup's is left on it; it takes a snapshot
    // of its own, as a machine does before its operator orders a restore,
    // and is then handed the next image, ordered the moment the hub holds
    // as it was taken: a bookmark of its own, none with the backup's GUID,
    // and the backup taken by the machine's signature all the same.
    site.started_on_its_installation();
    site.root(&format!(
        "zfs list -H -t snapshot,bookmark -o name -r {POOL} | while read -r kept; do \
         zfs destroy \"$kept\" || exit 1; done && \
         test -z \"$(zfs list -H -t snapshot,bookmark -o name -r {POOL})\""
    ));
    let own = site.snapshotted();
    let (live, _) = Site::witnessed(&own);
    let bookmark = format!("{live}#{SNAPSHOT_PREFIX}{own}");
    assert!(site.guid(&bookmark).is_some(), "{}", site.held());
    let said = site.published(&later, 2);
    assert_eq!(
        said.matches(&starting(&later.version)).count(),
        2,
        "started more often than the order's one restart:\n{said}"
    );
    assert_eq!(site.witness().as_deref(), Some(BACKED_UP_WITNESS));
    assert!(site.signed(&backed_up), "{}", site.held());
    let aside = site.kept_aside();
    assert!(
        aside
            .iter()
            .any(|line| line.contains(&format!("#{SNAPSHOT_PREFIX}{own}\t"))),
        "the dataset that took its own snapshot is not kept aside with its bookmark: {aside:?}"
    );
}

#[test]
fn a_machine_installed_anew_opens_no_backup_of_the_installation_before_and_changes_nothing() {
    // The site: the hub and `files` -- and `files` started anew, whose memory
    // is held as it starts while the one before it, powered off, is let go
    // of only once it stands in its place: three at once.
    let _machines = qemu::declared(Machines::of(3, MEMORY, Display::OF_A_MACHINE));
    // Requirement: D-20261224-0120 (the key of a machine's pools is its
    // installation's own, made by atomos Setup, on every way its vault
    // opens), Q-454, Q-300; the coordinator's ruling of 2026-12-29: until
    // the escrow of every key (47-keyescrow, roadmap M10.16), a machine
    // installed anew does not open the backups of the installation before
    // it. Technique: state transition on a disk made anew around the image
    // its order travels with. Oracle: docs/modules/backup.md -- the order's
    // fetch takes the backup, its check cannot load the backup's key with
    // this installation's and fails before anything is marked: the machine
    // starts once, nothing is put in place or kept aside, and what its pool
    // holds stays as its first start made it.
    let at = workspace();
    let (mut site, backed_up) = Site::backed_up(&at);
    let anew = site.ordered(&site.first(), "anew", &["--at", &backed_up]);
    let said = site.started_anew(&anew, 1);
    assert_eq!(
        said.matches(&starting(&anew.version)).count(),
        1,
        "started again for an order whose backup it cannot open:\n{said}"
    );
    assert_eq!(
        site.fetched_and_checked(),
        ("success".to_owned(), "exit-code".to_owned())
    );
    // ZFS's own words, which `zfs load-key` writes on its standard error
    // and the journal keeps at the stream's level, until the refusal is
    // said in the restore's at the error level (the first piece of
    // 47-keyescrow).
    let refused = site.said(&order_check_unit(POOL), "debug");
    assert!(
        refused.contains("Incorrect key provided"),
        "the check did not refuse the backup for its key: {refused:?}"
    );
    assert_eq!(site.restart_condition(), NOTHING_MARKED);
    assert_eq!(site.witness(), None, "{}", site.held());
    assert_eq!(site.kept_aside(), Vec::<String>::new(), "{}", site.held());
}

/// Ten years, in seconds: how far ahead the clock that names one snapshot
/// stands.
const DECADE: u64 = 3652 * 86_400;

/// The snapshot unit of [`POOL`], and the unit it starts first.
const SNAPSHOTTING: [&str; 2] = [
    "atomos-backup-snapshot-data.service",
    "atomos-backup-mark-data.service",
];

/// `files`' wall clock set to `seconds` by root, and its pool snapshotted
/// once by its unit, let start afresh: what the unit said in this boot --
/// read again each second for half a minute at most until it holds its line
/// of the newest snapshot's name, which journald may take in after the
/// unit ended -- and the moment of the newest snapshot of the witness's
/// dataset, by the order ZFS took them in.
fn taken_by_the_clock_at(site: &Site, seconds: u64) -> (String, String) {
    let [unit, marking] = SNAPSHOTTING;
    let said = site.root(&format!(
        "date --utc --set=@{seconds} >/dev/null && systemctl reset-failed {unit} {marking} && \
         systemctl start {unit}; newest=$(zfs list -H -o name -t snapshot -s createtxg -d 1 \
         {POOL}/srv | tail -n 1); for _ in $(seq 30); do said=$(journalctl -b -q --no-pager -o \
         cat _SYSTEMD_UNIT={unit}); case $said in *\"@${{newest#*@}} by a clock\"*) break ;; \
         esac; sleep 1; done; printf '%s\\n\\n%s\\n' \"$said\" \"$newest\""
    ));
    let newest = said
        .lines()
        .last()
        .and_then(|line| line.strip_prefix(&format!("{POOL}/srv@{SNAPSHOT_PREFIX}")))
        .unwrap_or_else(|| panic!("a snapshot of the backup's: {said}"))
        .to_owned();
    (said, newest)
}

#[test]
fn a_snapshot_named_ten_years_ahead_stops_no_later_backup_and_is_never_the_newest() {
    // The site: `files` and the hub -- and the hub started anew twice, whose
    // memory is held as it starts while the one before it, powered off, is
    // let go of only once it stands in its place: three at once.
    let _machines = qemu::declared(Machines::of(3, MEMORY, Display::OF_A_MACHINE));
    // Verifies: REQ-BACKUP-194, REQ-BACKUP-196, REQ-BACKUP-197,
    // REQ-BACKUP-198, REQ-BACKUP-201 on real ZFS and sshd (attack-r2-1,
    // 2026-12-29; the coordinator's ruling 2 of 2026-12-29 on the review).
    // Technique: fault injection of the clocks -- `files`' wall clock set
    // ten years ahead by root for one snapshot, then back; the hub, `keeper`,
    // started with its real-time clock ten years ahead and no time source as
    // it pulls both, then started again with a time it trusts. Oracle: the
    // order ZFS took them in, never their names: the hub receives the one
    // named back after the one named ahead, marks both unjudged and warns of
    // nothing while it trusts no time; its first trusted pull warns of the
    // name ahead once, in its own journal, and the next not again -- the mark
    // taken away; the machine's fetch of `newest` brings back the one it took
    // last with no word of a moment the hub withholds; the snapshot unit says
    // the names were given by a clock the time service does not trust. What
    // would break it: the pull taking what is named after the hub's newest
    // -- nothing, once the name ten years ahead is its newest -- the fetch
    // the latest name, and a mark the hub's delegation cannot set or take
    // away, which ends the pull.
    let at = workspace();
    let (mut site, _) = Site::backed_up(&at);
    let now: u64 = site
        .root("date +%s")
        .trim()
        .parse()
        .expect("the machine's clock in seconds");
    let (said, ahead) = taken_by_the_clock_at(&site, now + DECADE);
    // Named a few seconds on, which the hub's trusted time has passed by the
    // time it judges it, two starts of the hub later.
    let (later, named_back) = taken_by_the_clock_at(&site, now + 5);
    assert!(
        named_back < ahead,
        "the snapshot taken last is not named before the one named ahead: {ahead} {named_back}"
    );
    for (snapshot, said) in [(&ahead, &said), (&named_back, &later)] {
        assert!(
            said.contains(&format!(
                "the datasets of {POOL} are named @{SNAPSHOT_PREFIX}{snapshot} by a clock the time \
                 service does not trust"
            )),
            "{said}"
        );
    }
    let pull = pull_unit(FILES);
    let warned = |snapshot: &str| {
        format!("{FILES} took {POOL}/srv@{SNAPSHOT_PREFIX}{snapshot} under a name later than")
    };
    let received = format!("the dataset {POOL}/srv of {FILES} is backed up as of");
    // The hub with no time to trust: both received, no name judged.
    let ahead_clock =
        as_the_clock_starts(std::time::SystemTime::now() + std::time::Duration::from_secs(DECADE));
    site.keeper_restarted("untrusted", (Some(&ahead_clock), true));
    site.pulled();
    let said = site.hub_said(&pull, |said| {
        said.contains(&format!("{received} {SNAPSHOT_PREFIX}{named_back}"))
    });
    assert!(
        said.contains(&format!("{received} {SNAPSHOT_PREFIX}{ahead}"))
            && said.contains(&format!("{received} {SNAPSHOT_PREFIX}{named_back}"))
            && !said.contains("stood ahead"),
        "{said}"
    );
    // The hub with a time it trusts: its first pull that trusts it judges
    // what it marked, and warns of the name ahead once; the next not again.
    site.keeper_restarted("trusted", (None, false));
    let mut said = String::new();
    // The time service may trust its time only after the start's own pull:
    // asked again until a pull judges.
    for _ in 0..4 {
        site.pulled();
        said = site.hub_said(&pull, |said| said.contains(&warned(&ahead)));
        if said.contains(&warned(&ahead)) {
            break;
        }
    }
    assert!(
        said.lines()
            .any(|line| line.starts_with(&warned(&ahead))
                && line.contains("the time this hub trusts")),
        "the hub's trusted pull did not judge the name ahead:\n{said}"
    );
    let pulls = said.matches("its newest already").count();
    site.pulled();
    let said = site.hub_said(&pull, |said| {
        said.matches("its newest already").count() > pulls
    });
    assert!(
        said.matches("its newest already").count() > pulls
            && said.matches(&warned(&ahead)).count() == 1
            && !said.contains(&warned(&named_back)),
        "{said}"
    );
    let fetch = fetch_unit(POOL);
    // Its own lines, after the journal's cursor before it -- the site's
    // fetches as it was backed up said theirs -- its warnings, where it
    // says any, before its last line, awaited: journald may take that in
    // after the unit ended.
    let fetched = site.root(&format!(
        "cursor=$(journalctl -n 0 --show-cursor --quiet | sed -n 's/^-- cursor: //p'); systemctl \
         start {fetch}; zfs get -H -o value -s local {MOMENT} {POOL}/{STAGING}; for _ in \
         $(seq 30); do said=$(journalctl -q --no-pager -o cat --after-cursor=\"$cursor\" \
         _SYSTEMD_UNIT={fetch}); case $said in *'are fetched from the hub as of'*) break ;; \
         esac; sleep 1; done; printf '%s\\n' \"$said\"; systemctl start {}",
        release_unit(POOL)
    ));
    assert_eq!(
        fetched.lines().next(),
        Some(format!("{SNAPSHOT_PREFIX}{named_back}").as_str()),
        "the fetch did not bring back the snapshot the machine took last:\n{fetched}"
    );
    assert!(
        fetched.contains(&format!("are fetched from the hub as of {named_back}"))
            && !fetched.contains("which this machine took later")
            && !fetched.contains("unconfirmed"),
        "{fetched}"
    );
}

/// Where the test lays the restore's check as it writes it, beside the two
/// pipes its stop is placed by: `mounted`, which the check writes once its
/// first snapshot is mounted, and `held`, which it then waits to read and
/// nobody writes.
const CUT: &str = "/run/atomos-check-cut";

/// The check's program as the image carries it, a wait for its stop
/// written right after its first mount: it says so through [`CUT`]'s
/// `mounted`, and waits on its `held` -- which nobody writes -- until it
/// is stopped, or for a scenario's time at most, after which it fails.
fn stopped_while_mounted(program: &str) -> String {
    let mounted = "    mounted=$at\n";
    let limit = Timeout::Scenario.duration().as_secs();
    assert_eq!(program.matches(mounted).count(), 1, "{program}");
    program.replacen(
        mounted,
        &format!(
            "{mounted}    echo mounted > {CUT}/mounted\n    timeout {limit} cat {CUT}/held \
             >/dev/null\n"
        ),
        1,
    )
}

/// The check's program as the image carries it without its first step,
/// the letting go of what a check cut short left loaded
/// ([`UNLOADED_FIRST`]).
fn without_the_first_unload(program: &str) -> String {
    let first = format!("{UNLOADED_FIRST}\n");
    assert_eq!(program.matches(&first).count(), 1, "{program}");
    program.replacen(&first, "", 1)
}

/// The check of what a fetch left below [`POOL`]'s staging, as `files`
/// runs it by its unit ([`check_unit`]): the image's program, or one the
/// test lays in its place by a drop-in of the unit.
struct Checked<'a> {
    /// The site, `files` among it.
    site: &'a Site,
    /// The check's unit.
    unit: String,
    /// The staging, `<pool>/atomos-restore`.
    staging: String,
    /// The drop-in that runs the program the test lays.
    drop_in: String,
    /// The check's program as the image carries it.
    own: String,
}

impl<'a> Checked<'a> {
    /// The check of `site`, its program read from the image.
    fn of(site: &'a Site) -> Self {
        let unit = check_unit(POOL);
        Self {
            drop_in: format!("/run/systemd/system/{unit}.d/atomos-check-cut.conf"),
            unit,
            staging: format!("{POOL}/{STAGING}"),
            own: site.root(&format!("cat {CHECK_PROGRAM}")),
            site,
        }
    }

    /// `program` run by the check's unit in the place of the image's.
    fn laid(&self, program: &str) {
        let directory = self.drop_in.rsplit_once('/').map_or("", |(at, _)| at);
        self.site.root(&format!("mkdir -p {CUT} {directory}"));
        self.site
            .written(&format!("{CUT}/check-a-restore"), program);
        self.site.root(&format!(
            "printf '[Service]\\nExecStart=\\nExecStart=/bin/sh {CUT}/check-a-restore {POOL} \
             asked\\n' > {} && systemctl daemon-reload",
            self.drop_in
        ));
    }

    /// The image's program run by the check's unit again.
    fn as_the_image_carries_it(&self) {
        self.site.root(&format!(
            "rm -f {} && systemctl daemon-reload",
            self.drop_in
        ));
    }

    /// The datasets below the staging whose key is loaded: each an
    /// encryption root's.
    fn loaded(&self) -> Vec<String> {
        self.site
            .root(&format!(
                "zfs list -H -o name,encryptionroot,keystatus -t filesystem -r {}",
                self.staging
            ))
            .lines()
            .filter_map(|line| {
                let mut columns = line.split('\t');
                let (name, root, status) = (columns.next()?, columns.next()?, columns.next()?);
                (name == root && status == "available").then(|| name.to_owned())
            })
            .collect()
    }

    /// The image's check started by its unit and stopped once its first
    /// snapshot is mounted: what it mounted seen in its own mount namespace
    /// and not in the machine's, root's own unload of that key refused while
    /// it stands, and the check ended by the stop's `SIGKILL`, the key left
    /// loaded -- killed as systemd records it, or, where Debian's systemd
    /// 257 took the check's program for none of its children, as systemd's
    /// journal names the kill, the process gone
    /// ([`UnitStop::ended`], roadmap M24.79). The dataset it had
    /// mounted.
    fn stopped_while_mounted(&self) -> String {
        let (unit, staging) = (&self.unit, &self.staging);
        let limit = Timeout::Scenario.duration().as_secs();
        self.laid(&stopped_while_mounted(&self.own));
        let said = self.site.root(&format!(
            "rm -f {CUT}/mounted {CUT}/held && mkfifo {CUT}/mounted {CUT}/held && \
             cursor=$({}) && systemctl start --no-block {unit} && \
             {{ timeout {limit} cat {CUT}/mounted || \
             {{ journalctl -b -q --no-pager -o cat -u {unit}; exit 1; }}; }} && \
             pid=$(systemctl show -P MainPID {unit}) && \
             echo \"own=$(grep -cF ' - zfs {staging}/' /proc/$pid/mountinfo)\" && \
             echo \"machine=$(grep -cF ' - zfs {staging}/' /proc/1/mountinfo)\" && \
             dataset=$(sed -n 's|.* - zfs \\({staging}/[^@]*\\)@.*|\\1|p' /proc/$pid/mountinfo) && \
             echo \"dataset=$dataset\" && {{ refused=$(zfs unload-key \"$dataset\" 2>&1); \
             echo \"unload=$? $refused\"; }} && systemctl stop {unit} && \
             if test -e /proc/$pid; then echo gone=no; else echo gone=yes; fi && \
             systemctl show -p KillSignal -p ExecMainCode -p ExecMainStatus {unit} && \
             journalctl --sync && journalctl --quiet --no-pager --output=cat --unit={unit} \
             --after-cursor=\"$cursor\"",
            reading::cursor()
        ));
        self.site.kept("the check stopped while mounted", &said);
        assert_eq!(value_of(&said, "own"), "1", "{said}");
        assert_eq!(value_of(&said, "machine"), "0", "{said}");
        let dataset = value_of(&said, "dataset");
        assert!(dataset.starts_with(&format!("{staging}/")), "{said}");
        let unload = value_of(&said, "unload");
        assert!(
            !unload.starts_with("0 ") && unload.contains("is busy"),
            "root let the key of {dataset} go while the check had it mounted: {said}"
        );
        // Stopped by SIGKILL, the unit's stop, the key it loaded left so:
        // killed as systemd records it (CLD_KILLED, 9), or as its journal
        // names the kill of a program it took for none of its children.
        assert_eq!(value_of(&said, "KillSignal"), "9", "{said}");
        let ended = UnitStop {
            exit: Some((
                value_of(&said, "ExecMainCode"),
                value_of(&said, "ExecMainStatus"),
            )),
            gone: Some(value_of(&said, "gone") == "yes"),
            ..UnitStop::of(unit, "sh", &said)
        }
        .ended(None);
        assert_eq!(ended, Ended::Killed, "{said}");
        assert_eq!(self.loaded(), [dataset], "{}", self.site.held());
        dataset.to_owned()
    }

    /// The check started by its unit, `then` run after it, with `$cursor`
    /// where the journal ended before it started: what `then` said.
    fn started(&self, then: &str) -> String {
        self.site.root(&format!(
            "cursor=$({}) && systemctl start {} && {then}",
            reading::cursor(),
            self.unit
        ))
    }

    /// The check started by its unit and failing, `then` run after it, with
    /// `$cursor` where the journal ended before it started: what `then`
    /// said.
    fn refused(&self, then: &str) -> String {
        self.site.root(&format!(
            "cursor=$({}) && if systemctl start {unit}; then echo '{unit} passed'; exit 1; fi \
             && {then}",
            reading::cursor(),
            unit = self.unit
        ))
    }

    /// A command that holds where the check's own lines after `$cursor`
    /// hold `line`, read again for [`reading::LATE`] seconds at most.
    fn says(&self, line: &str) -> String {
        reading::says(&self.after(), &[&quoted(line)], reading::LATE)
    }

    /// A command that prints the check's own lines after `$cursor`.
    fn read(&self) -> String {
        reading::read(&self.after())
    }

    /// The check's own lines after `$cursor`, as `journalctl` asks them.
    fn after(&self) -> String {
        format!(
            "--quiet --output=cat _SYSTEMD_UNIT={} --after-cursor=\"$cursor\"",
            self.unit
        )
    }
}

#[test]
fn a_check_stopped_while_its_snapshot_is_mounted_leaves_no_key_that_stops_the_next() {
    // The site: the hub and `files` beside it, `files` never started anew.
    let _machines = qemu::declared(Machines::of(2, MEMORY, Display::OF_A_MACHINE));
    // Requirement: a check of what a restore fetched never stays stopped by
    // one cut short (docs/modules/backup.md, "A key loaded while a check
    // reads"): its unit's stop is SIGKILL (its program is the first
    // process of a PID namespace of its own; whether systemd records the
    // kill or, Debian's 257 taking the program for none of its children,
    // only names it, roadmap M24.79), which runs no trap, so the
    // key of what it read stays loaded; the next check lets go of every key
    // loaded below the staging before it loads one, and what it mounted
    // ended with its mount namespace. Technique: fault injection on real
    // ZFS, under the check's own unit -- its confinement, its mount
    // namespace and its key: the image's own check program, laid by a
    // drop-in of the unit, a wait written right after its first mount,
    // stopped there by `systemctl stop`, the stop landing at the same place
    // every run. The breaker: the image's program without its first step,
    // run after the same stop. Oracle: OpenZFS itself, which refuses to let
    // a key go while a mount of its dataset stands ("is busy") and to load
    // a key loaded already ("Key already loaded").
    let at = workspace();
    let (site, _) = Site::backed_up(&at);
    // What the hub holds of the pool, fetched below the staging by the
    // fetch's own unit.
    site.root(&format!("systemctl start {}", fetch_unit(POOL)));
    let check = Checked::of(&site);

    // The next check, the image's own, lets go of the key first -- which
    // OpenZFS does, as nothing mounts the dataset any more -- reads every
    // dataset whole, and leaves no key loaded.
    let dataset = check.stopped_while_mounted();
    check.as_the_image_carries_it();
    let said = check.started(&format!(
        "{} && {} && {}",
        check.says(&format!(
            "the key of {dataset}, loaded before this check began, is let go of"
        )),
        check.says(READ_WHOLE),
        check.read()
    ));
    site.kept("the check after the stop", &said);
    assert_eq!(check.loaded(), Vec::<String>::new(), "{}", site.held());

    // The breaker: the same stop, then the image's program without its
    // first step, which fails at its load, as OpenZFS loads no key twice.
    let dataset = check.stopped_while_mounted();
    check.laid(&without_the_first_unload(&check.own));
    let said = check.refused(&format!(
        "{} && {}",
        check.says(&format!("Key already loaded for '{dataset}'")),
        check.read()
    ));
    site.kept("the check without its first step", &said);
    assert!(!said.contains(READ_WHOLE), "{said}");

    // Mended: the image's own check again, which leaves no key loaded;
    // then what the fetch left taken away by its release.
    check.as_the_image_carries_it();
    check.started(&check.says(READ_WHOLE));
    assert_eq!(check.loaded(), Vec::<String>::new(), "{}", site.held());
    site.root(&format!(
        "systemctl start {} && rm -rf {CUT}",
        release_unit(POOL)
    ));
}

/// ZFS's device said left open on both machines in what the test was
/// `said`: the warning `zfs-device-open` by every command, and each
/// machine's report telling the claim of its mode, `storage:zfs_device`,
/// as not built when it was first answered -- exactly once on each of the
/// two, and so on both -- as `- <claim> [<origin>] <n> of <m>: not built:
/// <why>`, its why naming 00-backupzfsright.
///
/// # Panics
///
/// Where it was not said so.
fn zfs_s_device_said_open_on_both(said: &str) {
    assert!(said.contains("warning[zfs-device-open]: "), "{said}");
    let told = told_when_first_answered(said, "storage:zfs_device");
    assert_eq!(
        told.len(),
        2,
        "storage:zfs_device was not first told once by each machine:\n{said}"
    );
    for line in told {
        assert!(
            line.contains("not built: the backup's accounts act on the pools as themselves")
                && line.contains("(00-backupzfsright, zfs-device-open)"),
            "{line}"
        );
    }
}
