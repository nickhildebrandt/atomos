// SPDX-License-Identifier: Apache-2.0

//! Q-454 on real ZFS and a real sshd at both ends: a hub, `keeper`, pulls
//! the machine beside it, `files`, raw, and `files` restores from it read
//! whole -- each tested with the other booted beside it. And Q-300 across
//! a machine's starts (M10.43): a restore order the next image of `files`
//! carries, published to it or laid with it on a disk made anew, carried
//! out against the real hub -- and carried out exactly once where a stop
//! cut it around its record. And ZFS's device left open on both, said,
//! while the backup's accounts open it as themselves (roadmap M19.76).
//! And what the hub holds made once and kept (M19.73): the generation
//! before a break kept whole until a person lets it age out, and a
//! machine's part of its tree, lost, never made anew.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_backup_moment::SNAPSHOT_PREFIX;
use atomos_backup_moment::keeping::{
    MARKED, MOMENT, MOMENT_MARKER, ORDERED, ORDERS, READ_WHOLE, REFUSED, RESTORED, STAGING,
};
use atomos_config::expectations::{quoted, reading};
use atomos_config::schema::backup::{
    DELEGATION_UNIT, REPLACED, RESTORE_ACCOUNT, check_unit, fetch_unit, marker_directory,
    order_check_unit, order_checked_target, order_fetch_unit, order_restart_unit, pull_unit,
    release_unit, restore_unit, room_unit, snapshot_unit,
};
use atomos_config::schema::journal;
use atomos_config::schema::storage::key_unit;
use atomos_journal::message::backup::RESTORE_CHECKED_FOR_ORDER;
use atomos_journal::message::pools::POOL_ACT_FAILED;
use atomos_modules::backup::programs::{FETCH_PROGRAM, RESTORE_PROGRAM};
use atomos_pools_model::room::{FOR_SNAPSHOTS, READ, Read, STRUCK};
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
use crate::acceptance::hub_held::{
    holds_the_pull_of_a_machine_whose_tree_its_hub_lost,
    keeps_an_earlier_generation_whole_until_its_break_is_decided,
};
use crate::acceptance::projects::{BACKED_UP, BACKED_UP_ROUTER, with_its_vault};
use crate::acceptance::restored::{
    BACKED_UP_WITNESS, CHANGED_WITNESS, Condition, FILES, MEMORY, NEVER_TAKEN, POOL, Site, Stop,
    finished_at, own_lines,
};
use crate::acceptance::slots::starting;
use crate::acceptance::stop_ends::{Ended, UnitStop};
use crate::acceptance::vaulted::PASSPHRASE;
use crate::clocked::as_the_clock_starts;
use crate::common::fixtures::edited;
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

/// The project's machine `files` with four datasets more: seven of the
/// pool's key, and the journal's, so that a pull and a fetch ask for more
/// than the five connections the firewall lets one client start at once,
/// over the one each makes.
fn backing_up_more(project: &Path) {
    let configured = project.join("files.atomos.yaml");
    let fixture = std::fs::read_to_string(&configured).expect("the machine's file");
    let more = ["minutes", "drawings", "letters", "plans"]
        .map(|name| format!("      - name: {name}\n        path: /var/lib/{name}\n"))
        .concat();
    let ledger = "      - name: ledger\n        path: /var/lib/ledger\n";
    std::fs::write(
        &configured,
        edited(&fixture, ledger, &format!("{ledger}{more}")),
    )
    .expect("the machine's file, with more datasets");
}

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
    backing_up_more(&project);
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
        ("backup:room/data", 1),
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
        ("backup:room/data", &["are bounded by no quota of its root"]),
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

/// Verifies: REQ-BACKUP-214, REQ-BUILD-794. Technique: scenario -- each
/// machine tested with the other booted beside it, the hub pulling the
/// router on its own clock as the test goes on. Oracle: the claims, asked
/// on each machine: the router's endpoint answers, its pool is
/// snapshotted, and the hub pulled it and holds, current, each dataset it
/// lists -- the journal's.
///
/// A machine whose pool holds no dataset of the pool's own key starts its
/// backup, and the build refuses a unit that needs one its image does not
/// hold, on the form of the studio's router (assurance-r14-1): `router`
/// provides the network its hub, `keeper`, stands on, and keeps its state
/// on an encrypted pool of the early key's datasets alone, so that it has
/// no unit that loads a key of the pool's own -- whose need, on develop
/// d2e9486d5de0, failed its backup's delegation, endpoint and snapshots
/// ("Unit atomos-pool-key-state.service not found") and refused the hub's
/// pull ("port 2022: Connection refused").
#[test]
fn a_hub_pulls_a_router_whose_pool_holds_the_early_key_s_datasets_alone() {
    // The hub, which runs the plane, and the router it pulls, held to no
    // floor, each tested with the other beside it, and the prober.
    let _machines = qemu::declared(
        Machines::of(1, THE_PLANE_S, Display::OF_A_MACHINE)
            .and(Machines::of(1, image_at_most(), Display::OF_A_MACHINE))
            .and(prober()),
    );
    let at = workspace();
    let project = with_its_vault(
        BACKED_UP_ROUTER,
        &[
            "atomos.project.yaml",
            "keeper.atomos.yaml",
            "router.atomos.yaml",
        ],
        &at.join("backed-up-router"),
    );
    let (said, passed) = atomos_test_told(
        &project,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
            "--parallel",
            "1",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    for (claim, times) in [
        // Each machine's own endpoint.
        ("backup:endpoint", 2),
        // The hub's, on `keeper`.
        ("backup:pulled/router", 1),
        ("backup:current/router", 1),
        // The router's.
        ("backup:snapshotted/state", 1),
    ] {
        assert_eq!(
            held_when_first_told(&said, claim),
            times,
            "{claim}:\n{said}"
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
    // The pool sends its declared datasets and the journal's (the
    // coordinator's K7 (a), D-20261230-0806-14) -- no place of the
    // machine's own state and not the device vault, which `files` keeps on
    // the same pool -- and the hub's claim that its backups are current
    // held, judging each of them and holding nothing else: a line of each
    // dataset listed, none of a dataset kept.
    let sent = site.sent();
    let declared = DATASETS.iter().map(|(name, _)| format!("{POOL}/{name}"));
    assert_eq!(
        sent,
        declared
            .chain([format!("{POOL}/{}", journal::DATASET)])
            .collect::<BTreeSet<_>>()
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
/// and the check checked it for the order `order` and said, in its
/// catalogued entry, each of [`DATASETS`] is put in place as the machine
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
            "[{}] the backups of {POOL} as of {backed_up} are fetched and checked for the \
             restore {order}: {} put in place as the machine starts again",
            RESTORE_CHECKED_FOR_ORDER.id,
            DATASETS.map(|(name, _)| name).join(", ")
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
    // record -- the mark and the records of what is in place taken away
    // already, and nothing recorded. The image's restore, run again as it
    // is, waits for a check each time; a start would run the order's fetch
    // and check, and restart the machine once more, which the model tests
    // follow.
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
    // The coordinator's ruling of 2026-12-30 on simpler-r16's finding 3: no
    // deposit on the machine until the list's writer (roadmap M10.46) takes
    // it to the hub -- the image of a machine a hub backs up carries the
    // backup key's public half, and nothing of its pool keeps a deposit,
    // which a stolen disk would carry unencrypted.
    let (carried, kept) = site.deposits_kept();
    assert!(
        carried.starts_with("ssh-ed25519 "),
        "the image carries no public half of the project's backup key: {carried:?}"
    );
    assert_eq!(kept, Vec::<String>::new(), "a deposit kept on the pool");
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
    // The check's own refusal of each dataset, at the error level, for the
    // key the kernel refused (`EACCES` of `lzc_load_key()`).
    let refused = site.refused(&order_check_unit(POOL));
    for (name, _) in DATASETS {
        assert!(
            refused.contains(&format!(
                "the pool's key does not open what was fetched of {POOL}/{name}"
            )),
            "the check did not refuse {POOL}/{name} for its key: {refused:?}"
        );
    }
    assert_eq!(site.restart_condition(), NOTHING_MARKED);
    assert_eq!(site.witness(), None, "{}", site.held());
    assert_eq!(site.kept_aside(), Vec::<String>::new(), "{}", site.held());
}

/// The datasets of `files`' pool, each by its name below [`POOL`] and where
/// it is mounted: the three a restore puts back, as its project lists them.
const DATASETS: [(&str, &str); 3] = [
    ("srv", "/srv"),
    ("notes", "/var/lib/notes"),
    ("ledger", "/var/lib/ledger"),
];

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

/// How a command runs as the account each dataset's service runs as here:
/// one of no power (65534), which owns its dataset's root, as a service owns
/// the dataset mounted at its own path (decision 0094).
const AS_SERVICE: &str = "setpriv --reuid=65534 --regid=65534 --clear-groups --";

/// The largest size a file may be given on Linux, `MAX_LFS_FILESIZE` of a
/// 64-bit kernel: `i64::MAX` bytes.
const MAX_LFS_FILESIZE: i64 = i64::MAX;

/// Each dataset's root given to its service's account, as a service owns
/// the dataset mounted at its own path.
fn owned_by_their_services(site: &Site) {
    for (_, path) in DATASETS {
        site.root(&format!("chown 65534:65534 {path}"));
    }
}

/// What each dataset's service does to the moment marker's directory, at
/// `step`: renames it, replaces the marker in it, puts a file of its own
/// beside it, writes into the marker, and takes it away -- each refused,
/// and the directory and its marker standing as they were.
fn the_marker_stands(site: &Site, step: &str) {
    let mut script = Vec::new();
    for (_, path) in DATASETS {
        let directory = marker_directory(path);
        let marker = format!("{path}/{MOMENT_MARKER}");
        for (attempt, command) in [
            ("rename", format!("mv -T {directory} {path}/moved")),
            ("replace", format!("ln -sfn /etc/hostname {marker}")),
            ("beside", format!("touch {directory}/beside")),
            ("fill", format!("sh -c 'printf x >> {marker}'")),
            ("remove", format!("rm -rf {directory}")),
        ] {
            script.push(format!(
                "said=$({AS_SERVICE} {command} 2>&1); echo \"{path} {attempt}=$? $said\"; "
            ));
        }
        script.push(format!(
            "if [ -d {directory} ] && [ ! -L {directory} ] && [ -f {marker} ] && [ ! -L {marker} ] \
             && [ ! -e {path}/moved ] && [ ! -e {directory}/beside ]; then echo \"{path} \
             stands=yes\"; else echo \"{path} stands=no\"; ls -la {path} {directory}; fi; "
        ));
    }
    let said = site.root(&script.concat());
    site.kept(&format!("the marker's directory, {step}"), &said);
    for (_, path) in DATASETS {
        // Renaming it and taking it away, which its owning the dataset's
        // root would let it do, are refused by the directory's immutability
        // (EPERM); what is done in it, by its being root's (EACCES), which
        // the kernel asks first.
        for (attempt, refused) in [
            ("rename", "Operation not permitted"),
            ("replace", "Permission denied"),
            ("beside", "Permission denied"),
            ("fill", "Permission denied"),
            ("remove", "Operation not permitted"),
        ] {
            let ended = value_of(&said, &format!("{path} {attempt}"));
            assert!(
                !ended.starts_with("0 ") && ended.contains(refused),
                "{step}: the service of {path} was not refused the {attempt} of its marker's \
                 directory for \"{refused}\": {said}"
            );
        }
        assert_eq!(
            value_of(&said, &format!("{path} stands")),
            "yes",
            "{step}: {said}"
        );
    }
}

/// The newest snapshot of the witness's dataset, by its name's moment,
/// prefix and all: `atomos-<moment>`.
fn newest_moment(site: &Site) -> String {
    let newest = site.root(&format!(
        "zfs list -H -o name -t snapshot -s createtxg -d 1 {POOL}/srv | tail -n 1"
    ));
    newest
        .trim()
        .strip_prefix(&format!("{POOL}/srv@"))
        .unwrap_or_else(|| panic!("a snapshot of {POOL}/srv: {newest}"))
        .to_owned()
}

/// The check started by its unit, asked by a person: how it ended
/// (`check=passed` or `check=failed`), how long it took (`took=<s>`), and
/// its own lines.
fn checked_now(site: &Site) -> String {
    let unit = check_unit(POOL);
    site.root(&format!(
        "cursor=$({cursor}) && started=$(date +%s) && if systemctl start {unit}; then echo \
         check=passed; else echo check=failed; fi && echo \"took=$(( $(date +%s) - started ))\" \
         && journalctl --sync && {read}",
        cursor = reading::cursor(),
        read = reading::read(&format!(
            "--quiet --output=cat _SYSTEMD_UNIT={unit} --after-cursor=\"$cursor\""
        )),
    ))
}

/// The line the check said of the dataset `name` read whole, if it said
/// one -- after its message's name in brackets, as the check writes its
/// journal to its unit's stream.
fn read_whole<'a>(said: &'a str, name: &str) -> Option<&'a str> {
    said.lines().find(|line| {
        line.contains(&format!("the dataset {name} of {POOL} restores as of "))
            && line.contains(READ_WHOLE)
    })
}

/// The bytes of data the check said it read of the dataset `name`.
fn bytes_read(said: &str, name: &str) -> u64 {
    let line = read_whole(said, name).unwrap_or_else(|| panic!("{name} read whole: {said}"));
    line.split_once(" files read whole, ")
        .and_then(|(_, after)| after.split_once(" bytes of data"))
        .and_then(|(bytes, _)| bytes.parse().ok())
        .unwrap_or_else(|| panic!("the bytes read of {name}: {line}"))
}

/// Which block of a dataset [`with_a_block_altered`] alters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Altered {
    /// A file's data: the largest `DRR_WRITE`.
    Data,
    /// What a file holds beside its data that does not fit its dnode -- a
    /// long link's target, an extended attribute where `xattr=sa` -- in
    /// a system-attribute spill block: the largest `DRR_SPILL`.
    Spill,
}

/// A raw send stream of OpenZFS (`zfs send -w`, one dataset's, `DRR_BEGIN`
/// to `DRR_END`) with one byte turned in the middle of the payload of its
/// largest record of the kind `altered` -- encrypted data of a file, or a
/// spill block -- and every checksum the stream carries written anew over
/// what it now holds: each record's running Fletcher-4 and `DRR_END`'s of
/// the whole, as `dump_record()` of OpenZFS's `dmu_send.c` writes them.
/// What a hub without the key can make of a backup: a stream `zfs
/// receive` takes as whole, whose block only a keyed read finds altered,
/// its MAC no longer holding.
fn with_a_block_altered(stream: &[u8], altered: Altered) -> Vec<u8> {
    /// `sizeof (dmu_replay_record_t)`.
    const RECORD: usize = 312;
    /// Where a record's own checksum begins: its last 32 bytes.
    const CHECKSUM: usize = RECORD - 32;
    const BEGIN: u32 = 0;
    const OBJECT: u32 = 1;
    const WRITE: u32 = 3;
    const END: u32 = 5;
    const SPILL: u32 = 7;
    const WRITE_EMBEDDED: u32 = 8;
    let word = |bytes: &[u8], at: usize| {
        u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
    };
    let long = |bytes: &[u8], at: usize| {
        u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
    };
    let rounded = |length: u32| u64::from(length.next_multiple_of(8));
    // The bytes that follow a record, as `dmu_recv.c` reads them by its
    // type (`DRR_*_PAYLOAD_SIZE` of `zfs_ioctl.h`): the begin's list by
    // `drr_payloadlen`; an object's bonus buffer, raw or rounded to 8; a
    // write's block, as compressed where it names a compression (raw, it
    // always does), else as large as it is logically; a spill block alike;
    // an embedded write's bytes rounded to 8; nothing after any other.
    let payload_of = |kind: u32, at: usize| -> u64 {
        match kind {
            BEGIN => u64::from(word(stream, at + 4)),
            OBJECT => match word(stream, at + 36) {
                0 => rounded(word(stream, at + 28)),
                raw => u64::from(raw),
            },
            WRITE if stream[at + 50] != 0 => long(stream, at + 96),
            WRITE => long(stream, at + 32),
            SPILL => match long(stream, at + 40) {
                0 => long(stream, at + 16),
                compressed => compressed,
            },
            WRITE_EMBEDDED => rounded(word(stream, at + 52)),
            _ => 0,
        }
    };
    // Each record: where it begins, its type, its payload's length.
    let mut records = Vec::new();
    let mut at = 0;
    while at < stream.len() {
        let kind = word(stream, at);
        let payload = usize::try_from(payload_of(kind, at)).expect("a payload's length");
        records.push((at, kind, payload));
        at += RECORD + payload;
        if kind == END {
            break;
        }
    }
    assert_eq!(at, stream.len(), "the stream does not end at its DRR_END");
    assert_eq!(records.first().map(|record| record.1), Some(BEGIN));
    let kind = match altered {
        Altered::Data => WRITE,
        Altered::Spill => SPILL,
    };
    let (block, _, length) = records
        .iter()
        .copied()
        .filter(|record| record.1 == kind)
        .max_by_key(|record| record.2)
        .unwrap_or_else(|| panic!("no record of {altered:?} in the stream"));
    let mut out = stream.to_vec();
    out[block + RECORD + length / 2] ^= 0xff;
    // Fletcher-4 over native 32-bit words, as
    // `fletcher_4_incremental_native()`.
    let mut sum = [0u64; 4];
    let add = |sum: &mut [u64; 4], bytes: &[u8]| {
        let (words, _) = bytes.as_chunks::<4>();
        for chunk in words {
            let word = u64::from(u32::from_le_bytes(*chunk));
            sum[0] = sum[0].wrapping_add(word);
            sum[1] = sum[1].wrapping_add(sum[0]);
            sum[2] = sum[2].wrapping_add(sum[1]);
            sum[3] = sum[3].wrapping_add(sum[2]);
        }
    };
    let written = |sum: &[u64; 4]| {
        sum.iter()
            .flat_map(|part| part.to_le_bytes())
            .collect::<Vec<_>>()
    };
    for (at, kind, payload) in records {
        if kind == END {
            // `drr_end.drr_checksum`: the whole stream before this record.
            out[at + 8..at + 40].copy_from_slice(&written(&sum));
        }
        add(&mut sum, &out[at..at + CHECKSUM]);
        if kind != BEGIN {
            out[at + CHECKSUM..at + RECORD].copy_from_slice(&written(&sum));
        }
        add(&mut sum, &out[at + CHECKSUM..at + RECORD]);
        add(&mut sum, &out[at + RECORD..at + RECORD + payload]);
    }
    out
}

#[test]
fn a_check_reads_only_what_is_allocated_and_refuses_one_dataset_alone_beside_two_whole_ones() {
    // The site: the hub and `files` beside it.
    let _machines = qemu::declared(Machines::of(2, MEMORY, Display::OF_A_MACHINE));
    // Requirement: the restore's check (docs/modules/backup.md, decision
    // 0058 as amended 2026-12-29): a keyed read of every allocated block,
    // holes passed over (SEEK_DATA, SEEK_HOLE), each dataset judged alone,
    // and a moment marker no account of a service's can rename, replace or
    // fill; attack-r5's proof turned round. Technique: fault injection on
    // real ZFS, by the account of no power each dataset's service runs as,
    // owning its dataset's root: a file of 1 PiB and one of
    // `MAX_LFS_FILESIZE`, both sparse; its dataset filled to its quota; its
    // marker's directory renamed, replaced, written into and taken away at
    // each step -- as the machine started, snapshotted, fetched, checked.
    // The breaker: a stream with one block altered and its checksums
    // written anew, which `zfs receive` takes, the check refusing it; and
    // the same of a spill block, a link's target (review finding 2).
    // Oracle: the kernel's refusals (`EPERM` for an immutable directory,
    // `EACCES` for a file of another account's), and the check's own
    // lines: the two whole datasets read whole within two minutes, the
    // bytes of data read far fewer than the files' sizes, the full one
    // refused alone for its marker, the altered one refused as not whole.
    let at = workspace();
    let (mut site, _) = Site::backed_up(&at);
    owned_by_their_services(&site);
    the_marker_stands(&site, "as the machine started");

    // The service of `srv` gives two files their sizes and writes nothing
    // into them, a file of 1 MiB of its own data -- the block the breaker
    // alters -- and a link whose target of 2999 bytes fits no dnode and
    // lies in a spill block, which the second breaker alters; the service
    // of `ledger` fills its dataset, held to a quota a little above what it
    // uses, until ZFS refuses it more.
    let (ledger, ledger_path) = (format!("{POOL}/{}", DATASETS[2].0), DATASETS[2].1);
    let planted = site.root(&format!(
        "mkdir -p /srv/service && chown 65534:65534 /srv/service && \
         {AS_SERVICE} truncate -s 1P /srv/service/peta && \
         {AS_SERVICE} truncate -s {MAX_LFS_FILESIZE} /srv/service/largest && \
         {AS_SERVICE} sh -c 'head -c 1048576 /dev/urandom > /srv/service/data' && \
         {AS_SERVICE} ln -s \"$(head -c 2970 /dev/zero | tr '\\0' x | fold -w 99 | tr '\\n' /)\" \
         /srv/service/link && echo \"target=$(readlink /srv/service/link | tr -d '\\n' | wc -c)\" && \
         used=$(zfs get -H -p -o value used {ledger}) && \
         zfs set quota=$(( used + 8 * 1048576 )) {ledger} && \
         {{ {AS_SERVICE} dd if=/dev/urandom of={ledger_path}/fill bs=65536 2>/dev/null; \
         {AS_SERVICE} dd if=/dev/urandom of={ledger_path}/more bs=512 2>/dev/null; \
         {AS_SERVICE} dd if=/dev/urandom of={ledger_path}/last bs=1 2>/dev/null; true; }} && \
         sync && echo \"sizes=$(stat -c %s /srv/service/peta /srv/service/largest | tr '\\n' ' ')\" \
         && echo \"srv-used=$(zfs get -H -p -o value used {POOL}/srv)\""
    ));
    site.kept("planted", &planted);
    assert_eq!(
        value_of(&planted, "sizes").trim(),
        format!("1125899906842624 {MAX_LFS_FILESIZE}"),
        "{planted}"
    );
    // Thirty names of 99 bytes and the 29 slashes between them.
    assert_eq!(value_of(&planted, "target"), "2999", "{planted}");

    // The pool snapshotted: every dataset at one moment, the full one's
    // marker refused alone -- said, and the snapshot unit failed for it.
    let snapshot = snapshot_unit(POOL);
    let said = site.root(&format!(
        "cursor=$({cursor}) && if systemctl start {snapshot}; then echo snapshot=passed; else \
         echo snapshot=failed; fi && journalctl --sync && {read}",
        cursor = reading::cursor(),
        read = reading::read(&format!(
            "--quiet --output=cat _SYSTEMD_UNIT={snapshot} --after-cursor=\"$cursor\""
        )),
    ));
    site.kept("snapshotted with ledger full", &said);
    assert_eq!(value_of(&said, "snapshot"), "failed", "{said}");
    assert!(
        said.contains(&format!("the moment marker of {ledger} cannot be written")),
        "{said}"
    );
    for (name, _) in &DATASETS[..2] {
        assert!(
            !said.contains(&format!("the moment marker of {POOL}/{name} cannot")),
            "{said}"
        );
    }
    let moment = newest_moment(&site);
    the_marker_stands(&site, "snapshotted");

    // Pulled by the hub, fetched back below the staging by the fetch's
    // own unit.
    site.pulled();
    let fetched = site.root(&format!(
        "systemctl start {} && zfs get -H -o value -s local {MOMENT} {POOL}/{STAGING}",
        fetch_unit(POOL)
    ));
    assert_eq!(fetched.trim(), moment, "{}", site.held());
    the_marker_stands(&site, "fetched");

    // The check: `srv` and `notes` read whole, `srv`'s holes passed over
    // -- fewer bytes of data read than the pool holds, against files of
    // 1 PiB and `MAX_LFS_FILESIZE` -- within two minutes, where attack-r5
    // held the check reading at 150 s; `ledger` refused alone for its
    // marker, which names the moment before or nothing.
    let said = checked_now(&site);
    site.kept("checked", &said);
    assert_eq!(value_of(&said, "check"), "failed", "{said}");
    let took: u64 = value_of(&said, "took").parse().expect("seconds");
    assert!(took < 120, "the check took {took} s: {said}");
    assert!(read_whole(&said, "notes").is_some(), "{said}");
    let read = bytes_read(&said, "srv");
    assert!(
        (1_048_576..1_073_741_824).contains(&read),
        "the check read {read} bytes of srv, whose data is 1 MiB and more: {said}"
    );
    assert!(read_whole(&said, "ledger").is_none(), "{said}");
    let refused = said
        .lines()
        .filter(|line| line.contains(&ledger))
        .collect::<Vec<_>>();
    assert!(
        refused
            .iter()
            .any(|line| line.contains("as a snapshot of another moment")
                || line.contains("without the moment marker")),
        "{ledger} was not refused for its marker: {said}"
    );
    the_marker_stands(&site, "checked");

    // The breakers: a block of `srv`'s file data altered in what the hub
    // sends back, and then its link's spill block.
    a_block_altered_in_the_stream_is_refused(&site, &moment, Altered::Data);
    a_block_altered_in_the_stream_is_refused(&site, &moment, Altered::Spill);
    site.root(&format!("systemctl start {}", release_unit(POOL)));
}

/// The breaker of the keyed read: what the hub holds of `srv` as of
/// `moment` sent back with one block of the kind `altered` changed and
/// every checksum of the stream written anew ([`with_a_block_altered`]) --
/// received as whole by ZFS, refused by the check's keyed read: of a
/// spill block only since the check reads a link's target and a file's
/// extended attributes (restorecheckshape's review, finding 2).
fn a_block_altered_in_the_stream_is_refused(site: &Site, moment: &str, altered: Altered) {
    let sent = site.root(&format!(
        "systemctl start {} && zfs send -w {POOL}/srv@{moment} | base64 -w 0",
        release_unit(POOL)
    ));
    let stream = atomos_cryptography::base64::decode(sent.trim()).expect("the stream, in base64");
    let changed = with_a_block_altered(&stream, altered);
    site.written(
        "/run/altered-stream",
        &atomos_cryptography::base64::encode(&changed),
    );
    let received = site.root(&format!(
        "base64 -d /run/altered-stream | zfs receive -u {POOL}/{STAGING}/srv && echo \
         received=yes && zfs set {MOMENT}={moment} {POOL}/{STAGING} && rm /run/altered-stream"
    ));
    assert_eq!(value_of(&received, "received"), "yes", "{received}");
    let said = checked_now(site);
    site.kept(&format!("checked, a block altered: {altered:?}"), &said);
    assert_eq!(value_of(&said, "check"), "failed", "{said}");
    assert!(read_whole(&said, "srv").is_none(), "{said}");
    assert!(
        said.lines()
            .any(|line| line.contains(&format!("{POOL}/srv as of "))
                && line.contains("is not whole")),
        "the altered block of {POOL}/srv ({altered:?}) was not refused by the check: {said}"
    );
}

/// What a hub may send a fetch beyond a filesystem, made by root on `files`
/// as a hub makes it, both named as of `moment`: in `/run/streams/volume` a
/// volume sent in the clear holding a partition table of one partition, its
/// `volmode=full` carried in the stream as a property (`zfs send -p`), and in
/// `/run/streams/tree` a dataset in the clear and its child, sent
/// recursively, the child to be mounted where nothing of the machine's is.
fn streams_made(moment: &str) -> String {
    format!(
        "mkdir -p /run/streams && \
         {{ zfs create -s -V 16M -o volmode=full -o encryption=off {POOL}/made-volume || \
         zfs create -s -V 16M -o volmode=full {POOL}/made-volume; }} && udevadm settle && \
         {{ head -c 446 /dev/zero; printf \
         '\\000\\000\\000\\000\\203\\000\\000\\000\\000\\010\\000\\000\\000\\020\\000\\000'; \
         head -c 48 /dev/zero; printf '\\125\\252'; }} > /run/streams/table && \
         dd if=/run/streams/table of=/dev/zvol/{POOL}/made-volume bs=512 count=1 conv=fsync \
         2>/dev/null && zfs snapshot {POOL}/made-volume@{moment} && \
         zfs send -p {POOL}/made-volume@{moment} > /run/streams/volume && udevadm settle && \
         tries=0 && until zfs destroy -r {POOL}/made-volume; do tries=$((tries + 1)); \
         [ \"$tries\" -lt 20 ] || exit 1; sleep 0.5; done && \
         {{ zfs create -o encryption=off -o mountpoint=none {POOL}/made-tree || \
         zfs create -o mountpoint=none {POOL}/made-tree; }} && \
         zfs create -o mountpoint=/var/lib/made-child {POOL}/made-tree/child && \
         zfs snapshot -r {POOL}/made-tree@{moment} && \
         zfs send -R {POOL}/made-tree@{moment} > /run/streams/tree && \
         zfs destroy -r {POOL}/made-tree && chmod 0644 /run/streams/volume /run/streams/tree && \
         udevadm settle && echo made=yes"
    )
}

/// The volume received below the staging as `srv` and the tree as `notes`,
/// by the restore's account with its own powers there, as a fetch receives
/// what the hub sends: how each receive ended, and what the kernel made of
/// it -- the volume's `volmode` and its source, the device nodes of the
/// staging, the tree's datasets and what of them is mounted.
fn received_by_the_restore() -> String {
    let staging = format!("{POOL}/{STAGING}");
    let as_restore =
        format!("setpriv --reuid={RESTORE_ACCOUNT} --regid={RESTORE_ACCOUNT} --clear-groups --");
    // The kernel's block events watched from before the first receive to
    // after udev settled: a device that came and went is counted too.
    format!(
        "udevadm monitor --kernel --subsystem-match=block > /run/streams/seen 2>&1 & \
         watching=$!; sleep 1; \
         {as_restore} zfs receive -u {staging}/srv < /run/streams/volume; echo \"volume=$?\"; \
         {as_restore} zfs receive -u {staging}/notes < /run/streams/tree; echo \"tree=$?\"; \
         udevadm settle; sleep 1; kill $watching; wait $watching 2>/dev/null; \
         echo \"seen=$(grep -c ' add .*/zd' /run/streams/seen || true)\"; \
         echo \"kind=$(zfs get -H -o value type {staging}/srv)\"; \
         echo \"volmode=$(zfs get -H -o value,source volmode {staging}/srv | tr '\\t' ' ')\"; \
         echo \"devices=$(ls /dev/zvol/{staging} 2>/dev/null | wc -l)\"; \
         echo \"blocks=$(ls /sys/block | grep -c '^zd' || true)\"; \
         echo \"tree-datasets=$(zfs list -H -o name -r {staging}/notes 2>/dev/null | wc -l)\"; \
         echo \"mounted=$(findmnt -n -o SOURCE | grep -c '^{staging}/' || true)\""
    )
}

#[test]
fn a_volume_or_a_descendant_received_below_the_staging_reaches_no_device_and_the_next_fetch_is_whole()
 {
    // The site: the hub and `files` beside it.
    let _machines = qemu::declared(Machines::of(2, MEMORY, Display::OF_A_MACHINE));
    // Requirement: the coordinator's addendum to restorecheckshape
    // (2026-12-29 16:17): `volmode=none` on the restore's staging, a
    // dataset received held to being sealed, a filesystem and without
    // descendants, and what is refused removed whole -- a volume, a
    // descendant too. Technique: fault injection on real ZFS: the streams
    // a hub may send, made by root as a hub makes them -- a volume in the
    // clear with a partition table, carrying `volmode=full` as a property,
    // a dataset in the clear with a child --
    // received below the staging by the restore's account with its own
    // powers there, as its fetch receives. The breaker: the staging's
    // `volmode` left out, inherited from the pool. Oracle: the kernel's
    // block devices and udev's nodes (none for a volume of `volmode=none`,
    // `zvol_create_minors()`), ZFS's list, and the check's lines -- the
    // volume refused for its kind, the tree for its encryption -- and the
    // next fetch, which takes away everything below the staging and
    // fetches what the hub holds, read whole.
    let at = workspace();
    let (site, backed_up) = Site::backed_up(&at);
    let staging = format!("{POOL}/{STAGING}");
    let moment = format!("{SNAPSHOT_PREFIX}{backed_up}");
    assert_eq!(
        site.root(&format!("zfs get -H -o value,source volmode {staging}"))
            .trim(),
        "none\tlocal"
    );
    let made = site.root(&streams_made(&moment));
    assert_eq!(value_of(&made, "made"), "yes", "{made}");
    let blocks_before = site.root("ls /sys/block | grep -c '^zd' || true");

    // Received by the restore's account, below a staging the release
    // emptied of what the backup's own fetch left there: the volume a
    // volume of no device, the tree's child never mounted.
    let said = site.root(&format!(
        "systemctl start {} && {}",
        release_unit(POOL),
        received_by_the_restore()
    ));
    site.kept("a volume and a tree received", &said);
    // Each receive may end 1 for a property of the stream's the account
    // holds no power to set -- the volume's `volmode=full`, the child's
    // `mountpoint` -- which the kernel refuses; what was received is what
    // counts here, and the volume's `volmode` is the staging's.
    assert_eq!(value_of(&said, "kind"), "volume", "{said}");
    assert_eq!(
        value_of(&said, "volmode"),
        format!("none inherited from {staging}"),
        "{said}"
    );
    assert_eq!(value_of(&said, "seen"), "0", "{said}");
    assert_eq!(value_of(&said, "devices"), "0", "{said}");
    assert_eq!(value_of(&said, "blocks"), blocks_before.trim(), "{said}");
    assert_ne!(value_of(&said, "tree-datasets"), "0", "{said}");
    assert_eq!(value_of(&said, "mounted"), "0", "{said}");

    // The check, asked of what was received as of the backup's moment:
    // the volume refused for its kind, the tree for its encryption.
    site.root(&format!("zfs set {MOMENT}={moment} {staging}"));
    let checked = checked_now(&site);
    site.kept("checked, a volume and a tree", &checked);
    assert_eq!(value_of(&checked, "check"), "failed", "{checked}");
    assert!(
        checked.contains(&format!("{staging}/srv is a volume")),
        "{checked}"
    );
    assert!(
        checked.contains(&format!(
            "{staging}/notes is not encrypted under a key of its own"
        )),
        "{checked}"
    );

    // The next fetch: everything below the staging taken away, volume and
    // descendant too, and what the hub holds fetched -- read whole.
    let fetched = site.root(&format!(
        "systemctl start {} && zfs list -H -o name,type -t all -r {staging}",
        fetch_unit(POOL)
    ));
    site.kept("fetched again", &fetched);
    assert!(
        fetched.lines().all(|line| {
            let (name, kind) = line.split_once('\t').unwrap_or((line, ""));
            kind != "volume" && !name.starts_with(&format!("{staging}/notes/"))
        }),
        "{fetched}"
    );
    let checked = checked_now(&site);
    site.kept("checked after the next fetch", &checked);
    assert_eq!(value_of(&checked, "check"), "passed", "{checked}");
    for (name, _) in DATASETS {
        assert!(read_whole(&checked, name).is_some(), "{name}: {checked}");
    }

    // The breaker: the staging's `volmode` left out, as the pool's own --
    // the same volume is a block device with its partition, which udev
    // names below /dev/zvol.
    let said = site.root(&format!(
        "systemctl start {} && zfs inherit volmode {staging} && {}",
        release_unit(POOL),
        received_by_the_restore()
    ));
    site.kept("a volume received, volmode left out", &said);
    assert_eq!(value_of(&said, "kind"), "volume", "{said}");
    assert_ne!(value_of(&said, "seen"), "0", "{said}");
    assert_ne!(value_of(&said, "devices"), "0", "{said}");
    // Mended: the staging's own `volmode` again, and what was received
    // taken away.
    let mended = site.root(&format!(
        "zfs set volmode=none {staging} && udevadm settle && systemctl start {} && udevadm settle && \
         rm -rf /run/streams && echo \"devices=$(ls /dev/zvol/{staging} 2>/dev/null | wc -l)\"",
        release_unit(POOL)
    ));
    assert_eq!(value_of(&mended, "devices"), "0", "{mended}");
}

/// Where the check's unit is held to a share of a processor so small that
/// reading 1 GiB takes it minutes, by a drop-in of its own.
fn slowed_drop_in(unit: &str) -> String {
    format!("/run/systemd/system/{unit}.d/atomos-slowed.conf")
}

/// The datasets below the staging whose key is loaded: each an encryption
/// root's.
fn loaded(site: &Site) -> Vec<String> {
    site.root(&format!(
        "zfs list -H -o name,encryptionroot,keystatus -t filesystem -r {POOL}/{STAGING}"
    ))
    .lines()
    .filter_map(|line| {
        let mut columns = line.split('\t');
        let (name, root, status) = (columns.next()?, columns.next()?, columns.next()?);
        (name == root && status == "available").then(|| name.to_owned())
    })
    .collect()
}

#[test]
fn a_slow_dataset_is_read_beside_the_others_says_how_far_it_is_and_a_check_stopped_reading_it_leaves_no_key_that_stops_the_next()
 {
    // The site: the hub and `files` beside it.
    let _machines = qemu::declared(Machines::of(2, MEMORY, Display::OF_A_MACHINE));
    // Requirement: the restore's check (docs/modules/backup.md, decision
    // 0058 as amended 2026-12-29): each dataset judged alone, a slow one
    // read beside the others, which are read whole meanwhile -- and, for an
    // order, marked without waiting for it, which follows at a later start
    // (the coordinator's ruling 3 of 2026-12-30); a check that waits says
    // which dataset it reads and how far it is, every minute, under no time
    // limit; and one
    // stopped while it reads -- its unit's stop is SIGKILL, which runs
    // nothing of the program's -- never stops the next, which lets go of
    // every key left loaded below the staging before it loads one.
    // Technique: fault injection on real ZFS under the check's own unit: a
    // dataset holding 1 GiB that compresses to little, read by a check held
    // to a thousandth of a processor (cgroup `cpu.max`), stopped by
    // `systemctl stop` once it has said how far it is. Oracle: the check's
    // own lines -- the other two datasets read whole while the slow one is
    // read --, systemd's (no start timeout, the stop's SIGKILL), and
    // OpenZFS's, which refuses to let a key go while a mount of its dataset
    // stands ("is busy") and to load one loaded already ("Key already
    // loaded"): what a check that did not let go first would meet.
    let at = workspace();
    let (mut site, _) = Site::backed_up(&at);
    let unit = check_unit(POOL);
    let staging = format!("{POOL}/{STAGING}");
    let written = site.root(&format!(
        "zfs set compression=lz4 {POOL}/srv && yes atomos | head -c 1073741824 > /srv/large && \
         sync && echo \"used=$(zfs get -H -p -o value used {POOL}/srv)\""
    ));
    site.kept("1 GiB that compresses", &written);
    site.snapshotted();
    site.pulled();
    site.root(&format!("systemctl start {}", fetch_unit(POOL)));
    assert_eq!(
        site.root(&format!("systemctl show -P TimeoutStartUSec {unit}"))
            .trim(),
        "infinity"
    );

    // The check, slowed, stopped once it says how far it is with `srv`.
    let drop_in = slowed_drop_in(&unit);
    let directory = drop_in.rsplit_once('/').map_or("", |(at, _)| at);
    site.root(&format!(
        "mkdir -p {directory} && printf '[Service]\\nCPUQuota=1%%\\n' > {drop_in} && \
         systemctl daemon-reload"
    ));
    let limit = Timeout::Scenario.duration().as_secs();
    let after = format!("--quiet --output=cat _SYSTEMD_UNIT={unit} --after-cursor=\"$cursor\"");
    let said = site.root(&format!(
        "cursor=$({cursor}) && systemctl start --no-block {unit} && \
         cgroup=$(systemctl show -P ControlGroup {unit}) && \
         until [ -n \"$cgroup\" ]; do sleep 0.1; cgroup=$(systemctl show -P ControlGroup {unit}); \
         done && echo '1000 1000000' > /sys/fs/cgroup$cgroup/cpu.max && \
         echo \"cpu.max=$(cat /sys/fs/cgroup$cgroup/cpu.max)\" && \
         {waited} && echo \"active=$(systemctl show -P ActiveState {unit})\" && \
         pid=$(systemctl show -P MainPID {unit}) && \
         echo \"own=$(grep -cF ' - zfs {staging}/srv@' /proc/$pid/mountinfo)\" && \
         echo \"machine=$(grep -cF ' - zfs {staging}/' /proc/1/mountinfo)\" && \
         {{ refused=$(zfs unload-key {staging}/srv 2>&1); echo \"unload=$? $refused\"; }} && \
         systemctl stop {unit} && \
         if test -e /proc/$pid; then echo gone=no; else echo gone=yes; fi && \
         systemctl show -p KillSignal -p ExecMainCode -p ExecMainStatus {unit} && \
         journalctl --sync && {read}",
        cursor = reading::cursor(),
        waited = reading::says(
            &after,
            &[
                &quoted(&format!("the dataset srv of {POOL}: ")),
                &quoted("bytes read of about")
            ],
            u32::try_from(limit).unwrap_or(u32::MAX),
        ),
        read = reading::read(&after),
    ));
    site.kept("the check stopped while it read", &said);
    assert_eq!(value_of(&said, "cpu.max"), "1000 1000000", "{said}");
    assert_eq!(value_of(&said, "active"), "activating", "{said}");
    // The two others read whole while `srv` is still read.
    for (name, _) in &DATASETS[1..] {
        assert!(read_whole(&said, name).is_some(), "{name}: {said}");
    }
    assert!(read_whole(&said, "srv").is_none(), "{said}");
    assert_eq!(value_of(&said, "own"), "1", "{said}");
    assert_eq!(value_of(&said, "machine"), "0", "{said}");
    let unload = value_of(&said, "unload");
    assert!(
        !unload.starts_with("0 ") && unload.contains("is busy"),
        "root let the key of {staging}/srv go while the check had it mounted: {said}"
    );
    assert_eq!(value_of(&said, "KillSignal"), "9", "{said}");
    let ended = UnitStop {
        exit: Some((
            value_of(&said, "ExecMainCode"),
            value_of(&said, "ExecMainStatus"),
        )),
        gone: Some(value_of(&said, "gone") == "yes"),
        ..UnitStop::of(&unit, "atomos-backup", &said)
    }
    .ended(None);
    assert_eq!(ended, Ended::Killed, "{said}");
    let srv = format!("{staging}/srv");
    assert_eq!(loaded(&site), std::slice::from_ref(&srv), "{}", site.held());
    // What a check that did not let go first would meet: OpenZFS loads no
    // key twice.
    let again = site.root(&format!("zfs load-key {srv} </dev/null 2>&1; true"));
    assert!(again.contains("Key already loaded"), "{again}");

    // The next check, unslowed, lets go of the key first, reads every
    // dataset whole and leaves no key loaded.
    site.root(&format!("rm -f {drop_in} && systemctl daemon-reload"));
    let said = checked_now(&site);
    site.kept("the check after the stop", &said);
    assert_eq!(value_of(&said, "check"), "passed", "{said}");
    assert!(
        said.contains(&format!(
            "the key of {srv}, loaded before this check began, is let go of"
        )),
        "{said}"
    );
    for (name, _) in DATASETS {
        assert!(read_whole(&said, name).is_some(), "{name}: {said}");
    }
    assert_eq!(loaded(&site), Vec::<String>::new(), "{}", site.held());
    an_order_s_check_leaves_the_slow_dataset_for_a_later_start(&site);
    site.root(&format!("systemctl start {}", release_unit(POOL)));
}

/// The coordinator's ruling 3 of 2026-12-30 (review finding 3): the
/// order's check waits for no slow read. Run by the check's own unit, given
/// the order's command and its directory of marks by a drop-in -- the image
/// of a machine that carries no order has no unit of the order's -- and
/// slowed as above, it reads `notes` and `ledger` whole, stops `srv`'s read
/// once a minute passes in which no read ends, marks the two for the order
/// alone and leaves `srv` for a later start, the order pending for it; it
/// refuses none. Then the order and its marks are taken away again, and the
/// accounts' powers granted anew.
fn an_order_s_check_leaves_the_slow_dataset_for_a_later_start(site: &Site) {
    let unit = check_unit(POOL);
    let drop_in = slowed_drop_in(&unit);
    let directory = drop_in.rsplit_once('/').map_or("", |(at, _)| at);
    let order = "20261230T060000Z";
    site.root(&format!(
        "mkdir -p {ORDERS} {directory} && printf 'restore {order} newest\\n' > {ORDERS}/{POOL} && \
         printf '[Service]\\nExecStart=\\nExecStart={program} check {POOL} ordered\\n\
         RuntimeDirectory={marks}\\nRuntimeDirectoryPreserve=yes\\nCPUQuota=1%%\\n' > {drop_in} && \
         systemctl daemon-reload",
        program = atomos_programs::BACKUP.path,
        marks = MARKED.trim_start_matches("/run/"),
    ));
    let limit = Timeout::Scenario.duration().as_secs();
    let after = format!("--quiet --output=cat _SYSTEMD_UNIT={unit} --after-cursor=\"$cursor\"");
    let said = site.root(&format!(
        "cursor=$({cursor}) && systemctl start --no-block {unit} && \
         cgroup=$(systemctl show -P ControlGroup {unit}) && \
         until [ -n \"$cgroup\" ]; do sleep 0.1; cgroup=$(systemctl show -P ControlGroup {unit}); \
         done && echo '1000 1000000' > /sys/fs/cgroup$cgroup/cpu.max && \
         waited=0 && until [ \"$(systemctl show -P ActiveState {unit})\" != activating ] || \
         [ \"$waited\" -ge {limit} ]; do sleep 1; waited=$((waited + 1)); done && \
         echo \"result=$(systemctl show -P Result {unit})\" && \
         echo \"marked=$(test -e {MARKED}/{POOL} && echo yes || echo no)\" && \
         echo \"mark=$(zfs get -H -o value -s local {ORDERED} {POOL})\" && \
         echo \"refused=$(zfs get -H -o value -s local {REFUSED} {POOL})\" && \
         journalctl --sync && {read}",
        cursor = reading::cursor(),
        read = reading::read(&after),
    ));
    site.kept("the order's check, srv slowed", &said);
    assert_eq!(value_of(&said, "result"), "success", "{said}");
    assert!(
        said.contains("srv follow at a later start, the order pending for them"),
        "{said}"
    );
    for (name, _) in &DATASETS[1..] {
        assert!(read_whole(&said, name).is_some(), "{name}: {said}");
    }
    assert!(read_whole(&said, "srv").is_none(), "{said}");
    let mark = value_of(&said, "mark");
    assert!(
        mark.starts_with(&format!("{order} "))
            && DATASETS[1..]
                .iter()
                .all(|(name, _)| mark.contains(&format!(" {name}=")))
            && !mark.contains(" srv="),
        "{said}"
    );
    assert_eq!(value_of(&said, "refused"), order, "{said}");
    assert_eq!(value_of(&said, "marked"), "yes", "{said}");
    site.root(&format!(
        "rm -f {drop_in} {ORDERS}/{POOL} {MARKED}/{POOL} && systemctl daemon-reload && \
         zfs inherit {ORDERED} {POOL} && zfs inherit {REFUSED} {POOL} && \
         systemctl restart {DELEGATION_UNIT}"
    ));
}

#[test]
fn a_pool_keeps_its_snapshots_room_whatever_fills_it_and_its_bound_s_claim_says_so() {
    // The site: the hub and `files` beside it.
    let _machines = qemu::declared(Machines::of(2, MEMORY, Display::OF_A_MACHINE));
    // Requirement: decision 0058 as amended 2027-01-01
    // (archreview-r176-4): the datasets of a backed-up pool bounded
    // together by one quota of its root, of all its room less
    // `FOR_SNAPSHOTS`, applied at a start before any service writes,
    // recorded, and kept across a start while it stands, so that no
    // dataset -- one a service fills, every other grown between two
    // starts, beside the journal's reservation -- takes the snapshots'
    // room, at any moment; and the claim `backup:room/data`, which judges
    // what the pool holds free for the backup while a dataset is filled to
    // its end. Technique: fault injection on real ZFS, by the account of
    // no power each service runs as, owning its dataset's root, the
    // brief's three cases each with its breaker: growth between two starts
    // (breaker: a quota of each dataset of what the pool had free at the
    // start, as until archreview-r176-4), a pool near full beside the
    // journal's reservation (breaker: that quota of the journal's dataset,
    // which ZFS refuses), a service that fills its dataset (breaker: the
    // root's quota taken away); and the claim's own breaker, the quota at
    // all of the room. And the coordinator's ruling 1 (a) of 2027-01-01:
    // the watch over the pool's room fails at the bound -- from nine
    // tenths of it, as the model's own test holds --, naming what fills
    // it, and the last moment whole restores. And archreview-r183 R183-5
    // (a): a start that bounds the pool short at what it holds, then room
    // freed, and a service writes again with no start. And the
    // coordinator's ruling of 2027-01-01 23:27: a quota not the one
    // recorded is a person's, left as it is and said with the command that
    // bounds the pool again; and the coordinator's word of 2027-01-02 04:32:
    // for a person's quota and a bound left short the unit succeeds, no
    // unit is failed and systemd's boot check ends 0, so that a version on
    // trial is marked good. Oracle: ZFS's refusals
    // (`Disk quota exceeded`, `No space left on device`, a quota below the
    // reservation), the quota and the reading kept on the root, the unit's
    // lines, the claim's answer, the watch's line, the snapshot unit's
    // lines and the snapshots it took, and the check's lines.
    let at = workspace();
    let (mut site, _) = Site::backed_up(&at);
    owned_by_their_services(&site);
    // The moment the machine started at, pulled by the hub while it holds
    // little: the last moment whole, which a restore fetches back below.
    site.pulled();

    // As the machine started: the bound set by its unit, what it was read
    // of kept beside it, and the claim holds.
    let started = bound_said(&site, "bound at the start", "true");
    assert_eq!(value_of(&started, "bounded"), "0", "{started}");
    let quota = bytes_of(&started, "quota");
    let read = Read::of(value_of(&started, "read")).expect("what the bound was read of");
    assert_eq!(read.whole - quota, FOR_SNAPSHOTS, "{started}");
    assert!(
        started.contains(&format!(
            "the datasets of the pool {POOL} are bounded together below {quota} bytes, \
             {FOR_SNAPSHOTS} bytes beside them kept for its backup's snapshots"
        )),
        "{started}"
    );
    backed_up_no_more(&site, quota);
    let (quota, read) = grown_between_two_starts(&site);
    near_full_beside_the_journal_s_reservation(&site, quota);
    the_bound_at_all_of_the_room(&site, quota, read);
    let (whole, taken) = filled_to_the_bound(&site, quota);
    filled_past_the_bound_taken_away(&site, (&whole, &taken));
}

/// The review's finding 3: the import of a pool backed up no more lets go
/// the bound its backup set. The import's own act run again as its unit
/// runs it -- but for its root's mountpoint, which ZFS refuses to set on a
/// pool mounted --, told the pool is bounded (`bounded`): the bound `quota`
/// stays.
/// Then as a configuration that backs the pool up no more has it, the word
/// taken away: the quota let go, the reading struck, said. Mended by the
/// room unit's start, which reads the room anew and bounds the pool again
/// at `quota`.
fn backed_up_no_more(site: &Site, quota: u64) {
    let import = format!("atomos-pool-import-{POOL}.service");
    let act = format!(
        "argv=$(systemctl show -P ExecStart {import} | sed -n 's/.*argv\\[\\]=\\([^;]*\\) ;.*/\\1/p' | sed 's/ mountpoint=[^ ]* / /')"
    );
    let said = bound_said(
        site,
        "the import of a pool backed up, and of one no more",
        &format!(
            "{act}; systemd-run --wait --pipe --quiet -- $argv 2>&1 | tail -n 1; echo \
             \"kept=$(zfs get -H -p -o value quota {POOL})\"; systemd-run --wait --pipe --quiet -- \
             $(echo \"$argv\" | sed 's/ bounded / /') 2>&1 | grep -F 'backed up no more'"
        ),
    );
    assert_eq!(bytes_of(&said, "kept"), quota, "{said}");
    assert_eq!(bytes_of(&said, "quota"), 0, "{said}");
    assert_eq!(value_of(&said, "read"), STRUCK, "{said}");
    assert!(
        said.contains(&format!(
            "the pool {POOL} is backed up no more: the quota of {quota} bytes its backup \
             bounded its datasets by"
        )),
        "{said}"
    );
    let again = bound_said(
        site,
        "bounded again",
        &format!("systemctl restart {}", room_unit(POOL)),
    );
    assert_eq!(bytes_of(&again, "quota"), quota, "{again}");
    assert_eq!(value_of(&again, "bounded"), "0", "{again}");
}

/// Growth between two starts, the breaker first, as until
/// archreview-r176-4: the root's quota let go and `notes` bounded by what it
/// holds and what the pool had free at the start, less the snapshots' room;
/// `ledger`'s service then grows its dataset by 128 MiB, and `notes`' fills
/// its own -- the pool is full before `notes` reaches its quota, and ZFS
/// takes no snapshot at all. The claim fails, naming why. Then the fill and
/// the growth taken away, the frees free after the two transaction groups
/// ZFS defers them for, and the unit started again: the root's quota let
/// go is a person's act -- not the one recorded -- left as it is, said
/// with the command that bounds the pool again (the coordinator's ruling of
/// 2027-01-01 23:27), the unit not failed and the boot's check passed
/// ([`checked_after`]); that command run, the bound stands at the next
/// start. Its quota and what it was read of.
fn grown_between_two_starts(site: &Site) -> (u64, Read) {
    let asked = asked_of_the_bound();
    let before = newest_moment(site);
    let stale = site.root(&format!(
        "zfs set quota=none {POOL} && notes=$(zfs get -H -p -o value used {POOL}/notes) && \
         free=$(zfs get -H -p -o value available {POOL}) && zfs set \
         quota=$(( notes + free - {FOR_SNAPSHOTS} )) {POOL}/notes && {AS_SERVICE} dd \
         if=/dev/urandom of={ledger}/grown bs=1M count=128 2>/dev/null; {}; {asked}",
        filled_by_its_service(DATASETS[1].1),
        ledger = DATASETS[2].1,
    ));
    site.kept("a quota of each dataset, stale once another grew", &stale);
    assert_eq!(
        value_of(&stale, "refused"),
        "No space left on device",
        "{stale}"
    );
    assert_eq!(value_of(&stale, "bounded"), "1", "{stale}");
    assert!(
        stale.contains("are bounded by no quota of its root"),
        "{stale}"
    );
    let said = snapshotted_now(site);
    site.kept("snapshotted with a stale quota of each dataset", &said);
    assert_eq!(value_of(&said, "snapshot"), "failed", "{said}");
    assert!(said.contains("out of space"), "{said}");
    assert_eq!(newest_moment(site), before, "{said}");
    let unit = room_unit(POOL);
    let departed = bound_said(
        site,
        "a person's quota at the next start",
        &format!(
            "zfs set quota=none {POOL}/notes && rm -f {notes}/fill {notes}/more {notes}/last \
             {ledger}/grown && zpool sync {POOL} && zpool sync {POOL} && zpool sync {POOL}; \
             {}",
            checked_after(&unit),
            notes = DATASETS[1].1,
            ledger = DATASETS[2].1,
        ),
    );
    held_good(&departed);
    assert_eq!(bytes_of(&departed, "quota"), 0, "{departed}");
    assert_eq!(value_of(&departed, "bounded"), "1", "{departed}");
    let recorded = Read::of(value_of(&departed, "read"))
        .expect("what the bound was read of")
        .bound;
    let command = format!("zfs set quota={recorded} {POOL}");
    assert!(
        departed.contains(&format!(
            "the root of the pool {POOL} has no quota, not the {recorded} its backup set and \
             recorded in {READ}: a person's act"
        )) && departed.contains(&format!("run: {command}")),
        "{departed}"
    );
    let again = bound_said(
        site,
        "bound again by the command said",
        &format!(
            "{command}; systemctl reset-failed {unit}; systemctl restart {unit}; echo \
             \"restarted=$?\""
        ),
    );
    assert_eq!(value_of(&again, "restarted"), "0", "{again}");
    assert_eq!(value_of(&again, "bounded"), "0", "{again}");
    assert_eq!(bytes_of(&again, "quota"), recorded, "{again}");
    let quota = bytes_of(&again, "quota");
    let read = Read::of(value_of(&again, "read")).expect("what the bound was read of");
    assert_eq!(read.whole - quota, FOR_SNAPSHOTS, "{again}");
    (quota, read)
}

/// A pool near full beside the journal's reservation, grown between two
/// starts: `ledger`'s service grows its dataset until 96 MiB are left below
/// the bound `quota`. A quota of the journal's dataset of what it holds and
/// what the pool has free, less the snapshots' room -- the breaker, as
/// until archreview-r176-4 -- is below its reservation, and ZFS refuses it
/// (open-reds row 180). The bound stands as it was across the next start,
/// the pool's size what it was, and the claim holds.
fn near_full_beside_the_journal_s_reservation(site: &Site, quota: u64) {
    let journal = format!("{POOL}/{}", journal::DATASET);
    let near = bound_said(
        site,
        "near full beside the journal's reservation",
        &format!(
            "left=$(( $(zfs get -H -p -o value available {POOL}) - 100663296 )); {AS_SERVICE} \
             dd if=/dev/urandom of={ledger}/grown bs=1M count=$(( left / 1048576 )) \
             2>/dev/null; zpool sync {POOL}; used=$(zfs get -H -p -o value used {journal}); \
             reserved=$(zfs get -H -p -o value reservation {journal}); free=$(zfs get -H -p -o \
             value available {POOL}); echo \"journal=$used $reserved $free\"; if zfs set \
             quota=$(( used + free - {FOR_SNAPSHOTS} )) {journal} 2>/dev/null; then echo \
             journal_quota=set; zfs set quota=none {journal}; else echo journal_quota=refused; \
             fi; systemctl restart {unit}",
            ledger = DATASETS[2].1,
            unit = room_unit(POOL),
        ),
    );
    let kept: Vec<u64> = value_of(&near, "journal")
        .split_whitespace()
        .map(|bytes| bytes.parse().expect("bytes"))
        .collect();
    // It reserves more than it holds and the pool has free beside.
    assert!(kept[1] > kept[0] + kept[2], "{near}");
    assert_eq!(value_of(&near, "journal_quota"), "refused", "{near}");
    assert_eq!(bytes_of(&near, "quota"), quota, "{near}");
    assert_eq!(value_of(&near, "bounded"), "0", "{near}");
    assert!(
        near.contains(&format!(
            "the datasets of the pool {POOL} stay bounded together below {quota} bytes"
        )),
        "{near}"
    );
}

/// The claim's own breaker: the quota at all of the pool's room, `read`,
/// which leaves the snapshots nothing beside it. The claim fails, naming
/// how much is left; the quota set back to `quota`, it holds.
fn the_bound_at_all_of_the_room(site: &Site, quota: u64, read: Read) {
    let asked = asked_of_the_bound();
    let all = site.root(&format!(
        "zfs set quota={} {POOL}; {asked}; zfs set quota={quota} {POOL}; echo \"back=$?\"; \
         {asked_again}",
        read.whole,
        asked_again = asked.replace("bounded=", "again="),
    ));
    site.kept("the quota at all of the room", &all);
    assert_eq!(value_of(&all, "bounded"), "1", "{all}");
    assert!(
        all.contains(&format!(
            "the pool {POOL} keeps 0 bytes of its {} beside the {} its datasets are bounded to",
            read.whole, read.whole
        )),
        "{all}"
    );
    assert_eq!(value_of(&all, "back"), "0", "{all}");
    assert_eq!(value_of(&all, "again"), "0", "{all}");
}

/// `notes`' service fills its dataset to its end, `ledger` grown since the
/// start: refused at the bound `quota`, and the claim still holds. Started
/// again at the bound, the unit keeps it, though the datasets hold a little
/// more than the quota now; the watch over the pool's room fails, naming
/// the dataset that holds the most -- `ledger`, which the configuration
/// declares, so people's files -- (the coordinator's ruling 1 (a) of
/// 2027-01-01). Then the pool snapshotted: every dataset at one new moment
/// -- each marker refused, as every dataset is at the bound, said, and the
/// unit failed for it. The last moment whole, before it, and the moment
/// taken.
fn filled_to_the_bound(site: &Site, quota: u64) -> (String, String) {
    // A file of `srv`'s first, which no snapshot holds, for a person to
    // empty once the pool is bounded short ([`short_then_freed`]).
    let filled = bound_said(
        site,
        "notes filled, and the bound at the next start",
        &format!(
            "{AS_SERVICE} dd if=/dev/urandom of={SPARE} bs=1M count=32 2>/dev/null; echo \
             \"spared=$?\"; {}; systemctl restart {unit}; echo \"restarted=$?\"",
            filled_by_its_service(DATASETS[1].1),
            unit = room_unit(POOL),
        ),
    );
    assert_eq!(value_of(&filled, "spared"), "0", "{filled}");
    assert_eq!(
        value_of(&filled, "refused"),
        "Disk quota exceeded",
        "{filled}"
    );
    assert_eq!(value_of(&filled, "restarted"), "0", "{filled}");
    assert_eq!(bytes_of(&filled, "quota"), quota, "{filled}");
    assert_eq!(value_of(&filled, "bounded"), "0", "{filled}");
    short_then_freed(site, quota);
    let watch = format!("atomos-pool-room-{POOL}.service");
    let watched = site.root(&format!(
        "systemctl start {watch}; echo \"watched=$?\"; journalctl --sync; journalctl -b -q \
         --no-pager -o cat _SYSTEMD_UNIT={watch} | tail -n 1"
    ));
    site.kept("the room watched at the bound", &watched);
    assert_ne!(value_of(&watched, "watched"), "0", "{watched}");
    assert!(
        watched.contains(&format!(
            "{POOL}/{}, written by the people whose files it holds, holds the most",
            DATASETS[2].0
        )) && watched.contains("the moments before stay whole"),
        "{watched}"
    );
    let before = newest_moment(site);
    let said = snapshotted_now(site);
    site.kept("snapshotted at the bound", &said);
    assert_eq!(value_of(&said, "snapshot"), "failed", "{said}");
    for (name, _) in DATASETS {
        assert!(
            said.contains(&format!(
                "the moment marker of {POOL}/{name} cannot be written"
            )),
            "{said}"
        );
    }
    let moments = value_of(&said, "moments");
    assert!(
        moments.split_whitespace().count() == 3
            && moments.split_whitespace().all(|moment| moment != before)
            && moments
                .split_whitespace()
                .all(|moment| Some(moment) == moments.split_whitespace().next()),
        "{said}"
    );
    (before, newest_moment(site))
}

/// The unit `unit` started again, every failed unit's count reset before,
/// then what the start says: `restarted=` its exit, `failed=` how many
/// units are failed after it (`systemctl --failed`), and `checked=` the
/// exit of the check a version on trial is marked good by
/// (`systemd-boot-check-no-failures`, as `tests/acceptance/pooled_lost.rs`
/// runs it) -- the coordinator's word of 2027-01-02 04:32.
fn checked_after(unit: &str) -> String {
    format!(
        "systemctl reset-failed; systemctl restart {unit}; echo \"restarted=$?\"; echo \
         \"failed=$(systemctl --failed --plain --no-legend | wc -l)\"; \
         /usr/lib/systemd/systemd-boot-check-no-failures; echo \"checked=$?\""
    )
}

/// That the start [`checked_after`] said, `said`, succeeded, left no unit
/// failed and passed the boot's check: a version on trial is marked good.
fn held_good(said: &str) {
    assert_eq!(value_of(said, "restarted"), "0", "{said}");
    assert_eq!(value_of(said, "failed"), "0", "{said}");
    assert_eq!(value_of(said, "checked"), "0", "{said}");
}

/// A file of `srv`'s service's, written before `notes` is filled to the
/// bound and held by no snapshot, which a person removes to free room.
const SPARE: &str = "/srv/spare";

/// A start that finds the pool with less than the snapshots' room free
/// -- the reading struck, so that the unit reads the room anew, and 2 MiB
/// more written by `srv`'s service with the root's quota let go, as the
/// datasets filled to the bound may hold no more than it, which leaves
/// the snapshots' room exactly and bounds the pool in full -- bounds its
/// datasets at what they hold, said, the unit not failed and the boot's
/// check passed ([`checked_after`]);
/// `srv`'s service, which has no reservation to write within, is refused;
/// then a person removes [`SPARE`], and once the pool synced past the
/// frees ZFS defers the service writes again with no start between
/// (archreview-r183 R183-5 (a): the one quota counts every dataset
/// together); the unit started again sets the bound of `quota` back, and
/// `notes`' service fills its dataset to it again. Removed, not emptied:
/// ZFS refuses a truncation at the quota (`Disk quota exceeded`), as a
/// truncation writes, where a removal frees whatever the quota. The unit's
/// count of starts is reset before each: the test starts it more often
/// than systemd's start limit lets a unit start, where a machine starts it
/// once.
fn short_then_freed(site: &Site, quota: u64) {
    let short = bound_said(
        site,
        "bounded short at a start",
        &format!(
            "zfs set {READ}={STRUCK} {POOL}; zfs set quota=none {POOL}; {AS_SERVICE} dd \
             if=/dev/urandom of={SPARE}-more bs=1M count=2 2>/dev/null; zpool sync {POOL}; {}",
            checked_after(&room_unit(POOL)),
        ),
    );
    held_good(&short);
    let held = bytes_of(&short, "quota");
    assert!(
        short.contains(&format!(
            "bytes free beside what its datasets hold, less than the {FOR_SNAPSHOTS} its \
             backup's snapshots are kept: they are bounded at the {held} bytes they hold"
        )),
        "{short}"
    );
    assert!(held > quota - FOR_SNAPSHOTS, "{short}");
    // Recorded short, so that the next start applies it in full.
    assert_eq!(
        Read::of(value_of(&short, "read")).map(|read| read.bound),
        Some(held),
        "{short}"
    );
    let freed = site.root(&format!(
        "echo \"refused=$({AS_SERVICE} dd if=/dev/urandom of=/srv/refused bs=1M count=8 2>&1 | \
         sed -n 's/.*: \\(Disk quota exceeded\\)$/\\1/p' | head -n 1)\"; rm {SPARE}; zpool \
         sync {POOL}; zpool sync {POOL}; zpool sync {POOL}; {AS_SERVICE} dd if=/dev/urandom \
         of=/srv/again bs=1M count=8 2>/dev/null; echo \"wrote=$?\"; zpool sync {POOL}; zfs get \
         -H -p -o property,value used,available,quota {POOL}",
    ));
    site.kept("room freed, and written again with no start", &freed);
    assert_eq!(
        value_of(&freed, "refused"),
        "Disk quota exceeded",
        "{freed}"
    );
    assert_eq!(value_of(&freed, "wrote"), "0", "{freed}");
    let bound_again = bound_said(
        site,
        "the bound set again, and notes filled to it",
        &format!(
            "zpool sync {POOL}; systemctl reset-failed {unit}; systemctl restart {unit}; echo \
             \"restarted=$?\"; {}",
            filled_by_its_service(DATASETS[1].1),
            unit = room_unit(POOL),
        ),
    );
    assert_eq!(value_of(&bound_again, "restarted"), "0", "{bound_again}");
    assert_eq!(bytes_of(&bound_again, "quota"), quota, "{bound_again}");
    assert_eq!(
        value_of(&bound_again, "refused"),
        "Disk quota exceeded",
        "{bound_again}"
    );
}

/// A service that fills its dataset, the breaker: the root's quota taken
/// away. The claim fails, naming why; the last moment whole, `whole`,
/// restores ([`the_last_whole_moment_restores`]); then
/// `notes`' service fills what the snapshots kept, and ZFS takes no
/// snapshot of any dataset (`out of space`): the newest moment stays
/// `taken`.
fn filled_past_the_bound_taken_away(site: &Site, (whole, taken): (&str, &str)) {
    let broken = site.root(&format!(
        "zfs set quota=none {POOL}; {}",
        asked_of_the_bound()
    ));
    site.kept("the bound taken away", &broken);
    assert_eq!(value_of(&broken, "bounded"), "1", "{broken}");
    the_last_whole_moment_restores(site, whole);
    let filled = site.root(&filled_by_its_service(DATASETS[1].1));
    site.kept("notes filled past the bound", &filled);
    assert_eq!(
        value_of(&filled, "refused"),
        "No space left on device",
        "{filled}"
    );
    let said = snapshotted_now(site);
    site.kept("snapshotted with the pool full", &said);
    assert_eq!(value_of(&said, "snapshot"), "failed", "{said}");
    assert!(said.contains("out of space"), "{said}");
    assert_eq!(newest_moment(site), taken, "{said}");
}

/// The coordinator's ruling 1 (a) of 2027-01-01: the moment taken at the
/// bound restores no dataset -- each one's marker was refused, and names
/// the moment before --, and the last moment whole, `whole`, restores every
/// one, the bound let go as a person gives the pool room. Pulled by the
/// hub as the machine started; fetched back by the fetch's own unit, given
/// it by a drop-in of this start -- the moment at the bound holds what
/// filled the pool, which its room would not take --, and checked, each
/// dataset read whole; the keys let go again, the drop-in taken away.
fn the_last_whole_moment_restores(site: &Site, whole: &str) {
    let fetch = fetch_unit(POOL);
    // The fetch is given a moment, its snapshot's name without the prefix.
    let moment = whole.strip_prefix(SNAPSHOT_PREFIX).unwrap_or(whole);
    let drop_in = format!("/run/systemd/system/{fetch}.d/atomos-whole.conf");
    let fetched = site.root(&format!(
        "mkdir -p {directory} && printf '[Service]\\nExecStart=\\nExecStart={FETCH_PROGRAM} \
         {POOL} {moment}\\n' > {drop_in} && systemctl daemon-reload && systemctl start {fetch} && \
         zfs get -H -o value -s local {MOMENT} {POOL}/{STAGING}",
        directory = drop_in.rsplit_once('/').map_or("", |(at, _)| at),
    ));
    assert_eq!(fetched.trim(), whole, "{}", site.held());
    let said = checked_now(site);
    site.kept("the last moment whole checked", &said);
    assert_eq!(value_of(&said, "check"), "passed", "{said}");
    for (name, _) in DATASETS {
        assert!(read_whole(&said, name).is_some(), "{name}: {said}");
    }
    site.root(&format!(
        "systemctl start {} && rm -f {drop_in} && systemctl daemon-reload",
        release_unit(POOL)
    ));
}

/// What `first`, then the root's quota (`quota=`), what its bound was read
/// of (`read=`), the claim's answer ([`asked_of_the_bound`]) and the room
/// unit's own last line say, kept as `title`.
fn bound_said(site: &Site, title: &str, first: &str) -> String {
    let said = site.root(&format!(
        "{first}; echo \"quota=$(zfs get -H -p -o value quota {POOL})\"; echo \
         \"read=$(zfs get -H -o value {READ} {POOL})\"; {asked}; journalctl --sync; \
         journalctl -b -q --no-pager -o cat _SYSTEMD_UNIT={unit} | tail -n 1",
        asked = asked_of_the_bound(),
        unit = room_unit(POOL),
    ));
    site.kept(title, &said);
    said
}

/// The value `name` said in `said`, in bytes.
///
/// # Panics
///
/// Where it is no number.
fn bytes_of(said: &str, name: &str) -> u64 {
    value_of(said, name)
        .parse()
        .unwrap_or_else(|_| panic!("{name} in bytes: {said}"))
}

/// What the claim `backup:room/<pool>` asks of [`POOL`], said as
/// `bounded=<exit>` after the pools' program's own lines.
fn asked_of_the_bound() -> String {
    format!(
        "{} bounded {POOL} 2>&1; echo \"bounded=$?\"",
        atomos_programs::POOLS.path
    )
}

/// What filling the dataset mounted at `path` by its service's account
/// says: why ZFS first refused it more (`refused=`), and the pool's free
/// room then (`free=`).
fn filled_by_its_service(path: &str) -> String {
    format!(
        "echo \"refused=$({AS_SERVICE} dd if=/dev/urandom of={path}/fill bs=1M 2>&1 | sed -n \
         's/.*: \\(Disk quota exceeded\\|No space left on device\\)$/\\1/p' | head -n 1)\"; \
         {AS_SERVICE} dd if=/dev/urandom of={path}/more bs=4k 2>/dev/null; \
         {AS_SERVICE} dd if=/dev/urandom of={path}/last bs=1 count=200000 2>/dev/null; \
         zpool sync {POOL}; echo \"free=$(zfs get -H -p -o value available {POOL})\""
    )
}

/// The pool snapshotted by its unit now, asked by a person: how it ended
/// (`snapshot=passed` or `snapshot=failed`), the newest snapshot's moment of
/// each dataset (`moments=`), and the unit's own lines.
fn snapshotted_now(site: &Site) -> String {
    let unit = snapshot_unit(POOL);
    site.root(&format!(
        "sleep 1; cursor=$({cursor}) && if systemctl start {unit}; then echo snapshot=passed; else \
         echo snapshot=failed; fi; echo \"moments=$(for d in srv notes ledger; do zfs list -H -o \
         name -t snapshot -s createtxg -d 1 {POOL}/$d | tail -n 1 | sed 's/^[^@]*@//'; done | tr \
         '\\n' ' ')\"; journalctl --sync && {read}",
        cursor = reading::cursor(),
        read = reading::read(&format!(
            "--quiet --output=cat _SYSTEMD_UNIT={unit} --after-cursor=\"$cursor\""
        )),
    ))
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

#[test]
fn a_hub_keeps_the_generation_before_a_break_whole_until_a_person_lets_it_age_out() {
    // The site: the hub and `files` beside it, the hub started again alone.
    let _machines = qemu::declared(Machines::of(2, MEMORY, Display::OF_A_MACHINE));
    // Roadmap M19.73, the owner's D-20261225-0413-3 (madeonce, item 2):
    // `files` loses the chain its backups go on by; the hub pulls a new
    // generation beside the earlier, its pull ending well and the break's
    // own unit failing, said; the earlier generation, held, is kept whole
    // past keeping, and thinned once the hold is released.
    keeps_an_earlier_generation_whole_until_its_break_is_decided(&workspace());
}

#[test]
fn a_hub_whose_tree_of_a_machine_is_lost_holds_its_pull_and_never_makes_it_anew() {
    // The site: the hub and `files` beside it, the hub started again alone.
    let _machines = qemu::declared(Machines::of(2, MEMORY, Display::OF_A_MACHINE));
    // Roadmap M19.73, the owner's D-20261225-0413-3 (madeonce, item 3): the
    // hub's part of the tree `files` is received below destroyed, the hub
    // started again: the pull of `files` held, said, the tree never made
    // anew, the rest of the hub running.
    holds_the_pull_of_a_machine_whose_tree_its_hub_lost(&workspace());
}
