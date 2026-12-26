// SPDX-License-Identifier: Apache-2.0

//! Q-454 on real ZFS and a real sshd at both ends: a hub, `keeper`, pulls
//! the machine beside it, `files`, raw, and `files` restores from it read
//! whole -- each tested with the other booted beside it. And Q-300 across
//! a machine's starts (M10.43): a restore order the next image of `files`
//! carries, published to it or laid with it on a disk made anew, carried
//! out against the real hub -- and carried out exactly once where a stop
//! cut it around its record.

use atomos_config::schema::backup::{
    MOMENT, ORDERED, REPLACED, RESTORED, SNAPSHOT_PREFIX, STAGING, order_check_unit,
    order_fetch_unit, order_restart_unit, release_unit, restore_unit,
};
use atomos_modules::backup::programs::RESTORE_PROGRAM;
use atomos_testkit::qemu::workspace;

use crate::acceptance::atomos_test::{atomos_test_told, broken_because, held_when_first_told};
use crate::acceptance::projects::{BACKED_UP, with_its_vault};
use crate::acceptance::restored::{
    BACKED_UP_WITNESS, CHANGED_WITNESS, Condition, NEVER_TAKEN, POOL, Site, Stop, started_jobs,
};
use crate::acceptance::slots::starting;
use crate::acceptance::vaulted::PASSPHRASE;

/// The restart's condition in a start that has nothing marked: checked, and
/// not held.
const NOTHING_MARKED: Condition = Condition {
    checked: true,
    held: false,
};

#[test]
fn a_hub_pulls_its_machine_raw_and_the_machine_restores_from_it_read_whole() {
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
    let (said, passed) = atomos_test_told(
        &project,
        &at,
        &["--yes", "--leave-out", "disturbing"],
        &[PASSPHRASE],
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
        // The machine's, on `files`.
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

#[test]
fn a_published_restore_order_puts_the_backup_in_place_across_two_starts_and_its_confirmation_destroys_what_was_kept_aside()
 {
    // Requirement: Q-300 and decision 0058 as amended (every release proves
    // the backups restorable), M10.31's scenario, M10.43. Technique: state
    // transition -- backed up, changed, ordered, fetched and checked,
    // restarted, put in place, confirmed -- each state read beside the
    // restore, by root over SSH, never from what its programs say. Oracle:
    // the specification of `atomos restore` (docs/cli.md): the datasets
    // are the backup's moment after the start that puts them in place, the
    // live ones replaced are kept aside until `--confirm`, then destroyed;
    // the machine starts again once, and only after the check marked what
    // it read whole (01-restoreorderboot, merged here). Identity is ZFS's
    // own: a snapshot received raw keeps the GUID it was taken with.
    let at = workspace();
    let (mut site, backed_up) = Site::backed_up(&at);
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
    // then the restart, as systemd says each start job ended.
    let journal = site.order_journal(-1);
    let started = started_jobs(&journal);
    let done = |unit: &str| {
        started.iter().find(|job| job.unit == unit).map_or_else(
            || panic!("{unit} was not started in the start before:\n{journal}"),
            |job| job.at,
        )
    };
    let fetched = done(&order_fetch_unit(POOL));
    let checked = done(&order_check_unit(POOL));
    let restarted = done(&order_restart_unit(POOL));
    assert!(fetched < checked && checked < restarted, "{started:?}");
    // This start: nothing marked any more, nothing restarts again.
    assert_eq!(site.restart_condition(), NOTHING_MARKED);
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

#[test]
fn a_restore_stopped_right_after_its_record_is_left_alone_at_the_next_start_and_one_stopped_right_before_it_is_recorded_then()
 {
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
    let said = site.restarted(&ordered.version);
    assert_eq!(
        said.matches(&starting(&ordered.version)).count(),
        1,
        "{said}"
    );
    unchanged(&site);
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
}

#[test]
fn a_pool_made_anew_is_restored_by_its_signature_and_an_order_the_hub_cannot_carry_restarts_nothing()
 {
    // Requirement: Q-454 as amended by Q-468 (the hub is keyless; the pool's
    // key derives from the vault), Q-300, M10.31's scenario, M10.43; and
    // 01-restoreorderboot's case, merged here: a failed fetch or check
    // restarts nothing and is said. Technique: state transition on a disk
    // made anew, and a breaker of each step before the restart -- the fetch
    // ordered a moment the hub never held, the check handed an older
    // backup under a newer moment's name. Oracle: the specification of
    // `atomos restore` (docs/cli.md, docs/modules/backup.md): a pool made
    // anew keeps no bookmark of its lost pool's backups -- whether or not it
    // has taken snapshots of its own since -- so only the machine's
    // signature can make one its own; an order the hub cannot carry is
    // refused naming the moment, and one it carries under another name is
    // refused by the check, both before anything is marked, so that the
    // machine never starts again for either.
    let at = workspace();
    let (mut site, backed_up) = Site::backed_up(&at);
    let replayed = site.replayed();
    let unheld = site.ordered(&site.first(), "unheld", &["--at", NEVER_TAKEN]);
    let renamed = site.ordered(&site.first(), "renamed", &["--at", &replayed]);
    let anew = site.ordered(&site.first(), "anew", &["--at", &backed_up]);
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

    // The pool made anew takes a snapshot of its own, as a machine installed
    // anew does before its operator orders a restore, and is then handed
    // the next image, ordered the moment the hub holds as it was taken: a
    // bookmark of its own, none with the backup's GUID, and the backup
    // taken by the machine's signature all the same.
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

    // A pool made anew around the image its order travels with, keeping no
    // bookmark at all, ordered the moment the hub holds as it was taken.
    let said = site.started_anew(&anew, 2);
    assert_eq!(
        said.matches(&starting(&anew.version)).count(),
        2,
        "started more often than the order's one restart:\n{said}"
    );
    assert_eq!(site.witness().as_deref(), Some(BACKED_UP_WITNESS));
    // By its signature: the pool was made anew, so it kept no bookmark of
    // any backup its lost pool took, and only the machine's signature could
    // make this one its own -- the one the moment in place carries, which
    // OpenSSH verifies. What it replaced, the pool's datasets as its first
    // start made them, is kept aside.
    assert!(site.signed(&backed_up), "{}", site.held());
    assert!(
        !site.kept_aside().is_empty(),
        "nothing was replaced: {}",
        site.held()
    );
}
