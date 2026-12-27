// SPDX-License-Identifier: Apache-2.0

//! Q-454 on real ZFS and a real sshd at both ends: a hub, `keeper`, pulls
//! the machine beside it, `files`, raw, and `files` restores from it read
//! whole -- each tested with the other booted beside it.

use atomos_testkit::qemu::workspace;

use crate::acceptance::atomos_test::{atomos_test_told, broken_because, held_when_first_told};
use crate::acceptance::projects::{BACKED_UP, with_its_vault};
use crate::acceptance::vaulted::PASSPHRASE;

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
