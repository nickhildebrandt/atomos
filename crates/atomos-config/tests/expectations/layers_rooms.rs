// SPDX-License-Identifier: Apache-2.0

//! The pool's kept places asked for their room once the attack filled the
//! pool (REQ-TEST-918): a place that has none fails the claim before it is
//! written, and one that reserves nothing above what it holds fails it
//! before the pool is filled -- the claim's `roomed` and `reserving` over
//! stand-ins of `zfs`, `findmnt` and `zpool`.

use super::{POOLED, layered, script_in};

/// Verifies: REQ-TEST-918. Technique: partition. Oracle: zfsprops(7)'s
/// `available`, the room a dataset may still take, its reservation's unused
/// part on a full pool.
#[test]
fn a_kept_place_with_nothing_available_on_the_full_pool_fails_before_it_is_written() {
    // The flagship's breaking run of 2026-12-28: the breaker of
    // exhaustion:disk_fill leaves the journal no room above what journald
    // fills, `zfs` said it 0 bytes available, and the claim waited about
    // 6 s for its write to be refused before it failed. Partitions: every
    // mounted place with room; the journal with none; a place with none but
    // not mounted, which the claim does not write; a reading that is no
    // number.
    // The claim's own words, `zfs`, `findmnt` and `zpool` stood in by
    // programs that say each dataset's room and mount from files of the
    // test's.
    let claims = layered(POOLED);
    let script = script_in(&claims, "exhaustion:disk_fill");
    let (_, rest) = script
        .split_once("roomed() {")
        .expect("roomed in the script");
    let (roomed, _) = rest.split_once("probe() {").expect("the probe after it");
    for (partition, rooms, said) in [
        (
            "every place with room",
            [("journal", "67108864", true), ("leases", "1048576", true)],
            "written\n",
        ),
        (
            "the journal with none",
            [("journal", "0", true), ("leases", "1048576", true)],
            "data/atomos-journal, whose room the pool keeps, has 0 bytes available once the \
             pool was filled, and takes no write: used, available, reservation and \
             refreservation 1073991680 0 1073741824 0; data 4 3 1 0\n",
        ),
        (
            "none, unmounted",
            [("journal", "67108864", true), ("leases", "0", false)],
            "written\n",
        ),
        (
            "unread",
            [("journal", "", true), ("leases", "1048576", true)],
            "data/atomos-journal, whose room the pool keeps, has an unread number of bytes \
             available once the pool was filled, and takes no write: used, available, \
             reservation and refreservation 1073991680 0 1073741824 0; data 4 3 1 0\n",
        ),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        for (place, room, mounted) in rooms {
            std::fs::write(at.join(format!("room-atomos-{place}")), room).expect("a room");
            if mounted {
                std::fs::write(at.join(format!("at-atomos-{place}")), format!("/{place}\n"))
                    .expect("a mount");
            }
        }
        for (tool, words) in [
            (
                "zfs",
                format!(
                    "case \"$*\" in 'get -Hp -o value available '*) cat '{at}/room-'\"${{6#data/}}\" ;; \
                     'get -Hp -o value used,available,reservation,refreservation '*) printf \
                     '1073991680\\n0\\n1073741824\\n0\\n' ;; *) exit 2 ;; esac",
                    at = at.display()
                ),
            ),
            (
                "findmnt",
                format!(
                    "[ \"$1 $2\" = '-rn -S' ] || exit 2; cat '{}/at-'\"${{3#data/}}\" 2>/dev/null; \
                     exit 0",
                    at.display()
                ),
            ),
            (
                "zpool",
                "[ \"$*\" = 'list -Hp -o name,size,allocated,free,freeing data' ] || exit 2; \
                 printf 'data 4 3 1 0\\n'"
                    .to_owned(),
            ),
        ] {
            atomos_testkit::executable::write(
                at.join(tool),
                format!("#!/bin/sh\n{words}\n"),
                0o755,
            );
        }
        let ran = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!(
                    "set -u; PATH='{}':\"$PATH\"; reserved=data/atomos-leases; fail() {{ echo \
                     \"$*\"; exit 1; }}; roomed() {{{roomed}echo written",
                    at.display()
                ),
            ])
            .output()
            .expect("bash runs");
        assert_eq!(
            (
                ran.status.success(),
                String::from_utf8_lossy(&ran.stdout).as_ref()
            ),
            (said == "written\n", said),
            "{partition}: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
    }
}

/// Verifies: REQ-TEST-918. Technique: partition. Oracle: zfsprops(7), a
/// reservation's unused part (`reservation` less `used`, `refreservation`
/// less `usedbydataset`) being what the dataset may still take once the
/// pool is full.
#[test]
fn a_kept_place_reserving_nothing_above_what_it_holds_fails_before_the_pool_is_filled() {
    // The flagship's breaking runs of 2026-12-28: the breaker of
    // exhaustion:disk_fill sets the journal's reservation to journald's
    // most, and the claim filled the pool for 22-25 s before its write to
    // the journal was refused. Partitions: every mounted place with room
    // reserved; the journal reserving journald's most and no more; a
    // place holding past its reservation; a place whose room is its
    // refreservation; a place reserving nothing but not mounted; a reading
    // that is no number. `zfs` and `findmnt` stood in by programs that say
    // each dataset's numbers and mount from files of the test's.
    let claims = layered(POOLED);
    let script = script_in(&claims, "exhaustion:disk_fill");
    let (_, rest) = script
        .split_once("reserving() {")
        .expect("reserving in the script");
    let (reserving, _) = rest.split_once("attack 1 ").expect("the attack after it");
    for (partition, places, said) in [
        (
            "every place with room",
            [
                ("journal", "1073000000 1207959552 1073000000 0", true),
                ("leases", "4096 67108864 4096 0", true),
            ],
            "filled\n".to_owned(),
        ),
        (
            "the journal at journald's most",
            [
                ("journal", "1073000000 1073741824 1073000000 0", true),
                ("leases", "4096 67108864 4096 0", true),
            ],
            "data/atomos-journal, whose room the pool keeps, reserves 0 bytes above what it \
             holds before the pool is filled, and on the filled pool would take no write: used, \
             reservation, used by itself and refreservation 1073000000 1073741824 1073000000 0; \
             journald's most 1073741824\n"
                .to_owned(),
        ),
        (
            "a place past its reservation",
            [
                ("journal", "1073000000 1207959552 1073000000 0", true),
                ("leases", "67112960 67108864 67112960 0", true),
            ],
            "data/atomos-leases, whose room the pool keeps, reserves -4096 bytes above what it \
             holds before the pool is filled, and on the filled pool would take no write: used, \
             reservation, used by itself and refreservation 67112960 67108864 67112960 0; \
             journald's most 1073741824\n"
                .to_owned(),
        ),
        (
            "room by refreservation",
            [
                ("journal", "1073000000 1207959552 1073000000 0", true),
                ("leases", "4096 0 4096 67108864", true),
            ],
            "filled\n".to_owned(),
        ),
        (
            "none, unmounted",
            [
                ("journal", "1073000000 1207959552 1073000000 0", true),
                ("leases", "4096 0 4096 0", false),
            ],
            "filled\n".to_owned(),
        ),
        (
            "unread",
            [
                ("journal", "1073000000 - 1073000000 0", true),
                ("leases", "4096 67108864 4096 0", true),
            ],
            "data/atomos-journal, whose room the pool keeps, reserves an unread number of bytes \
             above what it holds before the pool is filled, and on the filled pool would take no \
             write: used, reservation, used by itself and refreservation 1073000000 - \
             1073000000 0; journald's most 1073741824\n"
                .to_owned(),
        ),
    ] {
        let (held, printed) = reserving_on(&places, reserving);
        assert_eq!(
            (held, printed.as_str()),
            (said == "filled\n", said.as_str()),
            "{partition}"
        );
    }
}

/// What the claim's `reserving` of `script` prints, and whether it held,
/// where `zfs` and `findmnt` are stood in by programs that say each
/// place's `used`, `reservation`, `usedbydataset` and `refreservation`
/// (`places`: its name below `data/atomos-`, its four numbers, whether it
/// is mounted) from files of the test's.
fn reserving_on(places: &[(&str, &str, bool)], reserving: &str) -> (bool, String) {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    for (place, numbers, mounted) in places {
        std::fs::write(
            at.join(format!("held-atomos-{place}")),
            numbers.replace(' ', "\n") + "\n",
        )
        .expect("a place's numbers");
        if *mounted {
            std::fs::write(at.join(format!("at-atomos-{place}")), format!("/{place}\n"))
                .expect("a mount");
        }
    }
    for (tool, words) in [
        (
            "zfs",
            "[ \"$1 $2 $3 $4 $5\" = 'get -Hp -o value \
             used,reservation,usedbydataset,refreservation' ] || exit 2; cat \
             \"$(dirname \"$0\")/held-${6#data/}\"",
        ),
        (
            "findmnt",
            "[ \"$1 $2\" = '-rn -S' ] || exit 2; cat \"$(dirname \"$0\")/at-${3#data/}\" \
             2>/dev/null; exit 0",
        ),
    ] {
        atomos_testkit::executable::write(at.join(tool), format!("#!/bin/sh\n{words}\n"), 0o755);
    }
    let ran = atomos_testkit::run::command("bash")
        .args([
            "-c",
            &format!(
                "set -u; PATH='{}':\"$PATH\"; reserved=data/atomos-leases; most=1073741824; \
                 fail() {{ echo \"$*\"; exit 1; }}; reserving() {{{reserving}echo filled",
                at.display()
            ),
        ])
        .output()
        .expect("bash runs");
    assert!(
        ran.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
    )
}
