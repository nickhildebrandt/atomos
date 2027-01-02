// SPDX-License-Identifier: Apache-2.0

//! The snapshot chain's pieces of the backup's programs (M10.58; attack-r2-1,
//! attack-r2-2): a snapshot's name is the moment a clock said, which may
//! stand anywhere until the time service sets it, so what a hub goes on
//! from and which moment a restore's `newest` is follow the order the
//! machine took its snapshots in -- its bookmarks' -- and a name is only
//! judged, against a time the time service trusts, and said where a clock
//! that stood ahead gave it.

use atomos_time::trust::MAXDIST;

/// How many seconds a snapshot's name may lie after a time the time service
/// trusts before it is said to be named by a clock that stood ahead: the
/// root distance -- the error bound of the time a clock follows -- each of
/// the two clocks, the one that named it, had it been trusted, and the one
/// judging it, may have and still be trusted, RFC 5905's `MAXDIST`
/// ([`MAXDIST`]), and the second both are cut to, a name and the time
/// `atomos-time trusted` tells being whole seconds. A name past it was
/// given by a clock ahead of the time any trusted time service follows; one
/// within it may have been given by a trusted one. A wall clock the steerer
/// still slews towards that time may lie further off, which raises a
/// warning at most -- a name is never refused. The name is taken before any
/// judging of it, never later: a pull or a fetch only lies after it.
pub(super) const NAMED_AHEAD_AT_MOST: u64 = 2 * MAXDIST.as_secs() + 1;

/// What judges a snapshot's name, `$1`, against the time this machine's
/// time service trusts, `$3`: where the name lies later than that time by
/// more than [`NAMED_AHEAD_AT_MOST`], said at the warning level, `$2`
/// saying whose it is and `$4` whose time it is, `this hub` or `this
/// machine` -- in a hub's journal a line that names a machine first would
/// read as that machine's time -- a name being a moment a clock gave, which names
/// alone are compared as, both of one fixed width in UTC. Nothing is
/// refused by it: a name is a label, and the data comes first.
pub(super) const JUDGED: &str = r#"judged() {
    latest=$(date -u -d "@$(($3 + @AHEAD@))" +%Y%m%dT%H%M%SZ)
    [ "$1" \> "@PREFIX@$latest" ] || return 0
    echo "<4>$2 under a name later than $(date -u -d "@$3" +%Y%m%dT%H%M%SZ), the time $4 trusts, by more than @AHEAD@ s: a clock that stood ahead named it"
}"#;

/// Of the moments a hub lists of every dataset of a pool, the newest the
/// machine took, by the order of its own bookmarks, never by a name: read
/// from the hub's list, a line `--`, and the machine's bookmarks of each
/// dataset in the order it took them, given the pool and its datasets; it
/// prints that moment -- the newest whose bookmark of every dataset has the
/// GUID the hub lists it with -- and on a line of its own each moment the
/// machine took after it, which the hub lists not so; nothing where no
/// bookmark of the machine's confirms one the hub lists.
pub(super) const CHAINED: &str = r##"awk -v pool="$pool" -v names="$names" '
BEGIN { count = split(names, dataset, " "); first = pool "/" dataset[1] }
$0 == "--" { mine = 1; next }
!mine { split($1, at, "@"); held[at[1] " " at[2] " " $2] = 1; next }
{
    split($1, at, "#"); guid[at[1] " " at[2]] = $2
    if (at[1] == first) taken[++marks] = at[2]
}
END {
    for (i = marks; i > 0; i--) {
        one = taken[i]; whole = 1
        for (d = 1; d <= count; d++) {
            name = pool "/" dataset[d]
            if (!((name " " one) in guid) || !((name " " one " " guid[name " " one]) in held)) { whole = 0; break }
        }
        if (whole) { print one; print later; exit }
        later = one (later == "" ? "" : " ") later
    }
}'"##;

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::super::tests::{
        MONDAY, Machine, backed_up, days_after, fetched, pulled, site, snapshotted, told,
    };

    /// Where the hub keeps `files`'s `srv`.
    const PARENT: &str = "backups/atomos-backups/files/data/srv";

    /// The name a clock standing at `seconds` gives a snapshot, its moment
    /// alone (`YYYYMMDDTHHMMSSZ`, UTC): as the one writer of the spelling
    /// writes it, by jiff's calendar (decision 0107), held to the one reader
    /// of moments, which reads it back as the same second.
    fn named(seconds: u64) -> String {
        let moment = atomos_engine::moment::stamped(UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(
            atomos_backup_moment::Moment::of_snapshot(&format!("atomos-{moment}"))
                .map(|read| read.seconds()),
            i64::try_from(seconds).ok(),
            "{moment}"
        );
        moment
    }

    /// The chain of a machine's snapshots decides what a hub receives and
    /// which moment a restore's `newest` is, never their names (attack-r2-1,
    /// attack-r2-2, 2026-12-29): a name is a label a clock gave, which `--at`
    /// looks up and a reader judges against a trusted time.
    mod pulled_and_fetched {
        use atomos_time::program::{JUMPED, UNTRUSTED};

        use super::{
            MONDAY, Machine, PARENT, backed_up, days_after, fetched, pulled, site, snapshotted,
            told,
        };

        /// The machine's snapshots taken at `when`, its time service trusting
        /// `trusted`, and the hub's own trusted time `trusted` as it pulls
        /// them: what the pull said.
        fn taken_and_pulled(
            machine: &Machine,
            hub: &Machine,
            when: (u64, &str),
            trusted: u64,
        ) -> String {
            machine.trusts(0, Some(trusted));
            snapshotted(machine, when);
            hub.trusts(0, Some(trusted));
            pulled(hub)
        }

        /// The snapshots below `parent` on `machine`, in the order received.
        fn received(machine: &Machine, parent: &str) -> String {
            machine.zfs(&[
                "list",
                "-H",
                "-o",
                "name",
                "-t",
                "snapshot",
                "-s",
                "createtxg",
                "-r",
                parent,
            ])
        }

        /// Verifies: REQ-BACKUP-194, REQ-BACKUP-196, REQ-BACKUP-198,
        /// REQ-BACKUP-204. Technique:
        /// scenario, attack-r2-1's proof turned to the behaviour wanted.
        /// Oracle: the order the machine took its snapshots in; a name from
        /// the future warned of once, by the hub's trusted time.
        #[test]
        fn a_snapshot_named_by_a_clock_ahead_stops_no_later_pull_and_is_never_the_newest() {
            let (machine, hub) = site();
            taken_and_pulled(&machine, &hub, MONDAY, MONDAY.0);
            // The machine's clock ten years ahead for one snapshot, the time
            // its time service trusts right.
            let tuesday = days_after(MONDAY, 1, "20261216T020000Z").0;
            let said = taken_and_pulled(&machine, &hub, (tuesday, "20361216T020000Z"), tuesday);
            assert!(
                said.contains(
                    "<4>files took data/srv@atomos-20361216T020000Z under a name later than \
                     20261216T020000Z, the time this hub trusts, by more than 3 s: a clock that \
                     stood ahead named it\n"
                ),
                "{said}"
            );
            // The clock right again: each later snapshot pulled, and nothing
            // warned of again.
            for (day, moment) in [(2, "20261217T020000Z"), (3, "20261218T020000Z")] {
                let when = days_after(MONDAY, day, moment);
                let said = taken_and_pulled(&machine, &hub, when, when.0);
                assert!(
                    said.contains(&format!(
                        "the dataset data/srv of files is backed up as of atomos-{moment}\n"
                    )),
                    "{said}"
                );
                assert!(!said.contains("<4>"), "{said}");
            }
            let generation = format!("{PARENT}/atomos-20261215T020000Z");
            assert_eq!(
                received(&hub, &generation),
                [
                    "20261215T020000Z",
                    "20361216T020000Z",
                    "20261217T020000Z",
                    "20261218T020000Z"
                ]
                .map(|moment| format!("{generation}@atomos-{moment}\n"))
                .concat()
            );
            assert_eq!(
                hub.property(&format!("{generation}@atomos-20261218T020000Z"), "userrefs"),
                "1",
                "the newest held"
            );
            // The machine's own newest that the hub holds, by the chain.
            let said = fetched(&machine, "newest");
            assert!(
                said.contains("are fetched from the hub as of 20261218T020000Z\n")
                    && !said.contains("<4>"),
                "{said}"
            );
            // Asked by its name, taken as named, and warned of by the time the
            // machine trusts.
            let said = fetched(&machine, "20361216T020000Z");
            assert!(
                said.contains(
                    "<4>the backups of data are fetched as of 20361216T020000Z under a name later \
                     than 20261218T020000Z, the time this machine trusts, by more than 3 s"
                ),
                "{said}"
            );
        }

        /// Verifies: REQ-BACKUP-198, REQ-BACKUP-127 at the restore. Technique:
        /// fault injection, attack-r2-2's proof turned: the hub's list without
        /// its newest moment. Oracle: the machine's own bookmarks.
        #[test]
        fn a_hub_that_withholds_the_newest_has_the_newest_it_holds_fetched_and_the_rest_said() {
            let (machine, _hub) = backed_up();
            let listed = machine.run("ssh", &["atomos-backup@10.9.0.2", "list"], None);
            let withheld: String = String::from_utf8_lossy(&listed.stdout)
                .lines()
                .filter(|line| !line.contains("@atomos-20261216T020000Z"))
                .flat_map(|line| [line, "\n"])
                .collect();
            machine.write("far/10.9.0.2.listed", &withheld);
            let said = fetched(&machine, "newest");
            assert!(
                said.contains(
                    "<4>the hub holds no backup of every dataset of data as of 20261216T020000Z, \
                     which this machine took later: the newest it holds, 20261215T020000Z, is \
                     fetched, and atomos restore --at names another\n"
                ) && said.contains("are fetched from the hub as of 20261215T020000Z\n"),
                "{said}"
            );
            // A hub that lists the newest's name with another GUID holds no
            // snapshot of the machine's at it: the same.
            let monday = machine.property("data/srv@atomos-20261215T020000Z", "guid");
            let tuesday = machine.property("data/srv@atomos-20261216T020000Z", "guid");
            let forged = String::from_utf8_lossy(&listed.stdout).replace(
                &format!("@atomos-20261216T020000Z {tuesday} "),
                &format!("@atomos-20261216T020000Z {monday} "),
            );
            machine.write("far/10.9.0.2.listed", &forged);
            let said = fetched(&machine, "newest");
            assert!(
                said.contains("as of 20261216T020000Z, which this machine took later")
                    && said.contains("are fetched from the hub as of 20261215T020000Z\n"),
                "{said}"
            );
        }

        /// Verifies: REQ-BACKUP-202. Technique: equivalence classes (a pool
        /// that keeps no bookmark of the backup's). Oracle: the hub's own
        /// order of receiving, never the names, which run against it here.
        #[test]
        fn a_pool_that_keeps_no_bookmark_fetches_the_last_moment_the_hub_received_said_unconfirmed()
        {
            let (machine, hub) = site();
            taken_and_pulled(&machine, &hub, (MONDAY.0, "20361215T020000Z"), MONDAY.0);
            let tuesday = days_after(MONDAY, 1, "20261216T020000Z");
            taken_and_pulled(&machine, &hub, tuesday, tuesday.0);
            for dataset in ["srv", "atomos-journal"] {
                for moment in ["20361215T020000Z", "20261216T020000Z"] {
                    machine.zfs(&["destroy", &format!("data/{dataset}#atomos-{moment}")]);
                }
            }
            let said = fetched(&machine, "newest");
            assert!(
                said.contains(
                    "<4>no bookmark this machine keeps of data confirms a moment the hub holds: the \
                     last the hub received, 20261216T020000Z, is fetched, unconfirmed by this machine\n"
                ) && said.contains("are fetched from the hub as of 20261216T020000Z\n"),
                "{said}"
            );
        }

        /// Verifies: REQ-BACKUP-202, REQ-BACKUP-203. Technique: scenario, a
        /// pool made anew under a name its first generation holds, then its
        /// bookmarks lost but the one of a snapshot the hub has not pulled.
        /// Oracle: the hub's order of receiving, a name it holds twice at its
        /// last place; the machine's latest bookmark named beside the moment
        /// fetched.
        #[test]
        fn a_name_the_hub_holds_twice_is_fetched_as_it_received_it_last_and_the_machine_s_own_latest_said()
         {
            let (machine, hub) = site();
            let ahead = (MONDAY.0, "20361215T020000Z");
            taken_and_pulled(&machine, &hub, ahead, MONDAY.0);
            let tuesday = days_after(MONDAY, 1, "20261216T020000Z");
            taken_and_pulled(&machine, &hub, tuesday, tuesday.0);
            // The pool made anew: nothing of the backup's left on it.
            let lost = |moments: &[&str]| {
                for dataset in ["srv", "atomos-journal"] {
                    for moment in moments {
                        for one in [
                            format!("data/{dataset}@atomos-{moment}"),
                            format!("data/{dataset}#atomos-{moment}"),
                        ] {
                            machine.zfs(&["destroy", &one]);
                        }
                    }
                }
            };
            lost(&["20361215T020000Z", "20261216T020000Z"]);
            let wednesday = days_after(MONDAY, 2, "20261217T020000Z");
            let said = taken_and_pulled(&machine, &hub, (wednesday.0, ahead.1), wednesday.0);
            let again = format!("{PARENT}/atomos-20361215T020000Z-");
            assert!(
                said.contains(&format!(
                    "<4>an earlier generation of the backups of data/srv of files is named \
                     atomos-20361215T020000Z: the new one is {again}"
                )),
                "{said}"
            );
            let received_last = hub
                .zfs(&[
                    "list",
                    "-H",
                    "-p",
                    "-o",
                    "name,guid",
                    "-t",
                    "snapshot",
                    "-s",
                    "createtxg",
                    "-r",
                    PARENT,
                ])
                .lines()
                .last()
                .map(|line| line.rsplit('\t').next().unwrap_or_default().to_owned())
                .expect("the hub holds a snapshot of srv");
            // Its bookmarks lost again, and one more snapshot taken, which the
            // hub has not pulled.
            lost(&["20361215T020000Z"]);
            machine.trusts(0, Some(wednesday.0 + 86_400));
            snapshotted(&machine, days_after(MONDAY, 3, "20261218T020000Z"));
            let said = fetched(&machine, "newest");
            assert!(
                said.contains(
                    "<4>no bookmark this machine keeps of data confirms a moment the hub holds: the \
                     last the hub received, 20361215T020000Z, is fetched, unconfirmed by this machine\n"
                ) && said.contains(
                    "<4>this machine took data as of 20261218T020000Z the latest, by its bookmarks, \
                     and the hub lists none of what they hold: a hub that withholds every one \
                     chooses the moment fetched, and atomos restore --at names another\n"
                ),
                "{said}"
            );
            assert_eq!(
                machine.property("data/atomos-restore/srv@atomos-20361215T020000Z", "guid"),
                received_last
            );
        }

        /// Verifies: REQ-BACKUP-194. Technique: fault injection (a snapshot
        /// whose bookmark is gone, the snapshot the backups go on from thinned
        /// to its bookmark). Oracle: the machine's bookmarks alone place a
        /// snapshot after the one the backups go on from: one without is said,
        /// and the next goes on past it.
        #[test]
        fn a_snapshot_without_its_bookmark_is_said_by_the_hub_and_the_chain_goes_on_past_it() {
            let (machine, hub) = site();
            taken_and_pulled(&machine, &hub, MONDAY, MONDAY.0);
            let tuesday = days_after(MONDAY, 1, "20261216T020000Z");
            taken_and_pulled(&machine, &hub, tuesday, tuesday.0);
            let wednesday = days_after(MONDAY, 2, "20261217T020000Z");
            machine.trusts(0, Some(wednesday.0));
            snapshotted(&machine, wednesday);
            let unplaced = machine.property("data/srv@atomos-20261217T020000Z", "guid");
            for dataset in ["srv", "atomos-journal"] {
                machine.zfs(&[
                    "destroy",
                    &format!("data/{dataset}@atomos-20261216T020000Z"),
                ]);
                machine.zfs(&[
                    "destroy",
                    &format!("data/{dataset}#atomos-20261217T020000Z"),
                ]);
            }
            hub.trusts(0, Some(wednesday.0));
            let said = pulled(&hub);
            assert!(
                said.contains(&format!(
                    "<4>files lists data/srv@atomos-20261217T020000Z ({unplaced}) and no bookmark of \
                     it: where it lies after the snapshot the backups go on from is unknown, and it \
                     is not received\n"
                )) && said
                    .contains("the dataset data/srv of files is backed up as of its newest already\n"),
                "{said}"
            );
            let thursday = days_after(MONDAY, 3, "20261218T020000Z");
            let said = taken_and_pulled(&machine, &hub, thursday, thursday.0);
            assert!(
                said.contains(
                    "the dataset data/srv of files is backed up as of atomos-20261218T020000Z\n"
                ),
                "{said}"
            );
            assert!(!received(&hub, PARENT).contains("@atomos-20261217T020000Z"));
        }

        /// Verifies: REQ-BACKUP-195, REQ-BACKUP-199, REQ-BACKUP-194. Technique: scenario, a
        /// clock that stood back to a name thinned on the machine and kept on
        /// the hub -- refused by the machine while its bookmark holds the name,
        /// taken once root destroyed that. Oracle: the hub's copy under the
        /// name stays the snapshot it was; the next goes on from the one
        /// before.
        #[test]
        fn a_snapshot_under_a_name_its_generation_holds_is_refused_said_and_the_chain_goes_on() {
            let (machine, hub) = site();
            taken_and_pulled(&machine, &hub, MONDAY, MONDAY.0);
            let monday = machine.property("data/srv@atomos-20261215T020000Z", "guid");
            let later = days_after(MONDAY, 15, "20261230T020000Z");
            taken_and_pulled(&machine, &hub, later, later.0);
            assert!(
                !machine.holds("data/srv@atomos-20261215T020000Z"),
                "thinned"
            );
            // The clock stood back to Monday's name a day later: Monday's
            // bookmarks hold it, and the machine takes nothing.
            machine.trusts(0, Some(later.0 + 86_400));
            machine.when(MONDAY);
            let taken = machine.run("snapshot-a-pool", &["data"], None);
            assert_eq!(taken.status.code(), Some(1), "{}", told(&taken));
            assert!(
                told(&taken).contains(
                    "<3>the clock names the datasets of data @atomos-20261215T020000Z, a moment a \
                     bookmark of data/srv holds already: it stood back, and nothing is snapshotted\n"
                ),
                "{}",
                told(&taken)
            );
            assert!(!machine.holds("data/srv@atomos-20261215T020000Z"));
            // Monday's bookmarks lost -- root on the machine destroyed them --
            // the snapshot is taken, bookmarked and signed under Monday's name,
            // which the hub's generation holds.
            for dataset in ["srv", "atomos-journal"] {
                machine.zfs(&[
                    "destroy",
                    &format!("data/{dataset}#atomos-20261215T020000Z"),
                ]);
            }
            let taken = machine.run("snapshot-a-pool", &["data"], None);
            assert!(taken.status.success(), "{}", told(&taken));
            let stood_back = machine.property("data/srv@atomos-20261215T020000Z", "guid");
            hub.trusts(0, Some(later.0 + 86_400));
            let said = pulled(&hub);
            let generation = format!("{PARENT}/atomos-20261215T020000Z");
            assert!(
                said.contains(&format!(
                    "<3>files took data/srv@atomos-20261215T020000Z ({stood_back}) after the snapshot \
                     {generation} goes on from, under a name an earlier snapshot there holds: it is \
                     not received, and the next goes on from the one before it\n"
                )),
                "{said}"
            );
            assert_eq!(
                hub.property(&format!("{generation}@atomos-20261215T020000Z"), "guid"),
                monday
            );
            // The next snapshot: the one refused is said again while the chain
            // goes on from before it, and the next is received from there; once
            // past it, nothing more is said of it.
            let next = days_after(MONDAY, 17, "20270101T020000Z");
            let said = taken_and_pulled(&machine, &hub, next, next.0);
            assert!(
                said.contains(&format!(
                    "<3>files took data/srv@atomos-20261215T020000Z ({stood_back})"
                )) && said.contains(
                    "the dataset data/srv of files is backed up as of atomos-20270101T020000Z\n"
                ),
                "{said}"
            );
            assert!(machine.calls().contains(
                "zfs send -w -i data/srv#atomos-20261230T020000Z data/srv@atomos-20270101T020000Z"
            ));
            let said = pulled(&hub);
            assert!(
                said.contains(
                    "the dataset data/srv of files is backed up as of its newest already\n"
                ) && !said.contains("<3>"),
                "{said}"
            );
        }

        /// Verifies: REQ-BACKUP-200, REQ-BACKUP-121. Technique: scenario, a
        /// pool made anew by a clock that stood back. Oracle: the hub's order
        /// of receiving: the generation begun last goes on, and is the current
        /// one its thinning keeps the newest of.
        #[test]
        fn a_generation_begun_later_under_an_earlier_name_is_the_one_continued_and_kept_current() {
            let (machine, hub) = site();
            taken_and_pulled(&machine, &hub, MONDAY, MONDAY.0);
            machine.zfs(&["destroy", "-r", "data/srv"]);
            machine.zfs(&[
                "create",
                "-o",
                "encryption=aes-256-gcm",
                "-o",
                "keyformat=raw",
                "-o",
                "encryptionroot=data/srv",
                "data/srv",
            ]);
            let stood_back = (MONDAY.0 + 3600, "20261214T020000Z");
            let said = taken_and_pulled(&machine, &hub, stood_back, stood_back.0);
            assert!(said.contains("<3>files holds neither"), "{said}");
            let tuesday = days_after(MONDAY, 1, "20261216T020000Z");
            let said = taken_and_pulled(&machine, &hub, tuesday, tuesday.0);
            assert!(!said.contains("holds neither"), "{said}");
            let current = format!("{PARENT}/atomos-20261214T020000Z");
            assert_eq!(
                received(&hub, &current),
                format!("{current}@atomos-20261214T020000Z\n{current}@atomos-20261216T020000Z\n")
            );
            assert_eq!(
                hub.property(&format!("{current}@atomos-20261216T020000Z"), "userrefs"),
                "1"
            );
            // A hundred days on: the earlier generation kept whole while the
            // break is undecided (D-20261225-0413-3); once a person released
            // its hold, thinned whole, the current one's newest kept.
            hub.trusts(0, Some(days_after(MONDAY, 100, "").0));
            let earlier = format!("{PARENT}/atomos-20261215T020000Z");
            let thinned = hub.run("thin-the-backups", &[], None);
            assert!(thinned.status.success(), "{}", told(&thinned));
            assert!(hub.holds(&format!("{earlier}@atomos-20261215T020000Z")));
            hub.zfs(&[
                "release",
                "atomos-broken-chain",
                &format!("{earlier}@atomos-20261215T020000Z"),
            ]);
            let thinned = hub.run("thin-the-backups", &[], None);
            assert!(thinned.status.success(), "{}", told(&thinned));
            assert!(!hub.holds(&earlier));
            assert!(hub.holds(&format!("{current}@atomos-20261216T020000Z")));
            assert!(!hub.holds(&format!("{current}@atomos-20261214T020000Z")));
        }

        /// Verifies: REQ-BACKUP-203, REQ-BACKUP-168. Technique: scenario, a
        /// pool made anew whose first snapshot a clock that stood back named as
        /// the hub's first generation is named. Oracle: a generation of its
        /// own, named for its GUID besides, the chain going on in it.
        #[test]
        fn a_generation_begun_under_an_earlier_generation_s_name_is_named_apart_and_goes_on() {
            let (machine, hub) = site();
            taken_and_pulled(&machine, &hub, MONDAY, MONDAY.0);
            // The pool made anew, its first snapshot named by a clock back at
            // Monday's moment.
            for dataset in ["data/srv", "data/atomos-journal"] {
                machine.zfs(&["destroy", "-r", dataset]);
                machine.zfs(&[
                    "create",
                    "-o",
                    "encryption=aes-256-gcm",
                    "-o",
                    "keyformat=raw",
                    "-o",
                    &format!("encryptionroot={dataset}"),
                    dataset,
                ]);
            }
            machine.zfs(&[
                "set",
                &format!("mountpoint={}", machine.at().join("srv").display()),
                "data/srv",
            ]);
            let later = MONDAY.0 + 3600;
            machine.trusts(0, Some(later));
            snapshotted(&machine, MONDAY);
            let guid = machine.property("data/srv@atomos-20261215T020000Z", "guid");
            hub.trusts(0, Some(later));
            let said = pulled(&hub);
            let apart = format!("{PARENT}/atomos-20261215T020000Z-{guid}");
            assert!(
                said.contains(&format!(
                    "<4>an earlier generation of the backups of data/srv of files is named \
                     atomos-20261215T020000Z: the new one is {apart}\n"
                )),
                "{said}"
            );
            let tuesday = days_after(MONDAY, 1, "20261216T020000Z");
            let said = taken_and_pulled(&machine, &hub, tuesday, tuesday.0);
            assert!(!said.contains("holds neither"), "{said}");
            assert_eq!(
                received(&hub, &apart),
                format!("{apart}@atomos-20261215T020000Z\n{apart}@atomos-20261216T020000Z\n")
            );
        }

        /// Verifies: REQ-BACKUP-201, REQ-BACKUP-196. Technique: state transition (untrusted,
        /// jumped, trusted). Oracle: decision 0207's trusted time; a jump is
        /// no time to judge by.
        #[test]
        fn a_name_received_while_no_time_is_trusted_is_judged_once_at_the_first_trusted_pull() {
            let (machine, hub) = site();
            snapshotted(&machine, MONDAY);
            hub.trusts(UNTRUSTED, None);
            pulled(&hub);
            let generation = format!("{PARENT}/atomos-20261215T020000Z");
            let first = format!("{generation}@atomos-20261215T020000Z");
            assert_eq!(hub.property(&first, "atomos:backup-name-unjudged"), "yes");
            // Ten years ahead, received while the hub's clock jumped as far:
            // marked, never judged by the jump.
            let tuesday = days_after(MONDAY, 1, "").0;
            machine.trusts(0, Some(tuesday));
            snapshotted(&machine, (tuesday, "20361216T020000Z"));
            hub.trusts(JUMPED, Some(days_after(MONDAY, 3652, "").0));
            let said = pulled(&hub);
            assert!(!said.contains("stood ahead"), "{said}");
            let ahead = format!("{generation}@atomos-20361216T020000Z");
            assert_eq!(hub.property(&ahead, "atomos:backup-name-unjudged"), "yes");
            // A time trusted, nothing new to pull: each judged, once.
            hub.trusts(0, Some(tuesday + 3600));
            let said = pulled(&hub);
            // One line for each dataset, srv and the journal's.
            for dataset in ["srv", "atomos-journal"] {
                assert_eq!(
                    said.matches(&format!(
                        "files took data/{dataset}@atomos-20361216T020000Z"
                    ))
                    .count(),
                    1,
                    "{said}"
                );
            }
            assert_eq!(said.matches("stood ahead").count(), 2, "{said}");
            assert!(
                said.contains(
                    "<4>files took data/srv@atomos-20361216T020000Z under a name later than \
                     20261216T030000Z"
                ),
                "{said}"
            );
            for one in [&first, &ahead] {
                assert_eq!(hub.property(one, "atomos:backup-name-unjudged"), "-");
            }
            let said = pulled(&hub);
            assert!(!said.contains("stood ahead"), "{said}");
        }
    }

    /// A generation a later stream left unsealed, which no pull goes on in,
    /// held at its last whole snapshot by madeonce's hold of a broken chain
    /// (D-20261231-1241-2; simpler-r77's note): the one keeping of an
    /// earlier generation, whose one release 05-hubholdact signs.
    mod left_unsealed {
        use super::super::super::tests::undecided;
        use super::super::super::{PULL, program};
        use super::{MONDAY, Machine, days_after, pulled, site, snapshotted, told};

        /// Where the hub keeps `files`'s `srv` as pulled on Monday and
        /// Tuesday.
        const EARLIER: &str = "backups/atomos-backups/files/data/srv/atomos-20261215T020000Z";

        /// Its last whole snapshot, Tuesday's.
        const LAST: &str = "backups/atomos-backups/files/data/srv/atomos-20261215T020000Z\
                            @atomos-20261216T020000Z";

        /// The site after Monday's and Tuesday's pulls, a later stream
        /// having left [`EARLIER`] unsealed -- a snapshot received into it
        /// and a property it carried, which the pull refused -- and the
        /// next pull on Thursday beginning a generation of its own, the
        /// pull being `pull` where one is given: the machine, the hub and
        /// what that pull said.
        fn left(pull: Option<&str>) -> (Machine, Machine, String) {
            let (machine, hub) = site();
            snapshotted(&machine, MONDAY);
            pulled(&hub);
            snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
            hub.when(days_after(MONDAY, 1, "20261216T020000Z"));
            pulled(&hub);
            hub.zfs(&["snapshot", &format!("{EARLIER}@atomos-20261217T020000Z")]);
            let at = format!("z/{}", EARLIER.replace('/', "%"));
            hub.write(&format!("{at}/p.compression"), "zstd\n");
            hub.write(&format!("{at}/s.compression"), "received\n");
            if let Some(pull) = pull {
                atomos_testkit::executable::write(
                    hub.at().join("bin/pull-a-backup"),
                    hub.moved(pull),
                    0o755,
                );
            }
            snapshotted(&machine, days_after(MONDAY, 3, "20261218T020000Z"));
            hub.when(days_after(MONDAY, 3, "20261218T020000Z"));
            let said = pulled(&hub);
            (machine, hub, said)
        }

        /// Verifies: D-20261231-1241-2 (an earlier generation goes only by
        /// a person's act, never by its age), built as madeonce's hold.
        /// Technique: state transition (a generation pulled onto twice; a
        /// later stream leaves it unsealed; the next pull begins a
        /// generation of its own; past keeping). Oracle: the decision and
        /// simpler-r77's note -- its last whole snapshot held under the
        /// broken chain's tag by the pull, said as an error, the machine's
        /// unit failing while it stands, and nothing of it thinned.
        #[test]
        fn a_generation_a_later_stream_left_unsealed_is_held_at_its_last_whole_snapshot() {
            let (_machine, hub, said) = left(None);
            assert!(
                said.contains(&format!(
                    "<3>{EARLIER}, an earlier generation of what files sent, which a later \
                     stream left no whole backup, is kept whole: the chain broke after \
                     atomos-20261216T020000Z: nothing of it is thinned until a person lets it \
                     age out, releasing the hold atomos-broken-chain of {LAST}\n"
                )),
                "{said}"
            );
            assert!(
                hub.zfs(&["holds", "-H", LAST])
                    .contains("\tatomos-broken-chain\t"),
                "held by the break's tag"
            );
            assert!(!hub.zfs(&["holds", "-H", LAST]).contains("atomos-newest"));
            assert!(undecided(&hub).0, "the machine's unit fails");
            // Pulled again: held once.
            pulled(&hub);
            assert_eq!(hub.property(LAST, "userrefs"), "1");
            hub.when(days_after(MONDAY, 200, "20270703T020000Z"));
            let thinned = hub.run("thin-the-backups", &[], None);
            assert!(thinned.status.success(), "{}", told(&thinned));
            assert!(
                told(&thinned).contains(&format!(
                    "<4>{EARLIER} is kept whole: the chain broke after it, and no person has \
                     decided the break: nothing of it is thinned\n"
                )),
                "{}",
                told(&thinned)
            );
            for kept in ["20261215T020000Z", "20261216T020000Z", "20261217T020000Z"] {
                assert!(hub.holds(&format!("{EARLIER}@atomos-{kept}")), "{kept}");
            }
        }

        /// The breaker: the pull as cut 8 closed it, which let its own hold
        /// go and laid none -- the last whole copies age out.
        #[test]
        fn the_pull_that_laid_no_hold_let_an_unsealed_generation_age_out() {
            let own = program(PULL);
            let asked = "                ! whole \"${held%@*}\" && ! broken \"$held\"; then\n";
            assert!(own.contains(asked), "{own}");
            let (_machine, hub, said) =
                left(Some(&own.replace(asked, "                false; then\n")));
            assert!(!said.contains("left no whole backup"), "{said}");
            hub.when(days_after(MONDAY, 200, "20270703T020000Z"));
            let thinned = hub.run("thin-the-backups", &[], None);
            assert!(thinned.status.success(), "{}", told(&thinned));
            for lost in ["20261215T020000Z", "20261216T020000Z"] {
                assert!(
                    !hub.holds(&format!("{EARLIER}@atomos-{lost}")),
                    "{lost}: {}",
                    told(&thinned)
                );
            }
        }
    }

    /// The chain's rule over random histories: snapshots named by a clock that
    /// may stand ahead or back -- back to the very moment of an earlier one,
    /// too -- interleaved with pulls, each followed by a restore's fetch of
    /// `newest`.
    mod property {
        use std::collections::BTreeMap;

        use proptest::prelude::*;

        use super::{MONDAY, Machine, PARENT, fetched, named, pulled, site, told};

        /// Ten years, in seconds: how far ahead a clock that stands ahead is.
        const DECADE: u64 = 3652 * 86_400;

        /// How the clock that names a snapshot stands to the time it is taken
        /// at, which the machine's and the hub's time services trust.
        #[derive(Debug, Clone, Copy)]
        enum Clock {
            /// Right.
            Right,
            /// Ten years ahead.
            Ahead,
            /// Back by as many days.
            Back(u8),
            /// Back to the very moment of an earlier snapshot, so many before
            /// the last (counted round): the name it gave once, given again --
            /// its bookmarks destroyed first by root on the machine, where it
            /// says so.
            Again(u8, bool),
        }

        /// One step of a history.
        #[derive(Debug, Clone, Copy)]
        enum Step {
            /// The machine's snapshots, so many days after the step before,
            /// named by the clock as it stands.
            Snapshot {
                /// Days after the step before; up to sixteen, past the two
                /// weeks the machine keeps a snapshot.
                days: u8,
                /// The clock that names them.
                clock: Clock,
            },
            /// The hub's pull, then the machine's fetch of `newest`.
            Pull,
        }

        /// A history of up to seven steps.
        fn histories() -> impl Strategy<Value = Vec<Step>> {
            let clock = prop_oneof![
                Just(Clock::Right),
                Just(Clock::Ahead),
                (1..=20_u8).prop_map(Clock::Back),
                (0..=5_u8, any::<bool>()).prop_map(|(before, lost)| Clock::Again(before, lost)),
            ];
            let step = prop_oneof![
                (0..=16_u8, clock).prop_map(|(days, clock)| Step::Snapshot { days, clock }),
                Just(Step::Pull),
            ];
            prop::collection::vec(step, 1..=7)
        }

        /// A snapshot of `srv` the machine took, in the order it took them.
        #[derive(Debug)]
        struct Taken {
            /// Its moment, as its name says it.
            moment: String,
            /// Its GUID.
            guid: String,
            /// Whether its bookmark has its GUID: a name a clock that stood
            /// back gave again has an earlier one's.
            bookmarked: bool,
            /// Whether its name lies ahead of the time it was taken at.
            ahead: bool,
        }

        /// The GUIDs of what `hub` holds of `srv`, in the order received:
        /// none before its first pull.
        fn held(hub: &Machine) -> Vec<String> {
            if !hub.holds(PARENT) {
                return Vec::new();
            }
            hub.zfs(&[
                "list",
                "-H",
                "-p",
                "-o",
                "guid",
                "-t",
                "snapshot",
                "-s",
                "createtxg",
                "-r",
                PARENT,
            ])
            .lines()
            .map(str::to_owned)
            .collect()
        }

        /// The machine's `srv` snapshot under the moment `moment`, its GUID,
        /// where it holds one.
        fn guid_of(machine: &Machine, moment: &str) -> Option<String> {
            let name = format!("data/srv@atomos-{moment}");
            machine
                .holds(&name)
                .then(|| machine.property(&name, "guid"))
        }

        /// The moment the clock `clock` names a snapshot taken at `seconds`,
        /// `earlier` being what was taken before, and whether it lies ahead.
        fn naming(clock: Clock, seconds: u64, earlier: &[Taken]) -> (String, bool) {
            match clock {
                Clock::Right => (named(seconds), false),
                Clock::Ahead => (named(seconds + DECADE), true),
                Clock::Back(days) => (named(seconds - u64::from(days) * 86_400), false),
                Clock::Again(before, _) => earlier
                    .iter()
                    .rev()
                    .nth(usize::from(before) % earlier.len().max(1))
                    .map_or_else(
                        || (named(seconds), false),
                        |one| (one.moment.clone(), one.ahead),
                    ),
            }
        }

        /// The snapshots taken at `seconds`, named `moment`, the time trusted
        /// right: what was taken -- none where the name is a snapshot's the
        /// machine still holds, or a bookmark's, which it refuses, said.
        fn taken(
            machine: &Machine,
            seconds: u64,
            (moment, ahead): (String, bool),
        ) -> Option<Taken> {
            let before = guid_of(machine, &moment);
            let marked = machine.holds(&format!("data/srv#atomos-{moment}"));
            machine.trusts(0, Some(seconds));
            machine.when((seconds, &moment));
            let ran = machine.run("snapshot-a-pool", &["data"], None);
            if before.is_some() {
                assert!(
                    ran.status.success() && told(&ran).contains("already"),
                    "{}",
                    told(&ran)
                );
                return None;
            }
            if marked {
                assert!(
                    !ran.status.success()
                        && told(&ran).contains("it stood back, and nothing is snapshotted"),
                    "{}",
                    told(&ran)
                );
                assert_eq!(guid_of(machine, &moment), None);
                return None;
            }
            assert!(ran.status.success(), "{}", told(&ran));
            let guid = guid_of(machine, &moment).expect("taken");
            assert_eq!(
                machine.property(&format!("data/srv#atomos-{moment}"), "guid"),
                guid,
                "bookmarked"
            );
            Some(Taken {
                moment,
                guid,
                bookmarked: true,
                ahead,
            })
        }

        /// Root on the machine destroying the bookmarks named `moment` where
        /// their snapshots are gone, so that a clock back at it names a
        /// snapshot again: what was taken under it bookmarked no more.
        fn lost(machine: &Machine, moment: &str, history: &mut [Taken]) {
            if guid_of(machine, moment).is_some() {
                return;
            }
            for dataset in ["srv", "atomos-journal"] {
                let mark = format!("data/{dataset}#atomos-{moment}");
                if machine.holds(&mark) {
                    machine.zfs(&["destroy", &mark]);
                }
            }
            for one in history.iter_mut().filter(|one| one.moment == moment) {
                one.bookmarked = false;
            }
        }

        /// Holds a pull that said `said`, `listed` being the GUIDs of `srv`'s
        /// snapshots the machine held as it pulled and `before` what the hub
        /// held before it, to the chain: every snapshot the machine held, taken
        /// after the one the hub received last, is on the hub now, or was
        /// refused under a name the hub held already, said; where the hub held
        /// nothing, the newest.
        fn held_to_the_chain(
            hub: &Machine,
            history: &[Taken],
            listed: &[String],
            before: &[String],
            said: &str,
        ) {
            let after = held(hub);
            // Where the hub held nothing, or the machine holds neither the
            // snapshot nor the bookmark it goes on from -- root destroyed it --
            // the newest whole.
            let whole = said.contains(
                "<3>files holds neither the snapshot nor the bookmark the backups of data/srv",
            );
            let Some(base) = before.last().filter(|_| !whole) else {
                let newest = history
                    .iter()
                    .rev()
                    .find(|one| listed.contains(&one.guid))
                    .expect("a snapshot pulled whole");
                assert!(after.contains(&newest.guid), "{said}");
                return;
            };
            let from = history
                .iter()
                .position(|one| &one.guid == base)
                .expect("the hub's base is a snapshot the machine took");
            for one in history[from + 1..]
                .iter()
                .filter(|one| listed.contains(&one.guid))
            {
                let refused = format!(
                    "<3>files took data/srv@atomos-{} ({})",
                    one.moment, one.guid
                );
                assert!(
                    after.contains(&one.guid) || said.contains(&refused),
                    "{one:?} neither received nor refused:\n{said}"
                );
            }
        }

        /// Holds the fetch of `newest` after a pull to the chain: the last
        /// snapshot the machine took and bookmarked that the hub holds; where
        /// it holds none, the last it received, said unconfirmed.
        fn fetched_by_the_chain(machine: &Machine, hub: &Machine, history: &[Taken]) {
            let holds = held(hub);
            let said = fetched(machine, "newest");
            if let Some(newest) = history
                .iter()
                .rev()
                .find(|one| one.bookmarked && holds.contains(&one.guid))
            {
                assert!(
                    said.contains(&format!("as of {}\n", newest.moment))
                        && !said.contains("unconfirmed"),
                    "{newest:?}:\n{said}"
                );
            } else {
                let last = holds.last().expect("the hub holds a snapshot");
                let last = history
                    .iter()
                    .find(|one| &one.guid == last)
                    .expect("one the machine took");
                assert!(
                    said.contains(&format!("as of {}\n", last.moment))
                        && said.contains("unconfirmed"),
                    "{last:?}:\n{said}"
                );
            }
        }

        /// Runs `history` on a site of its own, and holds each step to the
        /// chain's rule.
        fn ran(history: &[Step]) {
            let (machine, hub) = site();
            let mut seconds = MONDAY.0;
            let mut taken_so_far: Vec<Taken> = Vec::new();
            let mut pulls = String::new();
            for step in history {
                match *step {
                    Step::Snapshot { days, clock } => {
                        seconds += u64::from(days) * 86_400 + 60;
                        let name = naming(clock, seconds, &taken_so_far);
                        if matches!(clock, Clock::Again(_, true)) {
                            lost(&machine, &name.0, &mut taken_so_far);
                        }
                        taken_so_far.extend(taken(&machine, seconds, name));
                    }
                    Step::Pull => {
                        let listed: Vec<String> = taken_so_far
                            .iter()
                            .filter(|one| {
                                guid_of(&machine, &one.moment).as_ref() == Some(&one.guid)
                            })
                            .map(|one| one.guid.clone())
                            .collect();
                        if listed.is_empty() {
                            continue;
                        }
                        let before = held(&hub);
                        hub.trusts(0, Some(seconds));
                        let said = pulled(&hub);
                        held_to_the_chain(&hub, &taken_so_far, &listed, &before, &said);
                        pulls.push_str(&said);
                        fetched_by_the_chain(&machine, &hub, &taken_so_far);
                    }
                }
            }
            // A name from the future warned of once where a snapshot under it
            // was received -- a name given twice is received once at most --
            // and no other.
            let holds = held(&hub);
            let mut expected: BTreeMap<&str, usize> = BTreeMap::new();
            for one in &taken_so_far {
                *expected.entry(one.moment.as_str()).or_default() +=
                    usize::from(one.ahead && holds.contains(&one.guid));
            }
            for (moment, expected) in expected {
                let warned = pulls
                    .matches(&format!(
                        "<4>files took data/srv@atomos-{moment} under a name later than"
                    ))
                    .count();
                assert_eq!(warned, expected, "{moment}:\n{pulls}");
            }
        }

        /// Verifies: the property's own oracle. Technique: histories
        /// chosen, one for each branch the random ones reach seldom or never
        /// in a few cases: a name given again while its snapshot is there,
        /// snapshotted already; a name given again once its snapshot was
        /// thinned, its bookmarks destroyed, a new generation begun whole;
        /// and a hub that holds nothing the machine still bookmarks,
        /// fetched unconfirmed. Oracle: the same as the property's.
        #[test]
        fn the_chain_s_oracle_holds_on_a_history_chosen_for_each_branch() {
            ran(&[
                Step::Snapshot {
                    days: 0,
                    clock: Clock::Right,
                },
                Step::Snapshot {
                    days: 0,
                    clock: Clock::Again(0, true),
                },
            ]);
            ran(&[
                Step::Snapshot {
                    days: 0,
                    clock: Clock::Right,
                },
                Step::Pull,
                Step::Snapshot {
                    days: 16,
                    clock: Clock::Right,
                },
                Step::Snapshot {
                    days: 0,
                    clock: Clock::Again(1, true),
                },
                Step::Pull,
            ]);
            let (machine, hub) = site();
            let first = taken(&machine, MONDAY.0, (MONDAY.1.to_owned(), false)).expect("taken");
            hub.trusts(0, Some(MONDAY.0));
            pulled(&hub);
            for dataset in ["srv", "atomos-journal"] {
                machine.zfs(&["destroy", &format!("data/{dataset}#atomos-{}", MONDAY.1)]);
            }
            fetched_by_the_chain(
                &machine,
                &hub,
                &[Taken {
                    bookmarked: false,
                    ..first
                }],
            );
        }

        proptest! {
            // Each case runs the backup's programs some thirty times over the
            // model of `zfs`, a shell process each call: a few seconds a case.
            #![proptest_config(atomos_testkit::properties::with_cases(12))]

            /// Verifies: REQ-BACKUP-194, REQ-BACKUP-195, REQ-BACKUP-196,
            /// REQ-BACKUP-198, REQ-BACKUP-200. Technique: property over random histories of
            /// snapshots, names from a clock that stands right, ten years
            /// ahead, days back or back to an earlier snapshot's moment, and
            /// pulls. Oracle: the order the machine took them in; after each
            /// pull, every snapshot it took after the hub's base on the hub or
            /// refused as a name the generation held, said; `newest` the last
            /// it took and bookmarked that the hub holds, else the hub's last,
            /// unconfirmed; a name from the future warned of once.
            #[test]
            fn backups_follow_the_chain_whatever_names_a_clock_gives(history in histories()) {
                ran(&history);
            }
        }
    }
}
