// SPDX-License-Identifier: Apache-2.0

//! What a site's backup hub pulls of a replicated volume, and whose
//! signatures it takes for it (replication-review §3.2).
//!
//! **The hub pulls each volume from its holder only**, never from a copy:
//! the source the Lease names, at the Lease's generation and never above
//! it, and at the highest generation the hub has received or above it --
//! the same check that admits a copy's pull ([`crate::copies::plan`]), one
//! function for both. A copy received raw keeps its source's GUIDs, so after a
//! takeover the hub's newest snapshot, or the holder's bookmark of it, is on
//! the new holder too, and the hub goes on from it without a new whole
//! send.
//!
//! **The hub pulls the newest snapshot only.** A volume is snapshotted at
//! every replication interval -- every five minutes in the site (decision
//! 0127 rule 11) -- and stepping through each would keep 288 snapshots a
//! day of every volume on the hub. [`plan`] pulls from the hub's newest to
//! the holder's newest in one incremental step (`zfs send -w -i`), so that
//! the hub keeps one snapshot per `backup.every`; a copy's own pull keeps
//! every snapshot between (`-I`, [`crate::copies::Pull::Incremental`]),
//! since a copy serves the holder's thinned history after a takeover. Where
//! the holder holds neither the hub's newest nor a bookmark of it, the hub
//! begins its record of the volume anew with the holder's newest, whole,
//! and never receives over what it holds.
//!
//! A volume moves between machines, so the hub keeps it in a place of its
//! own, not the machine's (`atomos_config::schema::backup::volume_place`),
//! and takes a snapshot's signature by any machine the volume may be held
//! on ([`Signers`]): the snapshots of one volume were taken by each holder
//! in turn.

use std::collections::BTreeSet;

use crate::copies::{Refusal, Snapshot, Source, admitted};
use crate::generation::Generation;

/// What the hub does to hold a volume's newest snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pull {
    /// It holds the holder's newest already.
    Current,
    /// The holder's newest, whole: the hub holds nothing of the volume, or
    /// nothing the holder can go on from.
    Whole {
        /// The snapshot received.
        to: Snapshot,
    },
    /// From the hub's newest -- a snapshot or a bookmark on the holder, by
    /// its GUID -- straight to the holder's newest, the snapshots between
    /// left out.
    Incremental {
        /// The GUID of the hub's newest snapshot, which the holder lists.
        from: u64,
        /// The holder's newest.
        to: Snapshot,
    },
}

/// Plans the hub's pull of a volume from `source`, which lists besides its
/// snapshots the GUIDs of its bookmarks, `bookmarks`; the hub's newest
/// received snapshot of the volume being `newest` -- none where it holds
/// none -- and the highest generation it has received of it `highest`.
///
/// # Errors
///
/// [`Refusal`] where the source is not the Lease's holder, lists a
/// generation below the Lease's or the hub's highest or above the Lease's,
/// or lists what cannot be -- the copy's own pull's refusals, by the same
/// check.
pub fn plan(
    source: &Source<'_>,
    bookmarks: &[u64],
    newest: Option<u64>,
    highest: Generation,
) -> Result<Pull, Refusal> {
    let listed = admitted(source, highest)?;
    let Some(&to) = listed.last() else {
        return Ok(Pull::Current);
    };
    let Some(newest) = newest else {
        return Ok(Pull::Whole { to });
    };
    if newest == to.guid() {
        return Ok(Pull::Current);
    }
    let reachable =
        listed.iter().any(|snapshot| snapshot.guid() == newest) || bookmarks.contains(&newest);
    Ok(if reachable {
        Pull::Incremental { from: newest, to }
    } else {
        Pull::Whole { to }
    })
}

/// The machines whose snapshot signatures the hub takes for one volume:
/// exactly the machines it may be held on, as its configuration names them
/// -- every holder signs the snapshots it takes, and each of them may have
/// held the volume when one was taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signers(BTreeSet<String>);

impl Signers {
    /// The signers of a volume held on `machines`.
    #[must_use]
    pub fn of<'a>(machines: impl IntoIterator<Item = &'a str>) -> Signers {
        Signers(machines.into_iter().map(str::to_owned).collect())
    }

    /// Whether a signature by `machine` is taken.
    #[must_use]
    pub fn accepts(&self, machine: &str) -> bool {
        self.0.contains(machine)
    }

    /// The machines, in their order.
    pub fn machines(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{Pull, Signers, plan};
    use crate::copies::{Refusal, Snapshot, Source};
    use crate::generation::{Generation, Transitions};
    use crate::lease::Record;

    /// Generation `in_site` at the first site.
    fn generation(in_site: u32) -> Generation {
        Generation::of_lease(0, Transitions::new(in_site).expect("a Lease counts so far"))
    }

    /// The Lease as the hub read it: naming `holder` at generation `at`.
    fn lease(holder: &str, at: u32) -> Record {
        Record::read(Some(holder), Some(i32::try_from(at).expect("small")), "7").expect("a Lease")
    }

    /// The answer of `machine`, listing `snapshots` at the generation of
    /// the Lease `read`.
    fn answer<'a>(machine: &'a str, read: &'a Record, snapshots: &'a [Snapshot]) -> Source<'a> {
        Source::answered(machine, read.generation(0), snapshots, read, 0)
    }

    /// The holder's chain, each snapshot `(in site, GUID)` numbered by the
    /// holder's count from one.
    fn chain(snapshots: impl IntoIterator<Item = (u32, u64)>) -> Vec<Snapshot> {
        (1..)
            .zip(snapshots)
            .map(|(sequence, (in_site, guid))| {
                Snapshot::read(generation(in_site), sequence, guid).expect("a snapshot")
            })
            .collect()
    }

    /// A chain of generation 1 then 2, GUIDs 10, 11, 12, 20, 21.
    fn listed() -> Vec<Snapshot> {
        chain([(1, 10), (1, 11), (1, 12), (2, 20), (2, 21)])
    }

    #[test]
    fn the_hub_steps_from_its_newest_straight_to_the_holder_s_newest() {
        // Technique: state transition (none held, an older held, the newest
        // held); oracle: replication-review §3.2 (newest only, `-i`).
        let listed = listed();
        let newest = listed[4];
        assert_eq!(
            plan(
                &answer("b", &lease("b", 2), &listed),
                &[],
                None,
                generation(0)
            ),
            Ok(Pull::Whole { to: newest })
        );
        assert_eq!(
            plan(
                &answer("b", &lease("b", 2), &listed),
                &[],
                Some(11),
                generation(1)
            ),
            Ok(Pull::Incremental {
                from: 11,
                to: newest
            })
        );
        assert_eq!(
            plan(
                &answer("b", &lease("b", 2), &listed),
                &[],
                Some(21),
                generation(2)
            ),
            Ok(Pull::Current)
        );
        // A holder that lists nothing has nothing to pull.
        assert_eq!(
            plan(
                &answer("b", &lease("b", 0), &[]),
                &[],
                Some(21),
                generation(0)
            ),
            Ok(Pull::Current)
        );
    }

    #[test]
    fn a_snapshot_the_holder_thinned_is_gone_on_from_by_its_bookmark() {
        // Technique: partition (base a snapshot, a bookmark, neither);
        // oracle: replication-review §3.2 (the receiver bookmarks, so a
        // later holder serves the hub's incremental after thinning).
        let listed = listed();
        let thinned: Vec<Snapshot> = listed[3..].to_vec();
        assert_eq!(
            plan(
                &answer("b", &lease("b", 2), &thinned),
                &[10, 11],
                Some(11),
                generation(1)
            ),
            Ok(Pull::Incremental {
                from: 11,
                to: listed[4]
            })
        );
        // Neither: the hub begins its record of the volume anew, whole.
        assert_eq!(
            plan(
                &answer("b", &lease("b", 2), &thinned),
                &[10],
                Some(11),
                generation(1)
            ),
            Ok(Pull::Whole { to: listed[4] })
        );
    }

    #[test]
    fn the_hub_pulls_from_the_holder_alone_and_never_from_a_lower_generation() {
        // Technique: decision table; oracle: decision 0127 rule 9 and
        // replication-review §3.2 (from the current holder only).
        let listed = listed();
        let b_holds = lease("b", 2);
        let copy = answer("c", &b_holds, &listed);
        assert_eq!(
            plan(&copy, &[], None, generation(0)),
            Err(Refusal::NotTheHolder {
                machine: "c".to_owned(),
                holder: "b".to_owned()
            })
        );
        assert_eq!(
            plan(
                &answer("b", &lease("b", 2), &listed),
                &[],
                Some(21),
                generation(3)
            ),
            Err(Refusal::Stale {
                listed: generation(2),
                required: generation(3)
            })
        );
    }

    /// Verifies: REQ-REPLICATION-23. Technique: boundary -- the Lease's
    /// generation and one more. Oracle: CONTRIBUTING §12 (C-KEPT-1): the
    /// hub is admitted by the copies' one check, so it keeps no highest
    /// above a Lease's either.
    #[test]
    fn the_hub_pulls_nothing_from_a_holder_listing_above_the_lease() {
        let listed = listed();
        let b_holds = lease("b", 2);
        assert!(plan(&answer("b", &b_holds, &listed), &[], None, generation(0)).is_ok());
        let ahead = Source::answered("b", generation(3), &listed, &b_holds, 0);
        assert_eq!(
            plan(&ahead, &[], None, generation(0)),
            Err(Refusal::Ahead {
                listed: generation(3),
                lease: generation(2)
            })
        );
    }

    #[test]
    fn the_hub_takes_the_signatures_of_the_volume_s_machines_and_no_other() {
        // Technique: partition (a machine of the volume, another);
        // oracle: replication-review §3.2 (every machine in the volume's
        // `machines`).
        let signers = Signers::of(["c", "a", "b"]);
        assert!(signers.accepts("a") && signers.accepts("b") && signers.accepts("c"));
        assert!(!signers.accepts("d"));
        assert!(!signers.accepts(""));
        assert_eq!(signers.machines().collect::<Vec<_>>(), ["a", "b", "c"]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Whatever the hub holds and the holder lists, a pull always starts
        /// at the hub's newest, which the holder holds as a snapshot or a
        /// bookmark, and ends at the holder's newest; it is whole only
        /// where the holder holds neither. Technique: property; oracle:
        /// replication-review §3.2 and decision 0127 rule 9.
        #[test]
        fn a_hub_pull_starts_at_what_the_hub_holds_and_ends_at_the_holder_s_newest(
            length in 1u64..10,
            thinned in 0u64..10,
            marked in 0u64..10,
            held in proptest::option::of(0u64..12),
        ) {
            let all = chain((1..=length).map(|guid| (2, guid)));
            let thinned = thinned.min(length - 1);
            let listed: Vec<Snapshot> = all.iter().copied().skip(usize::try_from(thinned).expect("small")).collect();
            let bookmarks: Vec<u64> = (1..=marked.min(length)).collect();
            let newest = all[all.len() - 1];
            match plan(&answer("b", &lease("b", 2), &listed), &bookmarks, held, generation(2)) {
                Ok(Pull::Current) => prop_assert_eq!(held, Some(newest.guid())),
                Ok(Pull::Incremental { from, to }) => {
                    prop_assert_eq!(Some(from), held);
                    prop_assert_eq!(to, newest);
                    prop_assert!(listed.iter().any(|snapshot| snapshot.guid() == from) || bookmarks.contains(&from));
                }
                Ok(Pull::Whole { to }) => {
                    prop_assert_eq!(to, newest);
                    prop_assert!(held.is_none_or(|held| !listed.iter().any(|snapshot| snapshot.guid() == held) && !bookmarks.contains(&held)));
                }
                Err(refused) => prop_assert!(false, "refused: {}", atomos_error::said(&refused)),
            }
        }

        /// A source the Lease does not name, or one listing a generation
        /// below the hub's highest, is never pulled from, whatever it
        /// lists. Technique: property; oracle: decision 0127 rule 9.
        #[test]
        fn a_hub_never_pulls_from_a_machine_not_the_holder_or_below_its_highest(
            at in 0u32..4,
            highest in 0u32..4,
            named in proptest::bool::ANY,
        ) {
            let listed = chain([(at, 1)]);
            let read = lease(if named { "b" } else { "a" }, at);
            let source = answer("b", &read, &listed);
            let planned = plan(&source, &[], None, generation(highest));
            prop_assert_eq!(planned.is_ok(), named && at >= highest);
        }
    }
}
