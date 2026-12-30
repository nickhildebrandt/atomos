// SPDX-License-Identifier: Apache-2.0

//! A replicated volume's copies: what a copy pulls, from whom, and how its
//! datasets stand.
//!
//! **Copies are pulled, never pushed**, and only from the holder the Lease
//! names (replication-review §2.4.2, §3.4): a machine the Lease does not
//! name can hand a copy nothing, and what a former holder hands a copy
//! that read the Lease before the takeover is of the generation before it
//! -- set aside as diverged by the first pull from the new holder.
//! Each pull is planned by [`plan`] from what the copy holds and what the
//! holder lists, both by GUID, which a raw send keeps: a received snapshot
//! has its source's GUID, so a copy and its holder share every snapshot of
//! one chain by name and number.
//!
//! - **Incremental**, from the newest snapshot both hold to the holder's
//!   newest, every snapshot between them included (`zfs send -w -I`), so
//!   that the copy carries the same thinned history as the holder and can
//!   serve it after a takeover.
//! - **Whole**, where the copy holds nothing yet: the seed.
//! - **Diverged**, where the copy holds snapshots after the newest common
//!   one that the holder never had: the tail a former holder wrote after
//!   the snapshot its successor started from, or a snapshot a copy pulled
//!   from that former holder just before the takeover. The dataset is set
//!   aside whole as [`diverged`] names it, never rolled back, and the copy
//!   received anew as a clone of the common snapshot -- what a failover
//!   would otherwise have lost stays readable for an administrator
//!   (§2.4.7).
//!
//! The plan reads snapshots only. A bookmark the holder kept of a
//! snapshot it thinned would serve as an incremental's source as well;
//! where the copy's newest common snapshot is gone from the holder, the
//! plan sets the copy aside rather than reading bookmarks, which the copy
//! programs list (roadmap M10.40).
//!
//! A pull is refused where the source is not the Lease's holder, lists a
//! generation below the Lease's, or below the highest the copy has received
//! -- the fencing token on the data path --, lists one above the Lease's,
//! and where its list contradicts itself. The Lease is the authority over
//! the generation: a holder sets the generation it lists itself, so one
//! listed above the Lease's is a generation no Lease gave, and a copy that
//! kept it as the highest received would refuse every later holder as
//! behind it -- after a site switch too, as the site token is bounded by
//! nothing a holder lists. Refused, it is never kept, and the highest a
//! copy keeps is never above a Lease's generation (CONTRIBUTING §12,
//! C-KEPT-1).
//!
//! [`received`] and [`promoted`] are the properties a copy's datasets carry
//! and those a successor sets when it promotes its copy (§2.4.4, §3.11).

use std::collections::BTreeSet;

use crate::generation::Generation;
use crate::lease::Record;

/// A snapshot of a replicated volume's dataset.
///
/// The derived order is the order of a volume's history: by the generation
/// it was taken in, then by its place in that holder's chain. Two copies'
/// snapshots of one generation are of one chain and compare by sequence; a
/// later generation's snapshot is later than every snapshot of an earlier
/// one.
///
/// ZFS orders a dataset's snapshots by the transaction group each was
/// created in, but a transaction group is its pool's own count: a received
/// snapshot is created in the receiving pool's, so two machines' groups
/// say nothing of each other. What a raw send keeps across pools is the
/// GUID, which names a snapshot and orders nothing; the chain's order is
/// therefore the holder's own count, carried beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Snapshot {
    generation: Generation,
    sequence: u64,
    guid: u64,
}

/// Why a listed snapshot is none of a volume's chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// Its place was nought: a chain counts its snapshots from one.
    #[error("a snapshot's place in its volume's chain counts from one, not nought")]
    Sequence,
    /// Its GUID was nought, which ZFS never gives a snapshot.
    #[error("a snapshot's GUID is never nought")]
    Guid,
}

impl Snapshot {
    /// The snapshot of the holder of `generation` that is `sequence`th in
    /// the volume's chain, of ZFS's GUID `guid`: as a machine lists it.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] where the place or the GUID is nought.
    pub fn read(generation: Generation, sequence: u64, guid: u64) -> Result<Snapshot, Unreadable> {
        if sequence == 0 {
            return Err(Unreadable::Sequence);
        }
        Ok(Snapshot {
            generation,
            sequence,
            guid: guid_of(guid)?,
        })
    }

    /// The generation of the holder that took it.
    #[must_use]
    pub fn generation(self) -> Generation {
        self.generation
    }

    /// Its place in the volume's chain: each snapshot a holder takes
    /// numbers one more than the newest it held.
    #[must_use]
    pub fn sequence(self) -> u64 {
        self.sequence
    }

    /// ZFS's GUID of it, which a raw send keeps.
    #[must_use]
    pub fn guid(self) -> u64 {
        self.guid
    }
}

/// `guid` as a snapshot's GUID: never nought, which ZFS never gives one --
/// the one check of it, for a [`Snapshot`] and a [`Listed`] alike.
fn guid_of(guid: u64) -> Result<u64, Unreadable> {
    if guid == 0 {
        return Err(Unreadable::Guid);
    }
    Ok(guid)
}

/// A snapshot's place in one machine's list of a volume, from one, oldest
/// first: that list's own count, and no [`Snapshot::sequence`]. A list
/// begins wherever its machine thinned it, so two machines' lists number
/// one snapshot differently; a place is compared only with the places of
/// its own list, and two lists meet by GUID alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place(u64);

impl Place {
    /// The place, as a number from one.
    #[must_use]
    pub fn number(self) -> u64 {
        self.0
    }
}

/// A snapshot as a holder's list names it: the generation it was taken in,
/// its [`Place`] in that list and its GUID. The list carries no holder's
/// count, so it is no [`Snapshot`], whose sequence is that count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Listed {
    generation: Generation,
    place: Place,
    guid: u64,
}

impl Listed {
    /// The generation of the holder that took it.
    #[must_use]
    pub fn generation(self) -> Generation {
        self.generation
    }

    /// Its place in the list it was read from.
    #[must_use]
    pub fn place(self) -> Place {
        self.place
    }

    /// ZFS's GUID of it, which a raw send keeps.
    #[must_use]
    pub fn guid(self) -> u64 {
        self.guid
    }
}

/// What a copy is pulled from: the source's own answer, and what the
/// Lease says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source<'a> {
    machine: &'a str,
    holder: Option<&'a str>,
    lease: Generation,
    listed: Generation,
    snapshots: &'a [Snapshot],
}

impl<'a> Source<'a> {
    /// The answer of `machine`, which lists itself holding in `listed` and
    /// lists `snapshots`, in whatever order -- asked by a copy that had
    /// read the Lease as `lease` of the site of token `site` just before.
    #[must_use]
    pub fn answered(
        machine: &'a str,
        listed: Generation,
        snapshots: &'a [Snapshot],
        lease: &'a Record,
        site: u32,
    ) -> Source<'a> {
        Source {
            machine,
            holder: lease.holder(),
            lease: lease.generation(site),
            listed,
            snapshots,
        }
    }
}

/// What a copy does to be current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pull {
    /// It holds the source's newest already.
    Current,
    /// It holds nothing: the newest snapshot, received whole.
    Whole {
        /// The snapshot received.
        to: Snapshot,
    },
    /// Every snapshot after `from` up to `to`, received as one stream.
    Incremental {
        /// The newest snapshot both hold.
        from: Snapshot,
        /// The source's newest.
        to: Snapshot,
    },
    /// It holds snapshots the source never had: set aside whole, and
    /// received anew -- as a clone of `common` where there is one, whole
    /// where there is none.
    Diverged {
        /// The newest snapshot both hold, if any.
        common: Option<Snapshot>,
        /// How many snapshots the copy holds after it that the source
        /// lacks.
        tail: usize,
        /// The source's newest.
        to: Snapshot,
    },
}

/// Why a copy pulls nothing from a source.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The source is not the holder the Lease names.
    #[error("{machine} is not the volume's holder: the Lease names {holder}")]
    NotTheHolder {
        /// The machine asked.
        machine: String,
        /// The holder the Lease names, `nobody` where it names none.
        holder: String,
    },
    /// The source lists a generation the Lease or the copy is past: a
    /// former holder answering.
    #[error(
        "the source lists generation {listed}, below {required}, which the Lease or this copy is at"
    )]
    Stale {
        /// What the source listed.
        listed: Generation,
        /// What it would have to be at least.
        required: Generation,
    },
    /// The source lists a generation above the Lease's: one no Lease gave.
    #[error(
        "the source lists generation {listed}, above {lease}, the Lease's: a generation no Lease \
         gave, which this copy would keep as the highest received and refuse every later holder \
         by -- nothing is pulled"
    )]
    Ahead {
        /// What the source listed.
        listed: Generation,
        /// The Lease's generation.
        lease: Generation,
    },
    /// The source's list contradicts itself: a snapshot of a later
    /// generation than its own, or one GUID twice.
    #[error("the source's list contradicts itself: {why}")]
    Inconsistent {
        /// What contradicts.
        why: &'static str,
    },
    /// The source lists what is no snapshot of a volume.
    #[error("the source lists what is no snapshot: {0}")]
    Unreadable(Unreadable),
}

/// Plans a copy's pull from `source`, the copy holding `own` -- in
/// whatever order -- and having received at most `highest` so far.
///
/// # Errors
///
/// [`Refusal`] where the source is not the Lease's holder, is behind the
/// Lease or the copy, is ahead of the Lease, or lists what cannot be.
pub fn plan(source: &Source<'_>, own: &[Snapshot], highest: Generation) -> Result<Pull, Refusal> {
    let listed = admitted(source, highest)?;
    let Some(&to) = listed.last() else {
        return Ok(Pull::Current);
    };
    let guids: BTreeSet<u64> = listed.iter().map(|snapshot| snapshot.guid).collect();
    let own: BTreeSet<Snapshot> = own.iter().copied().collect();
    let common = own
        .iter()
        .rev()
        .find(|snapshot| guids.contains(&snapshot.guid))
        .copied();
    let tail = own
        .iter()
        .filter(|snapshot| common.is_none_or(|common| **snapshot > common))
        .count();
    Ok(match common {
        _ if tail > 0 => Pull::Diverged { common, tail, to },
        None => Pull::Whole { to },
        Some(common) if common.guid == to.guid => Pull::Current,
        Some(from) => Pull::Incremental { from, to },
    })
}

/// What `source` lists, in the order of the volume's history, once it is
/// shown to be a source anything may be pulled from by a party that has
/// received up to `highest`: the Lease's holder, at the Lease's generation
/// -- never above it, a generation no Lease gave -- and at `highest` or
/// above it, its list consistent. A copy's pull and the hub's
/// ([`crate::hub`]) are admitted by this one check, so that neither keeps
/// a highest generation above a Lease's.
///
/// # Errors
///
/// [`Refusal`] where the source is not the Lease's holder, is behind the
/// Lease or the party, is ahead of the Lease, or lists what cannot be.
pub(crate) fn admitted(
    source: &Source<'_>,
    highest: Generation,
) -> Result<BTreeSet<Snapshot>, Refusal> {
    if source.holder != Some(source.machine) {
        return Err(Refusal::NotTheHolder {
            machine: source.machine.to_owned(),
            holder: source.holder.unwrap_or("nobody").to_owned(),
        });
    }
    let required = source.lease.max(highest);
    if source.listed < required {
        return Err(Refusal::Stale {
            listed: source.listed,
            required,
        });
    }
    if source.listed > source.lease {
        return Err(Refusal::Ahead {
            listed: source.listed,
            lease: source.lease,
        });
    }
    let listed: BTreeSet<Snapshot> = source.snapshots.iter().copied().collect();
    if listed.len() != source.snapshots.len()
        || listed
            .iter()
            .map(|snapshot| snapshot.guid)
            .collect::<BTreeSet<_>>()
            .len()
            != listed.len()
    {
        return Err(Refusal::Inconsistent {
            why: "a GUID listed twice",
        });
    }
    if listed
        .iter()
        .any(|snapshot| snapshot.generation > source.listed)
    {
        return Err(Refusal::Inconsistent {
            why: "a snapshot of a later generation than the source's",
        });
    }
    Ok(listed)
}

/// A holder's snapshots as its list gives them, oldest first, each with
/// the generation it was taken in and its GUID, each at its [`Place`] in
/// the list, from one. The list carries no holder's count, so the places
/// are the list's own and never a [`Snapshot::sequence`]: two lists of one
/// volume meet by GUID alone.
///
/// # Errors
///
/// [`Refusal::Inconsistent`] where a snapshot is of an earlier generation
/// than one listed before it: a chain's generation only rises, as each
/// holder continues the one before it; [`Refusal::Unreadable`] where a
/// GUID is nought, as [`Snapshot::read`] refuses it.
pub fn chain(listed: impl IntoIterator<Item = (Generation, u64)>) -> Result<Vec<Listed>, Refusal> {
    let mut chain: Vec<Listed> = Vec::new();
    for (place, (generation, guid)) in (1..).zip(listed) {
        if chain
            .last()
            .is_some_and(|before| before.generation > generation)
        {
            return Err(Refusal::Inconsistent {
                why: "a snapshot of an earlier generation after a later one's",
            });
        }
        chain.push(Listed {
            generation,
            place: Place(place),
            guid: guid_of(guid).map_err(Refusal::Unreadable)?,
        });
    }
    Ok(chain)
}

/// The generation a holder's list says it holds the volume in: its newest
/// snapshot's, as the signed list states it -- a holder states it nowhere
/// else, and the caller verifies each snapshot's signature before -- and the
/// first where it lists none, which no Lease taken over passes.
#[must_use]
pub fn held_generation(chain: &[Listed]) -> Generation {
    chain
        .iter()
        .map(|listed| listed.generation)
        .max()
        .unwrap_or(Generation::FIRST)
}

/// Where a dataset set aside as diverged is kept, below its pool: by its
/// volume and the generation it was written in.
#[must_use]
pub fn diverged(volume: &str, generation: Generation) -> String {
    format!("atomos-diverged/{volume}-g{generation}")
}

/// What a replicated volume's dataset is in ZFS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A file system, mounted for a container.
    FileSystem,
    /// A block device, a ZFS volume, attached to a virtual machine.
    Volume,
}

/// The properties a copy's dataset is received with and kept at: never
/// writable, never mounted or shown as a device by itself, and only its
/// metadata in the ARC, so that a copy holder's cache keeps serving its own
/// workloads.
#[must_use]
pub fn received(kind: Kind) -> [(&'static str, &'static str); 3] {
    [
        ("readonly", "on"),
        match kind {
            Kind::FileSystem => ("canmount", "noauto"),
            Kind::Volume => ("volmode", "none"),
        },
        ("primarycache", "metadata"),
    ]
}

/// The properties a successor sets when it promotes its copy: writable,
/// cached whole, and a volume shown as a device. A file system stays
/// `canmount=noauto`: the agent mounts it, never the boot.
#[must_use]
pub fn promoted(kind: Kind) -> Vec<(&'static str, &'static str)> {
    let mut properties = vec![("readonly", "off"), ("primarycache", "all")];
    if kind == Kind::Volume {
        properties.push(("volmode", "dev"));
    }
    properties
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, prop_assert, prop_assert_eq, prop_oneof, proptest};
    use proptest::sample::Index;
    use proptest::strategy::Strategy;

    use super::{
        Kind, Listed, Pull, Refusal, Snapshot, Source, Unreadable, chain, diverged,
        held_generation, plan, promoted, received,
    };
    use crate::generation::{Generation, MOST_IN_SITE, Transitions};
    use crate::lease::Record;

    /// Generation `in_site` at the first site.
    fn generation(in_site: u32) -> Generation {
        Generation::of_lease(0, Transitions::new(in_site).expect("a Lease counts so far"))
    }

    /// A snapshot of generation `in_site`, numbered `sequence`, its GUID
    /// made of both.
    fn snapshot(in_site: u32, sequence: u64) -> Snapshot {
        Snapshot::read(
            generation(in_site),
            sequence,
            u64::from(in_site) * 1_000 + sequence,
        )
        .expect("a place and a GUID")
    }

    /// The Lease as a copy read it: naming `holder` at `in_site`.
    fn lease(holder: Option<&str>, in_site: i32) -> Record {
        Record::read(holder, Some(in_site), "7").expect("a Lease")
    }

    /// The Lease naming `b` at generation 2.
    static B_HOLDS: std::sync::LazyLock<Record> = std::sync::LazyLock::new(|| lease(Some("b"), 2));

    /// The holder `b`, at generation 2, listing `snapshots`.
    fn from_b(snapshots: &[Snapshot]) -> Source<'_> {
        Source::answered("b", generation(2), snapshots, &B_HOLDS, 0)
    }

    /// Verifies: REQ-REPLICATION-14. Technique: boundary. Oracle: specification.
    #[test]
    fn a_snapshot_has_a_place_from_one_and_a_guid_other_than_nought() {
        assert_eq!(
            Snapshot::read(generation(1), 0, 5),
            Err(Unreadable::Sequence)
        );
        assert_eq!(Snapshot::read(generation(1), 1, 0), Err(Unreadable::Guid));
        let first = Snapshot::read(generation(1), 1, 1).expect("the first of a chain");
        assert_eq!(
            (first.generation(), first.sequence(), first.guid()),
            (generation(1), 1, 1)
        );
        assert_eq!(
            Unreadable::Sequence.to_string(),
            "a snapshot's place in its volume's chain counts from one, not nought"
        );
        assert_eq!(
            Unreadable::Guid.to_string(),
            "a snapshot's GUID is never nought"
        );
    }

    /// Verifies: REQ-REPLICATION-14. Technique: partition. Oracle: specification.
    #[test]
    fn snapshots_are_ordered_by_generation_then_place_never_by_guid() {
        let older_generation = Snapshot::read(generation(1), 9, 1).expect("a snapshot");
        let newer_generation = Snapshot::read(generation(2), 3, 2).expect("a snapshot");
        assert!(older_generation < newer_generation);
        let earlier = Snapshot::read(generation(2), 3, 99).expect("a snapshot");
        let later = Snapshot::read(generation(2), 4, 1).expect("a snapshot");
        assert!(earlier < later);
    }

    /// Verifies: REQ-REPLICATION-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_copy_holding_nothing_is_seeded_whole_with_the_newest() {
        let listed = [snapshot(2, 3), snapshot(1, 1), snapshot(2, 2)];
        assert_eq!(
            plan(&from_b(&listed), &[], generation(0)),
            Ok(Pull::Whole { to: snapshot(2, 3) })
        );
    }

    /// Verifies: REQ-REPLICATION-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_copy_behind_pulls_from_the_newest_snapshot_both_hold() {
        let listed = [
            snapshot(1, 1),
            snapshot(1, 2),
            snapshot(2, 3),
            snapshot(2, 4),
        ];
        let own = [snapshot(1, 2), snapshot(1, 1)];
        assert_eq!(
            plan(&from_b(&listed), &own, generation(1)),
            Ok(Pull::Incremental {
                from: snapshot(1, 2),
                to: snapshot(2, 4)
            })
        );
    }

    /// Verifies: REQ-REPLICATION-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_copy_holding_the_newest_pulls_nothing() {
        let listed = [snapshot(2, 4), snapshot(2, 3)];
        assert_eq!(
            plan(
                &from_b(&listed),
                &[snapshot(2, 3), snapshot(2, 4)],
                generation(2)
            ),
            Ok(Pull::Current)
        );
        assert_eq!(
            plan(&from_b(&[]), &[snapshot(2, 4)], generation(2)),
            Ok(Pull::Current)
        );
    }

    /// Verifies: REQ-REPLICATION-14, REQ-REPLICATION-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_former_holder_s_tail_is_set_aside_and_received_as_a_clone() {
        // `a` held at generation 1 and wrote snapshots 3 and 4 after the
        // snapshot 2 its successor `b` started from; `b` took snapshot 3 of
        // its own at generation 2.
        let listed = [snapshot(1, 1), snapshot(1, 2), snapshot(2, 3)];
        let own = [
            snapshot(1, 1),
            snapshot(1, 2),
            snapshot(1, 3),
            snapshot(1, 4),
        ];
        assert_eq!(
            plan(&from_b(&listed), &own, generation(1)),
            Ok(Pull::Diverged {
                common: Some(snapshot(1, 2)),
                tail: 2,
                to: snapshot(2, 3)
            })
        );
    }

    /// Verifies: REQ-REPLICATION-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_copy_sharing_nothing_with_its_holder_is_set_aside_and_seeded() {
        let listed = [snapshot(2, 1)];
        let own = [snapshot(1, 7)];
        assert_eq!(
            plan(&from_b(&listed), &own, generation(1)),
            Ok(Pull::Diverged {
                common: None,
                tail: 1,
                to: snapshot(2, 1)
            })
        );
    }

    /// Verifies: REQ-REPLICATION-6. Technique: partition. Oracle: specification.
    #[test]
    fn nothing_is_pulled_from_a_machine_the_lease_does_not_name() {
        let listed = [snapshot(2, 3)];
        let a_holds = lease(Some("a"), 2);
        let source = Source::answered("b", generation(2), &listed, &a_holds, 0);
        let refused = plan(&source, &[], generation(0)).expect_err("refused");
        assert_eq!(
            refused,
            Refusal::NotTheHolder {
                machine: "b".to_owned(),
                holder: "a".to_owned()
            }
        );
        assert_eq!(
            refused.to_string(),
            "b is not the volume's holder: the Lease names a"
        );
        let nobody = lease(None, 2);
        let source = Source::answered("b", generation(2), &listed, &nobody, 0);
        assert_eq!(
            plan(&source, &[], generation(0)).map_err(|refused| refused.to_string()),
            Err("b is not the volume's holder: the Lease names nobody".to_owned())
        );
    }

    /// Verifies: REQ-REPLICATION-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_source_behind_the_lease_or_the_copy_is_refused_as_stale() {
        let listed = [snapshot(1, 3)];
        let source = Source::answered("b", generation(1), &listed, &B_HOLDS, 0);
        let refused = plan(&source, &[], generation(0)).expect_err("refused");
        assert_eq!(
            refused,
            Refusal::Stale {
                listed: generation(1),
                required: generation(2)
            }
        );
        assert_eq!(
            refused.to_string(),
            "the source lists generation 0.1, below 0.2, which the Lease or this copy is at"
        );
        // The Lease read before a takeover, the copy already past it.
        let before = lease(Some("b"), 1);
        let source = Source::answered("b", generation(1), &listed, &before, 0);
        assert_eq!(
            plan(&source, &[], generation(2)),
            Err(Refusal::Stale {
                listed: generation(1),
                required: generation(2)
            })
        );
    }

    /// The generation at the most a site token and a Lease's count hold:
    /// `4294967295.2147483647`.
    fn the_most() -> Generation {
        Generation::of_lease(
            u32::MAX,
            Transitions::new(MOST_IN_SITE).expect("the most a Lease counts"),
        )
    }

    /// Verifies: REQ-REPLICATION-23. Technique: boundary -- the Lease's
    /// generation, one more in the site, one more site, and the most a
    /// generation holds -- and attack-r18's probe as a scenario. Oracle:
    /// CONTRIBUTING §12 (C-KEPT-1): the Lease is the authority over the
    /// generation, so a holder listing above it is refused, and a copy
    /// keeps no highest above a Lease's, by which a later holder could be
    /// refused.
    #[test]
    fn a_holder_listing_a_generation_above_the_lease_s_is_refused_and_later_holders_are_taken() {
        let a_holds = lease(Some("a"), 3);
        let answered = |listed: Generation, read: &Record, highest: Generation| {
            let snapshots = [Snapshot::read(listed, 1, 7).expect("a snapshot")];
            plan(
                &Source::answered("a", listed, &snapshots, read, 0),
                &[],
                highest,
            )
        };
        assert!(answered(generation(3), &a_holds, Generation::FIRST).is_ok());
        let next_site = Generation::of_lease(1, Transitions::NONE);
        for above in [generation(4), next_site, the_most()] {
            assert_eq!(
                answered(above, &a_holds, Generation::FIRST),
                Err(Refusal::Ahead {
                    listed: above,
                    lease: generation(3)
                })
            );
        }
        let refused = answered(the_most(), &a_holds, Generation::FIRST).expect_err("ahead");
        assert_eq!(
            refused.to_string(),
            "the source lists generation 4294967295.2147483647, above 0.3, the Lease's: a \
             generation no Lease gave, which this copy would keep as the highest received and \
             refuse every later holder by -- nothing is pulled"
        );
        // attack-r18's probe: refused, the hostile listing is never kept, so
        // the copy's highest stays the Lease's 0.3, and the holder `b` after
        // a takeover at 0.4 and `c` after a site switch at 1.1 are taken.
        let highest = generation(3);
        let b_holds = lease(Some("b"), 4);
        let at_b = [Snapshot::read(generation(4), 1, 9).expect("a snapshot")];
        assert_eq!(
            plan(
                &Source::answered("b", generation(4), &at_b, &b_holds, 0),
                &[],
                highest
            ),
            Ok(Pull::Whole { to: at_b[0] })
        );
        let switched = Generation::of_lease(1, Transitions::new(1).expect("one"));
        let c_holds = lease(Some("c"), 1);
        let at_c = [Snapshot::read(switched, 1, 11).expect("a snapshot")];
        assert_eq!(
            plan(
                &Source::answered("c", switched, &at_c, &c_holds, 1),
                &[],
                generation(4)
            ),
            Ok(Pull::Whole { to: at_c[0] })
        );
    }

    /// Verifies: REQ-REPLICATION-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_list_that_contradicts_itself_is_refused() {
        let twice = [snapshot(2, 3), snapshot(2, 3)];
        assert_eq!(
            plan(&from_b(&twice), &[], generation(0)),
            Err(Refusal::Inconsistent {
                why: "a GUID listed twice"
            })
        );
        let one_guid = [
            snapshot(2, 3),
            Snapshot::read(generation(2), 4, snapshot(2, 3).guid()).expect("a snapshot"),
        ];
        assert_eq!(
            plan(&from_b(&one_guid), &[], generation(0)),
            Err(Refusal::Inconsistent {
                why: "a GUID listed twice"
            })
        );
        let later = [snapshot(3, 1)];
        let refused = plan(&from_b(&later), &[], generation(0)).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the source's list contradicts itself: a snapshot of a later generation than the source's"
        );
    }

    /// Verifies: REQ-REPLICATION-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_diverged_dataset_is_named_by_its_volume_and_generation() {
        assert_eq!(
            diverged("forgejo-repositories", generation(7)),
            "atomos-diverged/forgejo-repositories-g0.7"
        );
    }

    /// Verifies: REQ-REPLICATION-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_copy_is_read_only_and_quiet_and_a_promoted_one_writable() {
        assert_eq!(
            received(Kind::FileSystem),
            [
                ("readonly", "on"),
                ("canmount", "noauto"),
                ("primarycache", "metadata")
            ]
        );
        assert_eq!(
            received(Kind::Volume),
            [
                ("readonly", "on"),
                ("volmode", "none"),
                ("primarycache", "metadata")
            ]
        );
        assert_eq!(
            promoted(Kind::FileSystem),
            vec![("readonly", "off"), ("primarycache", "all")]
        );
        assert_eq!(
            promoted(Kind::Volume),
            vec![
                ("readonly", "off"),
                ("primarycache", "all"),
                ("volmode", "dev")
            ]
        );
    }

    /// A chain of `length` snapshots of generation 1, then of generation 2
    /// from `fork` on: a volume's history across one takeover at `fork`.
    fn history(length: u64, fork: u64) -> Vec<Snapshot> {
        (1..=length)
            .map(|sequence| snapshot(if sequence >= fork { 2 } else { 1 }, sequence))
            .collect()
    }

    /// The history a holder lists, and a copy's holding of it: the first
    /// `held` snapshots, and after them, where those are all of generation
    /// 1, `extra` more of generation 1 the history does not have -- the
    /// tail of a former holder. A dataset's chain only ever goes on in a
    /// generation as high, so no copy holds generation 1 after 2.
    fn histories(length: u64, fork: u64, held: u64, extra: u64) -> (Vec<Snapshot>, Vec<Snapshot>) {
        let listed = history(length, fork);
        let mut own: Vec<Snapshot> = listed
            .iter()
            .copied()
            .take(usize::try_from(held).expect("small"))
            .collect();
        if held < fork {
            own.extend((0..extra).map(|more| {
                Snapshot::read(generation(1), held + 1 + more, 90_000 + more).expect("a snapshot")
            }));
        }
        (listed, own)
    }

    /// A copy's holding: a prefix of the history, perhaps with a tail of
    /// generation 1 the history does not have after it.
    fn holding() -> impl Strategy<Value = (u64, u64, u64, u64)> {
        (2u64..12).prop_flat_map(|length| {
            (
                Just(length),
                2..=length,
                0..=length,
                prop_oneof![Just(0u64), 1u64..4],
            )
        })
    }

    /// A turn of a volume's Lease and its holder's answers, as a copy
    /// meets them.
    #[derive(Debug, Clone, Copy)]
    enum Turn {
        /// Another machine takes the Lease over in the site.
        TakenOver,
        /// The project's active site switches, and another machine holds
        /// the new site's Lease, counting one.
        Switched,
        /// The holder answers at the Lease's generation.
        Genuine,
        /// The holder answers listing a generation above the Lease's.
        Hostile(Above),
    }

    /// How far above the Lease's generation a hostile holder lists.
    #[derive(Debug, Clone, Copy)]
    enum Above {
        /// This many more in the site.
        InSite(u32),
        /// This many more sites.
        Sites(u32),
        /// The most a generation holds.
        Most,
    }

    /// A series of turns, a hostile holder's answers among them.
    fn turns() -> impl Strategy<Value = Vec<Turn>> {
        proptest::collection::vec(
            prop_oneof![
                Just(Turn::TakenOver),
                Just(Turn::Switched),
                Just(Turn::Genuine),
                (1u32..1_000).prop_map(|more| Turn::Hostile(Above::InSite(more))),
                (1u32..10).prop_map(|more| Turn::Hostile(Above::Sites(more))),
                Just(Turn::Hostile(Above::Most)),
            ],
            1..16,
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-REPLICATION-14. Technique: property, metamorphic. Oracle: relation.
        #[test]
        fn a_pull_is_the_same_whatever_order_either_list_comes_in(
            (length, fork, held, extra) in holding(),
            seed in proptest::prelude::any::<Index>(),
        ) {
            let (listed, own) = histories(length, fork, held, extra);
            let ordered = plan(&from_b(&listed), &own, generation(1));
            let mut shuffled_listed = listed.clone();
            let mut shuffled_own = own.clone();
            let by = seed.index(listed.len());
            shuffled_listed.rotate_left(by);
            shuffled_listed.reverse();
            if !shuffled_own.is_empty() {
                let by = seed.index(shuffled_own.len());
                shuffled_own.rotate_left(by);
            }
            prop_assert_eq!(plan(&from_b(&shuffled_listed), &shuffled_own, generation(1)), ordered);
        }

        /// Verifies: REQ-REPLICATION-14, REQ-REPLICATION-9. Technique: property. Oracle: invariant.
        #[test]
        fn a_pull_brings_the_copy_to_the_source_s_newest_without_losing_a_snapshot(
            (length, fork, held, extra) in holding(),
        ) {
            let (listed, own) = histories(length, fork, held, extra);
            let newest = *listed.last().expect("at least two");
            match plan(&from_b(&listed), &own, generation(1)) {
                Ok(Pull::Current) => prop_assert!(own.last() == Some(&newest)),
                Ok(Pull::Whole { to }) => {
                    prop_assert_eq!(own, Vec::new());
                    prop_assert_eq!(to, newest);
                }
                Ok(Pull::Incremental { from, to }) => {
                    prop_assert_eq!(to, newest);
                    prop_assert!(own.last() == Some(&from) && listed.contains(&from));
                }
                Ok(Pull::Diverged { common, tail, to }) => {
                    prop_assert_eq!(to, newest);
                    // What is set aside is exactly what the source lacks.
                    let lacking = own.iter().filter(|snapshot| !listed.contains(snapshot)).count();
                    prop_assert_eq!(tail, lacking);
                    prop_assert!(tail > 0);
                    prop_assert!(common.is_none_or(|common| listed.contains(&common)));
                }
                Err(refused) => prop_assert!(false, "refused: {}", atomos_error::said(&refused)),
            }
        }

        /// Verifies: REQ-REPLICATION-6. Technique: property. Oracle: invariant.
        #[test]
        fn a_source_listing_a_generation_below_what_the_copy_received_is_always_refused(
            listed in 0u32..5,
            highest in 0u32..5,
        ) {
            let snapshots = [snapshot(listed, 1)];
            let read = lease(Some("b"), i32::try_from(listed).expect("small"));
            let source = Source::answered("b", generation(listed), &snapshots, &read, 0);
            let planned = plan(&source, &[], generation(highest));
            prop_assert_eq!(planned.is_err(), listed < highest);
        }

        /// Verifies: REQ-REPLICATION-23, REQ-REPLICATION-6. Technique:
        /// property, state-based (CONTRIBUTING §7a rule 11, C-KEPT-1): a
        /// series of takeovers and site switches, the holder answering at
        /// the Lease's generation or, hostile, above it -- at the most a
        /// generation holds among them -- the copy keeping the highest
        /// generation it received. Oracle: invariant: every hostile answer
        /// is refused, the copy's highest is never above the Lease's, and
        /// every genuine holder is taken, whatever was answered before.
        #[test]
        fn a_copy_takes_every_genuine_holder_whatever_a_holder_listed_above_its_lease(
            turns in turns(),
        ) {
            let machines = ["a", "b", "c"];
            let (mut site, mut in_site, mut holder) = (0u32, 1u32, 0usize);
            let mut highest = Generation::FIRST;
            for (sequence, turn) in (1u64..).zip(turns) {
                match turn {
                    Turn::TakenOver => {
                        in_site += 1;
                        holder = (holder + 1) % machines.len();
                        continue;
                    }
                    Turn::Switched => {
                        (site, in_site) = (site + 1, 1);
                        holder = (holder + 1) % machines.len();
                        continue;
                    }
                    Turn::Genuine | Turn::Hostile(_) => {}
                }
                let read = lease(Some(machines[holder]), i32::try_from(in_site).expect("small"));
                let held = read.generation(site);
                let listed = match turn {
                    Turn::Hostile(Above::InSite(more)) => Generation::of_lease(
                        site,
                        Transitions::new(in_site + more).expect("below the most"),
                    ),
                    Turn::Hostile(Above::Sites(more)) => {
                        Generation::of_lease(site + more, Transitions::NONE)
                    }
                    Turn::Hostile(Above::Most) => the_most(),
                    _ => held,
                };
                let snapshots = [Snapshot::read(listed, sequence, sequence).expect("a snapshot")];
                let source = Source::answered(machines[holder], listed, &snapshots, &read, site);
                match (turn, plan(&source, &[], highest)) {
                    (Turn::Genuine, Ok(Pull::Whole { to })) => {
                        prop_assert_eq!(to, snapshots[0]);
                        highest = highest.max(listed);
                    }
                    (Turn::Hostile(_), Err(Refusal::Ahead { listed: said, lease })) => {
                        prop_assert_eq!((said, lease), (listed, held));
                    }
                    (turn, planned) => prop_assert!(false, "{turn:?}: {planned:?}"),
                }
                prop_assert!(highest <= held);
            }
        }

        /// A holder's list numbered as its chain keeps its order and its
        /// GUIDs, and every snapshot is numbered one more than the one
        /// before; a list whose generation falls anywhere is refused.
        /// Technique: property; oracle: decision 0127 rule 2 (the token
        /// only rises along a volume's history) and rule 9 (a list that
        /// contradicts itself is refused).
        #[test]
        fn a_list_is_numbered_as_its_chain_or_refused_where_its_generation_falls(
            generations in proptest::collection::vec(0u32..4, 0..12),
        ) {
            let listed: Vec<(Generation, u64)> = generations
                .iter()
                .zip(1u64..)
                .map(|(&in_site, guid)| (generation(in_site), guid * 7))
                .collect();
            let rising = generations.windows(2).all(|pair| pair[0] <= pair[1]);
            match chain(listed.clone()) {
                Ok(numbered) => {
                    prop_assert!(rising);
                    prop_assert_eq!(numbered.len(), listed.len());
                    for ((listed, (generation, guid)), place) in numbered.iter().zip(&listed).zip(1u64..) {
                        prop_assert_eq!(listed.generation(), *generation);
                        prop_assert_eq!(listed.guid(), *guid);
                        prop_assert_eq!(listed.place().number(), place);
                    }
                    prop_assert!(numbered.windows(2).all(|pair| pair[0].place() < pair[1].place()));
                    prop_assert_eq!(held_generation(&numbered), numbered.last().map_or(Generation::FIRST, |newest| newest.generation));
                }
                Err(refused) => {
                    prop_assert!(!rising);
                    prop_assert_eq!(refused, Refusal::Inconsistent {
                        why: "a snapshot of an earlier generation after a later one's",
                    });
                }
            }
        }
    }

    #[test]
    fn a_holder_lists_its_newest_snapshot_s_generation_and_the_first_where_it_lists_none() {
        // Technique: partition (none, one generation, several); oracle:
        // decision 0127 rule 9 (a source listing a generation below the
        // Lease's is refused) with the copy path's signed list
        // (replication-review §3.2: the list names the generation it holds).
        assert_eq!(held_generation(&[]), Generation::FIRST);
        let numbered = chain([
            (generation(1), 11),
            (generation(1), 12),
            (generation(3), 31),
        ])
        .expect("a rising chain");
        assert_eq!(held_generation(&numbered), generation(3));
        // A GUID of nought is refused here as a snapshot's reader refuses it.
        assert_eq!(
            chain([(generation(1), 11), (generation(1), 0)]),
            Err(Refusal::Unreadable(Unreadable::Guid))
        );
        assert_eq!(
            Refusal::Unreadable(Unreadable::Guid).to_string(),
            "the source lists what is no snapshot: a snapshot's GUID is never nought"
        );
        // An empty list at a Lease taken over is behind it: nothing signed
        // says the machine holds the volume in the Lease's generation.
        assert_eq!(
            plan(
                &Source::answered("b", held_generation(&[]), &[], &B_HOLDS, 0),
                &[],
                generation(0)
            ),
            Err(Refusal::Stale {
                listed: Generation::FIRST,
                required: generation(2)
            })
        );
    }
    /// Two copies of one line, one thinned at its start, meet at their
    /// newest common snapshot by its GUID: the places their lists give it
    /// differ, and the holder's count each carries does not.
    #[test]
    fn two_copies_of_one_line_one_thinned_at_its_start_meet_at_their_newest_common_snapshot() {
        // Technique: partition (a list thinned at its start against one
        // kept whole); oracle: replication-review §2.4.6 (a copy pulls
        // from the newest snapshot both hold) and the thinning grid, which
        // removes a chain's oldest snapshots first.
        let line: Vec<Snapshot> = (1..=7).map(|sequence| snapshot(1, sequence)).collect();
        // The copy keeps the line's first five; the holder thinned the first
        // two and went on to the seventh.
        let own = &line[..5];
        let listed = &line[2..];
        let a_holds = lease(Some("a"), 1);
        assert_eq!(
            plan(
                &Source::answered("a", generation(1), listed, &a_holds, 0),
                own,
                generation(1)
            ),
            Ok(Pull::Incremental {
                from: line[4],
                to: line[6]
            })
        );
        // Their lists number the common snapshot by their own places: fifth
        // in the copy's, third in the holder's.
        let guids = |snapshots: &[Snapshot]| -> Vec<(Generation, u64)> {
            snapshots
                .iter()
                .map(|snapshot| (snapshot.generation(), snapshot.guid()))
                .collect()
        };
        let own_list = chain(guids(own)).expect("a rising chain");
        let listed_list = chain(guids(listed)).expect("a rising chain");
        let common = line[4].guid();
        let place = |list: &[Listed]| {
            list.iter()
                .find(|listed| listed.guid() == common)
                .map(|listed| listed.place().number())
        };
        assert_eq!((place(&own_list), place(&listed_list)), (Some(5), Some(3)));
    }
}
