// SPDX-License-Identifier: Apache-2.0

//! What the import decides of the pools ZFS finds on a pool's members, as
//! it waits for them: the pool imported by the GUID the machine created it
//! with (Q-370) and by nothing else -- once it is seen whole, or once one
//! of its disks has been missing for [`MISSING_PATIENCE`] -- and not at
//! all, failing its unit, where it is not seen within [`UNSEEN_PATIENCE`].
//! A pool there of its name with another GUID is never imported, and said;
//! one imported already with another fails the unit. A pool whose GUID is
//! kept is never created again: one that is not there stays not there,
//! loudly. A search of its members that fails is a look that saw nothing,
//! and is asked again within the same patience, as each look is -- a disk
//! that is half there as it comes fails one -- the last one's reason said
//! with the refusal where the patience ends.

use std::time::{Duration, Instant};

use atomos_zfs_model::state::{Claim, Health, PoolState};

/// How long the disks of a pool that is seen with one missing are waited
/// for before it is imported without it: a USB disk is counted in a few
/// seconds.
pub const MISSING_PATIENCE: Duration = Duration::from_secs(10);

/// How long a pool that is not seen at all is waited for before its
/// import fails: what a disk takes to appear, with room.
pub const UNSEEN_PATIENCE: Duration = Duration::from_mins(1);

/// What the import does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// The pool found at this place among what was found imported.
    Import(usize),
    /// Its disks waited for, until a disk comes or goes, and at the latest
    /// until then: then looked for again.
    Wait(Instant),
    /// Not imported, and why, a line each.
    Refused(Vec<String>),
}

/// An import waiting for its pool.
#[derive(Debug, Clone)]
pub struct Watch {
    /// The pool.
    pool: String,
    /// The GUID the machine created it with.
    guid: u64,
    /// When the import began to look.
    started: Instant,
    /// When the pool was first seen with a disk missing.
    seen: Option<Instant>,
    /// Why the last search of its members failed, where it did.
    failed: Option<String>,
}

impl Watch {
    /// An import of the pool `pool` of the GUID `guid` that began to look
    /// at `started`.
    #[must_use]
    pub fn new(pool: &str, guid: u64, started: Instant) -> Self {
        Self {
            pool: pool.to_owned(),
            guid,
            started,
            seen: None,
            failed: None,
        }
    }

    /// What a search of the pool's members found, `searched`: a search that
    /// failed found nothing this time, its reason kept for the refusal
    /// should the patience end on it; one that answered forgets it.
    pub fn searched<T, E: std::error::Error>(&mut self, searched: Result<Vec<T>, E>) -> Vec<T> {
        self.failed = match &searched {
            Ok(_) => None,
            Err(why) => Some(atomos_error::said(why)),
        };
        searched.unwrap_or_default()
    }

    /// What to do, `found` the pools ZFS sees on the pool's members at
    /// `now`.
    pub fn next(&mut self, found: &[PoolState], now: Instant) -> Next {
        let (pool, guid) = (self.pool.as_str(), self.guid);
        if let Some(place) = found
            .iter()
            .position(|one| one.name == pool && one.guid == guid)
        {
            if found[place].health() == Health::Online {
                return Next::Import(place);
            }
            let seen = *self.seen.get_or_insert(now);
            let until = seen + MISSING_PATIENCE;
            return if now >= until {
                Next::Import(place)
            } else {
                Next::Wait(until)
            };
        }
        let until = self.started + UNSEEN_PATIENCE;
        if now < until {
            return Next::Wait(until);
        }
        let mut why = Vec::new();
        if found.iter().any(|one| one.name == pool) {
            why.push(format!(
                "a pool named {pool} is on this machine's disks with another GUID than {guid}, \
                 the one it created: it is never imported"
            ));
        }
        why.push(format!(
            "the pool {pool}, {guid}, is on no disk this machine has: nothing kept on it is \
             mounted, and it is never created again"
        ));
        why.extend(
            self.failed
                .as_ref()
                .map(|failed| format!("the last search of its disks failed: {failed}")),
        );
        Next::Refused(why)
    }
}

/// Why the pool `pool` imported already is not taken: it is not of the GUID
/// `guid` the machine created it with. Nothing where it is.
#[must_use]
pub fn foreign(pool: &str, guid: u64, imported: &PoolState) -> Option<String> {
    (imported.guid != guid).then(|| {
        format!(
            "the pool {pool} imported is not the one this machine created, {guid}: nothing \
             kept on it is mounted"
        )
    })
}

/// Why the pool `pool` of the GUID `guid`, found on its members, is not
/// imported: another host holds it, as `claim` says -- the other host's ID,
/// or its multihost protection. Never taken by force as the machine starts:
/// a pool a machine that failed left behind, its disks moved here, is a
/// person's to take over, which atomos detects and says, never does.
#[must_use]
pub fn claimed(pool: &str, guid: u64, claim: Claim) -> String {
    format!(
        "the pool {pool}, {guid}, is another host's: {claim}. It is not imported -- never by \
         force as the machine starts -- and nothing kept on it is mounted: taking it over is \
         a person's decision"
    )
}

/// What is said of the pool `pool` once imported where it is not whole,
/// at the journal's error level: a disk of it is missing or failing.
#[must_use]
pub fn unwell(pool: &str, imported: &PoolState) -> Option<String> {
    let health = imported.health();
    (health != Health::Online).then(|| {
        format!(
            "the pool {pool} is imported {}: a disk of it is missing or failing",
            health.word()
        )
    })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_zfs_model::state::{Claim, Device, Errors, Health, PoolState, Scan};

    use super::{MISSING_PATIENCE, Next, UNSEEN_PATIENCE, Watch, claimed, foreign, unwell};

    /// The least moment before a patience ends: a nanosecond, the finest an
    /// `Instant` tells.
    const MOMENT: Duration = Duration::from_nanos(1);

    /// A pool `name` of the GUID `guid` whose root is `health`.
    fn pool(name: &str, guid: u64, health: Health) -> PoolState {
        PoolState {
            name: name.to_owned(),
            guid,
            root: Device {
                kind: "root".to_owned(),
                path: None,
                health,
                errors: Errors::default(),
                children: Vec::new(),
            },
            scan: Scan::None,
            permanent_errors: 0,
        }
    }

    /// Verifies: REQ-ZFS-10. Technique: state transition, a pool seen whole
    /// at once. Oracle: specification (decision 0054, Q-370).
    #[test]
    fn a_pool_seen_whole_is_imported_at_once_and_no_other() {
        let start = Instant::now();
        let mut watch = Watch::new("data", 7, start);
        let found = [
            pool("data", 8, Health::Online),
            pool("data", 7, Health::Online),
        ];
        assert_eq!(watch.next(&found, start), Next::Import(1));
        assert_eq!(
            watch.next(&[pool("other", 7, Health::Online)], start),
            Next::Wait(start + UNSEEN_PATIENCE)
        );
    }

    /// Verifies: REQ-ZFS-10. Technique: boundary value analysis of
    /// [`MISSING_PATIENCE`], from the first sight of the pool. Oracle:
    /// specification.
    #[test]
    fn a_pool_seen_with_a_disk_missing_is_waited_for_then_imported_without_it() {
        let start = Instant::now();
        // Seen first halfway through the minute it may stay unseen.
        let first = start + UNSEEN_PATIENCE / 2;
        let mut watch = Watch::new("data", 7, start);
        let degraded = [pool("data", 7, Health::Degraded)];
        assert_eq!(
            watch.next(&degraded, first),
            Next::Wait(first + MISSING_PATIENCE)
        );
        let almost = (first + MISSING_PATIENCE)
            .checked_sub(MOMENT)
            .expect("later than the first sight");
        assert_eq!(
            watch.next(&degraded, almost),
            Next::Wait(first + MISSING_PATIENCE)
        );
        assert_eq!(
            watch.next(&degraded, first + MISSING_PATIENCE),
            Next::Import(0)
        );
    }

    /// Verifies: REQ-ZFS-10. Technique: boundary value analysis of
    /// [`UNSEEN_PATIENCE`]; equivalence partitioning of a namesake. Oracle:
    /// specification.
    #[test]
    fn a_pool_never_seen_is_refused_once_its_patience_ends_and_a_namesake_said() {
        let start = Instant::now();
        let mut watch = Watch::new("data", 7, start);
        let end = start + UNSEEN_PATIENCE;
        let almost = end.checked_sub(MOMENT).expect("later than the start");
        assert_eq!(watch.next(&[], almost), Next::Wait(end));
        let Next::Refused(alone) = watch.next(&[], end) else {
            panic!("not refused");
        };
        assert_eq!(
            alone,
            vec![
                "the pool data, 7, is on no disk this machine has: nothing kept on it is \
                 mounted, and it is never created again"
                    .to_owned()
            ]
        );
        let Next::Refused(namesake) = watch.next(&[pool("data", 9, Health::Online)], end) else {
            panic!("not refused");
        };
        assert_eq!(namesake.len(), 2);
        assert_eq!(
            namesake[0],
            "a pool named data is on this machine's disks with another GUID than 7, the one it \
             created: it is never imported"
        );
    }

    /// Verifies: REQ-ZFS-10. Technique: state transition of the searches
    /// of a pool's members -- one failed, asked again within the patience,
    /// then one that answers, then one that fails as the patience ends.
    /// Oracle: specification, the base's import, which looked again each
    /// second whatever a look answered.
    #[test]
    fn a_failed_search_is_asked_again_within_the_patience_and_said_where_it_ends() {
        let start = Instant::now();
        let mut watch = Watch::new("data", 7, start);
        let end = start + UNSEEN_PATIENCE;
        let failed = || {
            Err::<Vec<PoolState>, _>(std::io::Error::other(
                "looking for the pool 0 on its devices: No such device (LPC_BADPATH)",
            ))
        };
        // Failed: nothing seen, and waited for as any look that saw none.
        let none = watch.searched(failed());
        assert_eq!(watch.next(&none, start), Next::Wait(end));
        // Asked again, it answers: the pool imported.
        let found = watch.searched(Ok::<_, std::io::Error>(vec![pool(
            "data",
            7,
            Health::Online,
        )]));
        assert_eq!(watch.next(&found, start + MOMENT), Next::Import(0));
        // An answer forgets a failure before it: refused for want of the
        // pool alone.
        let mut quiet = Watch::new("data", 7, start);
        quiet.searched(failed());
        let empty = quiet.searched(Ok::<Vec<PoolState>, std::io::Error>(Vec::new()));
        let Next::Refused(alone) = quiet.next(&empty, end) else {
            panic!("not refused");
        };
        assert_eq!(alone.len(), 1, "{alone:?}");
        // Failed as the patience ends: refused, the failure's reason said.
        let mut late = Watch::new("data", 7, start);
        let none = late.searched(failed());
        let Next::Refused(why) = late.next(&none, end) else {
            panic!("not refused");
        };
        assert_eq!(
            why.last().map(String::as_str),
            Some(
                "the last search of its disks failed: looking for the pool 0 on its devices: \
                 No such device (LPC_BADPATH)"
            )
        );
    }

    /// Verifies: REQ-ZFS-10. Technique: equivalence partitioning of a pool
    /// imported already, and of its health. Oracle: specification.
    #[test]
    fn a_pool_imported_already_is_held_to_its_guid_and_its_health_said() {
        assert_eq!(foreign("data", 7, &pool("data", 7, Health::Online)), None);
        assert_eq!(
            foreign("data", 7, &pool("data", 8, Health::Online)).as_deref(),
            Some(
                "the pool data imported is not the one this machine created, 7: nothing kept \
                 on it is mounted"
            )
        );
        assert_eq!(unwell("data", &pool("data", 7, Health::Online)), None);
        assert_eq!(
            unwell("data", &pool("data", 7, Health::Degraded)).as_deref(),
            Some("the pool data is imported DEGRADED: a disk of it is missing or failing")
        );
    }

    /// Verifies: REQ-ZFS-10. Technique: equivalence partitioning of a
    /// claim. Oracle: specification (`zpool import` without `-f`; detect
    /// and warn: a takeover is a person's).
    #[test]
    fn a_pool_another_host_holds_is_refused_naming_the_pool_and_the_host() {
        assert_eq!(
            claimed("data", 7, Claim::Host(0x0bad_cafe)),
            "the pool data, 7, is another host's: the host of the host ID 0badcafe imported it \
             last and did not export it. It is not imported -- never by force as the machine \
             starts -- and nothing kept on it is mounted: taking it over is a person's \
             decision"
        );
        assert!(
            claimed("data", 7, Claim::Multihost(0))
                .contains("is another host's: its multihost protection says another host has it")
        );
    }
}
