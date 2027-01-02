// SPDX-License-Identifier: Apache-2.0

//! A pool's room, reckoned here alone (Q-509, Q-454; archreview-r176-4):
//! what ZFS answers of it -- its root dataset's `used` and `available`,
//! [`Room`] -- taken by the machine and the backup hub alike: how full its
//! datasets are of it beside the headroom ([`beside`], [`percent`]), a
//! hub's share of it for each machine it pulls ([`shared`], [`within`]),
//! and the room a backed-up pool keeps for its snapshots beside every
//! dataset ([`bound`], [`found`], [`judged`]).
//!
//! The snapshots' room is kept by one quota, on the pool's root: ZFS counts
//! a quota over every dataset below it at every write, so that no dataset
//! -- one a service fills, or all of them grown since the machine started
//! -- takes the room beside it, at any moment. A reservation would not
//! keep it: ZFS counts a reservation in its root's `used`, which the check
//! of every synchronous task that makes something -- a snapshot, a
//! bookmark -- holds against the pool's size beside its slop space
//! (`dsl_sync_task_sync()`, `ZFS_SPACE_CHECK_NORMAL`), so that the room a
//! reservation keeps is room no snapshot can take (decision 0058 as
//! amended 2027-01-01; measurement 0601). While the quota binds, ZFS
//! answers the root's room as the quota (`dsl_dir_space_available()`), so
//! what the bound was read of is kept beside it, [`READ`].

use atomos_journal::Priority;
use atomos_journal::message::pools::{POOL_NEARLY_BOUND, POOL_SHARE_NOT_GIVEN, POOL_UNBOUND};
use atomos_zfs_model::state::Room;

use crate::acts::Told;

/// All of `room`, `used` and `available`, in bytes.
#[must_use]
pub fn whole(room: Room) -> u64 {
    room.used.saturating_add(room.available)
}

/// How much of `room` is taken, in whole per cent rounded down; none for a
/// pool of no room, which ZFS never says of one imported.
#[must_use]
pub fn percent(room: Room) -> Option<u64> {
    let whole = u128::from(room.used) + u128::from(room.available);
    (whole > 0).then(|| u64::try_from(u128::from(room.used) * 100 / whole).unwrap_or(u64::MAX))
}

/// The room the pool's datasets may fill, the headroom (Q-509) kept free
/// of every one of them: `headroom` the bytes its dataset holds back, its
/// own `used` -- its `refreservation`, which the root's `used` counts whole
/// and its `available` already lacks. Nought for a pool whose headroom is
/// gone, whose datasets may fill all of it.
#[must_use]
pub fn beside(room: Room, headroom: u64) -> Room {
    Room {
        used: room.used.saturating_sub(headroom),
        available: room.available,
    }
}

/// The part of a backup hub's room its machines' shares divide between
/// them, as a fraction: nine tenths ([`shared`]; roadmap M10.24).
pub const SHARED: (u64, u64) = (9, 10);

/// One of `parts` even shares of [`SHARED`] of all of `room`, in bytes, a
/// share for nought parts all of [`SHARED`]: the room a backup hub bounds
/// each machine it pulls to (Q-454, roadmap M10.24), so that a machine that
/// sends without end fills its own share and nobody else's, and the hub's
/// own datasets keep the rest -- taken of what is left beside the headroom
/// ([`beside`]), which no dataset is given (Q-509).
#[must_use]
pub fn shared(room: Room, parts: u64) -> u64 {
    let (numerator, denominator) = SHARED;
    let shared = u128::from(whole(room)) * u128::from(numerator)
        / u128::from(denominator)
        / u128::from(parts.max(1));
    u64::try_from(shared).unwrap_or(u64::MAX)
}

/// What the check of the part `part` a backup hub receives of one machine
/// says (a claim's, `backup:bounded/<machine>`): `quota` its quota as ZFS
/// read it back, nought for none, and `room` the room of the hub's pool
/// `pool`'s root. Bounded where its quota is below all of the room, so
/// that a machine that sends without end fills its own part alone;
/// otherwise said at the error level, and the check failed.
#[must_use]
pub fn within(pool: &str, part: &str, quota: u64, room: Room) -> Told {
    let mut told = Told::default();
    let all = whole(room);
    if quota > 0 && quota < all {
        crate::journal::share_given(
            &mut told,
            format!("{part} is received below a quota of {quota} bytes, of the {all} of {pool}"),
        );
    } else {
        told.fail(
            &POOL_SHARE_NOT_GIVEN,
            format!(
                "{part} is bounded by no quota below the {all} bytes of {pool}: a machine \
                 that sends without end fills the pool"
            ),
        );
    }
    told
}

/// What a hub says of a machine's dataset `one` it gave a quota of `quota`
/// bytes, its share of the hub's pool `pool` ([`shared`]): information.
#[must_use]
#[track_caller]
pub fn given(pool: &str, one: &str, quota: u64) -> Told {
    let mut told = Told::default();
    crate::journal::share_given(
        &mut told,
        format!("{one} is received below a quota of {quota} bytes, its share of the pool {pool}"),
    );
    told
}

/// The bytes a backed-up pool keeps beside every dataset, whatever they
/// hold, for its backup's snapshots: the room ZFS asks of a pool to
/// snapshot, bookmark and sign the datasets of a backup at one moment.
/// Measured on real ZFS (2026-12-30, restorecheckshape's review, finding
/// 1): with seven datasets listed, ZFS refused their snapshot with 1.98 MB
/// free and took it with 4.14 MB; with 47, at 3.84 MB and 8.39 MB. The room
/// grows by about 0.1 MB a dataset, and a dataset's moment marker writes up
/// to 135 KB more: 64 MiB holds a pool of some 250 datasets backed up.
pub const FOR_SNAPSHOTS: u64 = 64 * 1024 * 1024;

/// The user property of a backed-up pool's root that records the bound
/// its backup applied and what it was read of ([`Read`], [`Recorded`]):
/// marked pending ([`PENDING`]) before a bound is applied or let go, and
/// written once its quota is set ([`APPLYING`]) or struck once it is let
/// go ([`RELEASING`]). ZFS answers the root's room as its quota while the
/// quota binds, so this is what says how much the quota leaves beside it;
/// and a quota that is not the one it records is a person's ([`found`]).
pub const READ: &str = "atomos:room";

/// What a backed-up pool's bound was read of, its root's quota let go, and
/// the quota its backup set of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Read {
    /// The pool's size, as ZFS answers it of the pool (`size`): what
    /// changes where a disk is added, grows or is taken away.
    pub size: u64,
    /// All the room of its root, with no quota ([`whole`]).
    pub whole: u64,
    /// The quota the backup set on the root ([`Bound::quota`]).
    pub bound: u64,
}

impl Read {
    /// `text` as [`READ`] holds it, the size, the room and the bound apart
    /// by a space each; none where it does not read so.
    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        let (size, rest) = text.split_once(' ')?;
        let (whole, bound) = rest.split_once(' ')?;
        let bytes = |word: &str| {
            word.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| word.parse().ok())
                .flatten()
        };
        Some(Self {
            size: bytes(size)?,
            whole: bytes(whole)?,
            bound: bytes(bound)?,
        })
    }

    /// As [`READ`] holds it.
    #[must_use]
    pub fn text(self) -> String {
        format!("{} {} {}", self.size, self.whole, self.bound)
    }
}

/// What a backed-up pool's root is bounded by ([`bound`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// A quota of so many bytes: all the room less [`FOR_SNAPSHOTS`].
    Quota(u64),
    /// The pool has less than [`FOR_SNAPSHOTS`] free beside what its
    /// datasets hold, `free`: a quota of what they hold, `held` -- the
    /// lowest ZFS takes --, so that none grows into what is left.
    Short {
        /// What the pool's datasets hold, in bytes: the quota.
        held: u64,
        /// What the pool has free beside them, in bytes.
        free: u64,
    },
}

impl Bound {
    /// The quota it sets on the pool's root, in bytes.
    #[must_use]
    pub fn quota(self) -> u64 {
        match self {
            Self::Quota(quota) => quota,
            Self::Short { held, .. } => held,
        }
    }
}

/// What the root of a backed-up pool is bounded by, `room` read of it with
/// no quota of its own, so that ZFS answers all of the pool: a quota of
/// all of it less [`FOR_SNAPSHOTS`], which every dataset below it counts
/// against at every write; of what its datasets hold where it has less
/// than that free.
#[must_use]
pub fn bound(room: Room) -> Bound {
    if room.available >= FOR_SNAPSHOTS {
        Bound::Quota(whole(room) - FOR_SNAPSHOTS)
    } else {
        Bound::Short {
            held: room.used,
            free: room.available,
        }
    }
}

/// What a start finds of a backed-up pool's bound ([`found`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// It stands as the backup applied and recorded it: nothing is set.
    Stands,
    /// The configuration is not applied yet -- no bound recorded, one left
    /// short of the room, or the pool's size changed since: it is applied
    /// now, once, and recorded.
    NotApplied,
    /// The root's quota is not the bound recorded, `recorded`: a person's
    /// act, said and never put right (D-20261223-0423-2).
    Departed {
        /// The quota the backup set and recorded, in bytes.
        recorded: u64,
    },
}

/// What the root of a backed-up pool records of its bound ([`READ`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// No bound of its backup's: nothing recorded, or the record struck
    /// ([`STRUCK`]) -- a quota there is a person's.
    Nothing,
    /// A bound being applied or let go ([`PENDING`]), by a start cut
    /// before it was done: the quota there is its backup's, whatever it
    /// is, never a person's.
    Pending,
    /// A bound applied, and what it was read of.
    Applied(Read),
}

impl Recorded {
    /// What `text`, the value of [`READ`] where the root has one, records.
    #[must_use]
    pub fn of(text: Option<&str>) -> Self {
        match text {
            Some(PENDING) => Self::Pending,
            text => text.and_then(Read::of).map_or(Self::Nothing, Self::Applied),
        }
    }

    /// What the bound applied was read of; none where none is applied.
    #[must_use]
    pub const fn read(self) -> Option<Read> {
        match self {
            Self::Applied(read) => Some(read),
            Self::Nothing | Self::Pending => None,
        }
    }
}

/// What [`READ`] holds while a bound is being applied or let go
/// ([`Recorded::Pending`]).
pub const PENDING: &str = "pending";

/// What a start finds of the bound of a backed-up pool, its root's `quota`
/// -- nought for none --, what it `recorded` and the pool's `size` now (the
/// coordinator's ruling of 2027-01-01 23:27). No bound recorded -- the
/// first start, or the bound struck as it was let go --, one pending -- a
/// start cut while it was applied or let go, which marks the record first
/// ([`APPLYING`], [`RELEASING`]) --, one left short of the room, or a size
/// not what it was: not applied yet. A quota that is not the one recorded:
/// a person's act. Otherwise it stands, and a pool at its bound keeps it
/// across a start: a dataset filled to its end holds a little more than
/// the quota (117 KB, measured), and ZFS refuses a quota below what is
/// held. The room changes with the size alone where no block is cloned
/// and nothing is deduplicated, which atomos turns off and does not offer
/// (`zfs_bclone_enabled`, Q-510); a checkpoint taken by hand is not seen.
#[must_use]
pub fn found(quota: u64, recorded: Recorded, size: u64) -> Found {
    match recorded {
        Recorded::Nothing | Recorded::Pending => Found::NotApplied,
        Recorded::Applied(read) if quota != read.bound => Found::Departed {
            recorded: read.bound,
        },
        Recorded::Applied(read)
            if read.size != size || read.whole.checked_sub(FOR_SNAPSHOTS) != Some(read.bound) =>
        {
            Found::NotApplied
        }
        Recorded::Applied(_) => Found::Stands,
    }
}

/// One write of a bound applied ([`APPLYING`]) or let go ([`RELEASING`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Write {
    /// The record marked pending ([`PENDING`]).
    Mark,
    /// The root's quota let go -- where the bound is applied, so that ZFS
    /// answers all of the pool's room, and the room read.
    LetGo,
    /// The bound's quota set.
    Set,
    /// What it was read of recorded ([`READ`]), where the quota was set.
    Record,
    /// The record struck ([`STRUCK`]).
    Strike,
}

/// The writes of a bound applied, in the order the act makes them: the
/// record marked pending first, so that a start cut after any of them
/// finds the bound not applied yet ([`Found::NotApplied`]), never a
/// person's act, and a pool backed up no more has it let go
/// ([`released`]); the record written last, once the quota it names is set
/// (the coordinator's ruling of 2027-01-01 23:27).
pub const APPLYING: [Write; 4] = [Write::Mark, Write::LetGo, Write::Set, Write::Record];

/// The writes of a bound let go, as a pool is backed up no more
/// ([`released`]), in the order the import makes them: the record marked
/// pending first, struck last, so that a start cut between them lets it go
/// again, or applies it where the pool is backed up again, never taking
/// the quota let go for a person's.
pub const RELEASING: [Write; 3] = [Write::Mark, Write::LetGo, Write::Strike];

/// What is said of the pool `pool` whose root's quota, `quota` bytes --
/// nought for none --, is not the bound its backup recorded, `recorded`: a
/// person's act, left as it is ([`Found::Departed`]), at the error level,
/// the act not failed -- a failed unit would keep every update on trial
/// from being marked good (the coordinator, 2027-01-02 04:32); the claim
/// `backup:room` and the room watch fail for it --, with the command that
/// bounds its datasets as the
/// backup did, and the one that has the next start bound them anew where
/// ZFS refuses that, as they hold more than the quota recorded.
#[must_use]
pub fn departed(pool: &str, quota: u64, recorded: u64) -> Told {
    let mut told = Told::default();
    let has = if quota == 0 {
        format!("the root of the pool {pool} has no quota")
    } else {
        format!("the root of the pool {pool} has a quota of {quota} bytes")
    };
    crate::journal::not_bound(
        &mut told,
        Priority::Error,
        format!(
            "{has}, not the {recorded} its backup set and recorded in {READ}: a person's act, \
             left as it is, so that a dataset filled to its end may take the room its \
             backup's snapshots need; to bound its datasets as the backup did, run: zfs set \
             quota={recorded} {pool} -- or, where ZFS refuses it as they hold more: zfs set \
             {READ}={STRUCK} {pool}, and start this unit again, which bounds them anew"
        ),
    );
    told
}

/// What is said of the pool `pool` whose bound stands ([`Found::Stands`]),
/// `quota` bytes.
#[must_use]
pub fn standing(pool: &str, quota: u64) -> Told {
    let mut told = Told::default();
    crate::journal::bound(
        &mut told,
        format!(
            "the datasets of the pool {pool} stay bounded together below {quota} bytes, \
             {FOR_SNAPSHOTS} bytes beside them kept for its backup's snapshots: the pool's \
             size is what it was as its room was read"
        ),
    );
    told
}

/// What the bound of the pool `pool` says once [`bound`] decided it
/// (`decided`): the quota set, at the info level; or, where the pool has
/// no room for it, that its datasets are bounded at what they hold -- a
/// snapshot of them may then find too little room -- at the warning level,
/// the act not failed: a failed unit would keep every update on trial from
/// being marked good (the coordinator, 2027-01-02 04:32), and the claim
/// `backup:room` and the room watch fail for it.
#[must_use]
pub fn set(pool: &str, decided: Bound) -> Told {
    let mut told = Told::default();
    match decided {
        Bound::Quota(quota) => crate::journal::bound(
            &mut told,
            format!(
                "the datasets of the pool {pool} are bounded together below {quota} bytes, \
                 {FOR_SNAPSHOTS} bytes beside them kept for its backup's snapshots"
            ),
        ),
        Bound::Short { held, free } => {
            crate::journal::not_bound(
                &mut told,
                Priority::Warning,
                format!(
                    "the pool {pool} has {free} bytes free beside what its datasets hold, less \
                     than the {FOR_SNAPSHOTS} its backup's snapshots are kept: they are \
                     bounded at the {held} bytes they hold, and a snapshot of them may find too \
                     little room; make room on it, or give it more disks"
                ),
            );
        }
    }
    told
}

/// The room ZFS answers of a backed-up pool's root, `room`, as it would
/// answer it with no quota: where its quota answers less than all the room
/// its bound was `read` of, that room.
#[must_use]
pub fn unbounded(room: Room, read: Option<Read>) -> Room {
    let all = read.map_or(0, |read| read.whole);
    Room {
        used: room.used,
        available: room.available.max(all.saturating_sub(room.used)),
    }
}

/// What [`READ`] is set to where a bound is let go: no reading
/// ([`Recorded::Nothing`]), so that a pool backed up again reads its room
/// anew, and a quota a person sets later is never taken for the backup's.
pub const STRUCK: &str = "none";

/// The quota a bound that could not be decided puts back on the pool's
/// root, `quota` the one it had: that one, where it had one; none where it
/// had none, and the root is left with none.
#[must_use]
pub fn again(quota: u64) -> Option<u64> {
    (quota > 0).then_some(quota)
}

/// The bound of a pool decided at a start where it was not applied yet
/// ([`Found::NotApplied`]), its root's quota let go: of `room`, its root's
/// room read then, the bound ([`bound`]) and what it was read of, the pool
/// of the size `size`; none where the room could not be read as numbers.
#[must_use]
pub fn decided(room: Option<Room>, size: u64) -> Option<(Bound, Read)> {
    room.map(|room| {
        let bound = bound(room);
        (
            bound,
            Read {
                size,
                whole: whole(room),
                bound: bound.quota(),
            },
        )
    })
}

/// The quota the root of a pool is set to at a start where its bound was
/// not applied yet, as [`decided`] answered (`decided`): the bound's; where it
/// was not decided, the one it had, `quota` ([`again`]) -- the review's
/// finding 4: the choice the act makes on a failure, decided here and
/// covered on the host.
#[must_use]
pub fn quota_of(decided: Option<(Bound, Read)>, quota: u64) -> Option<u64> {
    decided.map_or_else(|| again(quota), |(bound, _)| Some(bound.quota()))
}

/// The quota set again on the root of a pool whose bound was decided and
/// whose quota ZFS refused (`put`), the root's quota let go before it: the
/// one it had, `quota` ([`again`]), so that the root is not left unbounded
/// for the start; none where the bound was not decided -- [`quota_of`]
/// put the one it had back already -- or was set (the coordinator, 2027-01-02
/// 04:32, finding 2).
#[must_use]
pub fn put_back(
    decided: Option<(Bound, Read)>,
    put: &Result<(), String>,
    quota: u64,
) -> Option<u64> {
    decided.and(put.as_ref().err()).and(again(quota))
}

/// What the bound of the pool `pool` says at a start where it was not
/// applied yet ([`Found::NotApplied`]): as [`decided`] answered
/// (`decided`), the quota its root had (`quota`), and whether setting the
/// quota [`quota_of`] names (`put`), recording it (`kept`) and setting the
/// one it had again where the bound's was refused ([`put_back`], `back`)
/// were refused, and why. The bound [`set`]; or, at the error level, the
/// act failed, why not -- the quota it had set again where the room could
/// not be read or the bound's quota was refused --, its record left
/// pending, so that the next start applies it again.
#[must_use]
pub fn bounded(
    pool: &str,
    decided: Option<(Bound, Read)>,
    quota: u64,
    (put, kept, back): (Result<(), String>, Result<(), String>, Result<(), String>),
) -> Told {
    let mut told = Told::default();
    let unbound = |told: &mut Told, text: String| {
        crate::journal::not_bound(
            told,
            Priority::Error,
            format!("the datasets of the pool {pool} are not bounded: {text}"),
        );
        told.failing();
    };
    match (decided, put, again(quota)) {
        (Some((bound, _)), Ok(()), _) => match kept {
            Ok(()) => return set(pool, bound),
            Err(why) => unbound(&mut told, why),
        },
        (Some(_), Err(why), Some(quota)) => {
            let refusal = format!("{why}; its quota of {quota} bytes");
            match back {
                Ok(()) => unbound(&mut told, format!("{refusal} is set again")),
                Err(why) => unbound(
                    &mut told,
                    format!("{refusal} could not be set again either: {why}"),
                ),
            }
        }
        (Some(_), Err(why), None) => unbound(&mut told, format!("{why}; it had no quota before")),
        (None, Ok(()), Some(quota)) => unbound(
            &mut told,
            format!("its room cannot be read; its quota of {quota} bytes is set again"),
        ),
        (None, Err(why), Some(quota)) => unbound(
            &mut told,
            format!(
                "its room cannot be read; its quota of {quota} bytes could not be set again \
                 either: {why}"
            ),
        ),
        (None, _, None) => unbound(&mut told, "its room cannot be read".to_owned()),
    }
    told
}

/// What the import of the pool `pool` says where it lets go the bound the
/// backup set on its root (archreview-r176-4, the review's finding 3): a
/// pool no longer backed up -- `backed_up` false -- whose root records a
/// bound applied and holds it as its quota, `quota`, or one pending
/// ([`Recorded::Pending`]). None for a pool backed up, whose bound its own
/// unit keeps, for one whose root records nothing, and for a quota not the
/// one recorded: a quota there is a person's, and stays (the coordinator's
/// ruling of 2027-01-01 23:27). The import then lets the quota go in the
/// order [`RELEASING`] gives, so that a disk added since counts, and a
/// dataset is no longer held below what the pool has free.
#[must_use]
pub fn released(pool: &str, backed_up: bool, quota: u64, recorded: Recorded) -> Option<Told> {
    if backed_up {
        return None;
    }
    let text = match recorded {
        Recorded::Applied(read) if quota == read.bound => format!(
            "the pool {pool} is backed up no more: the quota of {} bytes its backup bounded \
             its datasets by, of the {} bytes of its room, is let go",
            read.bound, read.whole
        ),
        Recorded::Pending => format!(
            "the pool {pool} is backed up no more: the bound its backup was applying or \
             letting go as a start was cut is let go"
        ),
        Recorded::Nothing | Recorded::Applied(_) => return None,
    };
    let mut told = Told::default();
    told.say(Priority::Info, &POOL_UNBOUND, text);
    Some(told)
}

/// The dataset of a backed-up pool that holds the most, as the watch over
/// its room reads it ([`fullest`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fullest {
    /// The dataset, as ZFS names it.
    pub dataset: String,
    /// The unit that writes it; none where the configuration declares it,
    /// for people's files, which no one unit writes.
    pub writer: Option<String>,
    /// What it holds, in bytes: its `used`.
    pub used: u64,
}

/// Of `read` -- each dataset of a pool, the unit that writes it and what it
/// holds -- the one that holds the most; the first of those that hold as
/// much; none of none.
#[must_use]
pub fn fullest(read: impl IntoIterator<Item = Fullest>) -> Option<Fullest> {
    read.into_iter()
        .fold(None, |most: Option<Fullest>, one| match most {
            Some(most) if most.used >= one.used => Some(most),
            _ => Some(one),
        })
}

/// What the watch over the room of the backed-up pool `pool` says, its
/// datasets bounded together by its root's `quota` ([`bound`]): `room` its
/// root's as ZFS answers it -- the quota, while the quota binds -- and
/// `headroom` the bytes its headroom keeps (Q-509), so how full its
/// datasets are of what the bound leaves them; `fullest` the one that holds
/// the most. From `full` per cent on, well before the bound, said at the
/// warning level naming that dataset and the unit that writes it, and the
/// watch failed: at the bound, every dataset is full, so that the snapshot
/// of that moment restores none of them, though every moment before stays
/// whole (the coordinator's ruling 1 (a) of 2027-01-01). A room of nothing
/// is said as [`crate::acts::upkeep::watched`] says it.
#[must_use]
pub fn nearing(
    pool: &str,
    (quota, room, headroom): (u64, Room, u64),
    full: u64,
    fullest: Option<&Fullest>,
) -> Told {
    let Some(percent) = percent(beside(room, headroom)) else {
        return crate::acts::upkeep::watched(pool, (room, headroom), full);
    };
    let mut told = Told::default();
    let line = format!(
        "the datasets of the pool {pool} hold {percent} % of the {} bytes its backup bounds \
         them to",
        quota.saturating_sub(headroom)
    );
    if percent < full {
        crate::journal::room_read(&mut told, line);
        return told;
    }
    let most = fullest.map_or_else(String::new, |one| {
        let by = one
            .writer
            .clone()
            .unwrap_or_else(|| "the people whose files it holds".to_owned());
        format!(
            ": {}, written by {by}, holds the most, {} bytes",
            one.dataset, one.used
        )
    });
    told.say(
        Priority::Warning,
        &POOL_NEARLY_BOUND,
        format!(
            "{line}{most}; at the bound every one of them is full, and the backup's snapshot \
             of that moment restores none of them -- the moments before stay whole: make room \
             on it, or give it more disks"
        ),
    );
    told.failing();
    told
}

/// What the check of the bound of the pool `pool` says (a claim's): its
/// root's `quota` as ZFS read it back -- nought for none --, what the
/// bound was `read` of, the pool's `size` now and its root's `room` read
/// with the quota in force, once the pool synced past the frees it
/// deferred. What the pool holds free for its backup while a dataset is
/// filled to its end is what its room leaves beside the quota: held at
/// [`FOR_SNAPSHOTS`] at the least where the room is what the bound was
/// read of -- the pool's size not less than it was, and ZFS answering at
/// least the quota. Anything else is said at the error level, and the
/// check fails.
#[must_use]
pub fn judged(pool: &str, quota: u64, read: Option<Read>, (size, room): (u64, Room)) -> Told {
    let mut told = Told::default();
    let all = whole(room);
    let left = |told: &mut Told, why: String| {
        crate::journal::not_bound(
            told,
            Priority::Error,
            format!("{why}: one filled to its end leaves its backup's snapshots too little room"),
        );
        told.failing();
    };
    match read {
        _ if quota == 0 => left(
            &mut told,
            format!("the datasets of the pool {pool} are bounded by no quota of its root"),
        ),
        None => left(
            &mut told,
            format!(
                "the pool {pool} was never read as its datasets were bounded below {quota} \
                 bytes, so what the bound leaves beside them is not known"
            ),
        ),
        Some(read) if read.whole < quota.saturating_add(FOR_SNAPSHOTS) => left(
            &mut told,
            format!(
                "the pool {pool} keeps {} bytes of its {} beside the {quota} its datasets are \
                 bounded to, less than the {FOR_SNAPSHOTS} its backup's snapshots are kept",
                read.whole.saturating_sub(quota),
                read.whole
            ),
        ),
        Some(read) if size < read.size => left(
            &mut told,
            format!(
                "the pool {pool} is of {size} bytes, less than the {} it was as its datasets \
                 were bounded below {quota} bytes",
                read.size
            ),
        ),
        Some(_) if all < quota => left(
            &mut told,
            format!(
                "the pool {pool} holds {all} bytes, less than the {quota} its datasets are \
                 bounded to"
            ),
        ),
        Some(read) => crate::journal::bound(
            &mut told,
            format!(
                "the datasets of the pool {pool} are bounded together below {quota} bytes, {} \
                 of its room beside them: one filled to its end leaves that to its backup's \
                 snapshots",
                read.whole.saturating_sub(quota)
            ),
        ),
    }
    told
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_journal::message::pools::{
        POOL_BOUND, POOL_FULL, POOL_NEARLY_BOUND, POOL_NOT_BOUND, POOL_ROOM_READ, POOL_SHARE_GIVEN,
        POOL_SHARE_NOT_GIVEN, POOL_UNBOUND,
    };

    use super::{
        APPLYING, Bound, FOR_SNAPSHOTS, Found, Fullest, RELEASING, Read, Recorded, Room, Write,
        again, beside, bound, bounded, decided, departed, found, fullest, given, judged, nearing,
        percent, put_back, quota_of, released, set, shared, standing, unbounded, whole, within,
    };

    /// What `told` said, line by line, each with its level and message's
    /// name, and whether it failed.
    fn said(told: &crate::acts::Told) -> (Vec<(Priority, &str, &str)>, bool) {
        (
            told.lines()
                .iter()
                .map(|(priority, message, line)| (*priority, message.id, line.as_str()))
                .collect(),
            told.failed(),
        )
    }

    /// What `told` said as [`said`] does, each line its own, to be held
    /// beside what a test expects after `told` is gone.
    fn owned(told: &crate::acts::Told) -> (Vec<(Priority, &'static str, String)>, bool) {
        let lines = told
            .lines()
            .iter()
            .map(|(priority, message, line)| (*priority, message.id, line.clone()))
            .collect();
        (lines, told.failed())
    }

    /// Verifies: REQ-ZFS-11. Technique: boundary value analysis of the
    /// room. Oracle: specification (the room watch's: `used` against
    /// `used` and `available` of the root dataset, rounded down).
    #[test]
    fn the_room_is_said_in_whole_per_cent_rounded_down() {
        let of = |used, available| percent(Room { used, available });
        assert_eq!(of(0, 0), None);
        assert_eq!(of(0, 1), Some(0));
        assert_eq!(of(899, 101), Some(89));
        assert_eq!(of(900, 100), Some(90));
        assert_eq!(of(1, 0), Some(100));
        assert_eq!(of(u64::MAX, u64::MAX), Some(50));
        assert_eq!(of(u64::MAX, 0), Some(100));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: Q-509 (the headroom kept free of every dataset) and
        /// the room watch of Q-296 against what is left beside it.
        /// Technique: property over any `used`, `available` and headroom.
        /// Oracle: invariant (the datasets' room is the whole less the
        /// headroom the root's `used` counts, and equal to it without a
        /// headroom; how full it is never above how full the whole is, the
        /// headroom kept empty).
        #[test]
        fn the_datasets_room_is_the_whole_less_the_headroom(
            used in proptest::prelude::any::<u64>(),
            available in proptest::prelude::any::<u64>(),
            headroom in proptest::prelude::any::<u64>(),
        ) {
            let room = Room { used, available };
            let left = beside(room, headroom);
            proptest::prop_assert_eq!(
                u128::from(whole(left)),
                (u128::from(used) - u128::from(headroom.min(used)) + u128::from(available))
                    .min(u128::from(u64::MAX))
            );
            proptest::prop_assert_eq!(left.available, available);
            proptest::prop_assert_eq!(beside(room, 0), room);
            if let (Some(all), Some(part)) = (percent(room), percent(left)) {
                proptest::prop_assert!(part <= all);
            }
        }

        /// Verifies: roadmap M10.24's share of a hub, taken of what is
        /// left beside the headroom (Q-509). Technique: property over any
        /// room and count of machines. Oracle: invariant (the shares of
        /// every machine together never exceed nine tenths of the room,
        /// and one more machine never gives a larger share).
        #[test]
        fn the_shares_of_every_machine_stay_within_nine_tenths(
            used in proptest::prelude::any::<u64>(),
            available in proptest::prelude::any::<u64>(),
            parts in 1_u64..1000,
        ) {
            let room = Room { used, available };
            let share = shared(room, parts);
            proptest::prop_assert!(
                u128::from(share) * u128::from(parts) <= u128::from(whole(room)) * 9 / 10
            );
            proptest::prop_assert!(shared(room, parts + 1) <= share);
            proptest::prop_assert_eq!(shared(room, 0), shared(room, 1));
        }

        /// Verifies: decision 0058 as amended 2027-01-01 (one bound keeps
        /// the snapshots' room beside every dataset). Technique: property
        /// over any room read with no quota. Oracle: invariant (a quota
        /// leaves exactly `FOR_SNAPSHOTS` of all the room beside it and is
        /// never below what the datasets hold, which ZFS would refuse;
        /// where there is less than that free, a quota of what they
        /// hold).
        #[test]
        fn the_bound_leaves_the_snapshots_their_room_and_never_less_than_is_held(
            used in proptest::prelude::any::<u64>(),
            available in 0_u64..=u64::MAX / 2,
        ) {
            let room = Room { used: used / 2, available };
            let decided = bound(room);
            match decided {
                Bound::Quota(quota) => {
                    proptest::prop_assert_eq!(whole(room) - quota, FOR_SNAPSHOTS);
                    proptest::prop_assert!(quota >= room.used);
                    proptest::prop_assert_eq!(decided.quota(), quota);
                }
                Bound::Short { held, free } => {
                    proptest::prop_assert!(free < FOR_SNAPSHOTS);
                    proptest::prop_assert_eq!(free, room.available);
                    proptest::prop_assert_eq!(held, room.used);
                    proptest::prop_assert_eq!(decided.quota(), room.used);
                }
            }
        }

        /// Verifies: decision 0058 as amended 2027-01-01 (what the bound
        /// was read of kept beside it). Technique: property over any size
        /// and room. Oracle: round trip (what is written reads back as
        /// itself).
        #[test]
        fn what_the_bound_was_read_of_reads_back_as_written(
            size in proptest::prelude::any::<u64>(),
            all in proptest::prelude::any::<u64>(),
            bound in proptest::prelude::any::<u64>(),
        ) {
            let read = Read { size, whole: all, bound };
            proptest::prop_assert_eq!(Read::of(&read.text()), Some(read));
        }
    }

    /// Verifies: Q-509 and roadmap M10.24. Technique: boundary value
    /// analysis of a pool of 1000 bytes with a headroom of a tenth.
    /// Oracle: specification (the watch's 90 % reached at nine tenths of
    /// what is left; a hub's share of nine tenths of it).
    #[test]
    fn a_pool_with_its_headroom_is_full_at_nine_tenths_of_what_is_left() {
        let room = |used| Room {
            used,
            available: 1000 - used,
        };
        // A tenth held back: 900 bytes for the datasets, full at 810.
        assert_eq!(percent(beside(room(100 + 809), 100)), Some(89));
        assert_eq!(percent(beside(room(100 + 810), 100)), Some(90));
        assert_eq!(percent(beside(room(100 + 900), 100)), Some(100));
        // Without it, the same pool is full at 900.
        assert_eq!(percent(room(900)), Some(90));
        assert_eq!(whole(beside(room(100), 100)), 900);
        assert_eq!(shared(beside(room(100), 100), 2), 405);
        assert_eq!(whole(beside(room(100), 1000)), 900);
    }

    /// Verifies: roadmap M10.24 (what a hub says of each machine's share
    /// it gave; C-WARNINGS-2, the one place the entry is raised). Technique:
    /// example. Oracle: specification (information, naming the dataset,
    /// the quota and the pool; the act not failed).
    #[test]
    fn a_share_given_is_said_with_its_quota_and_its_pool() {
        assert_eq!(
            said(&given("hub", "hub/r/a", 7)),
            (
                vec![(
                    Priority::Info,
                    POOL_SHARE_GIVEN.id,
                    "hub/r/a is received below a quota of 7 bytes, its share of the pool hub"
                )],
                false
            )
        );
    }

    /// Verifies: roadmap M10.24 (each machine a hub receives bounded by a
    /// quota below the pool's room; archreview-r176-4, the reckoning in
    /// one place). Technique: boundary value analysis of the quota about
    /// the room -- none, one byte, one below all, all. Oracle:
    /// specification (bounded below all of the room; said and failed
    /// otherwise).
    #[test]
    fn a_machine_s_part_of_a_hub_is_bounded_below_all_of_its_pool() {
        let room = Room {
            used: 600,
            available: 400,
        };
        for quota in [1, 999] {
            assert_eq!(
                said(&within("hub", "hub/r/a", quota, room)),
                (
                    vec![(
                        Priority::Info,
                        POOL_SHARE_GIVEN.id,
                        &*format!(
                            "hub/r/a is received below a quota of {quota} bytes, of the 1000 of \
                             hub"
                        )
                    )],
                    false
                )
            );
        }
        for quota in [0, 1000, 1001] {
            assert_eq!(
                said(&within("hub", "hub/r/a", quota, room)),
                (
                    vec![(
                        Priority::Error,
                        POOL_SHARE_NOT_GIVEN.id,
                        "hub/r/a is bounded by no quota below the 1000 bytes of hub: a machine \
                         that sends without end fills the pool"
                    )],
                    true
                ),
                "{quota}"
            );
        }
    }

    /// Verifies: decision 0058 as amended 2027-01-01 (the bound applied
    /// where the pool has room for it, said where it has none), and the
    /// coordinator's word of 2027-01-02 04:32 (the act not failed for it).
    /// Technique: boundary value analysis of what the pool has free about
    /// `FOR_SNAPSHOTS`. Oracle: specification (a quota of all the room less
    /// `FOR_SNAPSHOTS`, said at the info level; less than that free, a
    /// quota of what the datasets hold, said at the warning level, the act
    /// not failed).
    #[test]
    fn a_pool_is_bounded_below_its_room_less_its_snapshots_or_at_what_it_holds() {
        let room = |available| Room {
            used: 1 << 30,
            available,
        };
        let quota = (1 << 30) + 1;
        assert_eq!(bound(room(FOR_SNAPSHOTS + 1)), Bound::Quota(quota));
        // Exactly the snapshots' room free: bounded at what is held, in
        // full, and so found standing at the next start.
        assert_eq!(bound(room(FOR_SNAPSHOTS)), Bound::Quota(1 << 30));
        assert_eq!(
            bound(room(FOR_SNAPSHOTS - 1)),
            Bound::Short {
                held: 1 << 30,
                free: FOR_SNAPSHOTS - 1
            }
        );
        assert_eq!(
            bound(room(0)),
            Bound::Short {
                held: 1 << 30,
                free: 0
            }
        );
        // Short of room, the quota is what the datasets hold.
        assert_eq!(bound(room(0)).quota(), 1 << 30);
        assert_eq!(bound(room(FOR_SNAPSHOTS + 1)).quota(), quota);
        assert_eq!(
            said(&set("data", Bound::Quota(quota))),
            (
                vec![(
                    Priority::Info,
                    POOL_BOUND.id,
                    "the datasets of the pool data are bounded together below 1073741825 bytes, \
                     67108864 bytes beside them kept for its backup's snapshots"
                )],
                false
            )
        );
        assert_eq!(
            said(&set("data", Bound::Short { held: 7, free: 5 })),
            (
                vec![(
                    Priority::Warning,
                    POOL_NOT_BOUND.id,
                    "the pool data has 5 bytes free beside what its datasets hold, less than the \
                     67108864 its backup's snapshots are kept: they are bounded at the 7 \
                     bytes they hold, and a snapshot of them may find too little room; make \
                     room on it, or give it more disks"
                )],
                false
            )
        );
        assert_eq!(
            said(&standing("data", quota)),
            (
                vec![(
                    Priority::Info,
                    POOL_BOUND.id,
                    "the datasets of the pool data stay bounded together below 1073741825 \
                     bytes, 67108864 bytes beside them kept for its backup's snapshots: the \
                     pool's size is what it was as its room was read"
                )],
                false
            )
        );
    }

    /// Verifies: decision 0058 as amended 2027-01-01 and the coordinator's
    /// ruling of 2027-01-01 23:27 (a bound not applied yet applied; a quota
    /// not the one recorded a person's act, left; a pool at its bound keeps
    /// it across a start). Technique: decision table over the quota, what
    /// was recorded and the size. Oracle: specification.
    #[test]
    fn a_start_applies_a_bound_not_applied_yet_and_leaves_a_person_s_quota() {
        let quota = (900 << 20) - FOR_SNAPSHOTS;
        let read = Recorded::Applied(Read {
            size: 1 << 30,
            whole: 900 << 20,
            bound: quota,
        });
        assert_eq!(found(quota, read, 1 << 30), Found::Stands);
        // A disk added, grown or taken away.
        assert_eq!(found(quota, read, (1 << 30) + 1), Found::NotApplied);
        assert_eq!(found(quota, read, (1 << 30) - 1), Found::NotApplied);
        // Never recorded, the record struck, or pending: whatever the
        // quota.
        for recorded in [Recorded::Nothing, Recorded::Pending] {
            assert_eq!(found(quota, recorded, 1 << 30), Found::NotApplied);
            assert_eq!(found(0, recorded, 1 << 30), Found::NotApplied);
            assert_eq!(found(7, recorded, 1 << 30), Found::NotApplied);
        }
        // A bound left short, at what the datasets held: applied once the
        // room is there.
        let short = Recorded::Applied(Read {
            size: 1 << 30,
            whole: 900 << 20,
            bound: 880 << 20,
        });
        assert_eq!(found(880 << 20, short, 1 << 30), Found::NotApplied);
        // The quota altered, or let go, by a person: said, whatever else.
        let departed_from = Found::Departed { recorded: quota };
        assert_eq!(found(quota - 1, read, 1 << 30), departed_from);
        assert_eq!(found(0, read, 1 << 30), departed_from);
        assert_eq!(found(0, read, (1 << 30) + 1), departed_from);
        assert_eq!(
            found(0, short, 1 << 30),
            Found::Departed {
                recorded: 880 << 20
            }
        );
    }

    /// What the record [`READ`] holds, as [`Recorded::of`] reads it:
    /// pending, a bound applied, and nothing of what reads as neither.
    #[test]
    fn a_record_reads_as_pending_as_a_bound_applied_or_as_nothing() {
        let read = Read {
            size: 1 << 30,
            whole: 900 << 20,
            bound: 7,
        };
        assert_eq!(Recorded::of(Some(super::PENDING)), Recorded::Pending);
        assert_eq!(Recorded::of(Some(&read.text())), Recorded::Applied(read));
        assert_eq!(Recorded::Applied(read).read(), Some(read));
        for text in [None, Some(super::STRUCK), Some("pending "), Some("7 8")] {
            assert_eq!(Recorded::of(text), Recorded::Nothing, "{text:?}");
            assert_eq!(Recorded::of(text).read(), None, "{text:?}");
        }
        assert_eq!(Recorded::Pending.read(), None);
    }

    /// The quota and the record a start finds once `order`'s first
    /// `written` writes were made, of a root of the quota `quota`
    /// recording `before`: the bound's quota `applied`, and its record
    /// `after`.
    fn cut(
        order: &[Write],
        written: usize,
        (quota, before): (u64, Recorded),
        (applied, after): (u64, Read),
    ) -> (u64, Recorded) {
        order
            .iter()
            .take(written)
            .fold((quota, before), |(quota, recorded), write| match write {
                Write::Mark => (quota, Recorded::Pending),
                Write::LetGo => (0, recorded),
                Write::Set => (applied, recorded),
                Write::Record => (quota, Recorded::Applied(after)),
                Write::Strike => (quota, Recorded::Nothing),
            })
    }

    /// A pool of `SIZE` bytes, bounded in full at its room of 900 MiB.
    const SIZE: u64 = 1 << 30;

    /// The bound of a pool of [`SIZE`] bytes applied in full.
    const AFTER: Read = Read {
        size: SIZE,
        whole: 900 << 20,
        bound: (900 << 20) - FOR_SNAPSHOTS,
    };

    /// Whether a start cut after each write of a bound applied in `order`
    /// finds it not applied yet, or applied at the end -- never a person's
    /// act -- and lets it go where the pool is backed up no more, for a
    /// bound left short applied in full, and one of a pool grown since.
    fn every_cut_of_applying_reads_as_not_applied_yet(order: &[Write]) -> bool {
        let short = Read {
            bound: 880 << 20,
            ..AFTER
        };
        let smaller = Read {
            size: SIZE - (1 << 20),
            whole: 899 << 20,
            bound: (899 << 20) - FOR_SNAPSHOTS,
        };
        [short, smaller].into_iter().all(|before| {
            (0..=order.len()).all(|written| {
                let (quota, recorded) = cut(
                    order,
                    written,
                    (before.bound, Recorded::Applied(before)),
                    (AFTER.bound, AFTER),
                );
                let applied = match found(quota, recorded, SIZE) {
                    Found::Departed { .. } => false,
                    Found::Stands => written == order.len(),
                    Found::NotApplied => written < order.len(),
                };
                applied && released("data", false, quota, recorded).is_some()
            })
        })
    }

    /// Whether a start cut after each write of a bound let go in `order`
    /// finds it not applied yet where the pool is backed up again -- never a
    /// person's act -- and lets it go again where it is not, until it is
    /// let go.
    fn every_cut_of_releasing_reads_as_not_applied_yet(order: &[Write]) -> bool {
        (0..=order.len()).all(|written| {
            let (quota, recorded) = cut(
                order,
                written,
                (AFTER.bound, Recorded::Applied(AFTER)),
                (AFTER.bound, AFTER),
            );
            let again = match found(quota, recorded, SIZE) {
                Found::Departed { .. } => false,
                Found::Stands => written == 0,
                Found::NotApplied => written > 0,
            };
            again && released("data", false, quota, recorded).is_some() == (written < order.len())
        })
    }

    /// Verifies: the coordinator's ruling of 2027-01-01 23:27 (a start cut
    /// between the writes of a bound applied or let go reads as "not applied
    /// yet", never as a person's act). Technique: fault injection, a cut
    /// after each write. Oracle: specification ([`found`] and [`released`]
    /// of what is left).
    #[test]
    fn a_bound_applied_or_let_go_and_cut_after_any_write_reads_as_not_applied_yet() {
        assert!(every_cut_of_applying_reads_as_not_applied_yet(&APPLYING));
        assert!(every_cut_of_releasing_reads_as_not_applied_yet(&RELEASING));
    }

    /// The breaker of
    /// [`a_bound_applied_or_let_go_and_cut_after_any_write_reads_as_not_applied_yet`]:
    /// the record not marked first, struck where it is marked, or written
    /// before the quota it names is set, leaves a cut that reads as a
    /// person's act -- a quota let go beside the record, one set beside
    /// none.
    #[test]
    fn a_bound_applied_or_let_go_with_its_record_kept_or_written_first_reads_as_a_person_s_act() {
        for order in [
            &[Write::LetGo, Write::Set, Write::Record][..],
            &[Write::Strike, Write::LetGo, Write::Set, Write::Record],
            &[Write::Mark, Write::LetGo, Write::Record, Write::Set],
        ] {
            assert!(
                !every_cut_of_applying_reads_as_not_applied_yet(order),
                "{order:?}"
            );
        }
        for order in [
            &[Write::LetGo, Write::Strike][..],
            &[Write::Strike, Write::LetGo],
        ] {
            assert!(
                !every_cut_of_releasing_reads_as_not_applied_yet(order),
                "{order:?}"
            );
        }
    }

    /// Verifies: the coordinator's ruling of 2027-01-01 23:27 (a quota not
    /// the one recorded said, with the way back a person runs) and their
    /// word of 2027-01-02 04:32 (said, the act not failed). Technique:
    /// equivalence partitioning, a quota and none. Oracle: specification.
    #[test]
    fn a_person_s_quota_is_said_with_the_command_that_bounds_the_pool_again() {
        let told = departed("data", 0, 1000);
        assert_eq!(
            said(&told),
            (
                vec![(
                    Priority::Error,
                    POOL_NOT_BOUND.id,
                    "the root of the pool data has no quota, not the 1000 its backup set and \
                     recorded in atomos:room: a person's act, left as it is, so that a dataset \
                     filled to its end may take the room its backup's snapshots need; to bound \
                     its datasets as the backup did, run: zfs set quota=1000 data -- or, where \
                     ZFS refuses it as they hold more: zfs set atomos:room=none data, and start \
                     this unit again, which bounds them anew"
                )],
                false
            )
        );
        // Said, and the unit succeeds: a failed unit would keep an update
        // on trial from being marked good (the coordinator, 2027-01-02
        // 04:32).
        assert!(!told.failed());
        assert!(
            said(&departed("data", 7, 1000)).0[0]
                .2
                .starts_with("the root of the pool data has a quota of 7 bytes, not the 1000")
        );
    }

    /// Verifies: decision 0058 as amended 2027-01-01 (what the bound was
    /// read of and the quota set of it, as the pool's root holds them).
    /// Technique: equivalence partitioning of the text. Oracle:
    /// specification (three runs of digits apart by one space each;
    /// nothing else).
    #[test]
    fn what_the_bound_was_read_of_is_three_numbers_and_nothing_else() {
        assert_eq!(
            Read::of("1073741824 905969664 838860800"),
            Some(Read {
                size: 1 << 30,
                whole: 905_969_664,
                bound: 838_860_800
            })
        );
        for text in [
            "",
            "5",
            "5 6",
            "5 6 ",
            " 5 6 7",
            "+5 6 7",
            "5 -6 7",
            "5 6 7 8",
            "5  6 7",
            "x 6 7",
            "5 6 x",
            "18446744073709551616 1 1",
        ] {
            assert_eq!(Read::of(text), None, "{text:?}");
        }
    }

    /// Verifies: decision 0058 as amended 2027-01-01 and Q-509 (the
    /// headroom judged of all the pool's room, not of the bound that
    /// answers less). Technique: boundary value analysis of the quota's
    /// answer against what the bound was read of. Oracle: specification.
    #[test]
    fn a_bounded_root_s_room_is_read_as_all_of_the_pool() {
        let read = Some(Read {
            size: 1 << 30,
            whole: 1000,
            bound: 1000 - 1,
        });
        let bounded = Room {
            used: 700,
            available: 236,
        };
        assert_eq!(whole(unbounded(bounded, read)), 1000);
        assert_eq!(unbounded(bounded, None), bounded);
        // A pool grown since: what ZFS answers, the more.
        let grown = Room {
            used: 700,
            available: 500,
        };
        assert_eq!(unbounded(grown, read), grown);
    }

    /// Verifies: decision 0058 as amended 2027-01-01 (the claim
    /// `backup:room/<pool>`: what the pool holds free for its backup while
    /// a dataset is filled to its end). Technique: decision table over the
    /// root's quota -- none, set of no reading, leaving less than
    /// `FOR_SNAPSHOTS`, of a pool smaller than it was read at, above what
    /// the pool holds, as set. Oracle: specification (bound where the
    /// room beside the quota holds the snapshots'; failed, naming why,
    /// otherwise).
    #[test]
    fn a_pool_s_bound_holds_where_it_leaves_the_snapshots_their_room() {
        let size = 1 << 30;
        let read = Some(Read {
            size,
            whole: 1000 + FOR_SNAPSHOTS,
            bound: 1000,
        });
        let room = Room {
            used: 700,
            available: 300,
        };
        let failed = |line: &str| {
            (
                vec![(
                    Priority::Error,
                    POOL_NOT_BOUND.id.to_owned(),
                    format!(
                        "{line}: one filled to its end leaves its backup's snapshots too little \
                         room"
                    ),
                )],
                true,
            )
        };
        let judged_owned = |quota, read, at| {
            let told = judged("data", quota, read, at);
            let (lines, failed) = said(&told);
            let owned: Vec<(Priority, String, String)> = lines
                .into_iter()
                .map(|(priority, name, line)| (priority, name.to_owned(), line.to_owned()))
                .collect();
            (owned, failed)
        };
        assert_eq!(
            judged_owned(1000, read, (size, room)),
            (
                vec![(
                    Priority::Info,
                    POOL_BOUND.id.to_owned(),
                    "the datasets of the pool data are bounded together below 1000 bytes, \
                     67108864 of its room beside them: one filled to its end leaves that to its \
                     backup's snapshots"
                        .to_owned()
                )],
                false
            )
        );
        // A pool grown since: still bound.
        assert!(!judged("data", 1000, read, (size + 1, room)).failed());
        assert_eq!(
            judged_owned(0, read, (size, room)),
            failed("the datasets of the pool data are bounded by no quota of its root")
        );
        assert_eq!(
            judged_owned(1000, None, (size, room)),
            failed(
                "the pool data was never read as its datasets were bounded below 1000 bytes, so \
                 what the bound leaves beside them is not known"
            )
        );
        // The quota set at all of the pool: nothing beside it.
        assert_eq!(
            judged_owned(1001, read, (size, room)),
            failed(
                "the pool data keeps 67108863 bytes of its 67109864 beside the 1001 its \
                 datasets are bounded to, less than the 67108864 its backup's snapshots are kept"
            )
        );
        assert_eq!(
            judged_owned(1000, read, (size - 1, room)),
            failed(
                "the pool data is of 1073741823 bytes, less than the 1073741824 it was as its \
                 datasets were bounded below 1000 bytes"
            )
        );
        let less = Room {
            used: 700,
            available: 299,
        };
        assert_eq!(
            judged_owned(1000, read, (size, less)),
            failed("the pool data holds 999 bytes, less than the 1000 its datasets are bounded to")
        );
    }

    /// Verifies: the review's finding 4, which quota a bound that could not
    /// be set puts back, and the coordinator's finding 2 of 2027-01-02 04:32
    /// (a bound's quota refused after the root's was let go puts the one it
    /// had back). Technique: equivalence partitioning, a quota and none, set
    /// again and refused. Oracle: specification (the one it had, where it
    /// had one; the act failed, said).
    #[test]
    fn a_bound_not_set_puts_back_the_quota_it_had_and_says_so() {
        let room = Room {
            used: 100,
            available: FOR_SNAPSHOTS + 900,
        };
        let read = Read {
            size: 1 << 30,
            whole: FOR_SNAPSHOTS + 1000,
            bound: 1000,
        };
        let fine = decided(Some(room), 1 << 30);
        assert_eq!(fine, Some((Bound::Quota(1000), read)));
        assert_eq!(decided(None, 1 << 30), None);
        // The bound's quota; the one it had where none was decided.
        assert_eq!(quota_of(fine, 7), Some(1000));
        assert_eq!(quota_of(None, 7), Some(7));
        assert_eq!(quota_of(None, 0), None);
        assert_eq!(again(0), None);
        assert_eq!(again(1000), Some(1000));
        let told = bounded("data", fine, 7, (Ok(()), Ok(()), Ok(())));
        assert_eq!(said(&told).0[0].1, POOL_BOUND.id);
        assert!(!told.failed());
        let failed = |text: &str| {
            (
                vec![(
                    Priority::Error,
                    POOL_NOT_BOUND.id,
                    format!("the datasets of the pool data are not bounded: {text}"),
                )],
                true,
            )
        };
        let refused =
            |quota, put, kept, back| owned(&bounded("data", fine, quota, (put, kept, back)));
        let no = || Err("refused".to_owned());
        // The bound's quota refused, its root's let go: the one it had set
        // again, so that the root is not left unbounded for the start.
        assert_eq!(put_back(fine, &no(), 7), Some(7));
        assert_eq!(put_back(fine, &no(), 0), None);
        assert_eq!(put_back(fine, &Ok(()), 7), None);
        assert_eq!(put_back(None, &no(), 7), None);
        assert_eq!(
            refused(7, no(), Ok(()), Ok(())),
            failed("refused; its quota of 7 bytes is set again")
        );
        assert_eq!(
            refused(7, no(), Ok(()), Err("again".to_owned())),
            failed("refused; its quota of 7 bytes could not be set again either: again")
        );
        assert_eq!(
            refused(0, no(), Ok(()), Ok(())),
            failed("refused; it had no quota before")
        );
        assert_eq!(
            refused(7, Ok(()), Err("unkept".to_owned()), Ok(())),
            failed("unkept")
        );
        assert_eq!(
            owned(&bounded("data", None, 7, (Ok(()), Ok(()), Ok(())))),
            failed("its room cannot be read; its quota of 7 bytes is set again")
        );
        assert_eq!(
            owned(&bounded(
                "data",
                None,
                7,
                (Err("refused".to_owned()), Ok(()), Ok(()))
            )),
            failed(
                "its room cannot be read; its quota of 7 bytes could not be set again either: \
                 refused"
            )
        );
        assert_eq!(
            owned(&bounded("data", None, 0, (Ok(()), Ok(()), Ok(())))),
            failed("its room cannot be read")
        );
    }

    /// Verifies: the review's finding 3, a pool backed up no more, and the
    /// coordinator's ruling of 2027-01-01 23:27. Technique: decision table
    /// over backed up or not, a record applied, pending or none, and the
    /// quota the one recorded or a person's. Oracle: specification (the
    /// bound let go only where the backup set it -- recorded, or pending --
    /// and the pool is backed up no more; a person's quota, with no record
    /// or another than the one recorded, kept).
    #[test]
    fn a_bound_is_let_go_of_a_pool_backed_up_no_more_alone() {
        let bound = (1000 << 20) - FOR_SNAPSHOTS;
        let read = Read {
            size: 1 << 30,
            whole: 1000 << 20,
            bound,
        };
        let applied = Recorded::Applied(read);
        for recorded in [applied, Recorded::Pending, Recorded::Nothing] {
            assert!(released("data", true, bound, recorded).is_none());
        }
        assert!(released("data", false, 7, Recorded::Nothing).is_none());
        // A person's quota beside the record, or none.
        for quota in [7, bound + 1, 0] {
            assert!(released("data", false, quota, applied).is_none(), "{quota}");
        }
        assert_eq!(
            said(&released("data", false, bound, applied).expect("let go")),
            (
                vec![(
                    Priority::Info,
                    POOL_UNBOUND.id,
                    "the pool data is backed up no more: the quota of 981467136 bytes its backup \
                     bounded its datasets by, of the 1048576000 bytes of its room, is let go"
                )],
                false
            )
        );
        // A start cut while it was applied or let go: its backup's,
        // whatever the quota.
        for quota in [bound, 7, 0] {
            assert_eq!(
                said(&released("data", false, quota, Recorded::Pending).expect("let go")),
                (
                    vec![(
                        Priority::Info,
                        POOL_UNBOUND.id,
                        "the pool data is backed up no more: the bound its backup was applying \
                         or letting go as a start was cut is let go"
                    )],
                    false
                ),
                "{quota}"
            );
        }
        // Struck, it reads as no reading.
        assert_eq!(Read::of(super::STRUCK), None);
    }

    /// Verifies: the coordinator's ruling 1 (a) of 2027-01-01. Technique:
    /// boundary value analysis of a bounded pool of 1000 bytes, a tenth of
    /// them its headroom's, and its fullest dataset. Oracle: specification
    /// (said full at nine tenths of what the bound leaves the datasets, a
    /// tenth before it, naming the dataset that holds the most and its
    /// unit; the moments before the bound said to stay whole).
    #[test]
    fn a_bounded_pool_is_said_full_well_before_its_bound_naming_what_fills_it() {
        // The quota of 1000 answered as the room: used and available.
        let room = |used| Room {
            used,
            available: 1000 - used,
        };
        let notes = Fullest {
            dataset: "data/notes".to_owned(),
            writer: Some("notes.service".to_owned()),
            used: 700,
        };
        let srv = Fullest {
            dataset: "data/srv".to_owned(),
            writer: None,
            used: 100,
        };
        assert_eq!(fullest([srv.clone(), notes.clone()]), Some(notes.clone()));
        assert_eq!(fullest([notes.clone(), srv.clone()]), Some(notes.clone()));
        assert_eq!(fullest(Vec::new()), None);
        let below = nearing("data", (1000, room(100 + 809), 100), 90, Some(&notes));
        assert_eq!(
            said(&below),
            (
                vec![(
                    Priority::Info,
                    POOL_ROOM_READ.id,
                    "the datasets of the pool data hold 89 % of the 900 bytes its backup bounds \
                     them to"
                )],
                false
            )
        );
        let at = nearing("data", (1000, room(100 + 810), 100), 90, Some(&notes));
        assert_eq!(
            said(&at),
            (
                vec![(
                    Priority::Warning,
                    POOL_NEARLY_BOUND.id,
                    "the datasets of the pool data hold 90 % of the 900 bytes its backup bounds \
                     them to: data/notes, written by notes.service, holds the most, 700 bytes; \
                     at the bound every one of them is full, and the backup's snapshot of that \
                     moment restores none of them -- the moments before stay whole: make room \
                     on it, or give it more disks"
                )],
                true
            )
        );
        let people = nearing("data", (1000, room(1000), 100), 90, Some(&srv));
        assert!(
            said(&people).0[0]
                .2
                .contains("data/srv, written by the people whose files it holds, holds the most")
        );
        let unnamed = nearing("data", (1000, room(1000), 100), 90, None);
        assert!(said(&unnamed).0[0].2.contains("them to; at the bound"));
        // A room of nothing is said as the watch of any pool says it.
        let nothing = nearing(
            "data",
            (
                1000,
                Room {
                    used: 0,
                    available: 0,
                },
                0,
            ),
            90,
            None,
        );
        assert!(nothing.failed());
        assert_ne!(said(&nothing).0[0].1, POOL_FULL.id);
    }
}
