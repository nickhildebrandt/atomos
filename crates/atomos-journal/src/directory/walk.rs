// SPDX-License-Identifier: Apache-2.0

//! A journal's entries walked from a place, forward or backward: every
//! file of its directory opened as the shipper opens them (one listing,
//! `super::opened`), and their entries merged into one order -- when
//! journald received each, its number, then its file's identity, the
//! order the shipper ships in ([`Position`]) -- each entry read whole, its
//! fields unpacked ([`File::entry`]), and handed with its position, by
//! which a later walk starts where this one left off.
//!
//! Each file is read one entry after another, in the order it holds them:
//! forward from the first that lies past the place, backward from the
//! last that lies before it; of the files' next entries the earliest is
//! taken forward, the latest backward. A place is found in each file by
//! halving its entries by when they were received (`journalctl --since`
//! does the same, `generic_array_bisect`), as journald appends its entries
//! in the order it received them. So long as each file's entries were
//! received in the order it holds them, a walk backward hands what a walk
//! forward hands, reversed. Where the machine's clock was set back, a file
//! holds entries out of that order: each is still walked once either way,
//! but where two files' times overlap so, the two ways may take them in
//! different orders, and a place by an instant or a position finds in that
//! file only as much as its halving does. A boot is found by the file's
//! hash table of fields (`_BOOT_ID=`, [`File::holding`]), by no time at all.
//!
//! A file that cannot be opened, and one whose entry cannot be had, ends
//! its own walk: said once where it ends ([`Ended`]), and every other file
//! walked on. What a reader keeps -- a unit's entries, a priority, a
//! message -- is its own to choose; the walk chooses nothing. What its
//! place costs each file, place by place: the head or the tail, nothing
//! read; an instant or a position, one halving of its entries by time; a
//! boot, in a file whose hash table is keyed one pass over the boot's
//! list of entries (the offsets of them all, of which the first or the
//! last is kept), in one whose table is not ([`Error::Unkeyed`]) a read of
//! its entries one after another up to the boot's first or last -- every
//! entry, where the file holds none of the boot -- and then, where any
//! file held the boot, one halving more of every file, by the boot's
//! first entry forward, its last backward, of those the files held. Once
//! placed, the walk holds no more than one entry's place per file while
//! it walks.

use std::path::Path;

use super::file::{Entry, File, FileId, Received};
use crate::reader::{Error, Stamp};

/// Where an entry lies in the walk's one order: when journald received it
/// and its number, then the file it is in. A position handed with an entry
/// names it among the directory's entries, for a later walk to start from
/// ([`Place::Position`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    /// When journald received it, and its number.
    pub received: Received,
    /// Its file's identity.
    pub file: FileId,
}

/// Where a walk starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Before the oldest entry: forward, every entry; backward, none.
    Head,
    /// After the newest entry: backward, every entry; forward, none.
    Tail,
    /// A boot, by its identity (`_BOOT_ID`): forward from its first entry,
    /// backward from its last. A boot no file holds an entry of starts no
    /// walk. The boot before the one a walk is in is the boot of the first
    /// entry a walk backward from that one's first entry hands.
    Boot([u8; 16]),
    /// An instant, in microseconds since 1970, by the clock journald
    /// stamped its entries with: forward from the first entry received at
    /// it or after it, backward from the last received at it or before it.
    Time(u64),
    /// An entry's position: forward from the entry after it, backward from
    /// the entry before it -- the entry itself not walked again.
    Position(Position),
}

/// Which way a walk goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From older entries to newer.
    Forward,
    /// From newer entries to older.
    Backward,
}

/// An entry walked, and where it lies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walked {
    /// Where it lies in the walk's order: a later walk's place.
    pub position: Position,
    /// The entry, its fields unpacked; a field that could not be read is
    /// said among its [`Entry::unread`].
    pub entry: Entry,
}

/// A file whose walk ended before its last entry, and why: every other
/// file is walked on.
#[derive(Debug, thiserror::Error)]
pub enum Ended {
    /// The file could not be opened, or its header is no journal file's.
    #[error("{name} could not be opened")]
    Unopened {
        /// Its name in the directory.
        name: String,
        /// Why.
        #[source]
        error: Error,
    },
    /// The place could not be found in it: its hash table of fields, or
    /// the entry it names, could not be had.
    #[error("{name} could not be searched for the place")]
    Unsearched {
        /// Its name in the directory.
        name: String,
        /// Why.
        #[source]
        error: Error,
    },
    /// An entry of it could not be had: its place, or the entry itself.
    #[error("{name}, entry {index}, could not be read")]
    Unread {
        /// Its name in the directory.
        name: String,
        /// The entry, from nought, of those its header counted as it was
        /// opened.
        index: u64,
        /// Why.
        #[source]
        error: Error,
    },
}

/// A bound in the walk's order: an entry lies within it where its
/// position is not past `key` -- not before it walking forward, not after
/// it walking backward -- or, where `reached` is false, not at it either.
#[derive(Debug, Clone, Copy)]
struct Bound {
    /// The key.
    key: Position,
    /// Whether an entry at the key lies within.
    reached: bool,
}

/// One file walked.
#[derive(Debug)]
struct Lane {
    /// Its name in the directory.
    name: String,
    /// The file.
    file: File<std::fs::File>,
    /// Its identity.
    id: FileId,
    /// The entry read next, and when it was received; none once the file
    /// is walked to its end.
    next: Option<(u64, Received)>,
}

/// A walk over a journal's directory, an entry at a time.
#[derive(Debug)]
pub struct Walk {
    /// The files still walked.
    lanes: Vec<Lane>,
    /// Which way.
    direction: Direction,
    /// The files whose walk ended, to be said before the next entry, in
    /// the order they ended.
    ended: Vec<Ended>,
}

/// Its position within the file `id`, of an entry received as `received`.
fn at(received: Received, id: FileId) -> Position {
    Position { received, file: id }
}

/// The position within the file `id` of the entry `stamp` stamps.
fn stamped(stamp: Stamp, id: FileId) -> Position {
    at(
        Received {
            realtime: stamp.realtime,
            seqnum: stamp.seqnum,
        },
        id,
    )
}

impl Walk {
    /// The walk over the journal in `directory`, from `place`, in
    /// `direction`: every one of journald's files in it opened, as the
    /// shipper opens them ([`super::Directory::looked_at`]).
    ///
    /// # Errors
    ///
    /// Where the directory cannot be listed. A file that cannot be opened
    /// is said by the walk ([`Ended::Unopened`]).
    pub fn of(
        directory: &Path,
        place: Place,
        direction: Direction,
    ) -> Result<Self, std::io::Error> {
        let (opened, unopened) = super::opened(directory)?;
        let mut walk = Self {
            lanes: opened
                .into_iter()
                .map(|(id, open)| Lane {
                    name: open.name,
                    file: open.file,
                    id,
                    next: None,
                })
                .collect(),
            direction,
            ended: unopened
                .into_iter()
                .map(|(name, error)| Ended::Unopened { name, error })
                .collect(),
        };
        let bound = match place {
            Place::Head | Place::Tail => {
                let whole = matches!(
                    (place, direction),
                    (Place::Head, Direction::Forward) | (Place::Tail, Direction::Backward)
                );
                if whole {
                    walk.whole();
                } else {
                    walk.lanes.clear();
                }
                return Ok(walk);
            }
            Place::Time(realtime) => {
                // Every entry of that instant within: forward the first
                // of them, backward the last, whatever its number and file.
                let (seqnum, file) = match direction {
                    Direction::Forward => (0, FileId([0; 16])),
                    Direction::Backward => (u64::MAX, FileId([u8::MAX; 16])),
                };
                Bound {
                    key: at(Received { realtime, seqnum }, file),
                    reached: true,
                }
            }
            Place::Position(position) => Bound {
                key: position,
                reached: false,
            },
            Place::Boot(boot) => {
                let Some(key) = walk.boot(boot) else {
                    walk.lanes.clear();
                    return Ok(walk);
                };
                Bound { key, reached: true }
            }
        };
        walk.within(bound);
        Ok(walk)
    }

    /// Every file walked from its first entry forward, or its last
    /// backward.
    fn whole(&mut self) {
        let direction = self.direction;
        let mut ended = Vec::new();
        self.lanes.retain_mut(|lane| {
            let entries = lane.file.entries();
            let Some(first) = (match direction {
                Direction::Forward => (entries > 0).then_some(0),
                Direction::Backward => entries.checked_sub(1),
            }) else {
                return false;
            };
            lane.set(first, &mut ended)
        });
        self.ended.extend(ended);
    }

    /// Every file walked from its first entry within `bound`.
    fn within(&mut self, bound: Bound) {
        let direction = self.direction;
        let mut ended = Vec::new();
        self.lanes.retain_mut(|lane| {
            // The first entry past the bound forward, which is the first
            // walked forward and the one after the first walked backward.
            let past = match lane.first_past(bound, direction) {
                Ok(past) => past,
                Err((index, error)) => {
                    ended.push(lane.ended(index, error));
                    return false;
                }
            };
            let Some(first) = (match direction {
                Direction::Forward => (past < lane.file.entries()).then_some(past),
                Direction::Backward => past.checked_sub(1),
            }) else {
                return false;
            };
            lane.set(first, &mut ended)
        });
        self.ended.extend(ended);
    }

    /// The position of the boot `boot`'s first entry, walking forward, or
    /// its last, walking backward, among every file's; none where no file
    /// holds one.
    fn boot(&mut self, boot: [u8; 16]) -> Option<Position> {
        let direction = self.direction;
        let field = format!("_BOOT_ID={}", atomos_hexadecimal::encode(boot));
        let mut found: Option<Position> = None;
        let mut ended = Vec::new();
        self.lanes.retain_mut(|lane| {
            let position = match lane.boot(field.as_bytes(), boot, direction) {
                Ok(position) => position,
                Err(end) => {
                    ended.push(end);
                    return false;
                }
            };
            found = match (found, position, direction) {
                (Some(other), Some(position), Direction::Forward) => Some(other.min(position)),
                (Some(other), Some(position), Direction::Backward) => Some(other.max(position)),
                (other, position, _) => other.or(position),
            };
            true
        });
        self.ended.extend(ended);
        found
    }
}

impl Lane {
    /// Why entry `index` ended its walk.
    fn ended(&self, index: u64, error: Error) -> Ended {
        Ended::Unread {
            name: self.name.clone(),
            index,
            error,
        }
    }

    /// Entry `index` read next; whether it could be placed -- one that
    /// could not is said among `ended`.
    fn set(&mut self, index: u64, ended: &mut Vec<Ended>) -> bool {
        match self.file.received(index) {
            Ok(received) => {
                self.next = Some((index, received));
                true
            }
            Err(error) => {
                ended.push(self.ended(index, error));
                false
            }
        }
    }

    /// The position of the first of its entries of the boot `boot` --
    /// `field`, its `_BOOT_ID` -- walking forward, or of the last walking
    /// backward; none where it holds none. Found through its hash table of
    /// fields; a file whose table is not keyed, which systemd 257 never
    /// writes, read entry by entry for the boot each entry object names,
    /// none of its fields read.
    fn boot(
        &mut self,
        field: &[u8],
        boot: [u8; 16],
        direction: Direction,
    ) -> Result<Option<Position>, Ended> {
        let unsearched = |error| Ended::Unsearched {
            name: self.name.clone(),
            error,
        };
        match self.file.holding(field) {
            Ok(holding) => {
                let offset = match direction {
                    Direction::Forward => holding.first(),
                    Direction::Backward => holding.last(),
                };
                offset
                    .map(|offset| self.file.stamp_at(*offset))
                    .transpose()
                    .map(|stamp| stamp.map(|stamp| stamped(stamp, self.id)))
                    .map_err(unsearched)
            }
            Err(Error::Unkeyed) => {
                let entries = self.file.entries();
                let order: Box<dyn Iterator<Item = u64>> = match direction {
                    Direction::Forward => Box::new(0..entries),
                    Direction::Backward => Box::new((0..entries).rev()),
                };
                for index in order {
                    let stamp = self
                        .file
                        .stamp(index)
                        .map_err(|error| self.ended(index, error))?;
                    if stamp.boot_id == boot {
                        return Ok(Some(stamped(stamp, self.id)));
                    }
                }
                Ok(None)
            }
            Err(error) => Err(unsearched(error)),
        }
    }

    /// The first of its entries past `bound` walking forward -- as many as
    /// it holds where none is -- found by halving them by when they were
    /// received; where an entry's place could not be had, which, and why.
    fn first_past(&mut self, bound: Bound, direction: Direction) -> Result<u64, (u64, Error)> {
        let (mut low, mut high) = (0, self.file.entries());
        while low < high {
            let middle = low + (high - low) / 2;
            let key = at(
                self.file
                    .received(middle)
                    .map_err(|error| (middle, error))?,
                self.id,
            );
            // Forward, an entry within the bound is at it or after it where
            // it is reached, after it where not; backward, at it or before
            // it, or before it: the first past it forward is the first
            // after it, or the first at it or after it.
            let past = match (direction, bound.reached) {
                (Direction::Forward, true) | (Direction::Backward, false) => key >= bound.key,
                (Direction::Forward, false) | (Direction::Backward, true) => key > bound.key,
            };
            if past {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        Ok(low)
    }
}

impl Iterator for Walk {
    type Item = Result<Walked, Ended>;

    /// The next entry, or a file whose walk ended; none once every file is
    /// walked to its end.
    fn next(&mut self) -> Option<Self::Item> {
        if !self.ended.is_empty() {
            return Some(Err(self.ended.remove(0)));
        }
        let keys = self.lanes.iter().enumerate().filter_map(|(number, lane)| {
            lane.next
                .map(|(_, received)| (at(received, lane.id), number))
        });
        let (position, lane) = match self.direction {
            Direction::Forward => keys.min(),
            Direction::Backward => keys.max(),
        }?;
        let walked = &mut self.lanes[lane];
        let (index, _) = walked.next.take()?;
        let entry = match walked.file.entry(index) {
            Ok(entry) => entry,
            Err(error) => {
                let ended = walked.ended(index, error);
                self.lanes.swap_remove(lane);
                return Some(Err(ended));
            }
        };
        let following = match self.direction {
            Direction::Forward => index
                .checked_add(1)
                .filter(|next| *next < walked.file.entries()),
            Direction::Backward => index.checked_sub(1),
        };
        let mut ended = Vec::new();
        let more = following.is_some_and(|next| walked.set(next, &mut ended));
        if !more {
            self.lanes.swap_remove(lane);
        }
        self.ended.extend(ended);
        Some(Ok(Walked { position, entry }))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::{prop_assert_eq, proptest};

    use super::super::tests::directory;
    use super::super::tests::forging::{
        ACTIVE, ARCHIVED, RESTARTED, UNSEALED, WIDE, entries, items, number, put, received_at,
    };
    use super::super::{Cursor, Directory};
    use super::{Direction, Ended, Place, Position, Walk, Walked};
    use crate::file::{HEADER, SIGNATURE, at};

    /// The fixtures a directory is made of, each under its name.
    const FIXTURES: [(&str, &[u8]); 5] = [
        ("system@a.journal", ARCHIVED),
        ("system.journal", ACTIVE),
        ("system@r.journal", RESTARTED),
        ("system@w.journal", WIDE),
        ("user-1000.journal", UNSEALED),
    ];

    /// The boot every fixture's entries were written in.
    const BOOT: [u8; 16] = [
        0xc2, 0x98, 0xab, 0x76, 0x6d, 0xfb, 0x45, 0x38, 0xaa, 0xa5, 0xda, 0xf9, 0x66, 0x03, 0x2d,
        0x95,
    ];

    /// No entry walked.
    const NONE: [Walked; 0] = [];

    /// A file journald has just made: its header, its arena, and nothing
    /// in it yet -- every offset and count nought.
    fn made() -> Vec<u8> {
        let mut bytes = vec![0; HEADER + 4096];
        bytes[at::SIGNATURE..at::SIGNATURE + 8].copy_from_slice(SIGNATURE);
        bytes[at::STATE] = 1;
        put(&mut bytes, at::HEADER_SIZE as u64, HEADER as u64);
        put(&mut bytes, at::ARENA_SIZE as u64, 4096);
        bytes
    }

    /// The file `bytes`, each of its entries received `by` microseconds
    /// later -- or earlier -- than journald received it.
    fn moved(bytes: &[u8], by: i64) -> Vec<u8> {
        let mut moved = bytes.to_vec();
        for (index, at) in entries(bytes).into_iter().enumerate() {
            let realtime = number(bytes, at + 24).saturating_add_signed(by);
            moved = received_at(&moved, index, realtime);
        }
        moved
    }

    /// The file `bytes`, each entry object naming the boot `boot`, its
    /// hash tables said unkeyed: its `_BOOT_ID` fields still name the
    /// boot journald wrote, so the walk reads its entries for the boot.
    fn booted(bytes: &[u8], boot: [u8; 16]) -> Vec<u8> {
        let mut booted = bytes.to_vec();
        booted[12] &= !4;
        for at in entries(bytes) {
            let at = usize::try_from(at).expect("an offset");
            booted[at + 40..at + 56].copy_from_slice(&boot);
        }
        booted
    }

    /// The file `bytes`, the object of its entry `index` said to be of no
    /// kind the format has.
    fn damaged(bytes: &[u8], index: usize) -> Vec<u8> {
        let mut damaged = bytes.to_vec();
        damaged[usize::try_from(entries(bytes)[index]).expect("an offset")] = 0xff;
        damaged
    }

    /// Everything a walk hands, each entry whole.
    fn walked(directory: &Path, place: Place, direction: Direction) -> Vec<Walked> {
        Walk::of(directory, place, direction)
            .expect("listed")
            .map(|walked| walked.unwrap_or_else(|ended| panic!("{}", atomos_error::said(&ended))))
            .collect()
    }

    /// The positions a walk hands, and each file whose walk ended, said.
    fn stepped(
        directory: &Path,
        place: Place,
        direction: Direction,
    ) -> (Vec<Position>, Vec<Ended>) {
        let mut positions = Vec::new();
        let mut ended = Vec::new();
        for step in Walk::of(directory, place, direction).expect("listed") {
            match step {
                Ok(walked) => positions.push(walked.position),
                Err(end) => ended.push(end),
            }
        }
        (positions, ended)
    }

    /// The positions of `walked`.
    fn positions(walked: &[Walked]) -> Vec<Position> {
        walked.iter().map(|walked| walked.position).collect()
    }

    /// Verifies: REQ-OBSERVE-403.
    ///
    /// A walk forward from the head hands every entry the shipper ships, in
    /// its order, each with the position it was walked in. Technique:
    /// differential. Oracle: `Directory::after`, held to journalctl's order
    /// by `tests/directory.rs`.
    #[test]
    fn a_walk_forward_from_the_head_hands_what_the_shipper_ships() {
        let journal = directory(&FIXTURES);
        let walked = walked(journal.path(), Place::Head, Direction::Forward);
        let mut shipper = Directory::of(journal.path());
        assert_eq!(shipper.looked_at(), Vec::<String>::new());
        let batch = shipper.after(&Cursor::default(), usize::MAX, &|_| true);
        assert_eq!(batch.said, Vec::<String>::new());
        assert_eq!(
            walked
                .iter()
                .map(|walked| walked.entry.clone())
                .collect::<Vec<_>>(),
            batch.entries
        );
        let mut sorted = positions(&walked);
        sorted.sort();
        assert_eq!(sorted, positions(&walked), "walked in its positions' order");
        for walked in &walked {
            assert_eq!(walked.position.received.realtime, walked.entry.realtime);
            assert_eq!(walked.position.received.seqnum, walked.entry.seqnum);
        }
    }

    /// Verifies: REQ-OBSERVE-403.
    ///
    /// From either end the other way, nothing: there is nothing before the
    /// journal's head, nor after its tail; nor in an empty directory.
    /// Technique: boundary. Oracle: the places' definition.
    #[test]
    fn nothing_lies_before_the_head_nor_after_the_tail() {
        let journal = directory(&[("system@a.journal", ARCHIVED)]);
        assert_eq!(
            walked(journal.path(), Place::Head, Direction::Backward),
            NONE
        );
        assert_eq!(
            walked(journal.path(), Place::Tail, Direction::Forward),
            NONE
        );
        let empty = directory(&[]);
        assert_eq!(walked(empty.path(), Place::Head, Direction::Forward), NONE);
        assert_eq!(walked(empty.path(), Place::Tail, Direction::Backward), NONE);
    }

    /// Verifies: REQ-OBSERVE-403.
    ///
    /// A file journald has just made, whose header counts no entry yet,
    /// adds nothing to a walk of the whole journal either way and ends no
    /// walk: what is walked is what the other file alone hands. Technique:
    /// boundary, a file of no entries. Oracle: the walk of the other file
    /// alone.
    #[test]
    fn a_file_of_no_entries_yet_adds_nothing_to_a_whole_walk() {
        let alone = directory(&[("system@a.journal", ARCHIVED)]);
        let beside = directory(&[("system@a.journal", ARCHIVED), ("system.journal", &made())]);
        for (place, direction) in [
            (Place::Head, Direction::Forward),
            (Place::Tail, Direction::Backward),
        ] {
            let (positions, ended) = stepped(beside.path(), place, direction);
            assert_eq!(
                ended
                    .iter()
                    .map(|ended| atomos_error::said(ended))
                    .collect::<Vec<_>>(),
                Vec::<String>::new(),
                "{place:?} {direction:?}: no walk ended"
            );
            assert_eq!(
                positions,
                stepped(alone.path(), place, direction).0,
                "{place:?} {direction:?}"
            );
            assert_eq!(positions.len(), entries(ARCHIVED).len());
        }
    }

    /// Verifies: REQ-OBSERVE-403.
    ///
    /// A walk from an instant starts at the first entry received at it or
    /// after it forward, and at the last received at it or before it
    /// backward. Technique: boundary, at each entry's own instant and a
    /// microsecond beside it. Oracle: the entries walked whole, filtered by
    /// their times.
    #[test]
    fn a_walk_from_an_instant_starts_at_its_first_or_last_entry() {
        let journal = directory(&[("system@a.journal", ARCHIVED), ("system.journal", ACTIVE)]);
        let whole = walked(journal.path(), Place::Head, Direction::Forward);
        for instant in whole.iter().flat_map(|walked| {
            let realtime = walked.entry.realtime;
            [realtime - 1, realtime, realtime + 1]
        }) {
            let forward = walked(journal.path(), Place::Time(instant), Direction::Forward);
            let later: Vec<Position> = whole
                .iter()
                .filter(|walked| walked.entry.realtime >= instant)
                .map(|walked| walked.position)
                .collect();
            assert_eq!(positions(&forward), later, "{instant}");
            let backward = walked(journal.path(), Place::Time(instant), Direction::Backward);
            let earlier: Vec<Position> = whole
                .iter()
                .rev()
                .filter(|walked| walked.entry.realtime <= instant)
                .map(|walked| walked.position)
                .collect();
            assert_eq!(positions(&backward), earlier, "{instant}");
        }
    }

    /// Verifies: REQ-OBSERVE-403.
    ///
    /// A boot's walk starts at its first entry forward and at its last
    /// backward, whichever file holds it -- found through a file's hash
    /// table, or entry by entry in one whose table is not keyed; the boot
    /// before is the first entry a walk backward from the boot's first
    /// entry hands (03-crashrecord's item 5); a boot no file holds starts
    /// no walk. Technique: state-transition over two boots. Oracle: the
    /// entries walked whole, and their boots.
    #[test]
    fn a_boot_is_walked_from_its_first_entry_or_its_last() {
        // Every fixture of one boot, found through each file's hash table.
        let one = directory(&FIXTURES);
        let all = walked(one.path(), Place::Head, Direction::Forward);
        assert_eq!(
            walked(one.path(), Place::Boot(BOOT), Direction::Forward),
            all
        );
        let mut reversed = all.clone();
        reversed.reverse();
        assert_eq!(
            walked(one.path(), Place::Boot(BOOT), Direction::Backward),
            reversed
        );
        // A second boot, in a file read entry by entry.
        let next = [7u8; 16];
        let rebooted = booted(ACTIVE, next);
        let journal = directory(&[
            ("system@a.journal", ARCHIVED),
            ("system.journal", rebooted.as_slice()),
        ]);
        let whole = walked(journal.path(), Place::Head, Direction::Forward);
        let first_of_next = whole
            .iter()
            .position(|walked| walked.entry.boot_id == next)
            .expect("the next boot's entries");
        assert!(first_of_next > 0);
        let forward = walked(journal.path(), Place::Boot(next), Direction::Forward);
        assert_eq!(positions(&forward), positions(&whole[first_of_next..]));
        let backward = walked(journal.path(), Place::Boot(next), Direction::Backward);
        let mut all_back = positions(&whole);
        all_back.reverse();
        assert_eq!(positions(&backward), all_back);
        let before = walked(journal.path(), Place::Boot(BOOT), Direction::Backward);
        let mut earlier = positions(&whole[..first_of_next]);
        earlier.reverse();
        assert_eq!(positions(&before), earlier);
        let back = walked(
            journal.path(),
            Place::Position(forward[0].position),
            Direction::Backward,
        );
        assert_eq!(back.first().map(|walked| walked.entry.boot_id), Some(BOOT));
        assert_eq!(
            back.first().map(|walked| walked.position),
            Some(whole[first_of_next - 1].position)
        );
        for direction in [Direction::Forward, Direction::Backward] {
            assert_eq!(
                walked(journal.path(), Place::Boot([1; 16]), direction),
                NONE
            );
        }
    }

    /// Verifies: REQ-OBSERVE-403.
    ///
    /// A file that is no journal's, and one with an entry that cannot be
    /// had, each end their own walk, said once with where -- as the walk
    /// starts, as a place is found in it, or as it goes on; every other
    /// file, and that file up to the entry, is walked. Technique: fault
    /// injection. Oracle: the intact files walked alone.
    #[test]
    fn a_damaged_file_ends_its_own_walk_and_no_other() {
        let second = damaged(ACTIVE, 1);
        let journal = directory(&[
            ("system@a.journal", ARCHIVED),
            ("system.journal", second.as_slice()),
            ("user-1000.journal", b"not a journal".as_slice()),
        ]);
        let archived = positions(&walked(
            directory(&[("system@a.journal", ARCHIVED)]).path(),
            Place::Head,
            Direction::Forward,
        ));
        let active = positions(&walked(
            directory(&[("system.journal", ACTIVE)]).path(),
            Place::Head,
            Direction::Forward,
        ));
        let mut expected = archived.clone();
        expected.push(active[0]);
        let (walked, ended) = stepped(journal.path(), Place::Head, Direction::Forward);
        assert_eq!(walked, expected);
        let said: Vec<String> = ended
            .iter()
            .map(|ended| atomos_error::said(ended))
            .collect();
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            matches!(&ended[0], Ended::Unopened { name, .. } if name == "user-1000.journal"),
            "{said:?}"
        );
        assert!(
            matches!(&ended[1], Ended::Unread { name, index: 1, .. } if name == "system.journal"),
            "{said:?}"
        );
        assert!(said[1].starts_with("system.journal, entry 1, could not be read: "));
        // Its place by an instant, found by halving through the entry.
        let (walked, ended) = stepped(
            journal.path(),
            Place::Time(active[1].received.realtime),
            Direction::Backward,
        );
        let mut before = archived.clone();
        before.reverse();
        assert_eq!(walked, before);
        assert!(
            matches!(&ended[1], Ended::Unread { name, index: 1, .. } if name == "system.journal"),
            "{ended:?}"
        );
        // Its boot, read entry by entry where its table is not keyed.
        let unkeyed = damaged(&booted(ACTIVE, BOOT), 0);
        let journal = directory(&[
            ("system@a.journal", ARCHIVED),
            ("system.journal", unkeyed.as_slice()),
        ]);
        let (walked, ended) = stepped(journal.path(), Place::Boot(BOOT), Direction::Forward);
        assert_eq!(walked, archived);
        assert!(
            matches!(&ended[..], [Ended::Unread { name, index: 0, .. }] if name == "system.journal"),
            "{ended:?}"
        );
    }

    /// Verifies: REQ-OBSERVE-403.
    ///
    /// A file whose hash table, or the entry it names, cannot be had ends
    /// its own walk from a boot, said as not searched; a field that does
    /// not read in a file journald still writes ends its walk at that
    /// entry. Technique: fault injection. Oracle: the intact file walked
    /// alone.
    #[test]
    fn a_file_whose_place_cannot_be_found_ends_its_own_walk() {
        let archived = positions(&walked(
            directory(&[("system@a.journal", ARCHIVED)]).path(),
            Place::Head,
            Direction::Forward,
        ));
        // Every bucket of the data hash table pointed at an entry object.
        let mut table = ACTIVE.to_vec();
        let (at, size) = (number(ACTIVE, 104), number(ACTIVE, 112));
        let entry = entries(ACTIVE)[0];
        for bucket in 0..size / 16 {
            put(&mut table, at + bucket * 16, entry);
        }
        // The first entry of the boot named by the table, damaged.
        let first = damaged(ACTIVE, 0);
        for bytes in [table.as_slice(), first.as_slice()] {
            let journal = directory(&[("system@a.journal", ARCHIVED), ("system.journal", bytes)]);
            let (walked, ended) = stepped(journal.path(), Place::Boot(BOOT), Direction::Forward);
            assert_eq!(walked, archived);
            assert!(
                matches!(&ended[..], [Ended::Unsearched { name, .. }] if name == "system.journal"),
                "{ended:?}"
            );
            assert!(atomos_error::said(&ended[0]).starts_with(
                "system.journal could not be searched for the place: an object in it is not as \
                 the format says: "
            ));
        }
        // The first field of its first entry said to be no data object.
        let mut field = ACTIVE.to_vec();
        let data = items(ACTIVE, entries(ACTIVE)[0])[0];
        field[usize::try_from(data).expect("an offset")] = 0xff;
        let journal = directory(&[
            ("system@a.journal", ARCHIVED),
            ("system.journal", field.as_slice()),
        ]);
        let (walked, ended) = stepped(journal.path(), Place::Head, Direction::Forward);
        assert_eq!(walked, archived);
        assert!(
            matches!(&ended[..], [Ended::Unread { name, index: 0, .. }] if name == "system.journal"),
            "{ended:?}"
        );
    }

    /// Verifies: REQ-OBSERVE-403.
    ///
    /// A file listed under two names -- journald renaming it as the
    /// directory is listed, or an archive copied back -- is walked once,
    /// and a file put aside as damaged (`*.journal~`) is read as one
    /// journald writes no more: a field that does not read is left out of
    /// its entry, not the end of its walk. Technique: partition. Oracle:
    /// the file walked alone under one name.
    #[test]
    fn a_file_is_walked_once_and_one_put_aside_as_damaged_to_its_end() {
        let alone = walked(
            directory(&[("system.journal", ACTIVE)]).path(),
            Place::Head,
            Direction::Forward,
        );
        let twice = directory(&[("system.journal", ACTIVE), ("system@x.journal", ACTIVE)]);
        assert_eq!(walked(twice.path(), Place::Head, Direction::Forward), alone);
        let mut field = ACTIVE.to_vec();
        let data = items(ACTIVE, entries(ACTIVE)[0])[0];
        field[usize::try_from(data).expect("an offset")] = 0xff;
        let aside = directory(&[("system@x.journal~", field.as_slice())]);
        let walked = walked(aside.path(), Place::Head, Direction::Forward);
        assert_eq!(positions(&walked), positions(&alone));
        assert_eq!(
            walked[0].entry.unread.len(),
            1,
            "{:?}",
            walked[0].entry.unread
        );
    }

    /// Verifies: REQ-OBSERVE-403.
    ///
    /// Technique: boundary. Oracle: the operating system's answer.
    #[test]
    fn a_directory_that_cannot_be_listed_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let error = Walk::of(
            &directory.path().join("absent"),
            Place::Head,
            Direction::Forward,
        )
        .expect_err("no directory");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-OBSERVE-403.
        ///
        /// Over any of the fixtures, each moved in time within their span
        /// so that their entries interleave, a walk backward from the tail
        /// hands what a walk forward from the head hands, reversed; and
        /// from any entry's position, forward the entries after it and
        /// backward those before it. Technique: property, metamorphic.
        /// Oracle: the walk forward from the head.
        #[test]
        fn a_walk_backward_hands_the_walk_forward_reversed(
            chosen in proptest::array::uniform5(proptest::bool::ANY),
            shifts in proptest::array::uniform5(-10_000_000i64..=10_000_000),
            split in proptest::num::usize::ANY,
        ) {
            let files: Vec<(&str, Vec<u8>)> = FIXTURES
                .iter()
                .zip(chosen.iter().zip(shifts))
                .filter(|(_, (chosen, _))| **chosen)
                .map(|((name, bytes), (_, shift))| (*name, moved(bytes, shift)))
                .collect();
            let files: Vec<(&str, &[u8])> =
                files.iter().map(|(name, bytes)| (*name, bytes.as_slice())).collect();
            let journal = directory(&files);
            let forward = walked(journal.path(), Place::Head, Direction::Forward);
            let mut backward = walked(journal.path(), Place::Tail, Direction::Backward);
            backward.reverse();
            prop_assert_eq!(&backward, &forward);
            if !forward.is_empty() {
                let at = split % forward.len();
                let place = Place::Position(forward[at].position);
                let after = walked(journal.path(), place, Direction::Forward);
                prop_assert_eq!(positions(&after), positions(&forward[at + 1..]));
                let mut before = walked(journal.path(), place, Direction::Backward);
                before.reverse();
                prop_assert_eq!(positions(&before), positions(&forward[..at]));
            }
        }
    }

    /// Verifies: REQ-OBSERVE-403.
    ///
    /// A file whose clock went back -- its entries received out of the
    /// order it holds them -- is walked in its own order both ways, and
    /// beside another file every entry of both is walked once either way.
    /// Technique: boundary. Oracle: the files' entries.
    #[test]
    fn a_file_whose_clock_went_back_is_walked_whole() {
        let mut back = ARCHIVED.to_vec();
        let at = entries(ARCHIVED)[3];
        put(
            &mut back,
            at + 24,
            number(ARCHIVED, entries(ARCHIVED)[0] + 24) - 1,
        );
        let journal = directory(&[("system@a.journal", back.as_slice())]);
        let forward = walked(journal.path(), Place::Head, Direction::Forward);
        let mut backward = walked(journal.path(), Place::Tail, Direction::Backward);
        backward.reverse();
        assert_eq!(
            forward
                .iter()
                .map(|walked| walked.entry.seqnum)
                .collect::<Vec<_>>(),
            (1..=8).collect::<Vec<_>>()
        );
        assert_eq!(backward, forward);
        let beside = directory(&[
            ("system@a.journal", back.as_slice()),
            ("system.journal", ACTIVE),
        ]);
        for direction in [Direction::Forward, Direction::Backward] {
            let place = match direction {
                Direction::Forward => Place::Head,
                Direction::Backward => Place::Tail,
            };
            let mut once = positions(&walked(beside.path(), place, direction));
            let count = once.len();
            once.sort();
            once.dedup();
            assert_eq!(once.len(), count);
            assert_eq!(count, entries(ARCHIVED).len() + entries(ACTIVE).len());
        }
    }
}
