// SPDX-License-Identifier: Apache-2.0

//! A machine's disk recorded at the block layer beneath its device and
//! rebuilt at every point a power cut may leave it (roadmap M0.136,
//! decision 0259 §6, D-20261230-0810): the disk laid raw, as the guest
//! reads it, twice -- once for the machine, which writes it through QEMU's
//! `blklogwrites` ([`atomos_qemu::machine::Written::Recorded`]), and once
//! as it was when the record began -- and its log replayed onto a copy of
//! the second, point by point, each point handed to a judge as a disk of
//! its own, read and never written.
//!
//! **The replay's own proof.** Replayed to its end, the copy is the
//! machine's disk byte for byte -- the device's final bytes, the oracle of
//! the replay that each point's judgement rests on: a record that lost a
//! write, or a replay that misplaced one, fails here before any point is
//! judged.

use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use atomos_qemu::machine::{Disk, Format, Written};
use atomos_qemu::write_log::replay::Replay;
use atomos_qemu::write_log::{Cause, Entry, Log, Point, Request};

/// A disk recorded, in the directory it was laid in.
pub(crate) struct Recording {
    /// The disk as it was when the record began: raw, never written.
    pub(crate) before: PathBuf,
    /// The disk the machine writes: raw, recorded.
    pub(crate) disk: PathBuf,
    /// The log of what the machine's device handed QEMU's block layer.
    pub(crate) log: PathBuf,
}

impl Recording {
    /// The disk at `image` -- raw, or a qcow2 read through its tables --
    /// laid raw in `at` as `name`, for a machine to write and a record to
    /// be replayed onto.
    pub(crate) fn of(image: &Path, at: &Path, name: &str) -> Self {
        let recorded = Self {
            before: at.join(format!("{name}.before.raw")),
            disk: at.join(format!("{name}.raw")),
            log: at.join(format!("{name}.log")),
        };
        for raw in [&recorded.before, &recorded.disk] {
            atomos_image::read::raw(image, raw)
                .unwrap_or_else(|why| panic!("{} laid raw: {why}", image.display()));
        }
        recorded
    }

    /// The disk the machine is given: `disk`'s description, of its file
    /// raw and recorded.
    pub(crate) fn given(&self, disk: Disk) -> Disk {
        Disk {
            file: self.disk.clone(),
            format: Format::Raw,
            written: Written::Recorded {
                log: self.log.clone(),
            },
            ..disk
        }
    }

    /// The log, read whole.
    ///
    /// # Panics
    ///
    /// Where it cannot be read or is not one `blklogwrites` writes.
    pub(crate) fn read(&self) -> Log {
        let file = std::fs::File::open(&self.log).expect("the disk's log");
        Log::read(&file).unwrap_or_else(|why| panic!("{}: {why}", self.log.display()))
    }

    /// Every point of the log past its first `from` entries, the disk
    /// rebuilt at each in `at` and handed to `judge` with the point and the
    /// entries applied since the point before, the log's end the last --
    /// which is the machine's disk byte for byte. The points judged.
    ///
    /// # Panics
    ///
    /// Where the disk cannot be copied, the log not replayed, the end is
    /// not the machine's disk, or `judge` panics.
    pub(crate) fn through(
        &self,
        at: &Path,
        from: usize,
        mut judge: impl FnMut(Point, &Path, &[Entry]),
    ) -> Vec<Point> {
        let log = self.read();
        let replayed = at.join("replayed.raw");
        atomos_image::read::raw(&self.before, &replayed).expect("the disk before, copied");
        let bytes = std::fs::File::open(&self.log).expect("the disk's log");
        let mut image = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&replayed)
            .expect("the copy, opened");
        let mut replay = Replay::of(&log);
        let mut judged = Vec::new();
        for point in log.points() {
            let since = replay.applied();
            replay
                .to(point, &bytes, &mut image)
                .unwrap_or_else(|why| panic!("{point:?}: {why}"));
            if point.entries > from {
                image.sync_all().expect("the copy, synced");
                judge(point, &replayed, &log.entries[since..point.entries]);
                judged.push(point);
            }
        }
        assert!(
            same(&replayed, &self.disk),
            "the log of {} replayed to its end is not the disk the machine left",
            self.disk.display()
        );
        judged
    }
}

impl Recording {
    /// The disk rebuilt at `point` alone, as `name` in `at`: a disk of its
    /// own, for a machine to start from with what it writes thrown away.
    ///
    /// # Panics
    ///
    /// Where the disk cannot be copied or the log not replayed.
    pub(crate) fn at_point(&self, point: Point, at: &Path, name: &str) -> PathBuf {
        let log = self.read();
        self.rebuilt_by(log.entries[..point.entries].to_vec(), at, name)
    }

    /// The disk rebuilt by `entries` alone, in their order -- the log's,
    /// any of them left out, as a writer that skipped its flush leaves the
    /// medium when a power cut takes the writes it did not wait for -- as
    /// `name` in `at`.
    ///
    /// # Panics
    ///
    /// Where the disk cannot be copied or the entries not replayed.
    pub(crate) fn rebuilt_by(&self, entries: Vec<Entry>, at: &Path, name: &str) -> PathBuf {
        let log = Log {
            sector: self.read().sector,
            entries,
        };
        let rebuilt = at.join(format!("{name}.raw"));
        atomos_image::read::raw(&self.before, &rebuilt).expect("the disk before, copied");
        let bytes = std::fs::File::open(&self.log).expect("the disk's log");
        let mut image = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&rebuilt)
            .expect("the copy, opened");
        let end = Point {
            entries: log.entries.len(),
            cause: Cause::End,
        };
        Replay::of(&log)
            .to(end, &bytes, &mut image)
            .unwrap_or_else(|why| panic!("{name}: {why}"));
        image.sync_all().expect("the copy, synced");
        rebuilt
    }
}

/// The most parts of a window whose every subset is judged; a window of
/// more has [`SAMPLED`] subsets judged, drawn by a seed, and each of its
/// parts left out once.
const EVERY_SUBSET: usize = 5;

/// How many subsets of a window of more than [`EVERY_SUBSET`] parts are
/// judged, how many of its writes are judged torn, and, of a window of more
/// than twice as many parts, how many of its single writes are left out
/// alone.
const SAMPLED: usize = 24;

/// The seed the subsets, the parts left out and the torn writes are drawn
/// by: fixed, so that a failure names a state the next run judges again.
const SEED: u64 = 0x0136_2026_1230;

/// The next of the numbers `state` draws: `SplitMix64`'s.
fn split_mixed(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut mixed = *state;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

/// A number below `below`, drawn by `seed`.
fn drawn_below(seed: &mut u64, below: usize) -> usize {
    usize::try_from(split_mixed(seed) % below as u64).expect("an index")
}

/// Whether `entry` writes or discards a byte of `extent`.
fn within_extent(entry: &Entry, extent: (u64, u64)) -> bool {
    touched(std::slice::from_ref(entry), extent)
}

/// How [`Recording::varied`] parts the writes of a window: each that
/// touches `each` a part of its own, those that touch one of `units`
/// together, and every other write together, as the unit [`ELSEWHERE`]:
/// each part reaches the medium whole or not at all.
pub(crate) struct Parts<'a> {
    /// The extent, a start and an end in bytes, whose writes vary one by
    /// one: the one a judge reads file by file.
    pub(crate) each: (u64, u64),
    /// The extents whose writes vary together, each by its name: those a
    /// judge holds whole or not -- a slot.
    pub(crate) units: &'a [(&'a str, (u64, u64))],
}

/// The unit of a window's writes that touch neither [`Parts::each`] nor a
/// unit: what no judge here reads, varied all or none.
pub(crate) const ELSEWHERE: &str = "elsewhere";

/// A state of a window [`Recording::varied`] hands its judge: what it is,
/// where its window began, and of each unit the window writes whether it
/// reached the medium.
pub(crate) struct State {
    /// What reached the medium, said.
    pub(crate) what: String,
    /// The entries applied at the point the window began.
    pub(crate) from: usize,
    /// Each unit the window writes, by its name, and whether its writes
    /// reached the medium -- all of them, or none.
    pub(crate) units: Vec<(String, bool)>,
}

impl State {
    /// Whether the window's writes of the unit `name` reached the medium:
    /// none where the window writes none of it.
    pub(crate) fn reached(&self, name: &str) -> Option<bool> {
        self.units
            .iter()
            .find(|(unit, _)| unit == name)
            .map(|(_, reached)| *reached)
    }
}

/// A state a judge refused: the point its window ends at, what the state
/// is, and why.
#[derive(Debug)]
pub(crate) struct Refused {
    /// The point the window ends at.
    pub(crate) point: Point,
    /// The state, said.
    pub(crate) what: String,
    /// The judge's reason.
    pub(crate) why: String,
}

/// A part of a window: one write of [`Parts::each`], or the writes of a
/// unit, each with its place in the log.
struct Part {
    /// The unit's name; none for a single write.
    unit: Option<String>,
    /// Its entries, each its index in the log, in the log's order.
    entries: Vec<(usize, Entry)>,
}

/// The parts of the writes of `window`, the entries of the log from its
/// entry `start`, as `parts` parts them, in the order each begins.
fn parted(window: &[Entry], start: usize, parts: &Parts<'_>) -> Vec<Part> {
    let mut parted: Vec<Part> = Vec::new();
    for (index, entry) in window.iter().enumerate() {
        if !matches!(
            entry.request,
            Request::Write { .. } | Request::Discard { .. }
        ) {
            continue;
        }
        let placed = (start + index, entry.clone());
        if within_extent(entry, parts.each) {
            parted.push(Part {
                unit: None,
                entries: vec![placed],
            });
            continue;
        }
        let unit = parts
            .units
            .iter()
            .find(|(_, extent)| within_extent(entry, *extent))
            .map_or(ELSEWHERE, |(name, _)| *name);
        match parted
            .iter_mut()
            .find(|part| part.unit.as_deref() == Some(unit))
        {
            Some(part) => part.entries.push(placed),
            None => parted.push(Part {
                unit: Some(unit.to_owned()),
                entries: vec![placed],
            }),
        }
    }
    parted
}

/// The log `log` with every point after the point of `after` entries and
/// before the one of `before` taken out -- each flush and each Force Unit
/// Access that makes one cleared: the log of a writer that skipped the
/// flushes it made between the two, whose writes are then one window.
pub(crate) fn merged(log: &Log, (after, before): (usize, usize)) -> Log {
    let between = |entries: usize| after < entries && entries < before;
    let entries = log
        .entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let mut entry = entry.clone();
            let flushed_at = match entry.request {
                Request::Write { .. } | Request::Discard { .. } => index,
                Request::Nothing | Request::Mark(_) => index + 1,
            };
            if entry.flush && between(flushed_at) {
                entry.flush = false;
            }
            if entry.fua && between(index + 1) {
                entry.fua = false;
            }
            entry
        })
        .collect();
    Log {
        sector: log.sector,
        entries,
    }
}

impl Recording {
    /// The states a power cut may leave the disk in between two points of
    /// `log` -- this record's, or one a breaker changed -- beyond the
    /// points themselves (bootheal's §10.6, roadmap M7.64): of each window,
    /// the entries after one point up to the next, its writes parted by
    /// `parts`, each subset of the parts that reached the medium
    /// ([`EVERY_SUBSET`], [`SAMPLED`]), each part left out alone where they
    /// are more, and each single write cut after a sector -- torn -- with
    /// the parts wholly before it applied. Each state handed to `judge`
    /// with the window's later point, as a disk of its own in `at`, and
    /// undone after. How many states were judged, or the first `judge`
    /// refused.
    ///
    /// # Errors
    ///
    /// The first state `judge` refused, the window's point and why.
    ///
    /// # Panics
    ///
    /// Where the disk cannot be copied, read or written, or the log not
    /// replayed.
    pub(crate) fn varied(
        &self,
        at: &Path,
        log: &Log,
        parts: &Parts<'_>,
        mut judge: impl FnMut(Point, &Path, &State) -> Result<(), String>,
    ) -> Result<usize, Refused> {
        let sector = u64::from(log.sector.unwrap_or(512));
        let replayed = at.join("varied.raw");
        atomos_image::read::raw(&self.before, &replayed).expect("the disk before, copied");
        let bytes = std::fs::File::open(&self.log).expect("the disk's log");
        let mut image = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&replayed)
            .expect("the copy, opened");
        let mut replay = Replay::of(log);
        let mut seed = SEED;
        let mut judged = 0;
        for point in log.points() {
            let from = replay.applied();
            let window = parted(&log.entries[from..point.entries], from, parts);
            for (chosen, state) in states(&window, from, sector, &mut seed) {
                let kept = undone(&chosen, &image);
                applied(log, &chosen, &bytes, &mut image);
                image.sync_all().expect("the copy, synced");
                let verdict = judge(point, &replayed, &state);
                for (offset, old) in kept.iter().rev() {
                    image.write_all_at(old, *offset).expect("the copy, undone");
                }
                judged += 1;
                if let Err(why) = verdict {
                    std::fs::remove_file(&replayed).expect("the varied copy removed");
                    return Err(Refused {
                        point,
                        what: state.what,
                        why,
                    });
                }
            }
            replay
                .to(point, &bytes, &mut image)
                .unwrap_or_else(|why| panic!("{point:?}: {why}"));
        }
        std::fs::remove_file(&replayed).expect("the varied copy removed");
        Ok(judged)
    }
}

/// The states of a window of `parts`, begun at the point of `from`
/// entries, each the entries that reached the medium, in the log's order,
/// and what it is: its subsets, its parts left out alone, and its single
/// writes torn, drawn by `seed` where they are many.
fn states(parts: &[Part], from: usize, sector: u64, seed: &mut u64) -> Vec<(Vec<Entry>, State)> {
    let units = |reached: &dyn Fn(usize) -> bool| {
        parts
            .iter()
            .enumerate()
            .filter_map(|(at, part)| part.unit.clone().map(|unit| (unit, reached(at))))
            .collect::<Vec<_>>()
    };
    let chosen = |reached: &dyn Fn(usize) -> bool| {
        let mut entries: Vec<(usize, Entry)> = parts
            .iter()
            .enumerate()
            .filter(|(at, _)| reached(*at))
            .flat_map(|(_, part)| part.entries.iter().cloned())
            .collect();
        entries.sort_by_key(|(index, _)| *index);
        entries.into_iter().map(|(_, entry)| entry).collect()
    };
    let mut states: Vec<(Vec<Entry>, State)> = Vec::new();
    for (n, mask) in subsets(parts, seed).into_iter().enumerate() {
        let reached = |at: usize| mask[at];
        let count = mask.iter().filter(|reached| **reached).count();
        states.push((
            chosen(&reached),
            State {
                what: format!("subset {n}: {count} of its {} parts reached", parts.len()),
                from,
                units: units(&reached),
            },
        ));
    }
    let single: Vec<usize> = (0..parts.len())
        .filter(|at| parts[*at].unit.is_none())
        .collect();
    for cut in torn_ones(single.len(), seed) {
        let at = single[cut];
        let (index, entry) = &parts[at].entries[0];
        let Some(part) = torn_write(entry, sector, seed) else {
            continue;
        };
        let before = |other: usize| {
            other != at
                && parts[other]
                    .entries
                    .iter()
                    .all(|(placed, _)| placed < index)
        };
        let mut entries: Vec<Entry> = chosen(&before);
        entries.push(part.clone());
        states.push((
            entries,
            State {
                what: format!("its part {at} torn: {part:?}"),
                from,
                units: units(&before),
            },
        ));
    }
    states
}

/// Which of `parts` reach the medium, for each subset judged: every subset
/// but none and all where there are at most [`EVERY_SUBSET`]; where there
/// are more, [`SAMPLED`] drawn by `seed`, each part in or out by a draw of
/// its own, and each part left out alone -- every unit, and of the single
/// writes each where there are at most twice [`SAMPLED`] parts, else
/// [`SAMPLED`] drawn: the state of a writer that skipped the flush between
/// the part and the rest.
fn subsets(parts: &[Part], seed: &mut u64) -> Vec<Vec<bool>> {
    let count = parts.len();
    if count <= EVERY_SUBSET {
        let whole = (1_u32 << count) - 1;
        return (1..whole)
            .map(|subset| (0..count).map(|n| subset >> n & 1 == 1).collect())
            .collect();
    }
    let mut masks: Vec<Vec<bool>> = (0..SAMPLED)
        .map(|_| {
            (0..count)
                .map(|_| split_mixed(seed) & 1 == 1)
                .collect::<Vec<_>>()
        })
        .filter(|mask| mask.contains(&true) && mask.contains(&false))
        .collect();
    let mut left_out: Vec<usize> = (0..count).filter(|at| parts[*at].unit.is_some()).collect();
    if count <= 2 * SAMPLED {
        left_out.extend((0..count).filter(|at| parts[*at].unit.is_none()));
    } else {
        left_out.extend((0..SAMPLED).map(|_| drawn_below(seed, count)));
    }
    left_out.sort_unstable();
    left_out.dedup();
    masks.extend(
        left_out
            .into_iter()
            .map(|out| (0..count).map(|at| at != out).collect()),
    );
    masks
}

/// Which of `writes` single writes are judged torn: each where there are
/// at most [`SAMPLED`], [`SAMPLED`] drawn by `seed` where there are more.
fn torn_ones(writes: usize, seed: &mut u64) -> Vec<usize> {
    if writes <= SAMPLED {
        return (0..writes).collect();
    }
    (0..SAMPLED).map(|_| drawn_below(seed, writes)).collect()
}

/// `entries` applied to `image` in their order, their data read from
/// `bytes`, the log's.
fn applied(log: &Log, entries: &[Entry], bytes: &std::fs::File, image: &mut std::fs::File) {
    let some = Log {
        sector: log.sector,
        entries: entries.to_vec(),
    };
    let end = Point {
        entries: some.entries.len(),
        cause: Cause::End,
    };
    Replay::of(&some)
        .to(end, bytes, image)
        .unwrap_or_else(|why| panic!("{why}"));
}

/// What `image` holds where `entries` write or discard, each its offset
/// and its bytes, in their order: what undoes them, written back in the
/// opposite order.
fn undone(entries: &[Entry], image: &std::fs::File) -> Vec<(u64, Vec<u8>)> {
    entries
        .iter()
        .filter_map(|entry| match entry.request {
            Request::Write { offset, length, .. } | Request::Discard { offset, length } => {
                let mut old = vec![0; usize::try_from(length).expect("a length")];
                image
                    .read_exact_at(&mut old, offset)
                    .expect("the copy read");
                Some((offset, old))
            }
            Request::Nothing | Request::Mark(_) => None,
        })
        .collect()
}

/// `entry` cut after a whole number of `sector`s drawn by `seed`, at least
/// one and fewer than it writes: a write torn by a power cut on a disk
/// that writes a sector whole. None for a write of one sector, or a
/// discard.
fn torn_write(entry: &Entry, sector: u64, seed: &mut u64) -> Option<Entry> {
    let Request::Write {
        offset,
        length,
        data,
    } = entry.request
    else {
        return None;
    };
    let sectors = length / sector;
    (sectors > 1).then(|| Entry {
        request: Request::Write {
            offset,
            length: (1 + split_mixed(seed) % (sectors - 1)) * sector,
            data,
        },
        ..entry.clone()
    })
}

/// The raw disk at `disk` copied as `name` in `at`, for a breaker to
/// change: a disk of its own.
///
/// # Panics
///
/// Where it cannot be copied.
pub(crate) fn copied_as(disk: &Path, at: &Path, name: &str) -> PathBuf {
    let copy = at.join(format!("{name}.raw"));
    atomos_image::read::raw(disk, &copy).expect("the disk, copied");
    copy
}

/// The ESP of the raw disk at `disk` changed by `change`, through the one
/// FAT implementation's editor: as a writer that broke its own order
/// would leave it.
///
/// # Panics
///
/// Where the ESP does not read, or `change` fails.
pub(crate) fn esp_changed(
    disk: &Path,
    change: impl FnOnce(&mut atomos_fat::edit::Editor<'_>) -> Result<(), atomos_fat::edit::Error>,
) {
    let esp = atomos_image::read::esp(disk).expect("its ESP");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(disk)
        .expect("the disk, opened");
    let mut editor =
        atomos_fat::edit::Editor::open(&file, esp.at, esp.size).expect("its ESP, opened");
    change(&mut editor)
        .unwrap_or_else(|why| panic!("the ESP changed: {}", atomos_error::said(&why)));
    file.sync_all().expect("the disk, synced");
}

/// `length` bytes at `at` of the raw disk at `disk` made the bytes there
/// of the raw disk at `from`: a part of it as it was at another time.
///
/// # Panics
///
/// Where either cannot be read or written.
pub(crate) fn put_back(disk: &Path, from: &Path, (at, length): (u64, u64)) {
    const PIECE: usize = 4 << 20;
    let (to, from) = (
        std::fs::OpenOptions::new()
            .write(true)
            .open(disk)
            .expect("the disk, opened"),
        std::fs::File::open(from).expect("the disk, opened"),
    );
    let mut piece = vec![0; PIECE];
    let mut done = 0;
    while done < length {
        let take = usize::try_from(length - done).map_or(PIECE, |left| left.min(PIECE));
        from.read_exact_at(&mut piece[..take], at + done)
            .expect("read");
        to.write_all_at(&piece[..take], at + done).expect("written");
        done += take as u64;
    }
    to.sync_all().expect("the disk, synced");
}

/// The byte at `at` of the raw disk at `disk` inverted: a part of it
/// written that a judge must find changed.
///
/// # Panics
///
/// Where it cannot be read or written.
pub(crate) fn flipped(disk: &Path, at: u64) {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(disk)
        .expect("the disk, opened");
    let mut byte = [0];
    file.read_exact_at(&mut byte, at).expect("read");
    file.write_all_at(&[!byte[0]], at).expect("written");
    file.sync_all().expect("the disk, synced");
}

/// The directories of an ESP the firmware and systemd-boot read a start
/// from: the UKIs, the loader's own and its entries, and the fallback.
pub(crate) const STARTED_FROM: [&str; 4] = [
    atomos_image::disk::BOOT_IMAGES,
    "loader",
    atomos_image::installer::ENTRIES,
    "EFI/BOOT",
];

/// A file of an ESP as a reader through the firmware's FAT driver finds
/// it: listed in its directory, and read as far as its chain holds.
pub(crate) struct EspFile {
    /// Its path from the root.
    pub(crate) path: String,
    /// What of it reads: all of it, or the part its chain holds before a
    /// link that names no cluster of the volume.
    pub(crate) contents: Vec<u8>,
    /// Whether that is all of it.
    pub(crate) whole: bool,
}

/// The files of `directories` on the ESP of the raw disk at `disk`, its
/// partition a start and a length in bytes, each by its path from the
/// root, as the firmware's driver reads them: a file whose chain does not
/// hold it reads up to the cluster its chain breaks at -- as the leading
/// sections of a UKI do, which systemd-boot's menu is made of -- and no
/// further; a damaged file elsewhere on the volume is none of their
/// business, which a reader of the whole volume would refuse them for.
///
/// # Errors
///
/// The volume or one of the directories does not read.
pub(crate) fn esp_files(
    disk: &Path,
    (at, length): (u64, u64),
    directories: &[&str],
) -> Result<Vec<EspFile>, String> {
    let file = std::fs::File::open(disk).map_err(|why| atomos_error::said(&why))?;
    let reader = atomos_fat::read::Reader::open(&file, at, length)
        .map_err(|why| format!("the ESP does not open: {}", atomos_error::said(&why)))?;
    let mut files = Vec::new();
    for directory in directories {
        let Some(found) = reader
            .directory(directory)
            .map_err(|why| format!("{directory} does not read: {}", atomos_error::said(&why)))?
        else {
            continue;
        };
        let listed = reader
            .listed(found)
            .map_err(|why| format!("{directory} does not list: {}", atomos_error::said(&why)))?;
        for one in listed.iter().filter(|one| !one.entry.directory()) {
            let path = format!("{directory}/{}", one.name());
            files.push(match reader.read(one) {
                Ok(contents) => EspFile {
                    path,
                    contents,
                    whole: true,
                },
                Err(_) => EspFile {
                    path,
                    contents: held_before_the_break(&reader, &file, at, one),
                    whole: false,
                },
            });
        }
    }
    Ok(files)
}

/// The clusters of the chain of `listed` on the volume `reader` reads at
/// `at` of `disk`, as far as its links name clusters of the volume, each
/// once, and no more than its length takes: the part a FAT driver walks
/// before the chain breaks.
fn chain_before_the_break(
    reader: &atomos_fat::read::Reader<'_>,
    disk: &std::fs::File,
    at: u64,
    listed: &atomos_fat::entry::Listed,
) -> Vec<u32> {
    let geometry = reader.geometry();
    let most = u64::from(listed.entry.size()).div_ceil(u64::from(geometry.cluster));
    let mut passed = Vec::new();
    let walked = atomos_fat::boot::walk(
        (geometry.kind, geometry.within),
        listed.entry.first(),
        usize::try_from(most).unwrap_or(usize::MAX),
        |cluster| {
            passed.push(cluster);
            let (from, length) = geometry.kind.entry_at(cluster);
            let mut link = [0_u8; 4];
            disk.read_exact_at(&mut link[..length], at + geometry.table_in_use() + from)?;
            Ok(geometry.kind.entry(cluster, &link))
        },
    );
    // Each cluster the walk took had its link read: what it took is what
    // the walk passed, whether it ended, broke, or reached the length.
    drop(walked);
    passed
}

/// What of `listed` reads on the volume `reader` reads at `at` of `disk`,
/// at the length its entry says: its bytes in the clusters its chain holds
/// before it breaks, and zeros past them -- bytes a reader of its leading
/// parts never asks for, as systemd-boot's menu asks a UKI only for its
/// headers and the sections it lists it by, and a parser of the image
/// whole takes their places for (a section past the end is an image cut
/// short, of which it makes no entry: the run of 2026-12-30 found it so).
fn held_before_the_break(
    reader: &atomos_fat::read::Reader<'_>,
    disk: &std::fs::File,
    at: u64,
    listed: &atomos_fat::entry::Listed,
) -> Vec<u8> {
    let clusters = chain_before_the_break(reader, disk, at, listed);
    let length = u64::from(listed.entry.size());
    let held = (clusters.len() as u64 * u64::from(reader.geometry().cluster)).min(length);
    let mut contents = vec![0; usize::try_from(length).expect("a length")];
    let part = &mut contents[..usize::try_from(held).expect("a length")];
    if reader.part(&clusters, 0, part).is_err() {
        part.fill(0);
    }
    contents
}

/// The file at `path` on the ESP of the raw disk at `disk`, its partition
/// `esp` a start and a length in bytes, made to break: the link of the
/// cluster halfway along its chain made one that names none -- as a FAT
/// sector that did not reach the medium leaves it, its entry and its first
/// clusters there. The cluster whose link was cut.
///
/// # Panics
///
/// Where the ESP or the file does not read, or its chain is of one
/// cluster.
pub(crate) fn chain_cut(disk: &Path, (at, length): (u64, u64), path: &str) -> u32 {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(disk)
        .expect("the disk, opened");
    let reader = atomos_fat::read::Reader::open(&file, at, length).expect("its ESP");
    let (directory, name) = path.rsplit_once('/').expect("a file in a directory");
    let found = reader
        .directory(directory)
        .expect("its directory reads")
        .expect("its directory");
    let listed = reader.listed(found).expect("its directory lists");
    let one = listed
        .iter()
        .find(|one| one.named(name))
        .expect("the file listed");
    let chain = chain_before_the_break(&reader, &file, at, one);
    assert!(chain.len() > 2, "{path}: a chain of more than two clusters");
    let cut = chain[chain.len() / 2];
    let geometry = reader.geometry();
    let (from, bytes) = geometry.kind.entry_at(cut);
    file.write_all_at(&[0_u8; 4][..bytes], at + geometry.table_in_use() + from)
        .expect("its link cut");
    file.sync_all().expect("the disk, synced");
    cut
}

/// The two slots of the raw disk at `disk`, each its system's and its
/// verity's partitions as one extent of bytes, A then B.
///
/// # Panics
///
/// Where its table does not read or holds no two slots.
pub(crate) fn slots_of(disk: &Path) -> [(u64, u64); 2] {
    let sector = atomos_image::read::sector(disk).expect("its sector");
    let mut front = vec![0; atomos_image::gpt::front_bytes(sector)];
    std::fs::File::open(disk)
        .and_then(|file| file.read_exact_at(&mut front, 0))
        .expect("its table");
    let found = atomos_image::gpt::read(&front, sector).expect("a table");
    let slots = atomos_image::disk::slots(&found).expect("two slots");
    slots.map(|slot| {
        (
            slot.system.extent.first() * sector.bytes(),
            slot.verity.extent.end() * sector.bytes(),
        )
    })
}

/// Whether the files at `one` and `other` hold the same bytes, read a
/// piece at a time.
pub(crate) fn same(one: &Path, other: &Path) -> bool {
    let length = std::fs::metadata(one).expect("its length").len();
    std::fs::metadata(other).expect("its length").len() == length
        && same_within(one, other, (0, length))
}

/// The file at `path` on the ESP `esp`, in any case, as FAT matches a
/// name: its bytes, or none where it is not there.
pub(crate) fn on(esp: &atomos_image::read::Esp, path: &str) -> Option<Vec<u8>> {
    esp.files
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(path))
        .map(|(_, contents)| contents.clone())
}

/// Whether any of `entries` writes or discards a byte of `extent`, a start
/// and an end in bytes: what tells a judge that a part of the disk it held
/// at the point before may have changed.
pub(crate) fn touched(entries: &[Entry], (start, end): (u64, u64)) -> bool {
    entries.iter().any(|entry| match entry.request {
        Request::Write { offset, length, .. } | Request::Discard { offset, length } => {
            offset < end && start < offset + length
        }
        Request::Nothing | Request::Mark(_) => false,
    })
}

/// Whether `length` bytes at `at` of the files `one` and `other` are the
/// same, read a piece at a time.
pub(crate) fn same_within(one: &Path, other: &Path, (at, length): (u64, u64)) -> bool {
    const PIECE: usize = 4 << 20;
    let (one, other) = (
        std::fs::File::open(one).expect("a file"),
        std::fs::File::open(other).expect("a file"),
    );
    let (mut first, mut second) = (vec![0; PIECE], vec![0; PIECE]);
    let mut done = 0;
    while done < length {
        let take = usize::try_from(length - done).map_or(PIECE, |left| left.min(PIECE));
        one.read_exact_at(&mut first[..take], at + done)
            .expect("read");
        other
            .read_exact_at(&mut second[..take], at + done)
            .expect("read");
        if first[..take] != second[..take] {
            return false;
        }
        done += take as u64;
    }
    true
}
