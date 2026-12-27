// SPDX-License-Identifier: Apache-2.0

//! A pool changed act by act on a disk whose writes the hypervisor records
//! beneath the machine, in the dm-log-writes format, and that record
//! replayed to each of its flushes and imported (roadmap M0.136,
//! REQ-TEST-90): OpenZFS's own way of holding a pool to a crash at any
//! flush (openzfs/zfs#20273) -- each point imported, never forced, and
//! scrubbed, discards replayed as zeros -- through the binding, where ZFS
//! is. Each generation's file is written and synced, so that the record
//! holds the intent log's blocks (the ZIL) beside the pool's own: a point
//! between a sync and the next transaction group holds the file in the
//! log alone, which a mount replays; and of such a point's window each
//! write is left out in turn, as a disk that lost it would, and the pool
//! imported from what is left. The pooled machine runs each test as root,
//! the first on one start with the recorded disk named in [`RECORDED`],
//! the second on the next start with the log and its disks named in
//! [`REPLAYED`] (`atomos-cli`'s `pooled_binding.rs`).
//!
//! **Not provoked here: the bound on suspended I/O.** A pool whose writes
//! fail beneath it keeps the writes not yet committed waiting whatever its
//! `failmode` -- `continue` answers new writes with EIO and lets reads go
//! on, and blocks those already begun (zpoolprops(7), `failmode`) -- and
//! the binding offers no `zpool_clear` that resumes the pool or lets it
//! go: the machine would keep a pool it can neither export nor clear, and
//! the sync waiting on it. `failmode=continue` and the claim's timeout
//! stand as the bound, stated and not provoked.
//!
//! Where nothing is handed, ZFS is not here to be asked: the test returns
//! at once, having asked nothing, once it held that `/dev/zfs` is not
//! there either -- or it fails, saying how to hand them.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::FileExt as _;
use std::path::Path;

use atomos_qemu::write_log::replay::Replay;
use atomos_qemu::write_log::{Bytes as _, Cause, Log, Point, Request};
use atomos_syscall::mount::{MountFlags, UnmountFlags, mount, unmount};
use atomos_syscall_process::random::Seeded;
use atomos_zfs::Zfs;
use atomos_zfs_model::vdev::{Top, Tree};

use common::hostid;

mod common;

/// The variable the recorded disk is handed in by: its path, a disk of at
/// least 64 MiB that holds nothing anybody keeps.
const RECORDED: &str = "ATOMOS_ZFS_RECORDED";

/// The variable the record is handed in by, its paths a space between: the
/// log, the recorded disk as the record left it, the disk the log is
/// replayed into and the one each point is imported from -- both of the
/// recorded disk's size, holding nothing but zeros.
const REPLAYED: &str = "ATOMOS_ZFS_REPLAYED";

/// The pool made on the recorded disk.
const POOL: &str = "atomos-recorded";

/// The user property each act sets on the pool's root dataset to its
/// number, after the dataset of that number was made.
const GENERATION: &str = "atomos:generation";

/// How many generations the pool is changed through: each a dataset made,
/// `<pool>/g<n>`, then [`GENERATION`] set to it.
const GENERATIONS: u32 = 4;

/// The generation after which the pool is trimmed: what it does not hold
/// discarded, which the record keeps and its replay writes as zeros.
const TRIMMED_AFTER: u32 = 2;

/// The file each generation's dataset holds, written and synced before the
/// generation is set: [`written`]'s bytes.
const SYNCED: &str = "synced";

/// The file written and synced in each generation's dataset before
/// [`SYNCED`]: the first sync of a dataset makes its intent log, and waits
/// for the transaction group that names it, which writes everything begun
/// with it -- so that [`SYNCED`]'s sync, the second, is written to the
/// log alone until the next group.
const FIRST: &str = "first";

/// How many bytes [`SYNCED`] holds: fewer than OpenZFS writes into the
/// intent log's own blocks (`zfs_immediate_write_sz`, 32 KiB), so that the
/// log holds the data and not only where it lies.
const SYNCED_BYTES: usize = 16 << 10;

/// The most writes of a window left out, one at a time; of a window of more,
/// as many drawn by [`SEED`].
const LEFT_OUT: usize = 8;

/// The seed the writes left out of a window of more than [`LEFT_OUT`] are
/// drawn by: fixed, so that a failure names a state the next run judges
/// again.
const SEED: u64 = 0x0136_2026_1230;

/// The pool properties it is made with: 4 KiB blocks and no cache file, as
/// the pools' units ask.
const MADE: &[(&str, &str)] = &[("ashift", "12"), ("cachefile", "none")];

/// The pool properties each point is imported with: no cache file, and a
/// pool whose writes fail answers the failure rather than suspending its
/// I/O, so that a point the import breaks is a red, never a hang.
const IMPORTED: &[(&str, &str)] = &[("cachefile", "none"), ("failmode", "continue")];

/// The most bytes copied at once.
const PIECE: usize = 1 << 20;

/// The paths handed in `variable`, a space between; none where it is not
/// set, which only a machine without ZFS may be.
fn handed(variable: &str, what: &str) -> Option<Vec<String>> {
    let Some(handed) = std::env::var_os(variable) else {
        assert!(
            !Path::new("/dev/zfs").exists(),
            "this machine has ZFS: hand {what} in {variable}"
        );
        return None;
    };
    Some(
        handed
            .to_string_lossy()
            .split(' ')
            .map(str::to_owned)
            .collect(),
    )
}

/// The pool's acts, as a point of the record left them: the generation its
/// root dataset says, and how many generations' datasets it holds, from
/// the first on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Acts {
    /// [`GENERATION`]'s value; 0 where it is not set.
    generation: u32,
    /// The datasets `<pool>/g1` on that exist, none missing between.
    datasets: u32,
}

impl Acts {
    /// How many acts were done: each dataset made and each generation set.
    const fn done(self) -> u32 {
        self.generation + self.datasets
    }

    /// Whether it is a state the acts leave between two of them: a
    /// generation set only after its dataset was made.
    const fn whole(self) -> bool {
        self.datasets == self.generation || self.datasets == self.generation + 1
    }
}

/// Verifies: REQ-TEST-90. Technique: scenario -- the workload whose writes
/// the hypervisor records: per generation a dataset made, mounted, two
/// files written and synced in it ([`FIRST`], [`SYNCED`]), unmounted, and
/// the generation set. Oracle: OpenZFS itself, each act and each sync
/// answered done and the trim said of the disk; what the record holds is
/// the next test's to judge.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test makes its own pool of a file, its datasets and their property"
)]
fn a_pool_is_made_changed_act_by_act_trimmed_and_exported_on_the_disk_recorded() {
    let Some(disks) = handed(RECORDED, "the recorded disk") else {
        return;
    };
    let [disk] = disks.as_slice() else {
        panic!("one disk is handed: {disks:?}");
    };
    let zfs = Zfs::open().expect("ZFS opens where it is");
    let tree = Tree {
        top: vec![Top::Partition(disk.clone())],
    };
    zfs.create(POOL, &tree, MADE, &[]).expect("the pool made");
    for generation in 1..=GENERATIONS {
        let dataset = format!("{POOL}/g{generation}");
        zfs.make(&dataset, None, &[])
            .expect("a generation's dataset made");
        let mounted = Mounted::of(&dataset, MountFlags::empty());
        for (file, bytes) in [(FIRST, vec![1]), (SYNCED, written(generation))] {
            let mut made = File::create(mounted.at.path().join(file)).expect("a file made");
            made.write_all(&bytes).expect("the file written");
            made.sync_all().expect("the file synced");
        }
        drop(mounted);
        zfs.dataset(POOL)
            .and_then(|root| root.set(GENERATION, &generation.to_string()))
            .expect("the generation set");
        if generation == TRIMMED_AFTER {
            let trimmed = zfs
                .pool(POOL)
                .and_then(|pool| pool.trim())
                .expect("the pool trimmed");
            assert_eq!(
                trimmed.trimmed,
                std::slice::from_ref(disk),
                "the disk trimmed, its discards recorded: {trimmed:?}"
            );
        }
    }
    zfs.pool(POOL)
        .and_then(atomos_zfs::pool::Pool::export)
        .expect("the pool exported");
}

/// Verifies: REQ-TEST-90. Technique: state transition over every crash
/// point of the record -- each flush and each write the disk forces to
/// its medium, and the record's end -- and fault injection: of each window
/// whose point holds a file in the intent log alone, each write left out
/// in turn ([`LEFT_OUT`]). Oracle: OpenZFS's (openzfs/zfs#20273): at each
/// point after the pool's creation finished, the pool is found and
/// imported, never forced, its scrub finds nothing wrong and its status is
/// healthy; it holds the acts of the point before or more, each generation
/// set only beside its dataset; before the pool imports, nothing of it is
/// found or its import is refused -- a creation that never finished; and
/// the record replayed to its end is the disk as the machine left it,
/// every act done. Every generation, the pool before the first among them,
/// is imported at a point of its own -- a record whose points refused
/// every import but its end's judges nothing -- and the record holds the
/// trim's discards, replayed as zeros. POSIX's for a synced file
/// ([`ruled`]): each generation set holds its file whole -- its sync was
/// answered before the generation was set -- and a file not yet answered
/// is absent or a beginning of its bytes, never another's. And the intent
/// log is read: at some point a generation's file is whole once its
/// dataset is mounted and absent from the pool imported read-only, which
/// replays no log -- and of that point's window, any one write left out,
/// the pool imports, scrubs clean and holds the acts and the files of the
/// point before or more, by the same rules.
#[test]
fn a_pool_replayed_to_any_flush_imports_scrubs_clean_and_holds_its_acts_whole() {
    let Some(disks) = handed(
        REPLAYED,
        "the log, the recorded disk, and two disks of its size of zeros",
    ) else {
        return;
    };
    let [log, last, replayed, checked] = disks.as_slice() else {
        panic!("four disks are handed: {disks:?}");
    };
    let bytes = File::open(log).expect("the log");
    let read = Log::read(&bytes)
        .unwrap_or_else(|error| panic!("the log read: {}", atomos_error::said(&error)));
    let mut image = OpenOptions::new()
        .read(true)
        .write(true)
        .open(replayed)
        .expect("the disk replayed into");
    let mut imported = OpenOptions::new()
        .read(true)
        .write(true)
        .open(checked)
        .expect("the disk imported from");
    let zfs = Zfs::open().expect("ZFS opens where it is");
    let ours = hostid();
    assert!(
        read.entries
            .iter()
            .any(|entry| matches!(entry.request, Request::Discard { .. })),
        "the record holds the trim's discards"
    );
    let points = read.points();
    let mut replay = Replay::of(&read);
    let mut before: Option<Acts> = None;
    let mut since = 0;
    let mut generations = BTreeSet::new();
    let mut logged: Vec<(usize, Point, Acts)> = Vec::new();
    for (n, point) in points.iter().enumerate() {
        replay
            .to(*point, &bytes, &mut image)
            .unwrap_or_else(|error| panic!("{point:?}: {}", atomos_error::said(&error)));
        copied(&image, &mut imported);
        let at = format!("point {n} of {}, {point:?}", points.len());
        let unlogged = files_unlogged(&zfs, checked, ours);
        let window = std::mem::replace(&mut since, point.entries);
        let now = match (seen_at(&zfs, checked, ours), before) {
            (Ok(Some(seen)), _) => seen,
            (Ok(None), None) => {
                println!("{at}: no pool yet");
                continue;
            }
            (Err(why), None) => {
                println!("{at}: no pool yet, its import refused: {why}");
                continue;
            }
            (Ok(None), Some(was)) => panic!("{at}: no pool found after {was:?}"),
            (Err(why), Some(was)) => panic!("{at}: after {was:?}: {why}"),
        };
        println!("{at}: {now:?}, without the intent log: {unlogged:?}");
        held_to(&at, &now, before);
        let through_the_log: Vec<u32> = (1..=now.acts.datasets)
            .filter(|generation| {
                now.files[index(*generation)] == SyncedFile::Whole
                    && unlogged
                        .as_ref()
                        .is_some_and(|there| !there[index(*generation)])
            })
            .collect();
        if let (false, Some(was)) = (through_the_log.is_empty(), before) {
            println!("{at}: generations {through_the_log:?} whole through the intent log alone");
            logged.push((window, *point, was));
        }
        generations.insert(now.acts.generation);
        before = Some(now.acts);
    }
    assert_eq!(
        generations.into_iter().collect::<Vec<_>>(),
        (0..=GENERATIONS).collect::<Vec<_>>(),
        "every generation imported at a point of its own, the pool before the first too"
    );
    assert_eq!(
        before.map(Acts::done),
        Some(2 * GENERATIONS),
        "the record's end holds every act"
    );
    let left = File::open(last).expect("the recorded disk");
    assert!(
        same(&image, &left),
        "the record replayed to its end is the disk the machine left"
    );
    assert!(
        !logged.is_empty(),
        "no point held a synced file in the intent log alone: the log was never read"
    );
    let judged = each_write_left_out(&read, &bytes, &mut imported, &logged, (&zfs, checked, ours));
    for state in &judged {
        println!("{state}");
    }
    assert!(!judged.is_empty(), "no state of a write left out judged");
}

/// Of each window of `logged` -- the entries from the first to the point,
/// and the acts of the point before it -- each write left out in turn
/// ([`LEFT_OUT`], [`left_out`]): `disk`, the file `imported`, made the
/// record's first `point.entries` entries but that one, replayed from
/// `bytes` onto zeros, and the pool on it imported on the host `ours`: it
/// imports, its scrub finds nothing wrong, and it holds the acts and the
/// files of the point before or more ([`held_to`]). Each state judged,
/// said: what was left out, and what the pool held.
///
/// # Panics
///
/// Where a state does not import or breaks a rule.
fn each_write_left_out(
    read: &Log,
    bytes: &File,
    imported: &mut File,
    logged: &[(usize, Point, Acts)],
    (zfs, disk, ours): (&Zfs, &str, u32),
) -> Vec<String> {
    let mut seed = Seeded::new(SEED);
    let mut judged = Vec::new();
    for (first, point, was) in logged {
        let writes: Vec<usize> = (*first..point.entries)
            .filter(|entry| matches!(read.entries[*entry].request, Request::Write { .. }))
            .collect();
        for left in left_out(writes.len(), &mut seed) {
            let lost = writes[left];
            let rest = Log {
                sector: read.sector,
                entries: read.entries[..point.entries]
                    .iter()
                    .enumerate()
                    .filter(|(entry, _)| *entry != lost)
                    .map(|(_, entry)| entry.clone())
                    .collect(),
            };
            zeroed(imported);
            Replay::of(&rest)
                .to(
                    Point {
                        entries: rest.entries.len(),
                        cause: Cause::End,
                    },
                    bytes,
                    imported,
                )
                .unwrap_or_else(|error| panic!("{lost}: {}", atomos_error::said(&error)));
            imported.sync_all().expect("the disk on its medium");
            let at = format!("{point:?} without its entry {lost}");
            let now = seen_at(zfs, disk, ours)
                .unwrap_or_else(|why| panic!("{at}: not imported: {why}"))
                .unwrap_or_else(|| panic!("{at}: no pool found"));
            held_to(&at, &now, Some(*was));
            judged.push(format!("{at}: {now:?}"));
        }
    }
    judged
}

/// `now`, judged at `at`: each generation set only beside its dataset, the
/// acts of `before` or more, and its files as [`ruled`] rules them.
///
/// # Panics
///
/// Where it breaks a rule.
fn held_to(at: &str, now: &Seen, before: Option<Acts>) {
    assert!(
        now.acts.whole(),
        "{at}: a generation set without its dataset: {now:?}"
    );
    if let Some(was) = before {
        assert!(
            now.acts.done() >= was.done(),
            "{at}: {now:?} lost acts of {was:?}"
        );
    }
    ruled(now).unwrap_or_else(|why| panic!("{at}: {why}"));
}

/// Of the writes of a window, which are left out, one state each: every one
/// where there are at most [`LEFT_OUT`], [`LEFT_OUT`] drawn by `seed`,
/// none twice, where there are more.
fn left_out(writes: usize, seed: &mut Seeded) -> Vec<usize> {
    if writes <= LEFT_OUT {
        return (0..writes).collect();
    }
    let mut chosen = BTreeSet::new();
    while chosen.len() < LEFT_OUT {
        let drawn = seed.draw() % writes as u64;
        chosen.insert(usize::try_from(drawn).expect("an index"));
    }
    chosen.into_iter().collect()
}

/// What [`SYNCED`] of `generation` holds: [`SYNCED_BYTES`] of its own.
fn written(generation: u32) -> Vec<u8> {
    (0..SYNCED_BYTES)
        .map(|at| {
            let mixed = (at as u64).wrapping_mul(7) + u64::from(generation) * 31;
            u8::try_from(mixed % 251).expect("below 251")
        })
        .collect()
}

/// The place of `generation`'s file among a state's.
fn index(generation: u32) -> usize {
    usize::try_from(generation - 1).expect("a generation's place")
}

/// What a generation's dataset holds of its [`SYNCED`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum SyncedFile {
    /// Nothing.
    Absent,
    /// Its first so many bytes, and no more.
    Begun(usize),
    /// All of them.
    Whole,
}

/// What `found` is of `generation`'s [`SYNCED`], none where it is absent.
///
/// # Errors
///
/// Bytes the file was never written: neither its own nor a beginning of
/// them.
fn synced_file(generation: u32, found: Option<&[u8]>) -> Result<SyncedFile, String> {
    let own = written(generation);
    match found {
        None => Ok(SyncedFile::Absent),
        Some(found) if found == own.as_slice() => Ok(SyncedFile::Whole),
        Some(found) if own.starts_with(found) => Ok(SyncedFile::Begun(found.len())),
        Some(found) => Err(format!(
            "g{generation}'s {SYNCED} holds {} bytes it was never written",
            found.len()
        )),
    }
}

/// Whether the files of `seen` keep POSIX's promise of a sync: each
/// generation set holds its file whole, as its sync was answered before it
/// was set; a dataset made and its generation not yet set may hold its
/// file in any part, which is still being written.
///
/// # Errors
///
/// The generation whose file a set generation does not hold whole.
fn ruled(seen: &Seen) -> Result<(), String> {
    for (generation, file) in (1..).zip(&seen.files) {
        if generation <= seen.acts.generation && *file != SyncedFile::Whole {
            return Err(format!(
                "g{generation} is set and its synced file is {file:?}"
            ));
        }
    }
    Ok(())
}

/// `from`'s bytes written over `to`'s, which is as long, and on its medium:
/// whole, never only where they differ -- ZFS writes the disk past the page
/// cache this reads it through, so a comparison could read what it wrote
/// itself and not what ZFS left.
fn copied(from: &File, to: &mut File) {
    let length = from.length().expect("the disk's length");
    let mut piece = vec![0; PIECE];
    let mut offset = 0;
    while offset < length {
        let taken = usize::try_from((length - offset).min(PIECE as u64)).expect("a piece");
        let piece = &mut piece[..taken];
        from.read_exact_at(piece, offset).expect("the disk read");
        to.write_all_at(piece, offset).expect("the disk written");
        offset += taken as u64;
    }
    to.sync_all().expect("the disk on its medium");
}

/// Whether `one` and `other` hold the same bytes.
fn same(one: &File, other: &File) -> bool {
    let length = one.length().expect("the disk's length");
    if other.length().expect("the disk's length") != length {
        return false;
    }
    let (mut mine, mut theirs) = (vec![0; PIECE], vec![0; PIECE]);
    let mut offset = 0;
    while offset < length {
        let taken = usize::try_from((length - offset).min(PIECE as u64)).expect("a piece");
        one.read_exact_at(&mut mine[..taken], offset)
            .expect("the disk read");
        other
            .read_exact_at(&mut theirs[..taken], offset)
            .expect("the disk read");
        if mine[..taken] != theirs[..taken] {
            return false;
        }
        offset += taken as u64;
    }
    true
}

/// A state a point of the record left: the pool's acts, and what each of
/// its generations' datasets, from the first, holds of its file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// The pool's acts.
    acts: Acts,
    /// Each dataset's [`SYNCED`], g1 first.
    files: Vec<SyncedFile>,
}

/// A dataset mounted read in a directory of its own, unmounted when
/// dropped.
struct Mounted {
    /// The directory it is mounted on.
    at: tempfile::TempDir,
}

impl Mounted {
    /// `dataset` mounted with `flags`.
    ///
    /// # Panics
    ///
    /// Where it is not mounted.
    fn of(dataset: &str, flags: MountFlags) -> Self {
        let at = tempfile::tempdir().expect("a mount point");
        mount(dataset, at.path(), "zfs", flags, "zfsutil")
            .unwrap_or_else(|errno| panic!("{dataset} was not mounted: {errno:?}"));
        Self { at }
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        if let Err(errno) = unmount(self.at.path(), UnmountFlags::empty()) {
            panic!("{} was not unmounted: {errno:?}", self.at.path().display());
        }
    }
}

/// The file `name` of the dataset `dataset`, mounted with `flags`: its
/// bytes, none where it is absent.
fn read_in(dataset: &str, flags: MountFlags, name: &str) -> Option<Vec<u8>> {
    let mounted = Mounted::of(dataset, flags);
    match std::fs::read(mounted.at.path().join(name)) {
        Ok(found) => Some(found),
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => None,
        Err(why) => panic!("{dataset}'s {name}: {why}"),
    }
}

/// The generations' datasets of the pool on `disk` that exist, from the
/// first, none missing between, its pool imported.
///
/// # Panics
///
/// Where a dataset cannot be asked, or one exists after one missing.
fn datasets_of(zfs: &Zfs) -> u32 {
    let made = |n: u32| {
        zfs.exists(&format!("{POOL}/g{n}"))
            .unwrap_or_else(|error| panic!("g{n}: {}", atomos_error::said(&error)))
    };
    let datasets = (1..=GENERATIONS).take_while(|n| made(*n)).count();
    let datasets = u32::try_from(datasets).expect("a count of generations");
    assert!(
        (datasets + 1..=GENERATIONS).all(|n| !made(n)),
        "a generation's dataset after one missing, past g{datasets}"
    );
    datasets
}

/// Whether each generation's dataset of the pool on `disk` holds its file
/// in the pool alone, without its intent log: the pool imported read-only
/// on the host `ours` -- which replays no log -- each dataset mounted so,
/// and exported again. None where it does not import so.
fn files_unlogged(zfs: &Zfs, disk: &str, ours: u32) -> Option<Vec<bool>> {
    let found = zfs.search(&[disk], 0).ok()?;
    let pool = found.first()?;
    zfs.import(pool, &[("cachefile", "none"), ("readonly", "on")], ours)
        .ok()?;
    let there = (1..=datasets_of(zfs))
        .map(|generation| {
            read_in(&format!("{POOL}/g{generation}"), MountFlags::RDONLY, SYNCED).is_some()
        })
        .collect();
    zfs.pool(POOL)
        .and_then(atomos_zfs::pool::Pool::export)
        .unwrap_or_else(|error| panic!("exported: {}", atomos_error::said(&error)));
    Some(there)
}

/// The state of the pool on `disk`, imported on the host of the host ID
/// `ours`, scrubbed, read -- each dataset mounted, which replays its intent
/// log -- and exported again: none where nothing of a pool is found on it;
/// why where it is found and not imported.
///
/// # Panics
///
/// Where it imports and its scrub, its health, its reading or its export
/// fails, it holds a generation's dataset after one missing, or a file
/// bytes it was never written.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test scrubs the pool of a file it made and replayed"
)]
fn seen_at(zfs: &Zfs, disk: &str, ours: u32) -> Result<Option<Seen>, String> {
    let found = zfs
        .search(&[disk], 0)
        .unwrap_or_else(|error| panic!("searched: {}", atomos_error::said(&error)));
    let Some(pool) = found.first() else {
        return Ok(None);
    };
    assert_eq!(found.len(), 1, "one pool on the disk: {found:?}");
    assert_eq!(pool.state.name, POOL, "the pool made");
    zfs.import(pool, IMPORTED, ours)
        .map_err(|error| atomos_error::said(&error))?;
    let imported = zfs
        .pool(POOL)
        .unwrap_or_else(|error| panic!("the pool imported: {}", atomos_error::said(&error)));
    imported
        .scrub()
        .unwrap_or_else(|error| panic!("scrubbed: {}", atomos_error::said(&error)));
    let status = imported.status();
    assert!(
        status.is_healthy(),
        "healthy after its scrub: {:?} {:?}",
        status.word(),
        status.message()
    );
    let generation = zfs
        .dataset(POOL)
        .and_then(|root| root.user_property(GENERATION))
        .unwrap_or_else(|error| panic!("its generation: {}", atomos_error::said(&error)))
        .map_or(0, |set| set.parse().expect("a generation's number"));
    let datasets = datasets_of(zfs);
    let files = (1..=datasets)
        .map(|generation| {
            let found = read_in(
                &format!("{POOL}/g{generation}"),
                MountFlags::empty(),
                SYNCED,
            );
            synced_file(generation, found.as_deref()).unwrap_or_else(|why| panic!("{why}"))
        })
        .collect();
    imported
        .export()
        .unwrap_or_else(|error| panic!("exported: {}", atomos_error::said(&error)));
    Ok(Some(Seen {
        acts: Acts {
            generation,
            datasets,
        },
        files,
    }))
}

/// `file` made zeros, whole, and on its medium: a disk as the record began.
fn zeroed(file: &mut File) {
    let length = file.length().expect("the disk's length");
    let zeros = vec![0; PIECE];
    let mut offset = 0;
    while offset < length {
        let taken = usize::try_from((length - offset).min(PIECE as u64)).expect("a piece");
        file.write_all_at(&zeros[..taken], offset)
            .expect("the disk written");
        offset += taken as u64;
    }
    file.sync_all().expect("the disk on its medium");
}

/// Verifies: REQ-TEST-90. Technique: decision table of a synced file's
/// states -- absent, begun, whole, other bytes -- against its generation
/// set or not; breakers, each rule broken once. Oracle: POSIX's promise of
/// `fsync`, as [`ruled`] states it: a generation set holds its file whole;
/// one not yet set holds it in any part; no file holds bytes it was never
/// written.
#[test]
fn a_synced_file_torn_or_foreign_is_refused_and_one_still_written_is_not() {
    let own = written(2);
    assert_eq!(synced_file(2, None), Ok(SyncedFile::Absent));
    assert_eq!(
        synced_file(2, Some(&own[..100])),
        Ok(SyncedFile::Begun(100))
    );
    assert_eq!(synced_file(2, Some(&own)), Ok(SyncedFile::Whole));
    // Another generation's bytes, and its own with a byte changed.
    assert!(synced_file(2, Some(&written(3))).is_err());
    let mut changed = own.clone();
    changed[SYNCED_BYTES / 2] ^= 1;
    assert!(synced_file(2, Some(&changed)).is_err());
    let seen = |generation, datasets, files: Vec<SyncedFile>| Seen {
        acts: Acts {
            generation,
            datasets,
        },
        files,
    };
    // Set: g1 whole, g2 still being written -- held.
    assert_eq!(
        ruled(&seen(1, 2, vec![SyncedFile::Whole, SyncedFile::Begun(5)])),
        Ok(())
    );
    assert_eq!(
        ruled(&seen(1, 2, vec![SyncedFile::Whole, SyncedFile::Absent])),
        Ok(())
    );
    // The breakers: a generation set whose synced file is begun, or gone.
    for broken in [SyncedFile::Begun(SYNCED_BYTES - 1), SyncedFile::Absent] {
        let refused = ruled(&seen(2, 2, vec![SyncedFile::Whole, broken.clone()]));
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.starts_with("g2 is set")),
            "{broken:?}: {refused:?}"
        );
    }
}

/// Verifies: REQ-TEST-90. Technique: boundary -- windows of none, one,
/// [`LEFT_OUT`] and more writes. Oracle: the rule [`left_out`] states:
/// each write of a small window left out once, and of a larger one
/// [`LEFT_OUT`] of them, each within it, none twice, the same for the same
/// seed.
#[test]
fn of_a_window_each_write_or_a_seeded_few_are_left_out_once() {
    let mut seed = Seeded::new(SEED);
    assert_eq!(left_out(0, &mut seed), Vec::<usize>::new());
    assert_eq!(left_out(1, &mut seed), vec![0]);
    assert_eq!(
        left_out(LEFT_OUT, &mut seed),
        (0..LEFT_OUT).collect::<Vec<_>>()
    );
    let (mut one, mut other) = (Seeded::new(SEED), Seeded::new(SEED));
    let drawn = left_out(1000, &mut one);
    assert_eq!(drawn.len(), LEFT_OUT);
    assert!(drawn.iter().all(|write| *write < 1000));
    assert_eq!(drawn, left_out(1000, &mut other));
}
