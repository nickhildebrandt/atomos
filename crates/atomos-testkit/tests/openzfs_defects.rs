// SPDX-License-Identifier: Apache-2.0

//! The loads that meet OpenZFS's open data-integrity defects on atomos's
//! defaults, each held to what it wrote (decision 0054; the list "Known
//! defects of the pinned release" in `docs/modules/zfs.md`):
//!
//! - OpenZFS issue 19235, many writers rewriting small files of one
//!   encrypted dataset in place, which ends a write with `EIO` or the
//!   kernel with a NULL dereference in `arc_release`
//!   ([`small_files_rewritten_at_once_in_an_encrypted_dataset_are_written_without_an_error`]);
//! - issue 19739, writers at once into the blocks of a file cloned in the
//!   same transaction group, which corrupts a list of dirty records
//!   ([`writes_at_once_into_a_file_just_cloned_land_as_written`]);
//! - issue 19643, many readers of an encrypted dataset whose blocks come
//!   from the disk, each decrypted on an interrupt thread, which ended the
//!   kernel in `gcm_decrypt_final` under the AVX2 code
//!   ([`blocks_read_at_once_from_an_encrypted_dataset_are_what_was_written`]);
//! - what each of OpenZFS's implementations of AES-GCM costs to write and
//!   read blocks of 4, 16 and 128 KiB, beside the same unencrypted
//!   ([`encrypted_blocks_are_written_and_read_back_at_a_measured_cost`]).
//!
//! A QEMU measurement hands this target's program to the pooled machine,
//! built by `cargo test --no-run`, and runs each test there as root, a
//! parent dataset handed in [`BELOW`] and the seconds of each load in
//! [`FOR`] (`atomos-cli`, `tests/acceptance/pooled.rs`): each test makes a
//! dataset of its own below the parent -- encrypted as atomos encrypts one,
//! AES-256-GCM under a raw key of 32 random bytes, its own encryption root
//! -- and destroys only that. Everywhere else each load runs for two seconds
//! in a directory of the test's own, a plain copy in the place of the
//! clone: the control, which proves the load and the oracle that holds it
//! to what it wrote, without the defect.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use atomos_testkit::run::command;

/// The variable a machine's dataset is handed in by: the parent each test
/// makes a dataset of its own below, never itself touched.
const BELOW: &str = "ATOMOS_OPENZFS_DEFECTS_BELOW";

/// The variable that says how many seconds each load lasts.
const FOR: &str = "ATOMOS_OPENZFS_DEFECTS_FOR";

/// The variable that has a file copied rather than cloned where it is set:
/// how a load is measured with block cloning off (`zfs_bclone_enabled=0`),
/// where `cp --reflink=always` fails.
const COPIED: &str = "ATOMOS_OPENZFS_DEFECTS_COPIED";

/// How long a load lasts where [`FOR`] says nothing: the control's time.
const CONTROL: Duration = Duration::from_secs(2);

/// Where OpenZFS is told, and says, which implementation of AES-GCM it
/// encrypts and decrypts with: every choice it has on this processor, the
/// one in use in brackets.
const GCM: &str = "/sys/module/zfs/parameters/icp_gcm_impl";

/// How long each load lasts: [`FOR`]'s seconds, or [`CONTROL`].
fn lasting() -> Duration {
    std::env::var(FOR)
        .ok()
        .and_then(|seconds| seconds.parse().ok())
        .map_or(CONTROL, Duration::from_secs)
}

/// The next of a sequence of pseudo-random numbers, `SplitMix64`'s: the same
/// seed gives the same sequence, so what a load wrote is written again to
/// compare with what is read.
fn split_mix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut mixed = *state;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

/// `length` bytes of the sequence `seed` begins: content that does not
/// compress, as LZ4 would otherwise make most of it nothing to write.
fn seeded_bytes(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed;
    let mut bytes = Vec::with_capacity(length + 8);
    while bytes.len() < length {
        bytes.extend_from_slice(&split_mix(&mut state).to_le_bytes());
    }
    bytes.truncate(length);
    bytes
}

/// `N` random bytes, the kernel's: for a name, which guards nothing.
fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    atomos_syscall_process::random::fill(&mut bytes).expect("random bytes");
    bytes
}

/// A dataset's 32-byte raw key, drawn by OpenSSL's private generator, as
/// decision 0074 draws every secret.
fn key_drawn() -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    atomos_cryptography::random::private(&mut bytes).expect("32 private random bytes");
    bytes
}

/// What `program` with `arguments` said, held to have ended well.
fn ran(program: &str, arguments: &[&str]) -> String {
    let out = command(program)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("{program}: {}", atomos_error::said(&error)));
    assert!(
        out.status.success(),
        "{program} {} ended {}: {}",
        arguments.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The place a load runs in: a dataset of the test's own on a machine with
/// ZFS, or a directory of its own everywhere else.
struct Place {
    /// The pool and the dataset made, on a machine with ZFS.
    dataset: Option<(String, String)>,
    /// Where the load's files are.
    directory: PathBuf,
    /// The test's own directory: the dataset's key and its mount point on
    /// a machine with ZFS, the place itself elsewhere. Removed after the
    /// dataset is destroyed.
    _own: tempfile::TempDir,
}

impl Place {
    /// A place of the test's own: below [`BELOW`]'s dataset, encrypted as
    /// atomos encrypts a dataset where `encrypted`, and given `properties`
    /// over what it inherits; where [`BELOW`] names none, a directory of its
    /// own, whether the machine has ZFS or not -- the variable alone says
    /// where a load may write, and a test never picks a pool itself.
    fn made(encrypted: bool, properties: &[(&str, &str)]) -> Self {
        let own = tempfile::Builder::new()
            .prefix("atomos-openzfs-defects-")
            .tempdir()
            .expect("a directory of the test's own");
        let Some(parent) = std::env::var_os(BELOW) else {
            return Self {
                dataset: None,
                directory: own.path().to_owned(),
                _own: own,
            };
        };
        let parent = parent.to_string_lossy().into_owned();
        let pool = parent.split('/').next().unwrap_or_default().to_owned();
        let dataset = format!(
            "{parent}/atomos-openzfs-defects-{:016x}",
            u64::from_be_bytes(random())
        );
        let directory = own.path().join("mounted");
        let key = own.path().join("key");
        std::fs::write(&key, key_drawn()).expect("the dataset's key");
        let mut given = vec![format!("mountpoint={}", directory.display())];
        if encrypted {
            given.extend([
                "encryption=aes-256-gcm".to_owned(),
                "keyformat=raw".to_owned(),
                format!("keylocation=file://{}", key.display()),
            ]);
        }
        given.extend(
            properties
                .iter()
                .map(|(property, value)| format!("{property}={value}")),
        );
        let mut arguments = vec!["create"];
        for property in &given {
            arguments.extend(["-o", property.as_str()]);
        }
        arguments.push(&dataset);
        ran("zfs", &arguments);
        Self {
            dataset: Some((pool, dataset)),
            directory,
            _own: own,
        }
    }

    /// Where the load's files are.
    fn directory(&self) -> &Path {
        &self.directory
    }

    /// `on_zfs` on a machine with ZFS, `elsewhere` in the control's
    /// directory, which a shared memory may hold.
    fn sized(&self, on_zfs: usize, elsewhere: usize) -> usize {
        if self.dataset.is_some() {
            on_zfs
        } else {
            elsewhere
        }
    }

    /// Everything written so far on the disk: the pool's transaction group
    /// synced, so that what comes next begins one.
    fn synced(&self) {
        if let Some((pool, _)) = &self.dataset {
            ran("zpool", &["sync", pool]);
        }
    }

    /// The bytes of `file`, a file of [`Place::directory`], as the pool wrote
    /// them on ZFS: read from a snapshot taken for it, whose blocks are those
    /// the snapshot's transaction group wrote, never the dataset's buffers of
    /// the file; the file itself elsewhere.
    fn as_written(&self, file: &Path) -> Vec<u8> {
        let Some((_, dataset)) = &self.dataset else {
            return std::fs::read(file).expect("the file, read back");
        };
        let name = format!("written-{:016x}", u64::from_be_bytes(random()));
        let snapshot = format!("{dataset}@{name}");
        ran("zfs", &["snapshot", &snapshot]);
        let read = std::fs::read(
            self.directory
                .join(".zfs/snapshot")
                .join(&name)
                .join(file.file_name().expect("a file's name")),
        );
        ran("zfs", &["destroy", &snapshot]);
        read.unwrap_or_else(|error| {
            panic!(
                "{}, as {snapshot} holds it: {}",
                file.display(),
                atomos_error::said(&error)
            )
        })
    }

    /// `to` made a copy of `from`: by a clone of its blocks on ZFS --
    /// `cp --reflink=always`, which fails rather than copies where it cannot
    /// clone -- and by a copy of its bytes elsewhere, or where [`COPIED`] is
    /// set.
    fn cloned(&self, from: &Path, to: &Path) {
        if self.dataset.is_some() && std::env::var_os(COPIED).is_none() {
            let out = command("cp")
                .arg("--reflink=always")
                .args([from, to])
                .stdin(Stdio::null())
                .output()
                .expect("cp runs");
            assert!(
                out.status.success(),
                "{} was not cloned: {}",
                from.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        } else {
            atomos_testkit::mode::copied(from, to).expect("the copy");
        }
    }

    /// The pool scrubbed, on a machine with ZFS, and held to have found no
    /// error: what OpenZFS says of it, or nothing elsewhere.
    fn scrubbed(&self) -> Option<String> {
        let (pool, _) = self.dataset.as_ref()?;
        ran("zpool", &["scrub", "-w", pool]);
        let status = ran("zpool", &["status", "-v", pool]);
        assert!(
            status.contains("errors: No known data errors"),
            "the scrub found errors:\n{status}"
        );
        Some(status)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Some((_, dataset)) = &self.dataset {
            // A failed test's dataset is destroyed too: what `zfs destroy`
            // says then cannot be held to more than that.
            let _ = command("zfs")
                .args(["destroy", "-r", dataset])
                .stdin(Stdio::null())
                .status();
        }
    }
}

/// What went wrong in a load, each said once: the first failures, which
/// stop every writer and reader.
#[derive(Default)]
struct Failures {
    /// Set by the first failure.
    stopped: AtomicBool,
    /// What failed, as it was said.
    said: Mutex<Vec<String>>,
}

impl Failures {
    /// `what` kept, and every writer and reader stopped.
    fn failed(&self, what: String) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Ok(mut said) = self.said.lock() {
            said.push(what);
        }
    }

    /// Whether to go on: until `until`, and no failure.
    fn going(&self, until: Instant) -> bool {
        !self.stopped.load(Ordering::SeqCst) && Instant::now() < until
    }

    /// Held to have failed nowhere.
    fn none(&self, load: &str) {
        let said = self.said.lock().map_or_default(|said| said.join("\n"));
        assert!(said.is_empty(), "{load} failed:\n{said}");
    }
}

/// The size of each small file of issue 19235's load: so that a write of a
/// few kilobytes is partial, its block read before it is written.
const SMALL: usize = 128 * 1024;

/// OpenZFS issue 19235 (open; reported on 2.4.4 and on Debian's 2.3.9
/// under 6.12): on an encrypted dataset, sixteen writers rewriting four
/// files of 128 KiB in place, four writers a file -- two of them as PHP's
/// `file_put_contents` does, truncated and one write of 512 B to 8 KiB, the
/// rest a write as long at a random place inside -- each write written
/// without an error, and each file read back whole; the pool's scrub finds
/// nothing. The defect ends a write with `EIO`, the pool keeping a
/// permanent error, or the kernel with a NULL dereference in
/// `arc_release`.
#[test]
fn small_files_rewritten_at_once_in_an_encrypted_dataset_are_written_without_an_error() {
    let place = Place::made(true, &[]);
    let files: Vec<PathBuf> = (0..4)
        .map(|file| place.directory().join(format!("cache{file}.css")))
        .collect();
    for file in &files {
        std::fs::write(file, vec![0_u8; SMALL]).expect("the file, before the writers");
    }
    place.synced();
    let failures = Failures::default();
    let writes = AtomicU64::new(0);
    let began = Instant::now();
    let until = began + lasting();
    std::thread::scope(|scope| {
        for writer in 0_u64..16 {
            let (failures, writes) = (&failures, &writes);
            let file = &files[usize::try_from(writer % 4).unwrap_or_default()];
            scope.spawn(move || {
                let mut state = writer;
                // Each file has two writers of each kind: writers 0 to 3
                // truncate, 4 to 7 write in place, and so on.
                let truncating = (writer / 4) % 2 == 0;
                while failures.going(until) {
                    let length = 512 + usize::try_from(split_mix(&mut state) % 7681).unwrap_or(0);
                    let mut content = format!("/*{}*/", split_mix(&mut state) >> 34).into_bytes();
                    content.resize(content.len() + length, b'x');
                    let place = if truncating {
                        0
                    } else {
                        split_mix(&mut state) % u64::try_from(SMALL - content.len()).unwrap_or(1)
                    };
                    let written = OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(truncating)
                        .open(file)
                        .and_then(|open| open.write_all_at(&content, place));
                    match written {
                        Ok(()) => {
                            // Ordering: Relaxed -- a count read once the threads are joined,
                            // which synchronises; it publishes no other data.
                            writes.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => failures.failed(format!(
                            "{} {} bytes at {place} ({}): {}",
                            file.display(),
                            content.len(),
                            if truncating { "truncated" } else { "in place" },
                            atomos_error::said(&error)
                        )),
                    }
                }
            });
        }
    });
    failures.none("a write");
    for file in &files {
        std::fs::read(file)
            .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
    }
    let scrubbed = place.scrubbed();
    // Ordering: Relaxed -- a count read once the threads are joined, which synchronises; it
    // publishes no other data.
    println!(
        "LOAD 19235 writes {} seconds {:.0}{}",
        writes.load(Ordering::Relaxed),
        began.elapsed().as_secs_f64(),
        scrubbed.map_or(String::new(), |_| " scrub clean".to_owned())
    );
}

/// A record of every dataset of atomos's (decision 0054): the block that is
/// cloned and then written in slices.
const RECORD: usize = 128 * 1024;

/// A slice of [`RECORD`] that one writer writes into each block.
const SLICE: usize = 4096;

/// How long the writers of a round of random writes write: as long as the
/// upstream reproducer's `fio` runs.
const RANDOM_ROUND: Duration = Duration::from_secs(4);

/// How many writes a writer of random writes makes between two `fsync`s,
/// as the upstream reproducer's `fio --fsync=40`.
const BETWEEN_SYNCS: u32 = 40;

/// OpenZFS issue 19739 (open; 2.4.4 and its master): a file of 64 MiB
/// (8 MiB in the control) cloned -- `cp --reflink=always`, a copy whose
/// blocks are the source's -- in a transaction group just begun, and at
/// once 32 writers into the clone; again and again, the rounds taking
/// turns between the two ways upstream reproduces it. In the one, as the
/// upstream test `block_cloning_concurrent_write`, each writer writes its
/// own 4 KiB of every block of 128 KiB, so that all 32 write into each block
/// together; in the other, as the issue's own reproducer, each writes its
/// 4 KiB of blocks chosen at random for four seconds, `fsync` after every
/// fortieth. After each round the clone as the pool wrote it -- read from a
/// snapshot, not from the buffers the writers wrote into -- holds in every
/// slice what its writer wrote last, in a slice nobody wrote what the source
/// holds, and the source is as it was; the pool's scrub at the end finds nothing. The defect corrupts the
/// list of a block's dirty records: the kernel ends with `list_add double
/// add` in `dbuf_dirty`, where it checks lists, and its memory is corrupted
/// where it does not. With [`COPIED`] set, the same rounds with a copy in
/// the place of the clone: what block cloning turned off is, as atomos
/// runs it (Q-510, as amended on 2026-12-24), and what it costs.
#[test]
fn writes_at_once_into_a_file_just_cloned_land_as_written() {
    let place = Place::made(true, &[]);
    let source = place.directory().join("source");
    let clone = place.directory().join("clone");
    let blocks = place.sized(512, 64);
    let original = seeded_bytes(19_739, blocks * RECORD);
    std::fs::write(&source, &original).expect("the source");
    place.synced();
    let writers = RECORD / SLICE;
    let mut rounds = 0_u64;
    let mut cloned = Duration::ZERO;
    let began = Instant::now();
    let until = began + lasting();
    while rounds < 2 || Instant::now() < until {
        let _ = std::fs::remove_file(&clone);
        place.synced();
        let cloning = Instant::now();
        place.cloned(&source, &clone);
        cloned += cloning.elapsed();
        let random = rounds % 2 == 1;
        let failures = Failures::default();
        let into = OpenOptions::new()
            .write(true)
            .open(&clone)
            .expect("the clone, to write");
        // Each writer's seed of what it wrote last into each block's slice
        // of its own, none where it wrote nothing.
        let last: Vec<Vec<Option<u64>>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..writers)
                .map(|writer| {
                    let (failures, into) = (&failures, &into);
                    scope.spawn(move || {
                        written_into_the_clone(into, (rounds, writer), blocks, random, failures)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("a writer"))
                .collect()
        });
        drop(into);
        failures.none("a write into the clone");
        let read = place.as_written(&clone);
        assert_eq!(
            read.len(),
            original.len(),
            "the clone's length, round {rounds}"
        );
        for (at, chunk) in read.chunks(SLICE).enumerate() {
            let expected = last[at % writers][at / writers].map_or_else(
                || original[at * SLICE..][..SLICE].to_vec(),
                |seed| seeded_bytes(seed, SLICE),
            );
            assert!(
                chunk == expected.as_slice(),
                "round {rounds} ({}): the clone's slice at {} is not what was written last",
                if random { "random" } else { "every block" },
                at * SLICE
            );
        }
        assert!(
            std::fs::read(&source).expect("the source, read back") == original,
            "round {rounds}: the source changed"
        );
        rounds += 1;
    }
    let scrubbed = place.scrubbed();
    println!(
        "LOAD 19739 rounds {rounds} seconds {:.0} {} {:.3} seconds{}",
        began.elapsed().as_secs_f64(),
        if std::env::var_os(COPIED).is_some() {
            "copying"
        } else {
            "cloning"
        },
        cloned.as_secs_f64(),
        scrubbed.map_or(String::new(), |_| " scrub clean".to_owned())
    );
}

/// What writer `writer` of round `round` writes into `into`, its slice of
/// each of `blocks` blocks: of every block in order, or, where `random`, of
/// blocks chosen at random for [`RANDOM_ROUND`], `fsync` after every
/// [`BETWEEN_SYNCS`]th. The seed of what it wrote last into each block,
/// none where it wrote nothing; a failure said to `failures`.
fn written_into_the_clone(
    into: &File,
    (round, writer): (u64, usize),
    blocks: usize,
    random: bool,
    failures: &Failures,
) -> Vec<Option<u64>> {
    let mut last = vec![None; blocks];
    let mut state = (round << 8) | writer as u64;
    let until = Instant::now() + RANDOM_ROUND;
    let mut made = 0_u32;
    let mut block = 0;
    while if random {
        failures.going(until)
    } else {
        block < blocks
    } {
        let target = if random {
            usize::try_from(split_mix(&mut state)).unwrap_or(0) % blocks
        } else {
            block
        };
        let seed = (round << 40) | ((writer as u64) << 32) | u64::from(made);
        let at = target * RECORD + writer * SLICE;
        if let Err(error) = into.write_all_at(&seeded_bytes(seed, SLICE), at as u64) {
            failures.failed(format!(
                "round {round}, at {at}: {}",
                atomos_error::said(&error)
            ));
            return last;
        }
        last[target] = Some(seed);
        made += 1;
        block += 1;
        if random
            && made.is_multiple_of(BETWEEN_SYNCS)
            && let Err(error) = into.sync_data()
        {
            failures.failed(format!(
                "round {round}, fsync: {}",
                atomos_error::said(&error)
            ));
            return last;
        }
    }
    last
}

/// The block size of the volumes the reports of issue 19643 read.
const VOLUME_BLOCK: usize = 16 * 1024;

/// OpenZFS issue 19643 (open; 2.4.4 under the AVX2 code of AES-GCM, which
/// 2.4.0 brought and every processor with VAES takes): an encrypted dataset
/// of blocks of 16 KiB, a file of 256 MiB on it (16 MiB in the control),
/// and twice as many readers
/// as the machine has processors, each reading 16 to 128 KiB at random
/// places; the dataset caches no data (`primarycache=metadata`), so that
/// every block comes from the disk and is decrypted on an interrupt thread,
/// as a backup reading a volume far larger than the cache reads it. Every
/// block read is what was written. The defect ended the kernel in
/// `gcm_decrypt_final`, a jump to address `0x10` or into a function's
/// padding.
#[test]
fn blocks_read_at_once_from_an_encrypted_dataset_are_what_was_written() {
    let block = VOLUME_BLOCK.to_string();
    let place = Place::made(
        true,
        &[("recordsize", block.as_str()), ("primarycache", "metadata")],
    );
    let file = place.directory().join("volume");
    let blocks = place.sized(16 * 1024, 1024);
    {
        let mut written = File::create(&file).expect("the file");
        for index in 0..blocks {
            written
                .write_all(&seeded_bytes(index as u64, VOLUME_BLOCK))
                .expect("a block written");
        }
        written.sync_all().expect("the file on the disk");
    }
    place.synced();
    let readers = std::thread::available_parallelism().map_or(2, |count| count.get() * 2);
    let failures = Failures::default();
    let bytes = AtomicU64::new(0);
    let began = Instant::now();
    let until = began + lasting();
    let read = File::open(&file).expect("the file, to read");
    std::thread::scope(|scope| {
        for reader in 0..readers {
            let (failures, bytes, read) = (&failures, &bytes, &read);
            scope.spawn(move || {
                let mut state = 19_643 + reader as u64;
                while failures.going(until) {
                    let first = usize::try_from(split_mix(&mut state)).unwrap_or(0) % blocks;
                    let count = (1 + usize::try_from(split_mix(&mut state) % 8).unwrap_or(0))
                        .min(blocks - first);
                    let mut buffer = vec![0_u8; count * VOLUME_BLOCK];
                    if let Err(error) =
                        read.read_exact_at(&mut buffer, (first * VOLUME_BLOCK) as u64)
                    {
                        failures.failed(format!(
                            "blocks {first} to {}: {}",
                            first + count,
                            atomos_error::said(&error)
                        ));
                        return;
                    }
                    for (offset, got) in buffer.chunks(VOLUME_BLOCK).enumerate() {
                        let index = first + offset;
                        if got != seeded_bytes(index as u64, VOLUME_BLOCK) {
                            failures.failed(format!("block {index} is not what was written"));
                            return;
                        }
                    }
                    // Ordering: Relaxed -- a count read once the threads are joined, which
                    // synchronises; it publishes no other data.
                    bytes.fetch_add(buffer.len() as u64, Ordering::Relaxed);
                }
            });
        }
    });
    failures.none("a read");
    // Ordering: Relaxed -- a count read once the threads are joined, which synchronises; it
    // publishes no other data.
    println!(
        "LOAD 19643 readers {readers} bytes {} seconds {:.0} gcm {}",
        bytes.load(Ordering::Relaxed),
        began.elapsed().as_secs_f64(),
        std::fs::read_to_string(GCM)
            .unwrap_or_else(|_| "none".to_owned())
            .trim()
    );
}

/// The implementation of AES-GCM OpenZFS had, given back to it when this
/// goes -- a measurement that failed half-way too -- where it had one.
struct GivenBack(String);

impl Drop for GivenBack {
    fn drop(&mut self) {
        if self.0 != "none" {
            // A measurement failing already: what the write says cannot be
            // held to more than that; one that ends well asserts it after.
            let _ = std::fs::write(GCM, &self.0);
        }
    }
}

/// The processor's time the kernel spent, in its own ticks: what
/// `/proc/stat`'s first line counts as `system`, `irq` and `softirq`, where
/// OpenZFS encrypts and decrypts.
fn kernel_ticks() -> u64 {
    std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|stat| {
            let line = stat.lines().next()?.to_owned();
            let fields: Vec<u64> = line
                .split_whitespace()
                .skip(1)
                .filter_map(|field| field.parse().ok())
                .collect();
            Some(fields.get(2)? + fields.get(5)? + fields.get(6)?)
        })
        .unwrap_or(0)
}

/// What OpenZFS says of AES-GCM: the implementations it has on this
/// processor that are worth a measurement -- the AVX2 code with VAES, the
/// AVX code and PCLMULQDQ alone -- and the one in use.
fn implementations() -> (Vec<String>, String) {
    let Ok(said) = std::fs::read_to_string(GCM) else {
        return (vec!["none".to_owned()], "none".to_owned());
    };
    let used = said
        .split_whitespace()
        .find(|word| word.starts_with('['))
        .map_or_default(|word| word.trim_matches(['[', ']']).to_owned());
    let measured = said
        .split_whitespace()
        .map(|word| word.trim_matches(['[', ']']))
        .filter(|word| ["avx2-vaes", "avx", "pclmulqdq"].contains(word))
        .map(str::to_owned)
        .collect();
    (measured, used)
}

/// How many MiB each measurement writes and reads back: a file the test
/// holds once in its memory, beside one piece read back, so that the
/// measurement stays within a login's share of the pooled machine's.
fn measured_mebibytes(place: &Place) -> usize {
    place.sized(256, 8)
}

/// What writing and reading back one file of [`measured_mebibytes`] in
/// `place` costs, in pieces of 1 MiB, the file written to the disk before it
/// is read: the wall-clock seconds and the kernel's ticks of each.
fn written_and_read_back(place: &Place) -> [(f64, u64); 2] {
    let file = place.directory().join("measured");
    let length = measured_mebibytes(place) * 1024 * 1024;
    let content = seeded_bytes(0x6c6d, length);
    let ticks = kernel_ticks();
    let began = Instant::now();
    {
        let mut written = File::create(&file).expect("the measured file");
        for piece in content.chunks(1024 * 1024) {
            written.write_all(piece).expect("a piece written");
        }
        written.sync_all().expect("the measured file on the disk");
    }
    place.synced();
    let writing = (
        began.elapsed().as_secs_f64(),
        kernel_ticks().saturating_sub(ticks),
    );
    let ticks = kernel_ticks();
    let began = Instant::now();
    let mut read = File::open(&file).expect("the measured file, opened");
    let mut piece = vec![0; 1024 * 1024];
    let mut same = true;
    for written in content.chunks(piece.len()) {
        read.read_exact(&mut piece[..written.len()])
            .expect("a piece read back");
        same &= &piece[..written.len()] == written;
    }
    let reading = (
        began.elapsed().as_secs_f64(),
        kernel_ticks().saturating_sub(ticks),
    );
    assert!(same, "the measured file read back is not what was written");
    std::fs::remove_file(&file).expect("the measured file removed");
    place.synced();
    [writing, reading]
}

/// What AES-GCM costs: for blocks of 4, 16 and 128 KiB, a dataset of each,
/// uncompressed and caching no data, so that every block written is
/// encrypted and every block read comes from the disk and is decrypted;
/// for each implementation OpenZFS has here, five times a file written and
/// read back, the wall-clock time and the kernel's processor time of each,
/// beside an unencrypted dataset of the same. Every file read back is what
/// was written, and OpenZFS is left with the implementation it had.
#[test]
fn encrypted_blocks_are_written_and_read_back_at_a_measured_cost() {
    let (measured_implementations, used) = implementations();
    let given_back = GivenBack(used.clone());
    for size in ["4K", "16K", "128K"] {
        let properties = [
            ("recordsize", size),
            ("compression", "off"),
            ("primarycache", "metadata"),
        ];
        let encrypted = Place::made(true, &properties);
        let plain = Place::made(false, &properties);
        let length = measured_mebibytes(&plain);
        let mut rows = vec![("unencrypted", &plain, "none".to_owned())];
        rows.extend(
            measured_implementations
                .iter()
                .map(|implementation| ("encrypted", &encrypted, implementation.clone())),
        );
        for (kind, place, implementation) in rows {
            if implementation != "none" {
                std::fs::write(GCM, &implementation).expect("the implementation chosen");
            }
            for round in 1..=5 {
                let [(write, write_ticks), (read, read_ticks)] = written_and_read_back(place);
                // Ordering: Relaxed -- a count read once the threads are joined, which
                // synchronises; it publishes no other data.
                println!(
                    "COST {size} {kind} {implementation} round {round} MiB {length} \
                     write_s {write:.3} write_ticks {write_ticks} read_s {read:.3} \
                     read_ticks {read_ticks}"
                );
            }
        }
    }
    drop(given_back);
    if used != "none" {
        assert!(
            std::fs::read_to_string(GCM).is_ok_and(|said| said.contains(&format!("[{used}]"))),
            "OpenZFS was not left with {used}"
        );
    }
}
