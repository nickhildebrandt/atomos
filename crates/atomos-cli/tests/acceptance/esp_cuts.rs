// SPDX-License-Identifier: Apache-2.0

//! The EFI System Partition cut before every write it receives (roadmap
//! M0.547, REQ-TEST-897; assurance-r5-2).
//!
//! **The count is the block layer's.** A machine runs from its disk with
//! every write recorded beside it ([`atomos_qemu::machine::Written::Recorded`]:
//! QEMU's `blklogwrites`) for a run's whole -- its first start, a version
//! pushed, the start the push ends in, and an orderly stop -- so that the
//! kernel's write-back after a writer returned is logged too, the writes a
//! timer after the writer's last word would only guess at. The disk as it
//! was before the run, laid entry by entry ([`atomos_qemu::write_log::Log`]),
//! is at each entry what a power cut right before it leaves: every write the
//! ESP receives is a cut, and none is drawn by a time.
//!
//! **What each cut is held to,** on the ESP read by atomos's own FAT code
//! ([`left_at_the_cut`]):
//! - its FAT reaches no cluster from two names and no free cluster from
//!   one, and no named file's chain disagrees with its length
//!   (`atomos_fat::check`) -- but where a name is one PID 1 forgets before
//!   the volume is mounted, by the same FAT code (decision 0067: a staged
//!   name of atomos's own directory or of the boot entries', a staged UKI
//!   or entry), or two names on one chain of the UKIs' directory or the
//!   entries' that PID 1's own rule leaves one of (`esp::forgotten`), which
//!   heals at the next start. What harms no
//!   reader stays allowed: clusters no name reaches, the volume marked
//!   held, the table's copies differing mid-write, the free count's hint,
//!   long-name pieces whose entry is gone;
//! - every file the run found and left is there under its name;
//! - every file holds a version it had: its bytes as the run found or left
//!   it, or as a flush of the run found them with nothing wrong on its path
//!   (the coordinator's ruling of 2026-12-30, 6) -- a flush that follows a
//!   write of the ESP with no write elsewhere on the disk between, as near
//!   as the log tells the ESP's own sync from another's, as a pool's on the
//!   same disk, and never a file without bytes the run did not find or
//!   leave so -- systemd's random seed alone held to its structure, as its
//!   bytes may be anything (ruling 4);
//! - every UKI is whole, one of the versions the run found or left, and
//!   one of them is there; a file of the UKIs' directory that holds one of
//!   them whole is a UKI staged under a name of its own.
//!
//! That is what a cut can break on FAT, whatever the writer: a rename's new
//! entry written before the file's length and first cluster, or over the
//! clusters the replaced file gave back (assurance-r5-2); a directory named
//! before its cluster is in the table; a write in place, cut between its
//! clusters.
//!
//! **The claim waits for its writers.** The QEMU claim that runs a
//! machine's update pass logged, judges every cut of its ESP so and starts
//! two drawn by the run's seed lands with the last writer it judges, in
//! 63-espwriter, never red and never with a list of excused files (the
//! coordinator's ruling of 2026-12-30, 1); until then it waits on the pin
//! `refs/lanes/esppowercut-espclaim`, and this module's tests hold the
//! oracle to logs of their own.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::ops::Range;
use std::os::unix::fs::FileExt as _;
use std::path::Path;

use atomos_boot_disk::esp;
use atomos_fat::check::{self, Damage, Finding, Volume};
use atomos_fat::medium::Source;
use atomos_fat::read::Reader;
use atomos_qemu::write_log::{Entry, Log, Request};

/// The ESP's files at one state, by path.
pub(crate) type Files = BTreeMap<String, Vec<u8>>;

/// The ESP's files and directories that did not read at one state, by
/// path, with why.
pub(crate) type Unreadable = BTreeMap<String, String>;

/// What a cut left wrong on the ESP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The ESP did not open as a FAT volume, or a file or directory of it
    /// did not read: its path, and why.
    Unread(String),
    /// Damage to its FAT of a kind no start heals: the finding, with the
    /// paths it names.
    Damaged {
        /// The finding, as the check says it.
        finding: String,
        /// The paths it names.
        paths: Vec<String>,
    },
    /// A file the run found and left, not there.
    Missing(String),
    /// A file emptied: no bytes under its name, where the run found or left
    /// it with some, and never without.
    Emptied(String),
    /// A UKI that is none of the versions the run found or left.
    Torn(String),
    /// No UKI the run found or left there whole.
    Unstartable,
    /// A file whose bytes are none it had: not as the run found it, nor as
    /// it left it, nor as a flush of the ESP's own found it with nothing
    /// wrong on its path.
    Mixed(String),
}

/// The bytes each file of the ESP had at a flush of the ESP's own where the
/// check found nothing on its path, by path -- some bytes, never none: what
/// a file may hold at a cut beside its found and left states.
pub(crate) type Versions = BTreeMap<String, Vec<Vec<u8>>>;

/// Bytes in memory as the FAT code reads a disk.
struct InMemory<'a>(&'a [u8]);

impl Source for InMemory<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.0.load(bytes, at)
    }
}

/// Whether PID 1 forgets the name at `path` on the ESP before the volume
/// is mounted, by atomos's own FAT code, keeping its clusters where another
/// name holds them (decision 0067): a staged name of atomos's own
/// directory or of the boot entries', a staged UKI, or an entry an install
/// staged.
fn forgotten_at_the_start(path: &str) -> bool {
    let Some((directory, name)) = path.rsplit_once('/') else {
        return false;
    };
    (directory.eq_ignore_ascii_case(esp::DIRECTORY) && esp::staged(name))
        || (directory.eq_ignore_ascii_case(esp::BOOT_IMAGES)
            && (esp::stray(name) || esp::staged_version(name).is_some()))
        || (directory.eq_ignore_ascii_case(esp::ENTRIES)
            && (esp::staged_in_entries(name) || esp::staged_entry(name)))
}

/// The directory of `path` where PID 1 repairs names on one chain
/// (`esp::forgotten`): the UKIs' or the boot entries'.
fn repaired_in(path: &str) -> Option<&'static str> {
    let (directory, _) = path.rsplit_once('/')?;
    [esp::BOOT_IMAGES, esp::ENTRIES]
        .into_iter()
        .find(|repaired| directory.eq_ignore_ascii_case(repaired))
}

/// Whether `path` is a UKI, under any name the update gives one or FAT's
/// alias of it: a `.efi` of the UKIs' directory, which is atomos's own and
/// holds its other files beside them (roadmap M8.32).
fn a_uki(path: &str) -> bool {
    among_the_ukis(path)
        && Path::new(path)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("efi"))
}

/// Whether `path` is in the UKIs' directory.
fn among_the_ukis(path: &str) -> bool {
    path.rsplit_once('/')
        .is_some_and(|(directory, _)| directory.eq_ignore_ascii_case(esp::BOOT_IMAGES))
}

/// The places a finding names.
fn places(finding: &Finding) -> Vec<check::Place> {
    match finding {
        Finding::Crossed { place, other, .. } => vec![*place, *other],
        Finding::StartOutside { place, .. }
        | Finding::Outside { place, .. }
        | Finding::Free { place, .. }
        | Finding::BadInChain { place, .. }
        | Finding::Looped { place, .. }
        | Finding::Longer { place, .. }
        | Finding::Shorter { place, .. }
        | Finding::DirectoryLong { place }
        | Finding::DirectoryTwice { place, .. }
        | Finding::Dots { place }
        | Finding::BadName { place, .. }
        | Finding::Duplicate { place, .. }
        | Finding::DirectorySized { place, .. }
        | Finding::SizeWithoutChain { place, .. }
        | Finding::Orphans { place, .. }
        | Finding::LabelPlace { place } => vec![*place],
        _ => Vec::new(),
    }
}

/// Whether a finding naming `paths` is one the next start heals: a name of
/// it PID 1 forgets, or two names of the UKIs' directory or the boot
/// entries' on one chain of which PID 1's own rule forgets all but one
/// (`esp::forgotten`, which leaves a set holding a name not atomos's as it
/// is).
fn healed_at_the_start(paths: &[String]) -> bool {
    match paths {
        [one, other] => {
            forgotten_at_the_start(one)
                || forgotten_at_the_start(other)
                || (repaired_in(one).is_some() && repaired_in(one) == repaired_in(other) && {
                    let names: Vec<String> = [one, other]
                        .iter()
                        .map(|path| path.rsplit('/').next().unwrap_or(path).to_owned())
                        .collect();
                    esp::forgotten(&names, &esp::Started::default()).len() == 1
                })
        }
        [one] => forgotten_at_the_start(one),
        _ => false,
    }
}

/// Whether the bytes of the file at `path` are not judged, its structure
/// alone: systemd's random seed, `bootctl`'s, which may say anything, under
/// its name or the one it is written beside (the coordinator's ruling of
/// 2026-12-30, 4).
fn content_unjudged(path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(directory, name)| {
        directory.eq_ignore_ascii_case("loader")
            && (name == "random-seed" || name.starts_with(".#bootctlrandom-seed"))
    })
}

/// The files of the ESP `bytes` hold, by path, but those PID 1 forgets;
/// and each that did not read, by its path, with why -- a file whose
/// length is past its chain, say, which a cut leaves where the entry was
/// written before the table.
///
/// # Errors
///
/// Why they do not open as a FAT volume.
pub(crate) fn files_the_start_keeps(bytes: &[u8]) -> Result<(Files, Unreadable), String> {
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let held = InMemory(bytes);
    let reader = Reader::open(&held, 0, length).map_err(|error| atomos_error::said(&error))?;
    let (mut files, mut unread) = (Files::new(), Unreadable::new());
    let mut seen = BTreeSet::new();
    let mut directories = vec![(String::new(), reader.root())];
    while let Some((path, directory)) = directories.pop() {
        // A directory reached twice is the check's to say; read once.
        if !seen.insert(directory) {
            continue;
        }
        let listed = match reader.listed(directory) {
            Ok(listed) => listed,
            Err(error) => {
                unread.insert(path, atomos_error::said(&error));
                continue;
            }
        };
        for listed in listed {
            if listed.entry.dot() || listed.entry.label() {
                continue;
            }
            let named = if path.is_empty() {
                listed.name()
            } else {
                format!("{path}/{}", listed.name())
            };
            if listed.entry.directory() {
                directories.push((named, reader.below(&listed)));
            } else if !forgotten_at_the_start(&named) {
                match reader.read(&listed) {
                    Ok(content) => {
                        files.insert(named, content);
                    }
                    Err(error) => {
                        unread.insert(named, atomos_error::said(&error));
                    }
                }
            }
        }
    }
    Ok((files, unread))
}

/// The files of an ESP a run found or left, every one read.
fn every_file_of(bytes: &[u8], which: &str) -> Files {
    match files_the_start_keeps(bytes) {
        Ok((files, unread)) if unread.is_empty() => files,
        Ok((_, unread)) => panic!("the ESP the run {which} does not read whole: {unread:?}"),
        Err(why) => panic!("the ESP the run {which} does not read: {why}"),
    }
}

/// The ESP `bytes` hold at a cut, held to the run's first state `first`,
/// its last `last` and the versions its flushes found (`flushed`): what it
/// left wrong, none where it is whole (the module's words).
pub(crate) fn left_at_the_cut(
    bytes: &[u8],
    (first, last): (&Files, &Files),
    flushed: &Versions,
) -> Vec<Fault> {
    let volume = Volume {
        at: 0,
        bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        first: None,
    };
    let report = match check::check(&InMemory(bytes), volume) {
        Ok(report) => report,
        Err(error) => return vec![Fault::Unread(atomos_error::said(&error))],
    };
    let mut faults = Vec::new();
    for finding in &report.findings {
        let harmless = matches!(
            finding.damage(),
            Damage::Lost | Damage::Unclean | Damage::Copies | Damage::Hint
        ) || matches!(finding, Finding::Orphans { .. });
        let paths: Vec<String> = places(finding)
            .into_iter()
            .map(|place| report.path(place))
            .collect();
        if !harmless && !healed_at_the_start(&paths) {
            faults.push(Fault::Damaged {
                finding: format!("{finding:?}"),
                paths,
            });
        }
    }
    let (files, unread) = match files_the_start_keeps(bytes) {
        Ok((files, unread)) => {
            faults.extend(
                unread
                    .iter()
                    .map(|(path, why)| Fault::Unread(format!("{path}: {why}"))),
            );
            (files, unread)
        }
        Err(why) => {
            faults.push(Fault::Unread(why));
            return faults;
        }
    };
    faults.extend(
        first
            .keys()
            .filter(|path| {
                last.contains_key(*path)
                    && !files.contains_key(*path)
                    && !unread.contains_key(*path)
            })
            .map(|path| Fault::Missing(path.clone())),
    );
    let ukis: Vec<&Vec<u8>> = first
        .iter()
        .chain(last)
        .filter(|(path, _)| a_uki(path))
        .map(|(_, bytes)| bytes)
        .collect();
    let mut startable = false;
    for (path, held) in &files {
        if a_uki(path) {
            if ukis.contains(&held) {
                startable = true;
            } else {
                faults.push(Fault::Torn(path.clone()));
            }
            continue;
        }
        // A UKI staged under a name of its own -- `atomos install
        // --beside`'s `UKI.NEW` -- holds one of the versions whole.
        let had = first.get(path) == Some(held)
            || last.get(path) == Some(held)
            || flushed
                .get(path)
                .is_some_and(|versions| versions.contains(held))
            || (among_the_ukis(path) && ukis.contains(&held));
        if had || content_unjudged(path) {
            continue;
        }
        faults.push(if held.is_empty() {
            Fault::Emptied(path.clone())
        } else {
            Fault::Mixed(path.clone())
        });
    }
    if !startable && !ukis.is_empty() {
        faults.push(Fault::Unstartable);
    }
    faults
}

/// What a run's cuts of the ESP found: which of the log's entries wrote it,
/// and what each cut that left a fault left.
#[derive(Debug, Default)]
pub(crate) struct Cuts {
    /// The log's entries that wrote the ESP, by their index.
    pub(crate) writes: Vec<usize>,
    /// Each cut that left a fault: the entry it fell before -- the log's
    /// length for the last state -- and its faults.
    pub(crate) faults: Vec<(usize, Vec<Fault>)>,
    /// Whether the run left a UKI none of those it found is: a version
    /// written.
    pub(crate) written: bool,
}

/// The ESP at `range` of the disk `before` -- as it was when its log
/// `logged` began -- cut before each entry that writes it, and at the end:
/// each state [`left_at_the_cut`] against the first, the last, and the
/// versions of its files each flush of the run found ([`sound_files`]).
pub(crate) fn every_cut_of_the_esp(before: &Path, range: &Range<u64>, logged: &Path) -> Cuts {
    let data = std::fs::File::open(logged).expect("the log opened");
    let log = Log::read(&data).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let length = usize::try_from(range.end - range.start).expect("an ESP in memory");
    let mut held = vec![0; length];
    std::fs::File::open(before)
        .and_then(|disk| disk.read_exact_at(&mut held, range.start))
        .expect("the ESP as the run found it");
    let first = every_file_of(&held, "found");
    let writes: Vec<usize> = (0..log.entries.len())
        .filter(|&index| touches(&log.entries[index], range))
        .collect();
    // The run laid whole first: its last state, and the versions of every
    // file but the UKIs -- which are held to their found and left states
    // alone -- at each point the log makes durable after a write of the
    // ESP with no write elsewhere on the disk between: a flush, a write
    // with Force Unit Access, the end. A point after another's write -- a
    // pool's on the same disk, which flushes every few seconds -- is no
    // sync of the ESP's, and what it finds there is no version.
    let durable: BTreeSet<usize> = log.points().iter().map(|point| point.entries).collect();
    let (mut last, mut flushed, mut since) = (held.clone(), Versions::new(), false);
    for index in 0..=log.entries.len() {
        if since && durable.contains(&index) {
            since = false;
            for (path, bytes) in sound_files(&last) {
                let versions = flushed.entry(path).or_default();
                if !versions.contains(&bytes) {
                    versions.push(bytes);
                }
            }
        }
        match log.entries.get(index) {
            Some(entry) if touches(entry, range) => {
                laid_on_the_esp(entry, &data, range, &mut last);
                since = true;
            }
            Some(entry) if on_the_disk(entry).is_some() => since = false,
            Some(_) | None => {}
        }
    }
    let last = every_file_of(&last, "left");
    let found: Vec<&Vec<u8>> = first
        .iter()
        .filter(|(path, _)| a_uki(path))
        .map(|(_, bytes)| bytes)
        .collect();
    let mut cuts = Cuts {
        writes: writes.clone(),
        faults: Vec::new(),
        written: last
            .iter()
            .any(|(path, bytes)| a_uki(path) && !found.contains(&bytes)),
    };
    for &index in &writes {
        let faults = left_at_the_cut(&held, (&first, &last), &flushed);
        if !faults.is_empty() {
            cuts.faults.push((index, faults));
        }
        laid_on_the_esp(&log.entries[index], &data, range, &mut held);
    }
    let faults = left_at_the_cut(&held, (&first, &last), &flushed);
    if !faults.is_empty() {
        cuts.faults.push((log.entries.len(), faults));
    }
    cuts
}

/// The files of the ESP `bytes` hold -- but the UKIs, those whose bytes are
/// not judged, and those of no bytes -- on whose path, the file and every
/// directory above it, the check finds nothing: what a flush leaves of them
/// is a version each had. A file of no bytes is what a rename leaves before
/// the file's own write-back, its entry at no cluster and no length, which
/// the check finds sound: emptied, not a version, unless the run found or
/// left it so ([`Fault::Emptied`]).
fn sound_files(bytes: &[u8]) -> Files {
    let volume = Volume {
        at: 0,
        bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        first: None,
    };
    let (Ok(report), Ok((files, _))) = (
        check::check(&InMemory(bytes), volume),
        files_the_start_keeps(bytes),
    ) else {
        return Files::new();
    };
    let named: BTreeSet<String> = report
        .findings
        .iter()
        .flat_map(places)
        .map(|place| report.path(place))
        .collect();
    files
        .into_iter()
        .filter(|(path, bytes)| {
            !a_uki(path)
                && !bytes.is_empty()
                && !content_unjudged(path)
                && !named.contains(path)
                && !path
                    .match_indices('/')
                    .any(|(at, _)| named.contains(&path[..at]))
        })
        .collect()
}

/// Each fault of `faults` once -- a finding of the check by its kind and
/// paths -- with how many cuts left it and the entry of the log the first
/// fell before, in the order they first came.
pub(crate) fn tallied(faults: &[(usize, Vec<Fault>)]) -> String {
    let mut tally: Vec<(String, usize, usize)> = Vec::new();
    for (entry, left) in faults {
        for fault in left {
            let said = match fault {
                Fault::Damaged { finding, paths } => format!(
                    "{} {paths:?}",
                    finding.split([' ', '(']).next().unwrap_or(finding)
                ),
                other => format!("{other:?}"),
            };
            match tally.iter_mut().find(|(known, ..)| *known == said) {
                Some((_, cuts, _)) => *cuts += 1,
                None => tally.push((said, 1, *entry)),
            }
        }
    }
    tally
        .iter()
        .fold(String::new(), |mut told, (said, cuts, first)| {
            // Writing to a String cannot fail.
            let _ = writeln!(told, "{said}: {cuts} cuts, the first before entry {first}");
            told
        })
}

/// The disk's bytes `entry` writes or discards, where it does: its first
/// byte and how many.
fn on_the_disk(entry: &Entry) -> Option<(u64, u64)> {
    match entry.request {
        Request::Write { offset, length, .. } | Request::Discard { offset, length } => {
            Some((offset, length))
        }
        Request::Nothing | Request::Mark(_) => None,
    }
}

/// Whether `entry` writes or discards a byte of the ESP at `range`.
fn touches(entry: &Entry, range: &Range<u64>) -> bool {
    // The reader bounded every entry's end within 64-bit bytes.
    on_the_disk(entry).is_some_and(|(at, bytes)| at < range.end && at + bytes > range.start)
}

/// The part of `entry` -- a write's data in the log `data` -- that lies on
/// the ESP at `range`, laid onto `esp`, the ESP's bytes: a write's bytes, a
/// discard's zeroes.
fn laid_on_the_esp(entry: &Entry, data: &std::fs::File, range: &Range<u64>, esp: &mut [u8]) {
    let Some((at, bytes)) = on_the_disk(entry).filter(|_| touches(entry, range)) else {
        return;
    };
    let (start, end) = (at.max(range.start), (at + bytes).min(range.end));
    let within = |at: u64| usize::try_from(at - range.start).expect("within the ESP");
    let into = &mut esp[within(start)..within(end)];
    match entry.request {
        Request::Write { data: from, .. } => data
            .read_exact_at(into, from + (start - at))
            .expect("the write's data in the log"),
        Request::Discard { .. } => into.fill(0),
        Request::Nothing | Request::Mark(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use atomos_fat::boot::{Kind as Fat, Sector};
    use atomos_fat::medium::{Medium, Source};
    use atomos_fat::write::{self, File, Format, Layout, Room};

    use super::{Fault, Files, Versions, left_at_the_cut, tallied};

    /// A UKI of the version before, and one of the version after.
    const OLD: &[u8] = b"MZ the version before";
    const NEW: &[u8] = b"MZ the version after, longer";

    /// The UKIs' names, as a build gives them, in atomos's own directory.
    const BEFORE: &str = "EFI/atomos/atomos_20261230t1100z.efi";
    const AFTER: &str = "EFI/atomos/atomos_20261230t1200z.efi";

    /// The alias atomos's FAT writer gives `key`, a long name of small
    /// letters, in a directory with no other of its stem.
    const KEY: &[u8; 11] = b"KEY~1      ";

    /// An ESP of `files`, FAT16 in 512-byte clusters.
    fn esp(files: &[(&str, &[u8])]) -> Vec<u8> {
        esp_as(files, (Fat::Fat16, 8400))
    }

    /// An ESP of `files` of the kind and the sectors `as_laid` says, in
    /// 512-byte clusters: FAT32, which atomos's editor writes, takes
    /// 65,525 clusters at the least.
    fn esp_as(files: &[(&str, &[u8])], (kind, sectors): (Fat, u32)) -> Vec<u8> {
        let files: Vec<File<'_>> = files
            .iter()
            .map(|&(path, contents)| File { path, contents })
            .collect();
        write::write(
            &files,
            Layout {
                hidden: 2048,
                sectors,
                sector: Sector::Bytes512,
            },
            &Format {
                kind: Some(kind),
                cluster: Some(512),
                label: *b"NO NAME    ",
                serial: 1,
                room: Room::Whole,
            },
        )
        .expect("written")
        .laid()
        .expect("in memory")
    }

    /// The files of `bytes`, every one read.
    fn of(bytes: &[u8]) -> Files {
        super::every_file_of(bytes, "made")
    }

    /// Where the first directory entry whose short name is `short` lies in
    /// `bytes`.
    fn entry_of(bytes: &[u8], short: &[u8; 11]) -> usize {
        bytes
            .chunks(32)
            .position(|entry| entry.get(..11) == Some(short.as_slice()))
            .map(|index| index * 32)
            .expect("the entry")
    }

    /// Where the last directory entry whose short name is `short` lies in
    /// `bytes`: in a directory deeper than another of the same alias, which
    /// the writer lays after it.
    fn last_entry_of(bytes: &[u8], short: &[u8; 11]) -> usize {
        bytes
            .chunks(32)
            .rposition(|entry| entry.get(..11) == Some(short.as_slice()))
            .map(|index| index * 32)
            .expect("the entry")
    }

    /// The first cluster the entry at `at` of `bytes` names, FAT16's.
    fn first_cluster(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([bytes[at + 26], bytes[at + 27]])
    }

    /// Verifies: REQ-TEST-897. Technique: equivalence partitioning -- an
    /// ESP as a run found it, as it left it, and states between that a
    /// rename leaves. Oracle: specification -- a state that holds every
    /// file of either, whole, and a UKI of either version, is no fault.
    #[test]
    fn an_esp_as_it_was_or_became_is_whole_at_its_cut() {
        let first = esp(&[(BEFORE, OLD), ("EFI/atomos/machine.id", b"0123\n")]);
        let last = esp(&[
            (BEFORE, OLD),
            (AFTER, NEW),
            ("EFI/atomos/machine.id", b"0123\n"),
        ]);
        let (found, left) = (of(&first), of(&last));
        assert_eq!(
            left_at_the_cut(&first, (&found, &left), &Versions::new()),
            []
        );
        assert_eq!(
            left_at_the_cut(&last, (&found, &left), &Versions::new()),
            []
        );
        // A UKI staged, half written, a staged name of atomos's own
        // directory at no bytes, and an entry staged by its name of its own
        // and by an install: PID 1 forgets each.
        let staged = esp(&[
            (BEFORE, OLD),
            ("EFI/atomos/20261230t1200z.new", b"MZ the ver"),
            ("EFI/atomos/atomos-staging-0123", b""),
            ("EFI/atomos/machine.id", b"0123\n"),
            ("loader/entries/atomos-staging-4567", b"title atomos"),
            ("loader/entries/SYSTEM.NEW", b"title"),
        ]);
        assert_eq!(
            left_at_the_cut(&staged, (&found, &left), &Versions::new()),
            []
        );
        // A UKI an install staged under its name of its own: whole, one of
        // the versions; cut short, a mix.
        let install = |uki: &[u8]| {
            esp(&[
                (BEFORE, OLD),
                ("EFI/atomos/UKI.NEW", uki),
                ("EFI/atomos/machine.id", b"0123\n"),
            ])
        };
        assert_eq!(
            left_at_the_cut(&install(NEW), (&found, &left), &Versions::new()),
            []
        );
        assert_eq!(
            left_at_the_cut(&install(&NEW[..10]), (&found, &left), &Versions::new()),
            [Fault::Mixed("EFI/atomos/UKI.NEW".to_owned())]
        );
    }

    /// Verifies: REQ-TEST-897. Technique: fault injection -- the states a
    /// rename on FAT leaves where its file is not synced under its new name
    /// (assurance-r5-2): the entry at no bytes and no cluster; the entry
    /// over a cluster the table says is free; a UKI cut short; a file the
    /// run never changed, changed; a file gone; no FAT at all. Oracle:
    /// specification -- each a fault of its kind, naming its path.
    #[test]
    fn a_cut_that_leaves_a_name_empty_or_over_free_clusters_is_a_fault() {
        let first = esp(&[
            (BEFORE, OLD),
            ("EFI/atomos/key", b"the key"),
            ("EFI/atomos/kept", b"kept"),
        ]);
        let last = esp(&[
            (AFTER, NEW),
            ("EFI/atomos/key", b"the next key"),
            ("EFI/atomos/kept", b"kept"),
        ]);
        let (found, left) = (of(&first), of(&last));

        // The key's entry at no bytes and no cluster: what a rename writes
        // before the file's own write-back.
        let mut emptied = last.clone();
        let at = entry_of(&emptied, KEY);
        emptied[at + 26..at + 32].fill(0);
        assert_eq!(
            left_at_the_cut(&emptied, (&found, &left), &Versions::new()),
            [Fault::Emptied("EFI/atomos/key".to_owned())]
        );

        // The key's cluster given back in the table while its entry still
        // names it: a name over a free cluster.
        let mut freed = last.clone();
        let cluster = first_cluster(&freed, entry_of(&freed, KEY));
        // FAT16's first table, after the reserved sectors: two bytes an
        // entry.
        let table = 512 * usize::from(u16::from_le_bytes([freed[14], freed[15]]));
        let place = table + 2 * usize::from(cluster);
        freed[place..place + 2].fill(0);
        let faults = left_at_the_cut(&freed, (&found, &left), &Versions::new());
        assert!(
            faults.iter().any(|fault| matches!(
                fault,
                Fault::Damaged { paths, .. } if paths == &["EFI/atomos/key"]
            )),
            "{faults:?}"
        );

        // The key's length past its chain, as an entry written before the
        // table leaves a file that grew: it does not read, and is named.
        let mut longer = last.clone();
        let at = entry_of(&longer, KEY);
        longer[at + 28..at + 32].copy_from_slice(&5000u32.to_le_bytes());
        let faults = left_at_the_cut(&longer, (&found, &left), &Versions::new());
        assert!(
            faults.iter().any(
                |fault| matches!(fault, Fault::Unread(why) if why.starts_with("EFI/atomos/key: "))
            ),
            "{faults:?}"
        );
        assert!(
            !faults
                .iter()
                .any(|fault| matches!(fault, Fault::Missing(_))),
            "{faults:?}"
        );

        // The UKI's length cut short: none of the versions, and none other
        // there to start.
        let mut torn = last.clone();
        let at = entry_of(&torn, b"ATOMOS~1EFI");
        torn[at + 28] = 5;
        let faults = left_at_the_cut(&torn, (&found, &left), &Versions::new());
        assert!(
            faults.contains(&Fault::Torn(AFTER.to_owned())),
            "{faults:?}"
        );
        assert!(faults.contains(&Fault::Unstartable), "{faults:?}");

        // A file the run left as it found it, written in place: bytes it
        // never had; and one gone.
        let changed = esp(&[(AFTER, NEW), ("EFI/atomos/kept", b"KEPT")]);
        assert_eq!(
            left_at_the_cut(&changed, (&found, &left), &Versions::new()),
            [
                Fault::Missing("EFI/atomos/key".to_owned()),
                Fault::Mixed("EFI/atomos/kept".to_owned())
            ]
        );

        // No FAT volume at all.
        assert!(matches!(
            left_at_the_cut(&[0; 4096], (&found, &left), &Versions::new()).first(),
            Some(Fault::Damaged { .. } | Fault::Unread(_))
        ));
    }

    /// Verifies: REQ-TEST-897. Technique: fault injection -- one chain under
    /// two names. Oracle: specification -- decision 0067: a name PID 1
    /// forgets before the volume is mounted heals it; two names of a
    /// writer's own do not.
    #[test]
    fn a_chain_under_two_names_is_a_fault_but_where_the_start_forgets_one() {
        let shared = |other: &str, short: &[u8; 11]| {
            let mut bytes = esp(&[("EFI/atomos/key", b"the key"), (other, b"the key")]);
            let key = first_cluster(&bytes, entry_of(&bytes, KEY));
            // In the key's directory: not the alias the directory has in
            // its parent.
            let at = last_entry_of(&bytes, short);
            bytes[at + 26..at + 28].copy_from_slice(&key.to_le_bytes());
            bytes
        };
        let none = Files::new();
        let healed = shared("EFI/atomos/atomos-staging-01", b"ATOMOS~1   ");
        let faults = left_at_the_cut(&healed, (&none, &none), &Versions::new());
        assert!(
            !faults
                .iter()
                .any(|fault| matches!(fault, Fault::Damaged { .. })),
            "{faults:?}"
        );
        let own = shared("EFI/atomos/brake-key-01", b"BRAKEK~1   ");
        let faults = left_at_the_cut(&own, (&none, &none), &Versions::new());
        assert!(
            faults
                .iter()
                .any(|fault| matches!(fault, Fault::Damaged { paths, .. } if paths.len() == 2)),
            "{faults:?}"
        );
    }

    /// Verifies: REQ-TEST-897. Technique: equivalence partitioning -- one
    /// finding at two cuts on other clusters, and another. Oracle:
    /// specification -- each said once, by its kind and paths, with its
    /// cuts and the first.
    #[test]
    fn a_fault_left_by_many_cuts_is_said_once_with_its_cuts_and_the_first() {
        let free = |after: u32| Fault::Damaged {
            finding: format!("Free {{ place: 3, after: {after} }}"),
            paths: vec!["EFI/atomos/key".to_owned()],
        };
        let faults = [
            (7, vec![free(9)]),
            (
                8,
                vec![free(10), Fault::Emptied("EFI/atomos/key".to_owned())],
            ),
        ];
        assert_eq!(
            tallied(&faults),
            "Free [\"EFI/atomos/key\"]: 2 cuts, the first before entry 7\n\
             Emptied(\"EFI/atomos/key\"): 1 cuts, the first before entry 8\n"
        );
    }

    /// Where the ESP lies on the disks of the tests that cut it by a log of
    /// their own: past a disk's first sectors, so that a write may run
    /// across its start.
    const ESP_AT: u64 = 4096;

    /// A disk of `esp`, sectors before and after it.
    fn disk_of(esp: &[u8]) -> Vec<u8> {
        let mut disk = vec![0; usize::try_from(ESP_AT).expect("small")];
        disk.extend(esp);
        disk.resize(disk.len() + 4096, 0);
        disk
    }

    /// An entry of a log as QEMU writes one: its first sector, its sectors,
    /// its flags (1 a flush, 4 a discard) and the data of a write.
    type Logged = (u64, u64, u64, Vec<u8>);

    /// A disk written through atomos's own FAT editor, each of its writes
    /// recorded as the block layer would log it -- the whole sectors it
    /// touched, as they hold once written -- and each of its syncs as a
    /// flush.
    struct EspWrites {
        disk: std::cell::RefCell<Vec<u8>>,
        logged: std::cell::RefCell<Vec<Logged>>,
    }

    impl Source for EspWrites {
        fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
            self.disk.borrow().as_slice().load(bytes, at)
        }
    }

    impl Medium for EspWrites {
        fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
            let mut disk = self.disk.borrow_mut();
            let start = usize::try_from(at).expect("small");
            disk[start..start + bytes.len()].copy_from_slice(bytes);
            let first = at / 512;
            let end = (at + u64::try_from(bytes.len()).expect("small")).div_ceil(512);
            let data = disk[usize::try_from(first * 512).expect("small")
                ..usize::try_from(end * 512).expect("small")]
                .to_vec();
            self.logged.borrow_mut().push((first, end - first, 0, data));
            Ok(())
        }

        fn settled(&self) -> Result<(), std::io::Error> {
            self.logged.borrow_mut().push((0, 0, 1, Vec::new()));
            Ok(())
        }
    }

    /// `entries` as QEMU's `blklogwrites` writes them, in sectors of 512
    /// bytes.
    fn recorded_log(entries: &[Logged]) -> Vec<u8> {
        let mut log = Vec::new();
        let count = u64::try_from(entries.len()).expect("small");
        for word in [
            atomos_qemu::write_log::MAGIC,
            atomos_qemu::write_log::VERSION,
            count,
        ] {
            log.extend(word.to_le_bytes());
        }
        log.extend(512_u32.to_le_bytes());
        log.resize(512, 0);
        for (first, sectors, flags, data) in entries {
            for word in [*first, *sectors, *flags, 0] {
                log.extend(word.to_le_bytes());
            }
            log.resize(log.len().next_multiple_of(512), 0);
            log.extend(data);
        }
        log
    }

    /// Every cut of the ESP of `disk` -- [`disk_of`] one -- by a log of
    /// `entries`, judged as a run's are.
    fn cut_by_its_log(disk: &[u8], esp: usize, entries: &[Logged]) -> super::Cuts {
        let directory = tempfile::tempdir().expect("a directory");
        let (before, log) = (
            directory.path().join("before.raw"),
            directory.path().join("before.raw.writes"),
        );
        std::fs::write(&before, disk).expect("the disk");
        std::fs::write(&log, recorded_log(entries)).expect("the log");
        let length = u64::try_from(esp).expect("small");
        super::every_cut_of_the_esp(&before, &(ESP_AT..ESP_AT + length), &log)
    }

    /// The sector the bytes `wanted` begin at on `disk`, the first such.
    fn located_bytes(disk: &[u8], wanted: &[u8]) -> u64 {
        let at = disk
            .windows(wanted.len())
            .position(|window| window == wanted)
            .expect("the bytes on the disk");
        assert_eq!(at % 512, 0, "a sector's start");
        u64::try_from(at / 512).expect("small")
    }

    /// Verifies: REQ-TEST-897. Technique: state-transition -- a UKI staged
    /// and renamed by atomos's own ordered FAT editor, logged write by
    /// write, with writes across the ESP's start and end, a discard and
    /// flushes. Oracle: specification -- decision 0067's order leaves no
    /// cut faulty, and every write of the ESP is a cut.
    #[test]
    fn a_file_staged_then_named_in_order_leaves_every_cut_whole() {
        let esp = esp_as(
            &[(BEFORE, OLD), ("EFI/atomos/key", b"the key")],
            (Fat::Fat32, 70_000),
        );
        let disk = disk_of(&esp);
        let end = ESP_AT + u64::try_from(esp.len()).expect("small");
        let sectors = |from: u64, count: u64| {
            disk[usize::try_from(from * 512).expect("small")
                ..usize::try_from((from + count) * 512).expect("small")]
                .to_vec()
        };
        let mut entries: Vec<Logged> = vec![
            // Across the ESP's start and its end, each as it was.
            (ESP_AT / 512 - 1, 2, 0, sectors(ESP_AT / 512 - 1, 2)),
            (end / 512 - 1, 2, 0, sectors(end / 512 - 1, 2)),
            // A discard of its last sectors, which nothing holds.
            (end / 512 - 8, 8, 4, Vec::new()),
            (0, 0, 1, Vec::new()),
        ];
        let writes = EspWrites {
            disk: std::cell::RefCell::new(disk.clone()),
            logged: std::cell::RefCell::new(Vec::new()),
        };
        let length = u64::try_from(esp.len()).expect("small");
        let mut editor =
            atomos_fat::edit::Editor::open(&writes, ESP_AT, length).expect("the ESP opened");
        // Staged as `atomos install --beside` stages one through this
        // editor, under an eight-and-three name (`install::beside`'s
        // `STAGED_UKI`).
        let staged = "EFI/atomos/UKI.NEW";
        editor.put(staged, NEW).expect("the UKI staged");
        editor.renamed(staged, AFTER, None).expect("the UKI named");
        drop(editor);
        entries.extend(writes.logged.take());
        entries.push((0, 0, 1, Vec::new()));
        let cuts = cut_by_its_log(&disk, esp.len(), &entries);
        assert!(cuts.written, "the newer UKI on the ESP");
        assert!(cuts.writes.len() >= 5, "{:?}", cuts.writes);
        assert!(cuts.writes.contains(&0) && cuts.writes.contains(&1));
        assert_eq!(cuts.faults, [], "{}", tallied(&cuts.faults));
    }

    /// Verifies: REQ-TEST-897. Technique: fault injection -- the breaker:
    /// a file rewritten in place, cluster by cluster, logged write by
    /// write. Oracle: specification -- the cut between its writes leaves it
    /// none of the versions it had, and only that cut.
    #[test]
    fn a_file_rewritten_in_place_is_a_mix_at_the_cut_between_its_writes() {
        let old = [[b'a'; 512], [b'b'; 512]].concat();
        let esp = esp(&[(BEFORE, OLD), ("EFI/atomos/key", old.as_slice())]);
        let disk = disk_of(&esp);
        let at = located_bytes(&disk, &old);
        let entries = [
            (at, 1, 0, vec![b'c'; 512]),
            (at + 1, 1, 0, vec![b'd'; 512]),
            (0, 0, 1, Vec::new()),
        ];
        let cuts = cut_by_its_log(&disk, esp.len(), &entries);
        assert_eq!(
            cuts.faults,
            [(1, vec![Fault::Mixed("EFI/atomos/key".to_owned())])]
        );
    }

    /// Verifies: REQ-TEST-897. Technique: state-transition -- a file of one
    /// sector written three times in place, with and without a flush after
    /// its second version. Oracle: specification -- the coordinator's
    /// ruling of 2026-12-30 (6): a version a flush found with nothing wrong
    /// on its path is one the file had; unflushed, it is not.
    #[test]
    fn a_version_a_flush_found_whole_is_one_the_file_had() {
        let esp = esp(&[(BEFORE, OLD), ("EFI/atomos/count", &[b'1'; 512])]);
        let disk = disk_of(&esp);
        let at = located_bytes(&disk, &[b'1'; 512]);
        let flushed = [
            (at, 1, 0, vec![b'2'; 512]),
            (0, 0, 1, Vec::new()),
            (at, 1, 0, vec![b'3'; 512]),
        ];
        assert_eq!(cut_by_its_log(&disk, esp.len(), &flushed).faults, []);
        let unflushed = [(at, 1, 0, vec![b'2'; 512]), (at, 1, 0, vec![b'3'; 512])];
        assert_eq!(
            cut_by_its_log(&disk, esp.len(), &unflushed).faults,
            [(1, vec![Fault::Mixed("EFI/atomos/count".to_owned())])]
        );
    }

    /// The writes that turn the ESP `from` into `to`, of [`disk_of`]'s
    /// disk: each sector that differs, in their order on the disk.
    fn written(from: &[u8], to: &[u8]) -> Vec<Logged> {
        from.chunks(512)
            .zip(to.chunks(512))
            .enumerate()
            .filter(|(_, (was, is))| was != is)
            .map(|(sector, (_, is))| {
                let sector = u64::try_from(sector).expect("small");
                (ESP_AT / 512 + sector, 1, 0, is.to_vec())
            })
            .collect()
    }

    /// A flush, as a log records one.
    fn flush() -> Logged {
        (0, 0, 1, Vec::new())
    }

    /// Verifies: REQ-TEST-897. Technique: fault injection -- assurance-r5's
    /// breaker: a file made by a rename, its directory synced -- the new
    /// name's entry at no cluster and no length, which the check finds
    /// sound -- and flushed, before the file's own write-back. Oracle:
    /// specification -- `Fault::Emptied`: a file of no bytes the run
    /// neither found nor left so is emptied, a flush or none.
    #[test]
    fn a_file_a_flush_found_named_before_its_write_back_is_emptied() {
        let left = esp(&[
            (BEFORE, OLD),
            ("EFI/atomos/kept", b"kept"),
            ("EFI/atomos/key", b"the key"),
        ]);
        // The rename's entry, before the file's write-back.
        let mut named = left.clone();
        let at = entry_of(&named, KEY);
        named[at + 26..at + 32].fill(0);
        // Before it, no such name: its entry and its long name's piece,
        // which lies before it, deleted.
        let mut found = named.clone();
        found[at] = 0xE5;
        found[at - 32] = 0xE5;
        let mut entries = written(&found, &named);
        entries.push(flush());
        let write_back = entries.len();
        entries.extend(written(&named, &left));
        entries.push(flush());
        let cuts = cut_by_its_log(&disk_of(&found), found.len(), &entries);
        assert!(
            cuts.faults.contains(&(
                write_back,
                vec![Fault::Emptied("EFI/atomos/key".to_owned())]
            )),
            "{}",
            tallied(&cuts.faults)
        );
    }

    /// Verifies: REQ-TEST-897. Technique: fault injection -- a flush that
    /// finds a file's new bytes where the file, or its directory, is named
    /// over a free cluster, and a later cut that holds those bytes on a
    /// sound volume. Oracle: specification -- the coordinator's ruling of
    /// 2026-12-30 (6): a version is what a flush found with nothing wrong
    /// on its path; these bytes are none.
    #[test]
    fn bytes_a_flush_found_on_a_damaged_path_are_no_version() {
        let found = esp(&[(BEFORE, OLD), ("EFI/atomos/key", b"the key")]);
        let place = found
            .windows(7)
            .position(|window| window == b"the key")
            .expect("the key's bytes");
        let mut changed = found.clone();
        changed[place..place + 7].copy_from_slice(b"THE KEY");
        // FAT16's first table, after the reserved sectors: two bytes an
        // entry.
        let table = 512 * usize::from(u16::from_le_bytes([found[14], found[15]]));
        for (what, short) in [("the key", KEY), ("its directory", b"ATOMOS~1   ")] {
            let cluster = first_cluster(&found, entry_of(&found, short));
            let mut freed = changed.clone();
            let entry = table + 2 * usize::from(cluster);
            freed[entry..entry + 2].fill(0);
            let mut entries = written(&found, &changed);
            entries.extend(written(&changed, &freed));
            entries.push(flush());
            entries.extend(written(&freed, &changed));
            let back = entries.len();
            entries.extend(written(&changed, &found));
            entries.push(flush());
            let cuts = cut_by_its_log(&disk_of(&found), found.len(), &entries);
            assert!(
                cuts.faults
                    .contains(&(back, vec![Fault::Mixed("EFI/atomos/key".to_owned())])),
                "{what} over a free cluster: {}",
                tallied(&cuts.faults)
            );
        }
    }

    /// Verifies: REQ-TEST-897. Technique: fault injection -- a file
    /// rewritten in place, cluster by cluster, a write elsewhere on the
    /// disk and a flush between its writes, as a pool's on the same disk
    /// lands; and the same flush right after the ESP's write. Oracle:
    /// specification -- the coordinator's decision on esppowercut's review
    /// 2 (3, a): a point after another's write is no sync of the ESP's, and
    /// what it finds is no version; the ESP's own is.
    #[test]
    fn a_flush_after_a_write_elsewhere_on_the_disk_finds_no_version() {
        let old = [[b'a'; 512], [b'b'; 512]].concat();
        let esp = esp(&[(BEFORE, OLD), ("EFI/atomos/key", old.as_slice())]);
        let disk = disk_of(&esp);
        let at = located_bytes(&disk, &old);
        // The disk's first sector, before the ESP: a pool's.
        let elsewhere = (0, 1, 0, vec![b'z'; 512]);
        let first = (at, 1, 0, vec![b'c'; 512]);
        let second = (at + 1, 1, 0, vec![b'd'; 512]);
        let theirs = [
            first.clone(),
            elsewhere.clone(),
            flush(),
            second.clone(),
            flush(),
        ];
        assert_eq!(
            cut_by_its_log(&disk, esp.len(), &theirs).faults,
            [(3, vec![Fault::Mixed("EFI/atomos/key".to_owned())])]
        );
        let own = [first, flush(), elsewhere, second, flush()];
        assert_eq!(cut_by_its_log(&disk, esp.len(), &own).faults, []);
    }

    /// The ESP of `files`, the entry of the last file whose short name
    /// begins with `other` pointed at the chain of the last whose begins
    /// with `one`: two names on one chain.
    fn crossed_in(files: &[(&str, &[u8])], one: &[u8], other: &[u8]) -> Vec<u8> {
        let mut bytes = esp(files);
        let last = |bytes: &[u8], start: &[u8]| {
            bytes
                .chunks(32)
                .rposition(|entry| entry.starts_with(start) && entry[11] & 0x0f != 0x0f)
                .map(|index| index * 32)
                .expect("the entry")
        };
        let kept = first_cluster(&bytes, last(&bytes, one));
        let at = last(&bytes, other);
        bytes[at + 26..at + 28].copy_from_slice(&kept.to_le_bytes());
        bytes
    }

    /// Verifies: REQ-TEST-897. Technique: equivalence partitioning -- two
    /// names on one chain of the boot entries' directory or the UKIs': a
    /// version's entry and its counted name, a version's UKI and the name
    /// the update renames one aside to, and a version's entry and a name
    /// not atomos's. Oracle: specification -- PID 1's own rule
    /// (`esp::forgotten`): the first two pairs it heals by forgetting one,
    /// the third it leaves as it is.
    #[test]
    fn two_names_on_one_chain_are_healed_only_as_pid_1_heals_them() {
        const ENTRY: &str = "loader/entries/atomos_20261230t1200z.conf";
        let damaged = |bytes: &[u8]| {
            let none = Files::new();
            left_at_the_cut(bytes, (&none, &none), &Versions::new())
                .into_iter()
                .filter(|fault| matches!(fault, Fault::Damaged { .. }))
                .collect::<Vec<_>>()
        };
        let counted = crossed_in(
            &[
                (ENTRY, b"title atomos"),
                (
                    "loader/entries/atomos_20261230t1200z+3-0.conf",
                    b"title atomos",
                ),
            ],
            b"ATOMOS~1",
            b"ATOMOS~2",
        );
        assert_eq!(damaged(&counted), []);
        let aside = crossed_in(
            &[(AFTER, NEW), ("EFI/atomos/20261230t1200z.doubled", NEW)],
            b"ATOMOS~1EFI",
            b"202612~1DOU",
        );
        assert_eq!(damaged(&aside), []);
        let foreign = crossed_in(
            &[
                (ENTRY, b"title atomos"),
                ("loader/entries/other.conf", b"other"),
            ],
            b"ATOMOS~1",
            b"OTHER~1",
        );
        assert!(
            damaged(&foreign)
                .iter()
                .any(|fault| matches!(fault, Fault::Damaged { paths, .. } if paths.len() == 2)),
            "{:?}",
            damaged(&foreign)
        );
    }

    /// Verifies: REQ-TEST-897. Technique: equivalence partitioning --
    /// systemd's random seed and a file beside it, each holding bytes it
    /// never had. Oracle: specification -- the coordinator's ruling of
    /// 2026-12-30 (4): the seed's bytes may be anything, so its structure
    /// alone is judged; the file beside it is a mix.
    #[test]
    fn systemd_s_random_seed_is_judged_by_its_structure_alone() {
        let first = esp(&[
            (BEFORE, OLD),
            ("loader/random-seed", &[1; 32]),
            ("loader/other", b"other"),
        ]);
        let found = of(&first);
        let cut = esp(&[
            (BEFORE, OLD),
            ("loader/random-seed", &[2; 32]),
            ("loader/other", b"OTHER"),
        ]);
        assert_eq!(
            left_at_the_cut(&cut, (&found, &found), &Versions::new()),
            [Fault::Mixed("loader/other".to_owned())]
        );
    }
}
