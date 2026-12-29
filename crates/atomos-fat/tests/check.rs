// SPDX-License-Identifier: Apache-2.0

//! The check: every volume the writer writes is found clean, and each kind
//! of damage, made by hand in a volume the writer wrote, is found and
//! named with its class (fatgen103's rules as the specification; Debian's
//! pinned `fsck.fat -n` as a black box beside it, in the oracle test).

use atomos_fat::boot::{Directory, FIRST_CLUSTER, Kind, Sector};
use atomos_fat::check::{self, Damage, Finding, Report, Volume};
use atomos_fat::read::Reader;
use atomos_fat::write::{self, File, Format, Layout};

/// Where the volumes begin on their disk, in its sectors.
const FIRST: u32 = 2048;

/// A tree with something of everything: a file of two clusters, nested
/// directories, long names, a file of no bytes.
const TREE: [(&str, usize); 6] = [
    ("README.TXT", 700),
    ("EFI/BOOT/BOOTX64.EFI", 1_500),
    ("EFI/Linux/atomos_20261209t0130z.efi", 1_100),
    ("EFI/Linux/atomos_20261210t0800z+3-0.efi", 600),
    ("EMPTY", 0),
    ("docs/Notes.txt", 10),
];

/// A format of `kind` at clusters of `cluster` bytes, labelled as `mkfs.fat`
/// labels a volume it names nothing.
fn format(kind: Kind, cluster: u32) -> Format {
    Format {
        kind: Some(kind),
        cluster: Some(cluster),
        label: *b"NO NAME    ",
        serial: 0x1234_5678,
    }
}

/// The sectors of a small volume of `kind` at clusters of a sector.
fn sectors_of(kind: Kind) -> u32 {
    match kind {
        Kind::Fat12 => 4_000,
        Kind::Fat16 => 4_400,
        Kind::Fat32 => 70_000,
    }
}

/// The contents of `TREE`'s file of `length` bytes, each its own.
fn contents(index: usize, length: usize) -> Vec<u8> {
    (0..length)
        .map(|at| u8::try_from((at + index * 7) % 251).expect("a byte"))
        .collect()
}

/// A small volume of `kind` holding `TREE`, laid out whole.
struct Image {
    bytes: Vec<u8>,
}

impl Image {
    fn of(kind: Kind) -> Self {
        Self::sized(kind, sectors_of(kind))
    }

    /// `TREE` on a volume of `kind` and `sectors` sectors of 512 bytes.
    fn sized(kind: Kind, sectors: u32) -> Self {
        Self::written(kind, sectors).expect("a volume")
    }

    /// The same, or the writer's refusal where those make no volume of that
    /// kind.
    fn written(kind: Kind, sectors: u32) -> Result<Self, write::Error> {
        let held: Vec<Vec<u8>> = TREE
            .iter()
            .enumerate()
            .map(|(index, (_, length))| contents(index, *length))
            .collect();
        let files: Vec<File<'_>> = TREE
            .iter()
            .zip(&held)
            .map(|((path, _), contents)| File { path, contents })
            .collect();
        let volume = write::write(
            &files,
            Layout {
                hidden: FIRST,
                sectors,
                sector: Sector::Bytes512,
            },
            &format(kind, 512),
        )?;
        Ok(Self {
            bytes: volume.laid().expect("in memory"),
        })
    }

    fn reader(&self) -> Reader<'_> {
        Reader::open(&self.bytes, 0, self.bytes.len() as u64).expect("readable")
    }

    fn kind(&self) -> Kind {
        self.reader().geometry().kind
    }

    /// Where the entry of `path` is, in bytes, and its first cluster.
    fn entry(&self, path: &str) -> (usize, u32) {
        let reader = self.reader();
        let (directories, name) = path.rsplit_once('/').unwrap_or(("", path));
        let directory = reader.directory(directories).expect("read").expect("there");
        let listed = reader
            .listed(directory)
            .expect("read")
            .into_iter()
            .find(|listed| listed.named(name))
            .expect("the entry");
        let at = match directory {
            Directory::Region { at, .. } => at + listed.index as u64 * 32,
            Directory::Chain(first) => {
                let chain = reader.chain(first, 1 << 16).expect("a chain");
                let per = reader.geometry().cluster as usize / 32;
                reader.geometry().cluster_at(chain[listed.index / per])
                    + (listed.index % per) as u64 * 32
            }
        };
        (usize::try_from(at).expect("small"), listed.entry.first())
    }

    /// The table's entry of `cluster`.
    fn table(&self, cluster: u32) -> u32 {
        let geometry = *self.reader().geometry();
        let (at, length) = geometry.kind.entry_at(cluster);
        let at = usize::try_from(geometry.table_at + at).expect("small");
        geometry.kind.entry(cluster, &self.bytes[at..at + length])
    }

    /// The table's entry of `cluster` set to `value`, in the copies
    /// `copies` names, counted from nought.
    fn set(&mut self, cluster: u32, value: u32, copies: std::ops::Range<u32>) {
        let geometry = *self.reader().geometry();
        for copy in copies {
            let at = usize::try_from(geometry.table_at + u64::from(copy) * geometry.table_bytes())
                .expect("small");
            let end = at + usize::try_from(geometry.table_bytes()).expect("small");
            geometry.kind.set(&mut self.bytes[at..end], cluster, value);
        }
    }

    /// The table's entry of `cluster` set in every copy.
    fn link(&mut self, cluster: u32, value: u32) {
        self.set(cluster, value, 0..2);
    }

    /// The entry at `at` pointed at `cluster` as its first.
    fn aim(&mut self, at: usize, cluster: u32) {
        let [low_0, low_1, high_0, high_1] = cluster.to_le_bytes();
        self.bytes[at + 20..at + 22].copy_from_slice(&[high_0, high_1]);
        self.bytes[at + 26..at + 28].copy_from_slice(&[low_0, low_1]);
    }

    /// The boot sector's byte `at` set to `value`, and its FAT32 copy's.
    fn boot(&mut self, at: usize, value: u8) {
        self.bytes[at] = value;
        if self.kind() == Kind::Fat32 {
            self.bytes[6 * 512 + at] = value;
        }
    }

    /// A free cluster, past every one in use.
    fn free(&self) -> u32 {
        let clusters = self.reader().geometry().clusters;
        (FIRST_CLUSTER..clusters + FIRST_CLUSTER)
            .rev()
            .find(|cluster| self.table(*cluster) == 0)
            .expect("a free cluster")
    }

    fn checked(&self) -> Report {
        check::check(
            &self.bytes,
            Volume {
                at: 0,
                bytes: self.bytes.len() as u64,
                first: Some(FIRST),
            },
        )
        .expect("read")
    }
}

/// That `report` holds a finding `wanted` matches, of `damage`.
fn found(report: &Report, damage: Damage, wanted: impl Fn(&Finding) -> bool) {
    assert!(
        report
            .findings
            .iter()
            .any(|finding| wanted(finding) && finding.damage() == damage),
        "{:?} wanted, of {damage:?}: {:#?}",
        damage.word(),
        report.findings
    );
}

const KINDS: [Kind; 3] = [Kind::Fat12, Kind::Fat16, Kind::Fat32];

/// A case of damage the oracle is asked about: its name, and how it is made.
type Damaging = (&'static str, fn(&mut Image));

/// Verifies: REQ-BOOT-241, REQ-BOOT-242, REQ-BOOT-243. Technique: partition. Oracle: relation.
#[test]
fn every_volume_the_writer_writes_is_clean_and_reads_back_as_written() {
    // Requirement: what the writer writes, the check finds clean and the
    // reader reads back (D-20261223-0355: one implementation, every part
    // of it holding the others to fatgen103). Oracle: fatgen103's rules,
    // which the check states, and the tree as it was given.
    for kind in KINDS {
        let image = Image::of(kind);
        assert_eq!(image.kind(), kind);
        let report = image.checked();
        assert!(report.clean(), "{kind:?}: {:#?}", report.findings);
        let mut files = image.reader().files().expect("every file");
        files.sort();
        let mut wanted: Vec<(String, Vec<u8>)> = TREE
            .iter()
            .enumerate()
            .map(|(index, (path, length))| ((*path).to_owned(), contents(index, *length)))
            .collect();
        wanted.sort();
        assert_eq!(files, wanted, "{kind:?}");
    }
}

/// Verifies: REQ-BOOT-241, REQ-BOOT-243. Technique: partition. Oracle: invariant.
#[test]
fn an_esp_as_atomos_writes_it_is_clean_in_either_sector_size() {
    // The ESP's format, read where it was written, never laid out whole.
    for (sector, sectors) in [(Sector::Bytes512, 1 << 21), (Sector::Bytes4096, 1 << 18)] {
        let volume = write::write(
            &[
                File {
                    path: "EFI/BOOT/BOOTX64.EFI",
                    contents: &[0x4D; 5_000],
                },
                File {
                    path: "EFI/Linux/atomos_20261209t0130z.efi",
                    contents: &[0x5A; 9_000],
                },
            ],
            Layout {
                hidden: FIRST,
                sectors,
                sector,
            },
            &Format::ESP,
        )
        .expect("an ESP");
        let report = check::check(
            &volume,
            Volume {
                at: 0,
                bytes: volume.bytes,
                first: Some(FIRST),
            },
        )
        .expect("read");
        assert!(report.clean(), "{sector:?}: {:#?}", report.findings);
        assert_eq!(
            report.geometry.map(|geometry| geometry.kind),
            Some(Kind::Fat32)
        );
    }
}

/// Verifies: REQ-BOOT-241, REQ-BOOT-242, REQ-BOOT-243. Technique: boundary. Oracle: specification.
#[test]
fn the_kind_switches_where_fatgen103_counts_and_nowhere_else() {
    // Boundary: 4,084 and 4,085 clusters, 65,524 and 65,525. Oracle:
    // fatgen103's "FAT Type Determination". Each count is written as the
    // kind it is, refused as the kind it is not, and read back as its kind.
    for (below, above, lower, upper, around) in [
        (4_084u32, 4_085u32, Kind::Fat12, Kind::Fat16, 4_000..4_300),
        (65_524, 65_525, Kind::Fat16, Kind::Fat32, 65_900..66_700),
    ] {
        let mut seen = (false, false);
        for sectors in around {
            let layout = Layout {
                hidden: 0,
                sectors,
                sector: Sector::Bytes512,
            };
            for kind in [lower, upper] {
                match write::write(&[], layout, &format(kind, 512)) {
                    Ok(volume) => {
                        let reader = Reader::open(&volume, 0, volume.bytes).expect("readable");
                        let clusters = reader.geometry().clusters;
                        assert_eq!(reader.geometry().kind, kind, "{clusters}");
                        assert_eq!(Kind::of(clusters), kind);
                        seen.0 |= clusters == below;
                        seen.1 |= clusters == above;
                        let report = check::check(
                            &volume,
                            Volume {
                                at: 0,
                                bytes: volume.bytes,
                                first: Some(0),
                            },
                        )
                        .expect("read");
                        assert!(
                            report.clean(),
                            "{kind:?} {clusters}: {:#?}",
                            report.findings
                        );
                    }
                    Err(write::Error::Clusters { clusters, .. }) => {
                        assert_ne!(Kind::of(clusters), kind, "{clusters} refused as {kind:?}");
                    }
                    Err(other) => panic!("{}", atomos_error::said(&other)),
                }
            }
        }
        assert_eq!(seen, (true, true), "{below} and {above} were both written");
    }
}

/// Verifies: REQ-BOOT-243. Technique: partition. Oracle: specification.
#[test]
fn a_volume_not_let_go_is_unclean_and_a_disk_error_is_the_medium_s() {
    // D1: the state byte Linux sets (0x25 on FAT12 and FAT16, 0x41 on
    // FAT32) and FAT[1]'s clean-shutdown bit; FAT[1]'s hard-error bit.
    for kind in KINDS {
        let mut image = Image::of(kind);
        let state = if kind == Kind::Fat32 { 0x41 } else { 0x25 };
        image.bytes[state] |= 1;
        if kind == Kind::Fat32 {
            // And its copy, so that only the mark differs.
            image.bytes[6 * 512 + state] |= 1;
        }
        let report = image.checked();
        found(
            &report,
            Damage::Unclean,
            |finding| matches!(finding, Finding::Unclean(state) if state.held_for_writing),
        );
    }
    for (kind, clean, sound) in [
        (Kind::Fat16, 0x8000, 0x4000),
        (Kind::Fat32, 0x0800_0000, 0x0400_0000),
    ] {
        let mut image = Image::of(kind);
        let second = image.table(1);
        image.link(1, second & !clean & !sound);
        let report = image.checked();
        found(
            &report,
            Damage::Unclean,
            |finding| matches!(finding, Finding::Unclean(state) if state.shut_down_uncleanly),
        );
        found(&report, Damage::Medium, |finding| {
            *finding == Finding::DiskError
        });
    }
}

/// Verifies: REQ-BOOT-243. Technique: partition. Oracle: specification.
#[test]
fn each_broken_chain_is_found_and_named_with_its_file() {
    // D4, one finding per way a chain breaks, on each kind.
    for kind in KINDS {
        let base = Image::of(kind);
        let clusters = base.reader().geometry().clusters;
        let (_, readme) = base.entry("README.TXT");
        let second = match kind.link(base.table(readme), clusters) {
            atomos_fat::boot::Link::Next(next) => next,
            other => panic!("{other:?}"),
        };
        let named = |report: &Report, place: usize| report.path(place) == "README.TXT";

        // Back to its own first cluster.
        let mut image = Image::of(kind);
        image.link(second, readme);
        let report = image.checked();
        found(
            &report,
            Damage::Chain,
            |finding| matches!(finding, Finding::Looped { place, cluster } if named(&report, *place) && *cluster == readme),
        );

        // Through a free cluster.
        let mut image = Image::of(kind);
        image.link(readme, image.free());
        let report = image.checked();
        found(
            &report,
            Damage::Chain,
            |finding| matches!(finding, Finding::Free { place, .. } if named(&report, *place)),
        );

        // To a number past the volume's clusters.
        let mut image = Image::of(kind);
        image.link(readme, clusters + FIRST_CLUSTER + 1);
        let report = image.checked();
        found(
            &report,
            Damage::Chain,
            |finding| matches!(finding, Finding::Outside { place, value } if named(&report, *place) && *value == clusters + 3),
        );

        // Through a cluster marked bad: the medium's.
        let mut image = Image::of(kind);
        image.link(second, kind.bad());
        let report = image.checked();
        found(
            &report,
            Damage::Medium,
            |finding| matches!(finding, Finding::BadInChain { place, cluster } if named(&report, *place) && *cluster == second),
        );
        found(&report, Damage::Medium, |finding| {
            matches!(finding, Finding::Bad { clusters: 1 })
        });

        // Ended early, its second cluster left nobody's.
        let mut image = Image::of(kind);
        image.link(readme, kind.end());
        let report = image.checked();
        found(
            &report,
            Damage::Chain,
            |finding| matches!(finding, Finding::Shorter { place, clusters: 1, needed: 2 } if named(&report, *place)),
        );
        found(&report, Damage::Lost, |finding| {
            matches!(
                finding,
                Finding::Lost {
                    chains: 1,
                    clusters: 1
                }
            )
        });

        // Going on past its size.
        let mut image = Image::of(kind);
        let more = image.free();
        image.link(second, more);
        image.link(more, kind.end());
        let report = image.checked();
        found(
            &report,
            Damage::Chain,
            |finding| matches!(finding, Finding::Longer { place, clusters: 3, needed: 2 } if named(&report, *place)),
        );

        // An entry whose first cluster is none.
        let mut image = Image::of(kind);
        let (at, _) = image.entry("README.TXT");
        image.bytes[at + 26..at + 28].copy_from_slice(&1u16.to_le_bytes());
        let report = image.checked();
        found(&report, Damage::Chain, |finding| {
            matches!(finding, Finding::StartOutside { cluster: 1, .. })
        });
    }
}

/// Verifies: REQ-BOOT-243. Technique: partition. Oracle: specification.
#[test]
fn crossed_chains_lost_clusters_and_differing_copies_are_their_own_classes() {
    for kind in KINDS {
        // D3: the second file's entry pointed into the first's chain.
        let mut image = Image::of(kind);
        let (_, readme) = image.entry("README.TXT");
        let (at, _) = image.entry("EFI/BOOT/BOOTX64.EFI");
        let [low_0, low_1, high_0, high_1] = readme.to_le_bytes();
        image.bytes[at + 20..at + 22].copy_from_slice(&[high_0, high_1]);
        image.bytes[at + 26..at + 28].copy_from_slice(&[low_0, low_1]);
        let report = image.checked();
        found(
            &report,
            Damage::Crossed,
            |finding| matches!(finding, Finding::Crossed { cluster, .. } if *cluster == readme),
        );
        // Its own clusters nobody's now: D2.
        found(&report, Damage::Lost, |finding| {
            matches!(
                finding,
                Finding::Lost {
                    chains: 1,
                    clusters: 3
                }
            )
        });

        // D5: the second copy of the table alone changed.
        let mut image = Image::of(kind);
        let free = image.free();
        image.set(free, kind.end(), 1..2);
        let report = image.checked();
        found(
            &report,
            Damage::Copies,
            |finding| matches!(finding, Finding::Copies { copy: 1, entries: 1, first } if *first == free),
        );

        // The table's first entry not the media byte's.
        let mut image = Image::of(kind);
        let first = image.table(0);
        image.link(0, first & !0x0F);
        let report = image.checked();
        found(&report, Damage::TableHead, |finding| {
            matches!(finding, Finding::TableHead { entry: 0, .. })
        });
    }
}

/// Verifies: REQ-BOOT-243. Technique: partition. Oracle: specification.
#[test]
fn a_directory_s_entries_are_held_to_fatgen103_s_rules() {
    // D6, one finding per rule, on each kind.
    for kind in KINDS {
        // `..` pointing elsewhere than its parent.
        let mut image = Image::of(kind);
        let (_, linux) = image.entry("EFI/Linux");
        let at = usize::try_from(image.reader().geometry().cluster_at(linux)).expect("small");
        image.bytes[at + 32 + 26] ^= 0x01;
        let report = image.checked();
        found(
            &report,
            Damage::Directory,
            |finding| matches!(finding, Finding::Dots { place } if report.path(*place) == "EFI/Linux"),
        );

        // A short name of a character no short name has.
        let mut image = Image::of(kind);
        let (at, _) = image.entry("README.TXT");
        image.bytes[at + 1] = b'e';
        let report = image.checked();
        found(
            &report,
            Damage::Directory,
            |finding| matches!(finding, Finding::BadName { own, .. } if own == b"ReADME  TXT"),
        );

        // One name twice.
        let mut image = Image::of(kind);
        let (at, _) = image.entry("EMPTY");
        let (into, _) = image.entry("README.TXT");
        let empty: [u8; 32] = image.bytes[at..at + 32].try_into().expect("an entry");
        image.bytes[into..into + 32].copy_from_slice(&empty);
        let report = image.checked();
        found(
            &report,
            Damage::Directory,
            |finding| matches!(finding, Finding::Duplicate { name, .. } if name == "EMPTY"),
        );

        // A directory with a size, and a file of none with a cluster.
        let mut image = Image::of(kind);
        let (at, _) = image.entry("docs");
        image.bytes[at + 28] = 9;
        let (empty, _) = image.entry("EMPTY");
        image.bytes[empty + 26] = 5;
        let report = image.checked();
        found(&report, Damage::Directory, |finding| {
            matches!(finding, Finding::DirectorySized { size: 9, .. })
        });
        found(&report, Damage::Directory, |finding| {
            matches!(
                finding,
                Finding::SizeWithoutChain {
                    size: 0,
                    cluster: 5,
                    ..
                }
            )
        });

        // A long name's entry given back, its pieces left: orphans.
        let mut image = Image::of(kind);
        let (at, _) = image.entry("docs/Notes.txt");
        image.bytes[at] = 0xE5;
        let report = image.checked();
        found(
            &report,
            Damage::Directory,
            |finding| matches!(finding, Finding::Orphans { place, pieces: 1 } if report.path(*place) == "docs"),
        );

        // A directory reached from two entries.
        let mut image = Image::of(kind);
        let (_, boot) = image.entry("EFI/BOOT");
        let (at, _) = image.entry("docs");
        image.aim(at, boot);
        let report = image.checked();
        found(
            &report,
            Damage::Directory,
            |finding| matches!(finding, Finding::DirectoryTwice { cluster, .. } if *cluster == boot),
        );
    }
}

/// Verifies: REQ-BOOT-243. Technique: partition. Oracle: specification.
#[test]
fn a_directory_s_first_cluster_already_another_s_is_classed_by_whose_it_is() {
    // Decided when the directory is walked, whichever of two entries the
    // walk takes first: another directory's first cluster is a directory
    // reached twice (D6); a file's cluster, or one further along a
    // directory's chain, is chains crossing (D3).
    for kind in KINDS {
        // Two directories of the root, one first cluster.
        let mut image = Image::of(kind);
        let (_, efi) = image.entry("EFI");
        let (at, _) = image.entry("docs");
        image.aim(at, efi);
        let report = image.checked();
        found(
            &report,
            Damage::Directory,
            |finding| matches!(finding, Finding::DirectoryTwice { cluster, .. } if *cluster == efi),
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.damage() == Damage::Crossed),
            "{kind:?}: {:#?}",
            report.findings
        );
        // A directory whose first cluster is a file's, met before it.
        let mut image = Image::of(kind);
        let (_, readme) = image.entry("README.TXT");
        let (at, _) = image.entry("docs");
        image.aim(at, readme);
        let report = image.checked();
        found(
            &report,
            Damage::Crossed,
            |finding| matches!(finding, Finding::Crossed { place, cluster, .. } if *cluster == readme && report.path(*place) == "docs"),
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| matches!(finding, Finding::DirectoryTwice { .. })),
            "{kind:?}: {:#?}",
            report.findings
        );
        // A directory whose first cluster lies further along another's
        // chain of two: chains crossing, whichever of the two is walked
        // first -- `docs` before `EFI`, as the walk takes them, and the
        // other way.
        for (long, into) in [("docs", "EFI"), ("EFI", "docs")] {
            let mut image = Image::of(kind);
            let (_, first) = image.entry(long);
            let second = image.free();
            image.link(first, second);
            image.link(second, kind.end());
            let (at, _) = image.entry(into);
            image.aim(at, second);
            let report = image.checked();
            found(
                &report,
                Damage::Crossed,
                |finding| matches!(finding, Finding::Crossed { cluster, .. } if *cluster == second),
            );
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|finding| matches!(finding, Finding::DirectoryTwice { .. })),
                "{kind:?}, {into} into {long}: {:#?}",
                report.findings
            );
        }
    }
}

/// Verifies: REQ-BOOT-242, REQ-BOOT-243. Technique: decision-table. Oracle: specification.
#[test]
fn where_fat32_s_mirroring_is_off_the_table_in_use_alone_is_read_and_checked() {
    let mut image = Image::of(Kind::Fat32);
    let (_, readme) = image.entry("README.TXT");
    let free = image.free();
    // The first table stale: README's chain freed in it, a chain nothing
    // reaches made in it.
    image.set(readme, 0, 0..1);
    image.set(free, Kind::Fat32.end(), 0..1);
    // BPB_ExtFlags: mirroring off, the second table in use.
    image.boot(40, 0x81);
    let report = image.checked();
    assert!(report.clean(), "{:#?}", report.findings);
    let mut files = image.reader().files().expect("every file");
    files.sort();
    assert!(files.contains(&("README.TXT".to_owned(), contents(0, 700))));
    // The first in use, and so the stale one the volume's: its chain
    // broken and its chain lost, and no copies compared.
    image.boot(40, 0x80);
    let report = image.checked();
    found(
        &report,
        Damage::Chain,
        |finding| matches!(finding, Finding::Free { after, .. } if *after == readme),
    );
    found(&report, Damage::Lost, |finding| {
        matches!(finding, Finding::Lost { .. })
    });
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::Copies { .. })),
        "{:#?}",
        report.findings
    );
    // The editor reads the table in use and writes it alone.
    image.boot(40, 0x81);
    let mut file = atomos_syscall_process::temporary::unnamed_file().expect("a file");
    std::io::Write::write_all(&mut file, &image.bytes).expect("written");
    let geometry = *image.reader().geometry();
    let first = |file: &std::fs::File| {
        let mut table = vec![0u8; usize::try_from(geometry.table_bytes()).expect("small")];
        std::os::unix::fs::FileExt::read_exact_at(file, &mut table, geometry.table_at)
            .expect("read");
        table
    };
    let before = first(&file);
    let mut editor =
        atomos_fat::edit::Editor::open(&file, 0, image.bytes.len() as u64).expect("a FAT32 volume");
    editor
        .put("EFI/Linux/another.efi", &[7; 3_000])
        .expect("put");
    let mut edited = Image {
        bytes: vec![0u8; image.bytes.len()],
    };
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut edited.bytes, 0).expect("read");
    let report = edited.checked();
    assert!(report.clean(), "{:#?}", report.findings);
    assert_eq!(first(&file), before);
}

/// Verifies: REQ-BOOT-243. Technique: partition. Oracle: specification.
#[test]
fn the_label_is_the_root_s_once_and_says_what_the_boot_sector_says() {
    for kind in KINDS {
        // A boot sector without the extended signature carries no label
        // (fatgen103: BS_BootSig 0x29 says BS_VolLab is there), so an
        // entry's is none to compare.
        let mut image = Image::of(kind);
        let signature = if kind == Kind::Fat32 { 66 } else { 38 };
        image.boot(signature, 0);
        let (at, _) = image.entry("EMPTY");
        image.bytes[at..at + 11].copy_from_slice(b"ANOTHER    ");
        image.bytes[at + 11] = 0x08;
        let report = image.checked();
        assert!(report.clean(), "{kind:?}: {:#?}", report.findings);
        // An entry of another label: a hint, no damage a reader meets.
        let mut image = Image::of(kind);
        let (at, _) = image.entry("EMPTY");
        image.bytes[at..at + 11].copy_from_slice(b"ANOTHER    ");
        image.bytes[at + 11] = 0x08;
        let report = image.checked();
        found(
            &report,
            Damage::Hint,
            |finding| matches!(finding, Finding::Label { entry, boot } if entry == b"ANOTHER    " && boot == b"NO NAME    "),
        );
        // The boot sector's label alone, as the ESP's writer writes it, is
        // no finding: readers take the boot sector's where the root has
        // none.
        assert!(Image::of(kind).checked().clean());
        // A label outside the root.
        let mut image = Image::of(kind);
        let (at, _) = image.entry("docs/Notes.txt");
        image.bytes[at + 11] = 0x08;
        let report = image.checked();
        found(
            &report,
            Damage::Directory,
            |finding| matches!(finding, Finding::LabelPlace { place } if report.path(*place) == "docs"),
        );
    }
}

/// Verifies: REQ-BOOT-243. Technique: partition, boundary. Oracle: specification.
#[test]
fn the_boot_sector_s_numbers_its_copy_and_its_information_sector_are_checked() {
    // D12: no signature, nothing more read.
    let mut image = Image::of(Kind::Fat16);
    image.bytes[510] = 0;
    let report = image.checked();
    assert_eq!(
        report.findings,
        [Finding::Unusable(atomos_fat::boot::Unusable::Unsigned)]
    );
    assert_eq!(report.findings[0].damage(), Damage::BootSector);
    // Fewer bytes than a boot sector.
    let short = check::check(
        &vec![0u8; 100],
        Volume {
            at: 0,
            bytes: 100,
            first: None,
        },
    )
    .expect("read");
    assert_eq!(short.findings, [Finding::Truncated { bytes: 100 }]);
    // A volume larger than its partition, whose tables still lie in it.
    let image = Image::of(Kind::Fat16);
    let cut = image.bytes.len() as u64 / 2;
    let report = check::check(
        &image.bytes,
        Volume {
            at: 0,
            bytes: cut,
            first: Some(FIRST),
        },
    )
    .expect("read");
    found(
        &report,
        Damage::BootSector,
        |finding| matches!(finding, Finding::PastPartition { bytes, .. } if *bytes == cut),
    );
    // And one whose tables do not: found, and nothing more read.
    let report = check::check(
        &image.bytes,
        Volume {
            at: 0,
            bytes: 4_096,
            first: None,
        },
    )
    .expect("read");
    assert!(matches!(
        report.findings[..],
        [Finding::PastPartition { .. }]
    ));
    // A media byte FAT has not, and the sectors before it said wrong.
    let mut image = Image::of(Kind::Fat12);
    image.bytes[21] = 0x12;
    let report = check::check(
        &image.bytes,
        Volume {
            at: 0,
            bytes: image.bytes.len() as u64,
            first: Some(FIRST + 1),
        },
    )
    .expect("read");
    found(&report, Damage::BootSector, |finding| {
        *finding == Finding::Media(0x12)
    });
    found(&report, Damage::Hint, |finding| {
        *finding
            == Finding::Hidden {
                said: FIRST,
                first: FIRST + 1,
            }
    });
}

/// Verifies: REQ-BOOT-242, REQ-BOOT-243. Technique: partition. Oracle: specification.
#[test]
fn a_fat32_layout_of_another_kind_s_count_is_read_as_fat32_and_found() {
    // A FAT32 layout of FAT16's count of clusters: read as FAT32, as its
    // layout says, and found, a reader by the count alone reading another.
    let mut image = Image::of(Kind::Fat32);
    let data_at = image.reader().geometry().data_at / 512;
    let fewer = u32::try_from(data_at).expect("small") + 60_000;
    for boot in [0, 6 * 512] {
        image.bytes[boot + 32..boot + 36].copy_from_slice(&fewer.to_le_bytes());
    }
    let geometry = *image.reader().geometry();
    assert_eq!(
        (geometry.kind, geometry.counted, geometry.clusters),
        (Kind::Fat32, Kind::Fat16, 60_000)
    );
    assert_eq!(
        image.reader().file("README.TXT", 1 << 20).expect("read"),
        Some(contents(0, 700))
    );
    found(&image.checked(), Damage::BootSector, |finding| {
        *finding == Finding::Counted(Kind::Fat16)
    });
}

/// Verifies: REQ-BOOT-243. Technique: partition. Oracle: specification.
#[test]
fn fat32_s_copy_of_the_boot_sector_and_its_information_sector_are_checked() {
    // FAT32: the copy of the boot sector, and the information sector's
    // signature, free count and hint.
    let mut image = Image::of(Kind::Fat32);
    image.bytes[6 * 512 + 3] ^= 1;
    image.bytes[512 + 488] ^= 1;
    image.bytes[512 + 492..512 + 496].copy_from_slice(&1u32.to_le_bytes());
    let report = image.checked();
    found(&report, Damage::Hint, |finding| {
        *finding == Finding::Backup { present: true }
    });
    found(&report, Damage::Hint, |finding| {
        matches!(finding, Finding::InformationFree { .. })
    });
    found(&report, Damage::Hint, |finding| {
        *finding == Finding::InformationNext(1)
    });
    let mut image = Image::of(Kind::Fat32);
    image.bytes[512] ^= 1;
    image.bytes[50..52].copy_from_slice(&0u16.to_le_bytes());
    image.bytes[6 * 512 + 50..6 * 512 + 52].copy_from_slice(&0u16.to_le_bytes());
    let report = image.checked();
    found(&report, Damage::Hint, |finding| {
        *finding == Finding::InformationUnsigned
    });
    found(&report, Damage::Hint, |finding| {
        *finding == Finding::Backup { present: false }
    });
    let mut image = Image::of(Kind::Fat32);
    image.bytes[48..50].copy_from_slice(&0u16.to_le_bytes());
    image.bytes[6 * 512 + 48..6 * 512 + 50].copy_from_slice(&0u16.to_le_bytes());
    let report = image.checked();
    found(&report, Damage::Hint, |finding| {
        *finding == Finding::InformationUnsigned
    });
}

/// Verifies: REQ-BOOT-242, REQ-BOOT-243. Technique: boundary. Oracle: invariant.
#[test]
fn a_tree_ten_thousand_deep_is_walked_without_recursion_and_found_clean() {
    // The class of dosfstools' #228 and #229 (an out-of-bounds write in
    // building a path): here a path is a list of places, never a buffer,
    // and the walk is a loop. 10,001 directories, each a cluster holding
    // `.`, `..` and the next, laid by hand on a FAT16 volume of 512-byte
    // clusters; the root's entry names the first.
    let depth = 10_001u32;
    let mut volume = write::write(
        &[],
        Layout {
            hidden: 0,
            sectors: 20_000,
            sector: Sector::Bytes512,
        },
        &format(Kind::Fat16, 512),
    )
    .expect("a volume")
    .laid()
    .expect("in memory");
    let reader = Reader::open(&volume, 0, volume.len() as u64).expect("readable");
    let geometry = *reader.geometry();
    let Directory::Region { at: root, .. } = geometry.root else {
        panic!("a FAT16 root is a region");
    };
    let entry = |name: &[u8; 11], cluster: u32| atomos_fat::entry::made(name, true, cluster, 0);
    let root = usize::try_from(root).expect("small");
    volume[root..root + 32].copy_from_slice(&entry(b"D          ", FIRST_CLUSTER));
    for level in 0..depth {
        let cluster = FIRST_CLUSTER + level;
        let at = usize::try_from(geometry.cluster_at(cluster)).expect("small");
        let parent = if level == 0 { 0 } else { cluster - 1 };
        volume[at..at + 32].copy_from_slice(&entry(b".          ", cluster));
        volume[at + 32..at + 64].copy_from_slice(&entry(b"..         ", parent));
        if level + 1 < depth {
            volume[at + 64..at + 96].copy_from_slice(&entry(b"D          ", cluster + 1));
        }
        let table = usize::try_from(geometry.table_at).expect("small");
        let length = usize::try_from(geometry.table_bytes()).expect("small");
        for copy in 0..2 {
            let from = table + copy * length;
            Kind::Fat16.set(&mut volume[from..from + length], cluster, Kind::Fat16.end());
        }
    }
    let report = check::check(
        &volume,
        Volume {
            at: 0,
            bytes: volume.len() as u64,
            first: None,
        },
    )
    .expect("read");
    assert!(report.clean(), "{:#?}", report.findings);
    let deepest = report.places.len() - 1;
    assert_eq!(report.path(deepest).split('/').count(), depth as usize);
    // And a cycle: the deepest names the first again.
    let at = usize::try_from(geometry.cluster_at(FIRST_CLUSTER + depth - 1)).expect("small");
    volume[at + 64..at + 96].copy_from_slice(&entry(b"D          ", FIRST_CLUSTER));
    let report = check::check(
        &volume,
        Volume {
            at: 0,
            bytes: volume.len() as u64,
            first: None,
        },
    )
    .expect("read");
    found(
        &report,
        Damage::Directory,
        |finding| matches!(finding, Finding::DirectoryTwice { cluster, .. } if *cluster == FIRST_CLUSTER),
    );
}

/// Verifies: REQ-BOOT-242, REQ-BOOT-243. Technique: boundary. Oracle: specification.
#[test]
fn a_directory_longer_than_fat_lets_one_be_is_found_and_not_read() {
    // 65,536 entries of 32 bytes at clusters of 512: 4,096 clusters; the
    // chain of `docs` made one longer.
    let mut image = Image::of(Kind::Fat16);
    let (_, docs) = image.entry("docs");
    let clusters = image.reader().geometry().clusters;
    let free: Vec<u32> = (FIRST_CLUSTER..clusters + FIRST_CLUSTER)
        .filter(|cluster| image.table(*cluster) == 0)
        .take(4_096)
        .collect();
    let mut last = docs;
    for cluster in &free {
        image.link(last, *cluster);
        last = *cluster;
    }
    image.link(last, Kind::Fat16.end());
    let report = image.checked();
    found(
        &report,
        Damage::Chain,
        |finding| matches!(finding, Finding::DirectoryLong { place } if report.path(*place) == "docs"),
    );
}

/// Verifies: REQ-BOOT-243. Technique: exhaustive. Oracle: specification.
#[test]
fn every_class_has_a_name() {
    for (damage, word) in [
        (Damage::BootSector, "boot sector"),
        (Damage::Unclean, "unclean"),
        (Damage::Lost, "lost clusters"),
        (Damage::Crossed, "crossed chains"),
        (Damage::Chain, "broken chain"),
        (Damage::Copies, "table copies"),
        (Damage::Directory, "directory"),
        (Damage::TableHead, "table head"),
        (Damage::Hint, "hint"),
        (Damage::Medium, "medium"),
    ] {
        assert_eq!(damage.word(), word);
    }
}

/// `image` in a file of its own, for a tool that reads one: the test's
/// directory, which holds it, and the file's path.
fn in_a_file(
    image: &[u8],
) -> (
    atomos_syscall_process::temporary::TemporaryDirectory,
    std::path::PathBuf,
) {
    let directory = atomos_testkit::directory!();
    let file = directory.path().join("volume.img");
    std::fs::write(&file, image).expect("written");
    (directory, file)
}

/// What the pinned mtools program `program` says of the volume at `path`,
/// asked with `arguments`: its standard output, where it succeeded.
fn mtools_output(program: &str, path: &std::path::Path, arguments: &[&str]) -> Vec<u8> {
    let produced = atomos_testkit::run::pinned(program)
        .arg("-i")
        .arg(path)
        .args(arguments)
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .expect("unshare runs");
    assert!(
        produced.status.success(),
        "{program} {arguments:?}: {}",
        String::from_utf8_lossy(&produced.stderr)
    );
    produced.stdout
}

/// Verifies: REQ-BOOT-241. Technique: differential, boundary. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned mtools, and the mechanism stage runs it"]
fn mtools_reads_fat12_and_fat16_trees_and_the_volumes_either_side_of_each_kind_s_bound() {
    // Differential, against mtools -- FAT written by somebody else, pinned
    // (decision 0077) -- for the kinds the ESP's FAT32 tests leave out:
    // `TREE`, its long names and its chains of more than a cluster, on
    // FAT12 and FAT16, and on the volumes of 4,084 and 4,085 clusters and
    // of 65,524 and 65,525. mtools takes the kind from the count of
    // clusters, so a table read at another width than the writer's gives
    // other bytes for a file of a chain.
    let mut volumes = vec![
        (Kind::Fat12, sectors_of(Kind::Fat12)),
        (Kind::Fat16, sectors_of(Kind::Fat16)),
    ];
    for (bound, lower, upper, around) in [
        (4_085, Kind::Fat12, Kind::Fat16, 4_000..4_300),
        (65_525, Kind::Fat16, Kind::Fat32, 65_900..66_700),
    ] {
        for (kind, clusters) in [(lower, bound - 1), (upper, bound)] {
            let sectors = around
                .clone()
                .find(|sectors| {
                    Image::written(kind, *sectors)
                        .is_ok_and(|image| image.reader().geometry().clusters == clusters)
                })
                .expect("a volume of the count");
            volumes.push((kind, sectors));
        }
    }
    for (kind, sectors) in volumes {
        let image = Image::sized(kind, sectors);
        let clusters = image.reader().geometry().clusters;
        let case = format!("{kind:?} of {clusters} clusters");
        let (_directory, file) = in_a_file(&image.bytes);
        let information =
            String::from_utf8_lossy(&mtools_output("minfo", file.as_path(), &[])).into_owned();
        assert!(information.contains(kind.word()), "{case}: {information}");
        for (directory, names) in [
            ("::/", &["README   TXT", "EFI", "EMPTY", "docs"][..]),
            (
                "::/EFI/Linux",
                &["atomos_20261209t0130z.efi", "atomos_20261210t0800z+3-0.efi"][..],
            ),
            ("::/docs", &["Notes.txt"][..]),
        ] {
            let listing =
                String::from_utf8_lossy(&mtools_output("mdir", file.as_path(), &[directory]))
                    .into_owned();
            for name in names {
                assert!(
                    listing.contains(name),
                    "{case}: {directory} holds {name}:\n{listing}"
                );
            }
        }
        for (index, (path, length)) in TREE.iter().enumerate() {
            assert_eq!(
                mtools_output("mtype", file.as_path(), &[&format!("::/{path}")]),
                contents(index, *length),
                "{case}: {path}"
            );
        }
    }
}

/// What Debian's pinned `fsck.fat -n` (dosfstools 4.2, decision 0077) says
/// of `image`: whether it found it clean. Its crash is no verdict: the
/// oracle is unavailable, which fails the test rather than pass it.
fn fsck_fat_finds_clean(image: &[u8], case: &str) -> bool {
    let (_directory, file) = in_a_file(image);
    let checked = atomos_testkit::run::pinned("/usr/sbin/fsck.fat")
        .arg("-n")
        .arg(file.as_path())
        .output()
        .expect("unshare runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&checked.stdout),
        String::from_utf8_lossy(&checked.stderr)
    );
    // fsck.fat(8): 0 no recoverable errors, 1 recoverable errors or an
    // internal inconsistency; anything else, or a signal, no verdict.
    match checked.status.code() {
        Some(0) => true,
        Some(1) => false,
        other => panic!("{case}: the oracle is unavailable ({other:?}): {said}"),
    }
}

/// Verifies: REQ-BOOT-241, REQ-BOOT-243. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned fsck.fat, and the mechanism stage runs it"]
fn fsck_fat_agrees_with_the_check_on_clean_volumes_and_on_each_class_of_damage() {
    // Differential, against a checker somebody else wrote, run as a black
    // box: every volume the writer writes it finds clean, and each damage
    // the check finds as more than a hint it finds too. Where they
    // disagree the test names the case; the hints -- the label's two
    // places, the information sector -- are the check's own reading of
    // fatgen103 and are not asked of it. Nor are a media byte FAT has not
    // and a first table entry that is not the media byte's: the pinned
    // fsck.fat finds a media byte of 0x12, and FAT16's FAT[0] of 0xFFF0
    // beside a media byte of 0xF8, clean (asked 2026-12-28), so the
    // check's findings of them are fatgen103's alone. The medium's class
    // is asked both ways: a bad cluster inside a file's chain is damage to
    // both, and one no chain holds is a mark both keep.
    for kind in KINDS {
        let image = Image::of(kind);
        assert!(image.checked().clean());
        assert!(fsck_fat_finds_clean(
            &image.bytes,
            &format!("{kind:?} clean")
        ));
    }
    let damaged: [Damaging; 7] = [
        ("unclean", |image: &mut Image| image.bytes[0x25] |= 1),
        ("looped", |image: &mut Image| {
            let (_, readme) = image.entry("README.TXT");
            image.link(readme, readme);
        }),
        ("lost", |image: &mut Image| {
            let free = image.free();
            image.link(free, Kind::Fat16.end());
        }),
        ("copies", |image: &mut Image| {
            let free = image.free();
            image.set(free, Kind::Fat16.end(), 1..2);
        }),
        ("crossed", |image: &mut Image| {
            let (_, readme) = image.entry("README.TXT");
            let (at, _) = image.entry("EFI/BOOT/BOOTX64.EFI");
            image.bytes[at + 26..at + 28]
                .copy_from_slice(&u16::try_from(readme).expect("small").to_le_bytes());
        }),
        ("directory sized", |image: &mut Image| {
            let (at, _) = image.entry("docs");
            image.bytes[at + 28] = 9;
        }),
        ("bad in a chain", |image: &mut Image| {
            let (_, readme) = image.entry("README.TXT");
            let second = image.table(readme);
            image.link(second, Kind::Fat16.bad());
        }),
    ];
    for (case, damage) in &damaged {
        let mut image = Image::of(Kind::Fat16);
        damage(&mut image);
        let report = image.checked();
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.damage() != Damage::Hint),
            "{case}: {:#?}",
            report.findings
        );
        assert!(
            !fsck_fat_finds_clean(&image.bytes, case),
            "{case}: fsck.fat found it clean"
        );
    }
    let mut image = Image::of(Kind::Fat16);
    let free = image.free();
    image.link(free, Kind::Fat16.bad());
    let report = image.checked();
    assert_eq!(report.findings, [Finding::Bad { clusters: 1 }]);
    assert_eq!(report.findings[0].damage(), Damage::Medium);
    assert!(fsck_fat_finds_clean(&image.bytes, "bad and in no chain"));
}

/// `directories` directories put in the FAT16 root of `image` after its
/// last entry, each its own first cluster, all linked on to one tail of
/// `tail` clusters at the volume's end.
fn run_into_one_tail(image: &mut Image, directories: usize, tail: u32) {
    let reader = image.reader();
    let Directory::Region { at: root, .. } = reader.root() else {
        panic!("a FAT16 root is a region");
    };
    let next = reader
        .listed(reader.root())
        .expect("read")
        .iter()
        .map(|listed| listed.index + 1)
        .max()
        .expect("names");
    let last = image.free();
    let chain: Vec<u32> = (last + 1 - tail..=last).collect();
    for pair in chain.windows(2) {
        image.link(pair[0], pair[1]);
    }
    image.link(last, Kind::Fat16.end());
    for number in 0..directories {
        let first = chain[0] - 1 - u32::try_from(number).expect("small");
        let mut name = *b"D          ";
        name[1..3].copy_from_slice(format!("{number:02}").as_bytes());
        let at = usize::try_from(root).expect("small") + (next + number) * 32;
        image.bytes[at..at + 32].copy_from_slice(&atomos_fat::entry::made(&name, true, first, 0));
        image.link(first, chain[0]);
    }
}

/// Verifies: REQ-BOOT-242, REQ-BOOT-243. Technique: partition. Oracle: approved.
#[test]
fn the_fat_fuzz_targets_seeds_are_written_volumes_and_their_damage() {
    // The committed seeds of `read_fat_volume` and `check_fat_volume`, the
    // same for both: each kind written, and of FAT16 the hostile shapes a
    // reader walks into -- a loop, a cross-link, a directory that holds its
    // own parent, two directories run into one tail and sixty-four into
    // one of 200 clusters -- which a walk that read each whole would read
    // past twice what the volume's clusters hold, the bound the reader's
    // target holds it to -- a lost chain, boot sectors of numbers no volume
    // has. Each is the volume's front, the noughts after its last byte
    // dropped, as the targets lay an input over noughts; the deep tree and
    // the FAT32 layout of a mebibyte are the targets' own and
    // `repair_esp`'s.
    let mut seeds: Vec<(&str, Image)> = vec![
        ("fat12", Image::of(Kind::Fat12)),
        ("fat16", Image::of(Kind::Fat16)),
    ];
    let mut looped = Image::of(Kind::Fat16);
    let (_, readme) = looped.entry("README.TXT");
    looped.link(readme, readme);
    seeds.push(("looped", looped));
    let mut crossed = Image::of(Kind::Fat16);
    let (at, _) = crossed.entry("EFI/BOOT/BOOTX64.EFI");
    crossed.bytes[at + 26..at + 28]
        .copy_from_slice(&u16::try_from(readme).expect("small").to_le_bytes());
    seeds.push(("crossed", crossed));
    let mut cycle = Image::of(Kind::Fat16);
    let (_, efi) = cycle.entry("EFI");
    let (at, _) = cycle.entry("EFI/BOOT");
    cycle.bytes[at + 26..at + 28]
        .copy_from_slice(&u16::try_from(efi).expect("small").to_le_bytes());
    seeds.push(("directory-cycle", cycle));
    let mut merged = Image::of(Kind::Fat16);
    let (_, docs) = merged.entry("docs");
    let (_, linux) = merged.entry("EFI/Linux");
    let tail = merged.free();
    merged.link(tail, Kind::Fat16.end());
    merged.link(docs, tail);
    merged.link(linux, tail);
    seeds.push(("merged-tail", merged));
    let mut long = Image::of(Kind::Fat16);
    run_into_one_tail(&mut long, 64, 200);
    seeds.push(("merged-long-tail", long));
    let mut lost = Image::of(Kind::Fat16);
    let free = lost.free();
    lost.link(free, Kind::Fat16.end());
    seeds.push(("lost", lost));
    let mut sector = Image::of(Kind::Fat16);
    sector.bytes[11..13].copy_from_slice(&1000u16.to_le_bytes());
    seeds.push(("sectors-of-1000-bytes", sector));
    let mut rooted = Image::of(Kind::Fat16);
    rooted.bytes[22..24].copy_from_slice(&0u16.to_le_bytes());
    seeds.push(("fat32-laid-out-with-a-root-region", rooted));
    for (name, image) in &seeds {
        let report = image.checked();
        assert_eq!(
            report.clean(),
            name.starts_with("fat1"),
            "{name}: {report:#?}"
        );
        let end = image
            .bytes
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |at| at + 1);
        for target in ["read_fat_volume", "check_fat_volume"] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../fuzz/corpus")
                .join(target)
                .join(name);
            atomos_testkit::golden::held(&path, &image.bytes[..end]);
        }
    }
}

/// Verifies: REQ-BOOT-243. Technique: partition. Oracle: specification.
#[test]
fn the_table_s_second_entry_a_root_s_dots_and_a_label_as_the_boot_sector_s() {
    // FAT[1] without the bits every kind sets in it but its two flags.
    let mut image = Image::of(Kind::Fat16);
    image.link(1, 0x0FFF);
    found(&image.checked(), Damage::TableHead, |finding| {
        matches!(finding, Finding::TableHead { entry: 1, .. })
    });
    // `.` in a FAT16 root, which has none: the entry after its last name.
    let mut image = Image::of(Kind::Fat16);
    let Directory::Region { at, .. } = image.reader().root() else {
        panic!("a FAT16 root is a region");
    };
    let last = image
        .reader()
        .listed(image.reader().root())
        .expect("read")
        .iter()
        .map(|listed| listed.index)
        .max()
        .expect("names");
    let dot = usize::try_from(at).expect("small") + (last + 1) * 32;
    image.bytes[dot..dot + 32].copy_from_slice(&atomos_fat::entry::made(
        b".          ",
        true,
        0,
        0,
    ));
    found(&image.checked(), Damage::Directory, |finding| {
        *finding == Finding::DotsInRoot
    });
    // A directory whose chain is broken -- its cluster free in the table
    // -- is found, and not walked.
    let mut broken = Image::of(Kind::Fat16);
    let (_, docs) = broken.entry("docs");
    broken.link(docs, 0);
    let report = broken.checked();
    found(
        &report,
        Damage::Chain,
        |finding| matches!(finding, Finding::Free { place, .. } if report.path(*place) == "docs"),
    );
    // A label entry in the root that says what the boot sector says is
    // no finding.
    let mut image = Image::of(Kind::Fat16);
    let label = atomos_fat::entry::made(b"NO NAME    ", false, 0, 0);
    image.bytes[dot..dot + 32].copy_from_slice(&label);
    image.bytes[dot + 11] = atomos_fat::entry::VOLUME_LABEL;
    let report = image.checked();
    assert!(report.clean(), "{report:#?}");
}
