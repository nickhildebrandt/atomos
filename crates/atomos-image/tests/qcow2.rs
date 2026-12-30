// SPDX-License-Identifier: Apache-2.0

//! The file a hypervisor is given.
//!
//! The structural claims are here, and the tests marked `#[ignore]` — which the
//! `mechanism` stage runs — hand the file to `qemu-img`, which is the
//! implementation every hypervisor reads this format with (§7). A disk image that
//! *almost* works is a virtual machine that boots on the machine it was tested on
//! and not in somebody's pipeline.

mod common;

use std::io::Write as _;
use std::path::PathBuf;

use atomos_image::qcow2::{self, Error};
use atomos_image::sparse::{self, Disk, Extent};

use common::qemu_img;

/// A disk of sixty-four mebibytes, in sectors.
const SECTORS: u64 = 64 * 1024 * 2;

/// A cluster, which is what the format allocates in.
const CLUSTER: u64 = 65_536;

fn be_u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn be_u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

/// A disk with something at the front and something in the middle.
fn encoded(extents: &[Extent<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    qcow2::write(
        &Disk {
            sectors: SECTORS,
            extents,
        },
        &mut out,
    )
    .expect("a disk");
    out
}

#[test]
fn the_header_says_what_the_disk_is_and_where_the_tables_are() {
    let table = vec![0xAB; 512];
    let image = encoded(&[Extent {
        at: 0,
        bytes: &table,
    }]);

    assert_eq!(&image[0..4], b"QFI\xfb");
    assert_eq!(be_u32_at(&image, 4), 3, "version three");
    assert_eq!(be_u32_at(&image, 20), 16, "64 KiB clusters");
    assert_eq!(
        be_u64_at(&image, 24),
        SECTORS * 512,
        "the size a guest sees, which is the whole disk and not what is in it"
    );
    assert_eq!(be_u32_at(&image, 32), 0, "not encrypted");
    assert_eq!(be_u64_at(&image, 8), 0, "and no backing file");
    assert_eq!(be_u32_at(&image, 96), 4, "sixteen-bit refcounts");
    assert_eq!(
        be_u32_at(&image, 100),
        112,
        "the header length qemu-img writes"
    );
    assert_eq!(be_u32_at(&image, 60), 0, "no snapshots");
    // No feature bit of any kind: an incompatible bit set is a file every reader
    // refuses, and nothing here uses an extension.
    for at in [72, 80, 88] {
        assert_eq!(be_u64_at(&image, at), 0, "the feature bits at {at}");
    }

    // The layout is qemu-img's own: header, refcount table, refcount blocks, L1.
    assert_eq!(
        be_u64_at(&image, 48),
        CLUSTER,
        "the refcount table at cluster 1"
    );
    assert_eq!(be_u32_at(&image, 56), 1, "one cluster of it");
    assert_eq!(
        be_u64_at(&image, 40),
        3 * CLUSTER,
        "the L1 table at cluster 3"
    );
    assert_eq!(be_u32_at(&image, 36), 1, "one L1 entry for a 64 MiB disk");
}

#[test]
fn every_cluster_the_file_has_is_referenced_exactly_once() {
    // The trap: a file whose refcounts disagree with its entries is one
    // `qemu-img check` reports an error on for every cluster, and no hypervisor
    // complains until something writes to it.
    let table = vec![0xAB; 512];
    let image = encoded(&[Extent {
        at: 0,
        bytes: &table,
    }]);
    let clusters = u64::try_from(image.len()).expect("it fits") / CLUSTER;

    let refcount_table = usize::try_from(CLUSTER).expect("it fits");
    let block_at = usize::try_from(be_u64_at(&image, refcount_table)).expect("it fits");
    for index in 0..clusters {
        let at = block_at + usize::try_from(index * 2).expect("it fits");
        let count = u16::from_be_bytes(image[at..at + 2].try_into().expect("two bytes"));
        assert_eq!(count, 1, "cluster {index}");
    }
    // And nothing beyond the file: a refcount for a cluster that is not there is
    // a file qemu-img calls corrupt.
    let past = block_at + usize::try_from(clusters * 2).expect("it fits");
    assert_eq!(&image[past..past + 2], &[0, 0]);
}

#[test]
fn the_tables_point_at_the_data_and_say_it_is_theirs_alone() {
    let front = vec![0xAB; 512];
    let middle = vec![0xCD; 1024];
    let image = encoded(&[
        Extent {
            at: 0,
            bytes: &front,
        },
        // A long way in, so that it is a different cluster of the disk.
        Extent {
            at: 8 * CLUSTER,
            bytes: &middle,
        },
    ]);

    let l1 = usize::try_from(be_u64_at(&image, 40)).expect("it fits");
    let entry = be_u64_at(&image, l1);
    assert_ne!(entry & (1 << 63), 0, "the copied flag, on the L1 entry");
    let l2 = usize::try_from(entry & !(1 << 63)).expect("it fits");

    // Cluster 0 of the disk and cluster 8 of the disk, and nothing between them:
    // a cluster of zeroes is not allocated at all.
    let first = be_u64_at(&image, l2);
    let ninth = be_u64_at(&image, l2 + 8 * 8);
    assert_ne!(first & (1 << 63), 0, "the copied flag, on the L2 entry");
    assert_ne!(ninth & (1 << 63), 0);
    for index in 1..8 {
        assert_eq!(
            be_u64_at(&image, l2 + index * 8),
            0,
            "cluster {index} of the disk holds nothing, so it is not in the file"
        );
    }

    // And what they point at is what was put there.
    let at = usize::try_from(first & !(1 << 63)).expect("it fits");
    assert_eq!(&image[at..at + 512], &front[..]);
    let at = usize::try_from(ninth & !(1 << 63)).expect("it fits");
    assert_eq!(&image[at..at + 1024], &middle[..]);
}

#[test]
fn a_disk_of_nothing_but_zeroes_is_a_file_of_tables_and_no_data() {
    // The whole reason for this format: a data partition a first boot will put a
    // filesystem on holds nothing, and an unallocated cluster reads as zeroes.
    let empty = vec![0u8; 4 * 1024 * 1024];
    let mut out = Vec::new();
    let packed = qcow2::write(
        &Disk {
            sectors: SECTORS,
            extents: &[Extent {
                at: 0,
                bytes: &empty,
            }],
        },
        &mut out,
    )
    .expect("a disk");

    assert_eq!(
        packed.clusters, 0,
        "four megabytes of zeroes, none of it kept"
    );
    assert_eq!(packed.bytes, 4 * CLUSTER, "the header and three tables");
    assert_eq!(u64::try_from(out.len()).expect("it fits"), packed.bytes);
}

#[test]
fn the_same_disk_twice_is_the_same_bytes() {
    // §13, and the reason there is no timestamp and no identifier in this file.
    let table = vec![0xAB; 512];
    assert_eq!(
        encoded(&[Extent {
            at: 0,
            bytes: &table
        }]),
        encoded(&[Extent {
            at: 0,
            bytes: &table
        }])
    );
}

#[test]
fn a_disk_larger_than_a_qcow2_can_be_opened_at_is_refused() {
    // QEMU refuses a file whose table of tables is past 32 MiB; a disk past
    // that, or one whose size does not fit in a count of bytes at all, is
    // refused here rather than written for nobody to open.
    let mut out = Vec::new();
    for sectors in [qcow2::LARGEST / 512 + 1, u64::MAX / 2] {
        assert!(
            matches!(
                qcow2::write(
                    &Disk {
                        sectors,
                        extents: &[]
                    },
                    &mut out
                ),
                Err(Error::TooLarge { .. } | Error::Disk(sparse::Error::TooLarge { .. }))
            ),
            "{sectors} sectors"
        );
    }
    assert!(out.is_empty(), "nothing was written");
    assert_eq!(qcow2::LARGEST, 2 << 50, "two pebibytes");
}

#[test]
fn a_disk_that_could_not_be_described_is_refused() {
    let bytes = vec![0xAB; 1024];
    let mut out = Vec::new();

    assert!(matches!(
        qcow2::write(
            &Disk {
                sectors: 0,
                extents: &[]
            },
            &mut out
        ),
        Err(Error::Disk(sparse::Error::Empty))
    ));

    assert!(matches!(
        qcow2::write(
            &Disk {
                sectors: 1,
                extents: &[Extent {
                    at: 0,
                    bytes: &bytes
                }]
            },
            &mut out
        ),
        Err(Error::Disk(sparse::Error::OutOfRange { bytes: 512, .. }))
    ));

    assert!(matches!(
        qcow2::write(
            &Disk {
                sectors: SECTORS,
                extents: &[
                    Extent {
                        at: 0,
                        bytes: &bytes
                    },
                    Extent {
                        at: 512,
                        bytes: &bytes
                    },
                ]
            },
            &mut out
        ),
        Err(Error::Disk(sparse::Error::Overlap {
            at: 512,
            ends: 1024
        }))
    ));

    assert!(matches!(
        qcow2::write(
            &Disk {
                sectors: SECTORS,
                extents: &[
                    Extent {
                        at: 4096,
                        bytes: &bytes
                    },
                    Extent {
                        at: 0,
                        bytes: &bytes
                    },
                ]
            },
            &mut out
        ),
        Err(Error::Disk(sparse::Error::OutOfOrder {
            at: 0,
            previous: 4096
        }))
    ));
}

#[test]
fn a_disk_larger_than_one_l1_entry_covers_gets_the_tables_it_needs() {
    // Five hundred and twelve mebibytes per L1 entry, so a disk of two gibibytes
    // has four — and a table that is one entry short is a disk whose end cannot
    // be addressed at all.

    let bytes = vec![0xAB; 512];
    let mut out = Vec::new();
    qcow2::write(
        &Disk {
            sectors: 4 * 1024 * 1024 * 2,
            extents: &[
                Extent {
                    at: 0,
                    bytes: &bytes,
                },
                // In the last L1 entry's range, which is the part a wrong L1 size
                // makes unreachable.
                Extent {
                    at: 4 * 1024 * 1024 * 1024 - 4096,
                    bytes: &bytes,
                },
            ],
        },
        &mut out,
    )
    .expect("a disk");

    assert_eq!(
        be_u32_at(&out, 36),
        8,
        "eight L1 entries for four gibibytes"
    );
    let l1 = usize::try_from(be_u64_at(&out, 40)).expect("it fits");
    assert_ne!(be_u64_at(&out, l1), 0, "the first has a table under it");
    assert_ne!(be_u64_at(&out, l1 + 7 * 8), 0, "and so does the last");
    for index in 1..7 {
        assert_eq!(
            be_u64_at(&out, l1 + index * 8),
            0,
            "and nothing between them"
        );
    }
    // Each table where it points, and what the last one points at what was
    // put there.
    assert_eq!(read(&out, 0, 512), bytes);
    assert_eq!(read(&out, 4 * 1024 * 1024 * 1024 - 4096, 512), bytes);
}

/// `length` bytes of the disk from `at`, read through the tables as a
/// hypervisor reads them: zeroes where no cluster is allocated.
fn read(image: &[u8], at: u64, length: usize) -> Vec<u8> {
    let l1 = usize::try_from(be_u64_at(image, 40)).expect("it fits");
    let mask = (1u64 << 56) - 1 - (CLUSTER - 1);
    (0..length as u64)
        .map(|offset| {
            let at = at + offset;
            let entry = be_u64_at(
                image,
                l1 + usize::try_from(at / (CLUSTER * CLUSTER / 8) * 8).expect("small"),
            );
            if entry & mask == 0 {
                return 0;
            }
            let l2 = usize::try_from(entry & mask).expect("it fits");
            let index = (at / CLUSTER) % (CLUSTER / 8);
            let data = be_u64_at(image, l2 + usize::try_from(index * 8).expect("small")) & mask;
            if data == 0 {
                return 0;
            }
            image[usize::try_from(data + at % CLUSTER).expect("it fits")]
        })
        .collect()
}

#[test]
fn a_disk_written_from_one_long_extent_reads_back_cluster_for_cluster() {
    // Three clusters and a little, from one piece of memory -- from the
    // front of the disk, and further in: each cluster the file holds is the
    // one of the disk the tables say it is.
    let long: Vec<u8> = (0..3 * CLUSTER + 100).map(|at| (at % 251) as u8).collect();
    for at in [0, CLUSTER] {
        let image = encoded(&[Extent { at, bytes: &long }]);
        assert_eq!(read(&image, at, long.len()), long, "from {at}");
    }
    let image = encoded(&[Extent {
        at: CLUSTER,
        bytes: &long,
    }]);
    assert_eq!(read(&image, 0, 16), [0; 16]);
}

#[test]
fn a_disk_of_the_largest_size_a_qcow2_opens_at_is_written_with_its_whole_table() {
    // Two pebibytes: an L1 table of 32 MiB, every entry of it in the file --
    // and a disk past four tebibytes is the first whose table takes more than
    // a cluster.
    for sectors in [qcow2::LARGEST / 512, 5 << 31] {
        let mut out = Vec::new();
        qcow2::write(
            &Disk {
                sectors,
                extents: &[],
            },
            &mut out,
        )
        .unwrap_or_else(|error| panic!("{sectors}: {}", atomos_error::said(&error)));
        let entries = u64::from(be_u32_at(&out, 36));
        assert_eq!(
            entries,
            (sectors * 512).div_ceil(CLUSTER * CLUSTER / 8),
            "{sectors}"
        );
        let l1 = be_u64_at(&out, 40);
        assert!(
            l1 + entries * 8 <= out.len() as u64,
            "{sectors}: the table runs past the file"
        );
    }
}

// --- the oracle --------------------------------------------------------

/// The image on disk, for the tool that reads one, in a directory of the
/// test's own: the directory, and the image.
fn qcow2_on_disk(name: &str, extents: &[Extent<'_>]) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::Builder::new()
        .prefix(&format!("atomos-qcow2-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = directory.path().join("disk.qcow2");
    let mut file = std::fs::File::create(&at).expect("a writable file");
    file.write_all(&encoded(extents)).expect("written");
    (directory, at)
}

#[test]
#[ignore = "an oracle: needs qemu-img, and the mechanism stage runs it"]
fn qemu_img_finds_no_fault_in_what_this_writes() {
    let front = vec![0xAB; 512];
    let middle = vec![0xCD; 3 * 1024 * 1024];
    let (_directory, at) = qcow2_on_disk(
        "check",
        &[
            Extent {
                at: 0,
                bytes: &front,
            },
            Extent {
                at: 8 * CLUSTER,
                bytes: &middle,
            },
        ],
    );

    let (ok, said) = qemu_img(&["check", at.to_str().expect("a path in UTF-8")]);
    assert!(ok, "qemu-img check refused the image:\n{said}");
    assert!(
        said.contains("No errors were found"),
        "and said so in words:\n{said}"
    );

    let (ok, said) = qemu_img(&["info", at.to_str().expect("a path in UTF-8")]);
    assert!(ok, "{said}");
    assert!(said.contains("virtual size: 64 MiB"), "{said}");
    assert!(said.contains("cluster_size: 65536"), "{said}");
    assert!(
        said.contains("compat: 1.1"),
        "version three, in its own words: {said}"
    );
}

#[test]
#[ignore = "an oracle: needs qemu-img, and the mechanism stage runs it"]
fn qemu_img_converts_it_back_to_what_was_put_on_the_disk() {
    // The claim that matters: not that the file is well-formed, but that the disk
    // it describes holds what was written -- with the zeroes nobody stored.
    let front = vec![0xAB; 512];
    let later = vec![0xCD; 1024];
    let (_directory, at) = qcow2_on_disk(
        "contents",
        &[
            Extent {
                at: 0,
                bytes: &front,
            },
            Extent {
                at: 8 * CLUSTER,
                bytes: &later,
            },
        ],
    );
    let raw = at.with_extension("raw");

    let converted = atomos_testkit::run::command("qemu-img")
        .args(["convert", "-f", "qcow2", "-O", "raw"])
        .arg(&at)
        .arg(&raw)
        .output()
        .expect("qemu-img runs");
    assert!(
        converted.status.success(),
        "{}",
        String::from_utf8_lossy(&converted.stderr)
    );

    let read = std::fs::read(&raw).expect("the converted disk");

    assert_eq!(
        u64::try_from(read.len()).expect("it fits"),
        SECTORS * 512,
        "the whole disk, as a guest sees it"
    );
    assert_eq!(&read[0..512], &front[..]);
    let at = usize::try_from(8 * CLUSTER).expect("it fits");
    assert_eq!(&read[at..at + 1024], &later[..]);
    // And the hole between them is zeroes, which is what an unallocated cluster
    // means and the whole reason this format is used.
    assert!(read[512..at].iter().all(|byte| *byte == 0));
}

#[test]
fn two_things_in_one_cluster_are_one_cluster() {
    // A partition table is 34 sectors and the filesystem after it starts at 2048,
    // so the front of a disk really does have two extents in one cluster. The
    // cluster is allocated once and holds both.
    let front = vec![0xAB; 512];
    let after = vec![0xCD; 512];
    let mut out = Vec::new();
    let packed = qcow2::write(
        &Disk {
            sectors: SECTORS,
            extents: &[
                Extent {
                    at: 0,
                    bytes: &front,
                },
                Extent {
                    at: 1024,
                    bytes: &after,
                },
                // And an extent with nothing in it at all, which is what a data
                // partition of no declared contents is: not an error, and not a
                // cluster either.
                Extent {
                    at: 4096,
                    bytes: &[],
                },
            ],
        },
        &mut out,
    )
    .expect("a disk");

    assert_eq!(packed.clusters, 1, "one cluster, holding both");

    let l1 = usize::try_from(be_u64_at(&out, 40)).expect("it fits");
    let l2 = usize::try_from(be_u64_at(&out, l1) & !(1 << 63)).expect("it fits");
    let at = usize::try_from(be_u64_at(&out, l2) & !(1 << 63)).expect("it fits");
    assert_eq!(&out[at..at + 512], &front[..]);
    assert_eq!(&out[at + 1024..at + 1536], &after[..]);
    assert!(
        out[at + 512..at + 1024].iter().all(|byte| *byte == 0),
        "and zeroes between them"
    );
}

#[test]
fn an_overlay_holds_whole_clusters_of_its_disk_over_a_file_qemu_finds() {
    // What it holds itself is read from it and never from the file
    // beneath: a stretch that cuts a cluster, runs past the disk or leaves
    // out a cluster that holds something is a disk QEMU reads part from
    // each, and refused.
    let backing = |start: u64, end: u64| qcow2::Backing {
        file: std::path::Path::new("/var/lib/image.qcow2"),
        format: "qcow2",
        covered: start..end,
    };
    let something = vec![0xAB; 512];
    let disk = |extents| Disk {
        sectors: SECTORS,
        extents,
    };
    let inside = [Extent {
        at: 2 * CLUSTER,
        bytes: &something,
    }];
    let bytes = SECTORS * 512;
    for (start, end) in [
        (CLUSTER + 1, 4 * CLUSTER),
        (CLUSTER, 4 * CLUSTER - 1),
        (4 * CLUSTER, 4 * CLUSTER),
        (CLUSTER, bytes + CLUSTER),
        (3 * CLUSTER, 4 * CLUSTER),
    ] {
        let refused = qcow2::overlay(&disk(&inside), &backing(start, end), &mut Vec::new())
            .expect_err("uncovered");
        assert!(
            matches!(refused, Error::Uncovered { start: from, end: to, bytes: held } if (from, to, held) == (start, end, bytes)),
            "{start}..{end}: {}",
            atomos_error::said(&refused)
        );
    }
    let said = qcow2::overlay(
        &disk(&inside),
        &backing(3 * CLUSTER, 4 * CLUSTER),
        &mut Vec::new(),
    )
    .expect_err("uncovered")
    .to_string();
    assert_eq!(
        said,
        format!(
            "an overlay covering bytes {} to {} of a disk of {bytes}: what it holds itself is \
             whole clusters of 65536 bytes within the disk, as a cluster is read from the \
             overlay or from the file beneath it and never from both",
            3 * CLUSTER,
            4 * CLUSTER
        )
    );
    // To the disk's end, which is whole clusters here, and nothing in it.
    qcow2::overlay(&disk(&[]), &backing(CLUSTER, bytes), &mut Vec::new()).expect("covered");
    // Nothing covered: every byte the backing file's, and only its tables
    // in the overlay -- a vendor's image beneath a machine's disk.
    let mut nothing = Vec::new();
    let packed = qcow2::overlay(&disk(&[]), &backing(0, 0), &mut nothing).expect("covered");
    assert_eq!(packed.clusters, 0, "no cluster of its own");
    assert_eq!(packed.bytes, u64::try_from(nothing.len()).expect("small"));
    assert_eq!(be_u64_at(&nothing, 24), bytes, "the disk's whole size");
    // Its L2 tables: none, as no cluster reads otherwise than from beneath.
    let l1 = usize::try_from(be_u64_at(&nothing, 40)).expect("small");
    let entries = usize::try_from(be_u32_at(&nothing, 36)).expect("small");
    assert!(
        nothing[l1..l1 + entries * 8].iter().all(|byte| *byte == 0),
        "every L1 entry unallocated"
    );
    // A backing file QEMU would look for beside the overlay, or by a name
    // longer than it reads.
    let long = format!("/{}", "a".repeat(1023));
    for file in ["image.qcow2", long.as_str()] {
        let refused = qcow2::overlay(
            &disk(&inside),
            &qcow2::Backing {
                file: std::path::Path::new(file),
                format: "qcow2",
                covered: CLUSTER..4 * CLUSTER,
            },
            &mut Vec::new(),
        )
        .expect_err("not found");
        assert_eq!(
            refused.to_string(),
            format!(
                "{file} cannot be the file beneath an overlay: QEMU reads it by an absolute path \
                 of at most 1023 bytes"
            )
        );
    }
}
