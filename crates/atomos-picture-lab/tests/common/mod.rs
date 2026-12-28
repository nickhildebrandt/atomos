// SPDX-License-Identifier: Apache-2.0

//! What the lab's tests share: the scheduler and the archives the survey's
//! and the store's tests fetch through and from, and a small lab -- terms,
//! sources, named files, a corpus and engines -- the readings' and the
//! targets' tests hold their rows to.

#![allow(dead_code, reason = "each test target uses some of these helpers")]

use std::io::Write as _;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_oci::fetch::{Scheduler, Settings};
use atomos_pdf_lab::manifest::Digest;
use atomos_picture_lab::engines::Engines;
use atomos_picture_lab::manifest::Manifest;

/// A scheduler that asks once, so it never pauses for a second attempt: a
/// file a test hosts wrongly is wrong at every attempt.
pub(crate) fn scheduler() -> Scheduler {
    Scheduler::new(
        Settings {
            attempts: 1,
            ..Settings::default()
        },
        Checked::Not(Unchecked::TestAuthority),
    )
}

/// A ZIP archive of `members`, written by atomos's own writer.
pub(crate) fn zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer =
        atomos_archive::zip::Writer::new(std::io::Cursor::new(Vec::new())).expect("a writer");
    for (name, bytes) in members {
        writer
            .put(
                &atomos_archive::zip::Header::file(name),
                &mut &bytes[..],
                u64::try_from(bytes.len()).expect("a size"),
            )
            .expect("a member");
    }
    writer.finish().expect("an archive").into_inner()
}

/// `members` as a tar archive packed with gzip, as GitHub serves a tree,
/// each member beneath the directory `top`.
pub(crate) fn tar_gz(top: &str, members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer =
        atomos_archive::tar::Writer::new(Vec::new(), atomos_archive::tar::Format::Ustar);
    let directory = format!("{top}/");
    writer
        .put(
            &atomos_archive::tar::Header::directory(directory.as_bytes()),
            &mut &b""[..],
        )
        .expect("a directory");
    for (name, bytes) in members {
        let name = format!("{top}/{name}");
        writer
            .put(
                &atomos_archive::tar::Header::file(
                    name.as_bytes(),
                    u64::try_from(bytes.len()).expect("a size"),
                ),
                &mut &bytes[..],
            )
            .expect("a member");
    }
    let mut packed = atomos_archive_encoder::Encoder::new(
        atomos_archive_encoder::Encoding::Gzip(atomos_archive_methods::Gzip(6)),
        Vec::new(),
    )
    .expect("an encoder");
    packed
        .write_all(&writer.finish().expect("an archive"))
        .expect("packed");
    packed.finish().expect("packed")
}

/// The terms of the small lab: one redistributed, one not.
pub(crate) const TERMS: &str = "cc0\tyes\thttps://e.org/cc0\tCC0 1.0\n\
                                own\tno\t-\tnot stated\n";

/// The sources of the small lab: a suite of conformance files and the
/// photos named one by one.
pub(crate) const SOURCES: &str = "suite\tcc0\tv1\thttps://github.com/o/suite\ttree png\tconformance\tx\n\
                                  photos\town\t2026-12-28\thttps://e.org/photos\tfiles\tspeed,colour\tx\n";

/// The photos named one by one.
pub(crate) const FILES: &str = "photos\tbig.jpg\thttps://e.org/big.jpg\n";

/// The bytes of the small lab's suite file.
pub(crate) const SUITE: &[u8] = b"\x89PNG-suite";

/// The bytes of the small lab's photo.
pub(crate) const PHOTO: &[u8] = b"\xff\xd8photo";

/// The small lab's corpus table: its two files.
pub(crate) fn corpus() -> String {
    format!(
        "suite/basn0g01.png\t{}\t{}\thttps://raw.e.org/o/suite/v1/png/basn0g01.png\t-\tconformance\n\
         photos/big.jpg\t{}\t{}\thttps://e.org/big.jpg\t-\tcolour,speed\n",
        Digest::of(SUITE),
        SUITE.len(),
        Digest::of(PHOTO),
        PHOTO.len(),
    )
}

/// The small lab's manifest.
pub(crate) fn manifest() -> Manifest {
    Manifest::read(TERMS, SOURCES, FILES, &corpus()).expect("the small lab's manifest")
}

/// The small lab's engines: two references and an engine of atomos's own.
pub(crate) const ENGINES: &str = "\
libjpeg-turbo\treference\t3.2.0\thttps://e.org/libjpeg-turbo-3.2.0.tar.gz\t\
1111111111111111111111111111111111111111111111111111111111111111\t100\tBSD-3-Clause\tcmake -DCMAKE_BUILD_TYPE=Release\n\
jpegli\treference\t0.12.0\thttps://e.org/libjxl-0.12.0.tar.gz\t\
2222222222222222222222222222222222222222222222222222222222222222\t200\tBSD-3-Clause\tcmake -DCMAKE_BUILD_TYPE=Release\n\
zune-jpeg\tatomos\t0.5.17\thttps://e.org/zune-jpeg-0.5.17.crate\t\
3333333333333333333333333333333333333333333333333333333333333333\t300\tMIT OR Apache-2.0 OR Zlib\tcargo build --release\n";

/// The run's facts that name the archive each of the small lab's engines
/// was built from, as engines.tsv pins it.
pub(crate) const RELEASES: &str = "\
# run:\trelease libjpeg-turbo\t1111111111111111111111111111111111111111111111111111111111111111\n\
# run:\trelease jpegli\t2222222222222222222222222222222222222222222222222222222222222222\n\
# run:\trelease zune-jpeg\t3333333333333333333333333333333333333333333333333333333333333333\n";

/// The small lab's engines, read.
pub(crate) fn engines() -> Engines {
    Engines::read(ENGINES).expect("the small lab's engines")
}

/// `count` runs from `first` up by `step` nanoseconds, as a row writes
/// them.
pub(crate) fn runs(first: u64, step: u64, count: u64) -> String {
    (0..count)
        .map(|run| (first + run * step).to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// A row of the readings table: `engine` at `version` decoding the photo
/// to `output` with `threads`, its processor times `cpu`, its wall times
/// the same, its peak `peak`.
pub(crate) fn reading(
    (engine, version): (&str, &str),
    (task, output, picture): (&str, &str, &str),
    threads: u32,
    cpu: &str,
    peak: &str,
) -> String {
    let digest = if picture == "suite/basn0g01.png" {
        Digest::of(SUITE)
    } else {
        Digest::of(PHOTO)
    };
    format!(
        "{engine}\t{version}\t{task}\t{output}\t{picture}\t{digest}\t4000\t3000\t{threads}\t{cpu}\t{cpu}\t{peak}\t36000000\t-\t-\n"
    )
}
