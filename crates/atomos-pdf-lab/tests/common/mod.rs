// SPDX-License-Identifier: Apache-2.0

//! Pages the measures' tests draw: white with black dots, any colours, and
//! PNG files written by the png crate's own encoder; and the scheduler and
//! the ZIP and tar archives the store's and the survey's tests fetch
//! through and from; and a directory of a test's own, which the store's
//! and the corpus gates' tests lay their stores in.

#![allow(dead_code, reason = "each test target uses some of these helpers")]

use std::io::Write as _;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_oci::fetch::{Scheduler, Settings};
use atomos_pdf_lab::raster::Raster;
use proptest::prelude::{Strategy, any, prop};

/// A directory of the test's own.
pub(crate) fn directory() -> tempfile::TempDir {
    tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// White.
pub(crate) const WHITE: [u8; 3] = [255, 255, 255];

/// Black.
pub(crate) const BLACK: [u8; 3] = [0, 0, 0];

/// A white page of `width` by `height` with a black dot at each of `dots`.
pub(crate) fn dotted(width: u32, height: u32, dots: &[(u32, u32)]) -> Raster {
    let mut pixels = vec![WHITE; usize::try_from(width * height).expect("a size")];
    for (x, y) in dots {
        pixels[usize::try_from(y * width + x).expect("a place")] = BLACK;
    }
    Raster::new(width, height, pixels).expect("a page")
}

/// Any page of 1 to 48 pixels a side, any colours.
pub(crate) fn any_page() -> impl Strategy<Value = Raster> {
    (1_u32..=48, 1_u32..=48).prop_flat_map(|(width, height)| {
        prop::collection::vec(
            any::<[u8; 3]>(),
            usize::try_from(width * height).expect("a size"),
        )
        .prop_map(move |pixels| Raster::new(width, height, pixels).expect("a page"))
    })
}

/// Two pages of one size, 1 to 48 pixels a side, any colours.
pub(crate) fn any_pair() -> impl Strategy<Value = (Raster, Raster)> {
    (1_u32..=48, 1_u32..=48).prop_flat_map(|(width, height)| {
        let count = usize::try_from(width * height).expect("a size");
        (
            prop::collection::vec(any::<[u8; 3]>(), count),
            prop::collection::vec(any::<[u8; 3]>(), count),
        )
            .prop_map(move |(first, second)| {
                (
                    Raster::new(width, height, first).expect("a page"),
                    Raster::new(width, height, second).expect("a page"),
                )
            })
    })
}

/// `samples` written as a PNG file of `width` by `height`, of `colour` and
/// `depth`, by the png crate's encoder.
pub(crate) fn png(
    width: u32,
    height: u32,
    colour: png::ColorType,
    depth: png::BitDepth,
    samples: &[u8],
    palette: Option<&[u8]>,
) -> Vec<u8> {
    let mut file = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut file, width, height);
        encoder.set_color(colour);
        encoder.set_depth(depth);
        if let Some(palette) = palette {
            encoder.set_palette(palette.to_vec());
        }
        let mut writer = encoder.write_header().expect("a header");
        writer.write_image_data(samples).expect("the samples");
    }
    file
}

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

/// A ZIP archive of one stored member, `name`, whose data no longer has
/// its CRC-32: the data's last byte changed where it lies in the archive.
pub(crate) fn corrupted_zip(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut writer =
        atomos_archive::zip::Writer::new(std::io::Cursor::new(Vec::new())).expect("a writer");
    let header = atomos_archive::zip::Header {
        method: atomos_archive::zip::Method::Stored,
        ..atomos_archive::zip::Header::file(name)
    };
    writer
        .put(
            &header,
            &mut &bytes[..],
            u64::try_from(bytes.len()).expect("a size"),
        )
        .expect("a member");
    let mut corrupted = writer.finish().expect("an archive").into_inner();
    let data = corrupted
        .windows(bytes.len())
        .position(|window| window == bytes)
        .expect("the stored data");
    corrupted[data + bytes.len() - 1] ^= 0xff;
    corrupted
}

/// A tar archive of `members`, written by atomos's own writer.
pub(crate) fn tar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer =
        atomos_archive::tar::Writer::new(Vec::new(), atomos_archive::tar::Format::Ustar);
    for (name, bytes) in members {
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
    writer.finish().expect("an archive")
}

/// `bytes` packed with gzip.
pub(crate) fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut packed = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
    packed.write_all(bytes).expect("packed");
    packed.finish().expect("packed")
}
