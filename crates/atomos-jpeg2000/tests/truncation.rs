// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Streams cut short (clarity rounds 21 and 24): where the data end before
//! a codestream's first tile-part's data -- inside a signature, a box of a
//! JP2 file, the main header or a tile-part header -- the read or the
//! decode is refused as [`Error::Truncated`], naming where; cut after that,
//! the decode gives what the data held, at the image's size, and says it
//! is not complete. Each stream is a fixture cut at a place its own markers
//! and boxes give.

mod common;

use atomos_jpeg2000::{Error, Image, Settings};

use common::{stream, unlimited};

/// `data` read and decoded: the decoded size and whether the decode is
/// complete.
fn decoded(data: &[u8]) -> Result<((u32, u32), bool), Error> {
    let budget = unlimited();
    let image = Image::read(data, &Settings::default(), &budget)?;
    let decoded = image.decode(&budget)?;
    Ok(((decoded.width(), decoded.height()), decoded.complete()))
}

/// Where the `occurrence`-th marker of `code` (0xFF, then the code)
/// stands in `data`, from 0.
fn marker_at(data: &[u8], code: u8, occurrence: usize) -> usize {
    data.windows(2)
        .enumerate()
        .filter(|(_, pair)| *pair == [0xFF, code])
        .nth(occurrence)
        .map(|(offset, _)| offset)
        .expect("the marker is there")
}

/// The SOT, SOD and COD markers' codes (T.800 Table A.2).
const SOT: u8 = 0x90;
const SOD: u8 = 0x93;
const COD: u8 = 0x52;

/// Verifies: REQ-PDF-19, REQ-PDF-25. Technique: boundary. Oracle:
/// specification. (A whole codestream is complete; cut halfway into its
/// one tile-part's data, or right after its SOD, it decodes at its size
/// and is not complete: the packets the headers promise are not all
/// there.)
#[test]
fn a_codestream_cut_inside_its_data_decodes_at_its_size_and_is_not_complete() {
    let data = stream("codestream_gray");
    let (size, complete) = decoded(&data).expect("the whole stream decodes");
    assert!(complete);
    let start = marker_at(&data, SOD, 0) + 2;
    let half = start + (data.len() - start) / 2;
    assert_eq!(decoded(&data[..half]), Ok((size, false)));
    assert_eq!(decoded(&data[..start]), Ok((size, false)));
    // The last byte gone is EOC's: every packet was read.
    assert_eq!(decoded(&data[..data.len() - 2]), Ok((size, true)));
}

/// Verifies: REQ-PDF-19, REQ-PDF-25. Technique: boundary. Oracle:
/// specification. (Cut inside the main header -- inside SIZ, inside COD,
/// before the first SOT -- or inside the first tile-part's header, before
/// its data: refused as `Truncated`, naming where.)
#[test]
fn a_codestream_cut_before_its_first_tile_part_s_data_is_truncated() {
    let data = stream("codestream_gray");
    let sot = marker_at(&data, SOT, 0);
    let cod = marker_at(&data, COD, 0);
    let sod = marker_at(&data, SOD, 0);
    for (end, place) in [
        (10, "inside the SIZ marker segment"),
        (cod + 5, "inside a COD marker segment"),
        (sot, "inside the main header"),
        (sot + 1, "inside a marker"),
        (sot + 6, "inside an SOT marker segment"),
        (sod, "inside a tile-part header"),
    ] {
        assert_eq!(decoded(&data[..end]), Err(Error::Truncated(place)), "{end}");
    }
}

/// Verifies: REQ-PDF-19, REQ-PDF-25. Technique: boundary. Oracle:
/// specification. (T.800 A.4.2: a Psot of 0 says the tile-part runs to the
/// end of the data. Whole, such a stream decodes complete; cut halfway into
/// its data, it decodes and is not complete; cut before its SOD, the data
/// end inside its tile-part header -- `Truncated`, not a tile-part that
/// ends there without data.)
#[test]
fn a_tile_part_to_the_end_of_the_data_cut_before_its_sod_is_truncated() {
    let mut data = stream("codestream_gray");
    let psot = marker_at(&data, SOT, 0) + 6;
    data[psot..psot + 4].copy_from_slice(&[0, 0, 0, 0]);
    let (size, complete) = decoded(&data).expect("the whole stream decodes");
    assert!(complete);
    let sod = marker_at(&data, SOD, 0);
    let half = sod + (data.len() - sod) / 2;
    assert_eq!(decoded(&data[..half]), Ok((size, false)));
    assert_eq!(
        decoded(&data[..sod]),
        Err(Error::Truncated("inside a tile-part header"))
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: specification.
/// (Data that end inside a JP2 signature or a codestream's SOC and SIZ,
/// none at all among them, end inside a signature; other bytes are of no
/// signature.)
#[test]
fn data_cut_inside_a_signature_are_truncated_and_others_of_no_signature() {
    let budget = unlimited();
    let read =
        |data: &[u8]| Image::read(data, &Settings::default(), &budget).map(|image| image.width());
    let cut = Err(Error::Truncated("inside the signature"));
    assert_eq!(read(&stream("codestream_gray")[..3]), cut);
    assert_eq!(read(&stream("jp2_colr_srgb")[..7]), cut);
    assert_eq!(read(&[]), cut);
    assert_eq!(read(&[0xFF, 0x4F, 0xFF, 0x52]), Err(Error::NoSignature));
    let raw = |data: &[u8]| {
        Image::read_codestream(data, 1, &Settings::default(), &budget).map(|image| image.width())
    };
    assert_eq!(raw(&[0xFF, 0x4F]), cut);
    assert_eq!(raw(&stream("jp2_colr_srgb")[..7]), Err(Error::NoSignature));
}

/// Verifies: REQ-PDF-19, REQ-PDF-25. Technique: boundary. Oracle:
/// specification. (A JP2 file of a signature, a file type box of 20 bytes
/// at 12, a header box of 45 at 32 -- an image header box of 22 at 40 and
/// a colour specification box of 15 at 62 -- and a codestream box at 77:
/// cut inside a box's header, inside the file type box, inside the colour
/// specification's header or its contents, inside the codestream box's
/// header or its main header,
/// it is truncated; cut inside the codestream's data it decodes and is not
/// complete.)
#[test]
fn a_jp2_file_cut_before_its_codestream_s_data_is_truncated() {
    let data = stream("jp2_colr_srgb");
    let (size, complete) = decoded(&data).expect("the whole file decodes");
    assert!(complete);
    for (end, place) in [
        (14, "inside a box's header"),
        (20, "before the JP2 file's codestream"),
        (72, "inside the JP2 header box"),
        (64, "inside the JP2 header box"),
        (50, "before the JP2 file's codestream"),
        (80, "before the JP2 file's codestream"),
        (100, "inside the SIZ marker segment"),
    ] {
        assert_eq!(decoded(&data[..end]), Err(Error::Truncated(place)), "{end}");
    }
    let start = marker_at(&data, SOD, 0) + 2;
    assert_eq!(
        decoded(&data[..start + (data.len() - start) / 2]),
        Ok((size, false))
    );
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: specification.
/// (A JP2 file whose boxes end whole before a codestream box holds no
/// codestream; so does one whose next box states a length shorter than
/// its own header, which ends the file's boxes, as other readers read it.)
#[test]
fn a_jp2_file_whole_without_a_codestream_box_holds_no_codestream() {
    let data = stream("jp2_colr_srgb");
    assert_eq!(decoded(&data[..77]), Err(Error::NoCodestream));
    let mut short = data[..77].to_vec();
    short.extend_from_slice(&[0, 0, 0, 4, b'j', b'p', b'2', b'c']);
    short.extend_from_slice(&data[85..]);
    assert_eq!(decoded(&short), Err(Error::NoCodestream));
}

/// Verifies: REQ-PDF-19, REQ-PDF-25. Technique: boundary. Oracle:
/// specification. (A codestream of 16 tiles, a tile-part each: cut
/// inside the second tile-part's SOT, or before its data, the first tile
/// stands, the others are empty, and the decode is not complete.)
#[test]
fn a_codestream_cut_inside_a_later_tile_part_s_header_keeps_the_tiles_before() {
    let data = stream("quantization_irreversible_tiny_tiles");
    let (size, complete) = decoded(&data).expect("the whole stream decodes");
    assert!(complete);
    let second = marker_at(&data, SOT, 1);
    let second_data = marker_at(&data, SOD, 1);
    for end in [second + 6, second_data] {
        assert_eq!(decoded(&data[..end]), Ok((size, false)), "{end}");
    }
}
