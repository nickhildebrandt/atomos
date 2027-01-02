// SPDX-License-Identifier: GPL-3.0-or-later

//! The helper's work in the test's own process: what it makes of each
//! format, size and colour description, what it refuses, the record it
//! hands over, and its answers on a channel -- the frames' pixels in the
//! memory each request brought.

mod common;

use std::fs::File;
use std::io::{self, Cursor, Read};
use std::num::NonZeroU16;
use std::os::unix::fs::FileExt as _;

use atomos_colour::{Kind, MOST_PROFILE_BYTES, Profile};
use atomos_confinement::channel::{Breach, Channel, FRAMED, Fault, pair};
use atomos_confinement::helper::Ended;
use atomos_metadata::container::Part;
use atomos_metadata::{Orientation, Record};
use atomos_picture::protocol::{
    self, Colour, Dropped, Format, LONGEST_MESSAGE, MAXIMUM_IMAGE_BYTES, Malformed, MemoryFormat,
    Message, REQUEST_LENGTH, Refusal, Request, Sides, Size, Space,
};
use atomos_picture_loader::colour::{self, TOLERANCE};
use atomos_picture_loader::decode::{self, Description, Raster};
use atomos_picture_loader::{
    Answer, LARGEST_FRAME, LIMITS, SYSTEM_CALLS, answer, memory, resized, serve, system_calls, work,
};
use atomos_syscall::fs::{SealFlags, fcntl_add_seals};
use atomos_syscall::net::{RecvFlags, recvmsg};
use atomos_syscall_process::random::Seeded;
use moxcms::{ColorProfile, DataColorSpace};
use proptest::prelude::{Just, Strategy, TestCaseError, any, prop_assert_eq, prop_oneof, proptest};

use common::{difference, frames, images};

/// A request for a frame fitted into `width` by `height`, in the picture's
/// own space.
fn fitted(width: u32, height: u32) -> Request {
    Request::fitted(width, height, Colour::Native).expect("a box")
}

/// The answer for `bytes` that `request` asks for, made.
fn made(bytes: &[u8], request: Request) -> Answer {
    answer(bytes, request)
        .unwrap_or_else(|refusal| panic!("refused: {}", atomos_error::said(&refusal)))
}

/// The mean of each of the first three samples of `pixels`, eight-bit, of
/// `channels` samples each.
fn means(pixels: &[u8], channels: usize) -> [f64; 3] {
    let mut sums = [0.0; 3];
    let mut count = 0.0;
    for pixel in pixels.chunks_exact(channels) {
        for (sum, &sample) in sums.iter_mut().zip(pixel) {
            *sum += f64::from(sample);
        }
        count += 1.0;
    }
    sums.map(|sum| sum / count)
}

#[test]
fn a_jpeg_is_decoded_whole_and_says_its_stored_size_and_colours() {
    let jpeg = images::photo_jpeg(1600, 1200);
    let decoded = decode::decode(Format::Jpeg, &jpeg, None).expect("decoded");
    assert_eq!((decoded.raster.width, decoded.raster.height), (1600, 1200));
    assert_eq!((decoded.stored_width, decoded.stored_height), (1600, 1200));
    assert_eq!(decoded.raster.memory, MemoryFormat::R8g8b8);
    assert_eq!(decoded.raster.pixels.len(), 1600 * 1200 * 3);
    assert_eq!(decoded.description, Description::Unmanaged);
}

#[test]
fn a_jpeg_frame_is_exactly_the_fit_and_shows_the_pictures_colours() {
    let width = 1600;
    let height = 1200;
    let pixels = images::photo(width, height);
    let jpeg = images::jpeg(width, height, &pixels, false, 90);
    let answer = made(&jpeg, fitted(500, 500));
    let header = answer.header;
    assert_eq!((header.width, header.height), (500, 375));
    assert_eq!((header.stored_width, header.stored_height), (1600, 1200));
    assert_eq!(header.format, Format::Jpeg);
    assert_eq!(header.memory, MemoryFormat::R8g8b8);
    assert_eq!(header.space, Space::Srgb);
    assert_eq!(header.stride, 500 * 3);
    assert!(!header.more_images);
    assert_eq!(answer.pixels.len(), 500 * 375 * 3);
    let shown = means(&answer.pixels, 3);
    let original = means(&pixels, 3);
    for (shown, original) in shown.iter().zip(original) {
        assert!(
            (shown - original).abs() < 2.0,
            "the frame's means {shown} against the picture's {original}"
        );
    }
    let whole = made(&jpeg, Request::whole(Colour::Native));
    assert_eq!((whole.header.width, whole.header.height), (1600, 1200));
    assert_eq!(whole.pixels.len(), 1600 * 1200 * 3);
}

#[test]
fn a_grey_jpeg_stays_grey() {
    let jpeg = images::grey_jpeg(320, 240);
    let answer = made(&jpeg, fitted(160, 160));
    assert_eq!(answer.header.memory, MemoryFormat::G8);
    assert_eq!((answer.header.width, answer.header.height), (160, 120));
    assert_eq!(answer.pixels.len(), 160 * 120);
}

#[test]
fn the_box_is_turned_where_the_orientation_turns_the_picture_and_the_pixels_are_not() {
    let jpeg = images::with_exif(&images::photo_jpeg(1600, 1200), &images::exif(6, "Camera"));
    // Shown turned a quarter: a portrait box of 300 by 400 fits the stored
    // landscape at 400 by 300.
    let answer = made(&jpeg, fitted(300, 400));
    assert_eq!((answer.header.width, answer.header.height), (400, 300));
    assert!(answer.orientation.transposes());
    let upright = images::with_exif(&images::photo_jpeg(1600, 1200), &images::exif(1, "Camera"));
    let answer = made(&upright, fitted(300, 400));
    assert_eq!((answer.header.width, answer.header.height), (300, 225));
}

#[test]
fn the_orientation_is_the_engines_and_travels_as_the_protocols_block() {
    let jpeg = images::with_exif(&images::photo_jpeg(64, 48), &images::exif(3, "Camera"));
    let answer = made(&jpeg, fitted(32, 32));
    assert_eq!(
        answer.orientation,
        Record::read(&jpeg).expect("read").orientation()
    );
    assert_eq!(answer.orientation, turn(3));
    assert_eq!(protocol::orientation(&answer.metadata()), Some(turn(3)));
    // A picture without metadata travels upright, as an empty block.
    let plain = made(&images::photo_jpeg(64, 48), fitted(32, 32));
    assert_eq!(plain.orientation, Orientation::UPRIGHT);
    assert_eq!(plain.metadata(), Vec::<u8>::new());
    // A file whose metadata does not read is shown as stored: the engine
    // names its EXIF unreadable and reads no orientation from it.
    let broken = images::with_exif(&images::photo_jpeg(64, 48), b"MM\0*\0\0\0\x08\xff");
    let unreadable: Vec<Part> = Record::read(&broken)
        .expect("its container read")
        .unreadable()
        .iter()
        .map(|block| block.part)
        .collect();
    assert_eq!(unreadable, [Part::Exif]);
    assert_eq!(
        made(&broken, fitted(32, 32)).orientation,
        Orientation::UPRIGHT
    );
}

/// The orientation of EXIF's value `value`.
fn turn(value: u16) -> Orientation {
    Orientation::of_exif(value).expect("a value of EXIF's")
}

/// Technique: partition -- an orientation in XMP alone, in each of EXIF's
/// eight values, and one beside EXIF's. Oracle: MWG 2.0's order, EXIF's
/// form read before XMP's (`Record::orientation`), and the protocol's fit
/// of the box turned where the orientation transposes.
#[test]
fn an_orientation_only_xmp_names_turns_the_frame_as_the_engine_reads_it() {
    // A portrait box of 300 by 400 fits the stored landscape at 400 by 300
    // where the picture is shown turned a quarter, at 300 by 225 upright.
    let photo = images::photo_jpeg(1600, 1200);
    for value in 1..=8 {
        let jpeg = images::with_xmp(&photo, &images::xmp(value));
        let answer = made(&jpeg, fitted(300, 400));
        assert_eq!(answer.orientation, turn(value), "XMP's {value}");
        let size = if value >= 5 { (400, 300) } else { (300, 225) };
        assert_eq!(
            (answer.header.width, answer.header.height),
            size,
            "XMP's {value}"
        );
        assert_eq!(
            protocol::orientation(&answer.metadata()),
            Some(turn(value)),
            "XMP's {value}"
        );
    }
    // EXIF's form is read first: XMP's turn beside it is not.
    let both = images::with_xmp(
        &images::with_exif(&photo, &images::exif(1, "Camera")),
        &images::xmp(6),
    );
    assert_eq!(
        made(&both, fitted(300, 400)).orientation,
        Orientation::UPRIGHT
    );
}

/// Technique: partition -- a JPEG of one picture, with a Multi-Picture
/// index, with data after its end; a PNG still and animated. Oracle: CIPA
/// DC-007's `MPF` segment, the data after a JPEG's `EOI`, and PNG's
/// `acTL` (W3C PNG third edition, 11.3.5.1): each a picture no save keeps.
#[test]
fn further_pictures_and_an_animation_are_said_as_more_images() {
    let photo = images::photo_jpeg(64, 48);
    let more = |bytes: &[u8]| made(bytes, fitted(32, 32)).header.more_images;
    assert!(!more(&photo));
    assert!(more(&images::with_segment(&photo, 0xe2, b"MPF\0II*\0")));
    assert!(more(
        &[photo.as_slice(), b"a motion photo's video"].concat()
    ));
    let still = images::png(4, 4, images::GREY, 8, &[0; 16], &[]);
    assert!(!more(&still));
    // One frame, played once: the default picture is the frame.
    let control = [0, 0, 0, 1, 0, 0, 0, 0].to_vec();
    let animated = images::png(4, 4, images::GREY, 8, &[0; 16], &[(*b"acTL", control)]);
    assert!(more(&animated));
}

/// RGBA samples of `width` by `height`: four quarters, the last half
/// transparent.
fn quarters(width: u32, height: u32) -> Vec<u8> {
    let mut data = Vec::new();
    for y in 0..height {
        for x in 0..width {
            data.extend(match (x >= width / 2, y >= height / 2) {
                (false, false) => [255, 0, 0, 255],
                (true, false) => [0, 255, 0, 255],
                (false, true) => [0, 0, 255, 255],
                (true, true) => [255, 255, 255, 128],
            });
        }
    }
    data
}

#[test]
fn a_png_of_every_kind_of_pixel_is_decoded_to_its_memory_format() {
    let rgba = quarters(8, 8);
    let rgb: Vec<u8> = rgba
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|pixel| pixel[..3].to_vec())
        .collect();
    let grey: Vec<u8> = rgba
        .as_chunks::<4>()
        .0
        .iter()
        .map(|pixel| pixel[1])
        .collect();
    let grey_alpha: Vec<u8> = rgba
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|pixel| [pixel[1], pixel[3]])
        .collect();
    let sixteen: Vec<u8> = rgb.iter().flat_map(|&sample| [sample, 0x12]).collect();
    let cases: [(u8, u8, Vec<u8>, MemoryFormat); 6] = [
        (images::RGBA, 8, rgba.clone(), MemoryFormat::R8g8b8a8),
        (images::RGB, 8, rgb, MemoryFormat::R8g8b8),
        (images::GREY, 8, grey.clone(), MemoryFormat::G8),
        (images::GREY_ALPHA, 8, grey_alpha, MemoryFormat::G8a8),
        (images::RGB, 16, sixteen, MemoryFormat::R16g16b16),
        (
            images::GREY,
            16,
            grey.iter().flat_map(|&sample| [sample, 0]).collect(),
            MemoryFormat::G16,
        ),
    ];
    for (kind, depth, data, memory) in cases {
        let png = images::png(8, 8, kind, depth, &data, &[]);
        let answer = made(&png, Request::whole(Colour::Native));
        assert_eq!(answer.header.memory, memory, "kind {kind} at {depth} bits");
        assert_eq!(answer.header.format, Format::Png);
        assert_eq!(answer.header.space, Space::Srgb);
        assert_eq!(
            answer.pixels.len(),
            64 * memory.pixel_bytes(),
            "kind {kind} at {depth} bits"
        );
    }
    // Sixteen-bit samples are turned little-endian: 0xff12 is 12 ff.
    let red: Vec<u8> = [0xff, 0x12, 0, 0, 0, 0].repeat(4);
    let answer = made(
        &images::png(2, 2, images::RGB, 16, &red, &[]),
        Request::whole(Colour::Native),
    );
    assert_eq!(answer.pixels[..6], [0x12, 0xff, 0, 0, 0, 0]);
    // A palette with transparency expands to RGBA.
    let palette = images::png(
        2,
        1,
        images::PALETTE,
        8,
        &[0, 1],
        &[
            (*b"PLTE", vec![255, 0, 0, 0, 0, 255]),
            (*b"tRNS", vec![255, 0]),
        ],
    );
    let answer = made(&palette, Request::whole(Colour::Native));
    assert_eq!(answer.header.memory, MemoryFormat::R8g8b8a8);
    assert_eq!(answer.pixels, [255, 0, 0, 255, 0, 0, 255, 0]);
}

#[test]
fn a_palette_of_broken_or_too_many_entries_is_refused_as_corrupt() {
    let indices = [0_u8; 16];
    // Two entries and two bytes of a third, and 257 whole entries.
    for palette in [vec![255_u8; 8], vec![255_u8; 257 * 3]] {
        let png = images::png(4, 4, images::PALETTE, 8, &indices, &[(*b"PLTE", palette)]);
        assert_eq!(answer(&png, fitted(64, 64)), Err(Refusal::Corrupt));
    }
}

#[test]
fn a_transparent_pixel_lends_its_neighbours_no_colour_when_a_png_is_resized() {
    // A red picture whose right half is fully transparent green.
    let mut data = Vec::new();
    for _ in 0..64 {
        for x in 0..64 {
            data.extend(if x < 32 {
                [255, 0, 0, 255]
            } else {
                [0, 255, 0, 0]
            });
        }
    }
    let png = images::png(64, 64, images::RGBA, 8, &data, &[]);
    let answer = made(&png, fitted(16, 16));
    assert_eq!((answer.header.width, answer.header.height), (16, 16));
    for pixel in answer.pixels.as_chunks::<4>().0 {
        if pixel[3] > 0 {
            assert!(pixel[1] <= 2, "green bled into {pixel:?}");
        }
    }
}

/// `profile` encoded as ICC bytes.
fn encoded(profile: &ColorProfile) -> Vec<u8> {
    profile.encode().expect("an ICC profile")
}

#[test]
fn a_display_p3_photo_keeps_its_pixels_and_says_its_space() {
    let jpeg = images::photo_jpeg(256, 192);
    let p3 = images::with_profile(&jpeg, &encoded(&ColorProfile::new_display_p3()));
    let plain = made(&jpeg, fitted(128, 128));
    let wide = made(&p3, fitted(128, 128));
    assert_eq!(wide.header.space, Space::DisplayP3);
    assert_eq!(wide.header.memory, MemoryFormat::R8g8b8);
    assert_eq!(wide.pixels, plain.pixels);
    // Asked for in sRGB, its colours are converted: a saturated photo
    // moves.
    let request = Request::fitted(128, 128, Colour::Into(Space::Srgb)).expect("a box");
    let converted = made(&p3, request);
    assert_eq!(converted.header.space, Space::Srgb);
    assert_eq!(converted.header.memory, MemoryFormat::R8g8b8);
    assert_ne!(converted.pixels, plain.pixels);
}

#[test]
fn an_srgb_profile_written_by_another_hand_is_srgb_and_changes_nothing() {
    let jpeg = images::photo_jpeg(256, 192);
    let srgb = images::with_profile(&jpeg, &encoded(&ColorProfile::new_srgb()));
    let plain = made(&jpeg, fitted(128, 128));
    let profiled = made(&srgb, fitted(128, 128));
    assert_eq!(profiled.header.space, Space::Srgb);
    assert_eq!(profiled.pixels, plain.pixels);
}

#[test]
fn a_photo_of_another_profile_is_converted_into_rec2020_at_sixteen_bits() {
    let jpeg = images::photo_jpeg(256, 192);
    let adobe = images::with_profile(&jpeg, &encoded(&ColorProfile::new_adobe_rgb()));
    let answer = made(&adobe, fitted(128, 128));
    assert_eq!(answer.header.space, Space::Rec2020);
    assert_eq!(answer.header.memory, MemoryFormat::R16g16b16);
    assert_eq!(answer.header.stride, 128 * 6);
    assert_eq!(answer.pixels.len(), 128 * 96 * 6);
    // And an sRGB photo asked for in Rec.2020 likewise.
    let request = Request::fitted(128, 128, Colour::Into(Space::Rec2020)).expect("a box");
    let answer = made(&jpeg, request);
    assert_eq!(answer.header.space, Space::Rec2020);
    assert_eq!(answer.header.memory, MemoryFormat::R16g16b16);
}

#[test]
fn a_profile_that_does_not_read_or_describes_other_pixels_is_no_description() {
    let jpeg = images::photo_jpeg(64, 48);
    let plain = made(&jpeg, fitted(32, 32));
    let grey_profile = encoded(&ColorProfile::new_gray_with_gamma(2.2));
    for profile in [b"not a profile".to_vec(), grey_profile] {
        let answer = made(&images::with_profile(&jpeg, &profile), fitted(32, 32));
        assert_eq!(answer.header.space, Space::Srgb);
        assert_eq!(answer.pixels, plain.pixels);
    }
}

/// A PNG of 16 by 16 photo-like RGB pixels carrying `iccp` as its `iCCP`
/// chunk's data, and the same picture without it.
fn profiled_png(iccp: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    let rgb = images::photo(16, 16);
    let with = images::png(16, 16, images::RGB, 8, &rgb, &[(*b"iCCP", iccp)]);
    let without = images::png(16, 16, images::RGB, 8, &rgb, &[]);
    (with, without)
}

/// `picture`'s frame held to the frame of the same picture `plain` without
/// its profile: the same pixels in sRGB, said to have dropped `dropped`.
fn shown_without_its_profile(picture: &[u8], plain: &[u8], dropped: Option<Dropped>) {
    let request = fitted(16, 16);
    let answer = made(picture, request);
    assert_eq!(answer.header.space, Space::Srgb);
    assert_eq!(answer.header.dropped, dropped);
    assert_eq!(answer.pixels, made(plain, request).pixels);
}

/// Verifies: REQ-COLOUR-13. Technique: boundary (attack-r74-1's `z600`,
/// codequality-r19-1's inflate). Oracle: specification: a PNG whose
/// `iCCP` inflates to 600 MiB -- some four MiB of the file -- is answered
/// in sRGB with its profile dropped past the bound and said, where `png`
/// inflated it within the whole decode's budget and dropped it silently;
/// a profile of exactly the bound's bytes is gathered whole. What the
/// inflating costs the helper is held in tests/confined.rs.
#[test]
fn a_png_profile_inflating_past_its_bound_is_dropped_said_and_shown_in_srgb() {
    let stream = images::zeros_zlib(600 << 20);
    let (bomb, plain) = profiled_png([b"bomb\0\0".as_slice(), &stream].concat());
    shown_without_its_profile(&bomb, &plain, Some(Dropped::ProfileBound));
    // The stream the helper reads stops a byte past the bound: one of
    // exactly the bound's bytes is gathered, and is no profile of the
    // engine's, a description dropped unsaid as before.
    let at = images::zeros_zlib(MOST_PROFILE_BYTES as u64);
    let (whole, plain) = profiled_png([b"p\0\0".as_slice(), &at].concat());
    shown_without_its_profile(&whole, &plain, None);
    let decoded = decode::decode(Format::Png, &whole, None).expect("decoded");
    let Description::Icc(gathered) = decoded.description else {
        panic!("{:?}", decoded.description);
    };
    assert_eq!(gathered.bytes().len(), MOST_PROFILE_BYTES);
}

/// Verifies: REQ-COLOUR-12, REQ-COLOUR-13. Technique: example
/// (attack-r74-1's `tags96`). Oracle: specification: a profile within the
/// bound of its bytes whose 431,428 entries each name one table is refused
/// at its count, byte 128, before the engine reads an entry -- it read the
/// table once an entry, until the helper's limit or a program's deadline
/// ended it -- and the picture answered in sRGB, the table said.
#[test]
fn a_profile_naming_one_table_for_every_entry_is_dropped_at_its_count_and_said() {
    let profile = images::one_table_for_every_entry();
    assert!(profile.len() <= MOST_PROFILE_BYTES, "{}", profile.len());
    assert!(matches!(
        Profile::bounded(&profile),
        Err(atomos_colour::Unusable::Table(
            atomos_colour::table::Table::Count
        ))
    ));
    let (named, plain) = profiled_png(images::iccp(&profile));
    shown_without_its_profile(&named, &plain, Some(Dropped::ProfileTable));
    let jpeg = images::photo_jpeg(64, 48);
    let pieces = images::with_pieces(&jpeg, &profile);
    let answer = made(&pieces, fitted(32, 32));
    assert_eq!(answer.header.dropped, Some(Dropped::ProfileTable));
    assert_eq!(answer.pixels, made(&jpeg, fitted(32, 32)).pixels);
}

/// Verifies: REQ-COLOUR-13. Technique: partition. Oracle: specification:
/// a PNG whose `iCCP` stream is damaged is a picture of no profile, shown
/// as the same picture without the chunk: the profile was never read, and
/// nothing was dropped past a bound to say.
#[test]
fn a_png_profile_whose_stream_is_damaged_is_no_description() {
    let (damaged, plain) = profiled_png(b"p\0\0no zlib stream".to_vec());
    let decoded = decode::decode(Format::Png, &damaged, None).expect("decoded");
    assert_eq!(decoded.description, Description::Unmanaged);
    shown_without_its_profile(&damaged, &plain, None);
}

/// Verifies: REQ-COLOUR-13. Technique: boundary. Oracle: specification
/// (ICC.1 Annex B.4): a JPEG's profile whose pieces hold the bound of a
/// profile's bytes together is joined; a byte more is dropped, and said.
/// That none of it is copied first is `Embedded::joined`'s, which sums
/// the pieces before it reserves a byte.
#[test]
fn a_jpeg_profile_whose_pieces_pass_the_bound_is_dropped_and_said() {
    let jpeg = images::photo_jpeg(64, 48);
    let at = images::with_pieces(&jpeg, &vec![0; MOST_PROFILE_BYTES]);
    let decoded = decode::decode(Format::Jpeg, &at, None).expect("decoded");
    let Description::Icc(gathered) = decoded.description else {
        panic!("{:?}", decoded.description);
    };
    assert_eq!(gathered.bytes().len(), MOST_PROFILE_BYTES);
    let past = images::with_pieces(&jpeg, &vec![0; MOST_PROFILE_BYTES + 1]);
    let decoded = decode::decode(Format::Jpeg, &past, None).expect("decoded");
    assert_eq!(
        decoded.description,
        Description::Dropped(Dropped::ProfileBound)
    );
    let answer = made(&past, fitted(32, 32));
    assert_eq!(answer.header.dropped, Some(Dropped::ProfileBound));
    assert_eq!(answer.header.space, Space::Srgb);
}

#[test]
fn a_grey_picture_of_a_grey_profile_unlike_srgb_is_converted_to_colour() {
    let grey: Vec<u8> = (0..=255).collect();
    let profile = encoded(&ColorProfile::new_gray_with_gamma(2.2));
    let png = images::png(
        16,
        16,
        images::GREY,
        8,
        &grey,
        &[(*b"iCCP", images::iccp(&profile))],
    );
    let answer = made(&png, Request::whole(Colour::Native));
    assert_eq!(answer.header.space, Space::Rec2020);
    assert_eq!(answer.header.memory, MemoryFormat::R16g16b16);
    // Grey with alpha, sixteen bits, keeps its alpha.
    let grey_alpha: Vec<u8> = (0..=255_u8).flat_map(|grey| [grey, 0, 0x80, 0]).collect();
    let png = images::png(
        16,
        16,
        images::GREY_ALPHA,
        16,
        &grey_alpha,
        &[(*b"iCCP", images::iccp(&profile))],
    );
    let answer = made(&png, Request::whole(Colour::Native));
    assert_eq!(answer.header.memory, MemoryFormat::R16g16b16a16);
    assert!(
        answer
            .pixels
            .as_chunks::<8>()
            .0
            .iter()
            .all(|pixel| pixel[6..] == [0, 0x80])
    );
}

#[test]
fn a_pngs_code_points_come_before_its_profile() {
    let rgb: Vec<u8> = images::photo(16, 16);
    let adobe = images::iccp(&encoded(&ColorProfile::new_adobe_rgb()));
    // Display P3's code points, beside a profile they take precedence over.
    let png = images::png(
        16,
        16,
        images::RGB,
        8,
        &rgb,
        &[(*b"cICP", vec![12, 13, 0, 1]), (*b"iCCP", adobe.clone())],
    );
    let answer = made(&png, Request::whole(Colour::Native));
    assert_eq!(answer.header.space, Space::DisplayP3);
    assert_eq!(answer.pixels, rgb);
    // Code points that name nothing known are no description.
    let png = images::png(
        16,
        16,
        images::RGB,
        8,
        &rgb,
        &[(*b"cICP", vec![99, 13, 0, 1])],
    );
    let answer = made(&png, Request::whole(Colour::Native));
    assert_eq!(answer.header.space, Space::Srgb);
    assert_eq!(answer.pixels, rgb);
    // Rec.2020's own code points keep their pixels, eight bits.
    let png = images::png(
        16,
        16,
        images::RGB,
        8,
        &rgb,
        &[(*b"cICP", vec![9, 13, 0, 1])],
    );
    let answer = made(&png, Request::whole(Colour::Native));
    assert_eq!(answer.header.space, Space::Rec2020);
    assert_eq!(answer.header.memory, MemoryFormat::R8g8b8);
    assert_eq!(answer.pixels, rgb);
    // A sixteen-bit RGBA picture converted keeps sixteen bits and alpha.
    let rgba16: Vec<u8> = quarters(4, 4)
        .iter()
        .flat_map(|&sample| [sample, 0])
        .collect();
    let png = images::png(4, 4, images::RGBA, 16, &rgba16, &[(*b"iCCP", adobe)]);
    let answer = made(&png, Request::whole(Colour::Into(Space::DisplayP3)));
    assert_eq!(answer.header.space, Space::DisplayP3);
    assert_eq!(answer.header.memory, MemoryFormat::R16g16b16a16);
}

#[test]
fn a_profile_is_a_space_only_where_no_colour_moves_by_more_than_the_tolerance() {
    let srgb = Profile::srgb();
    let p3 = Profile::display_p3();
    assert!(colour::same(&srgb, MemoryFormat::R8g8b8, Space::Srgb));
    assert!(colour::same(&p3, MemoryFormat::R8g8b8, Space::DisplayP3));
    assert!(!colour::same(&p3, MemoryFormat::R8g8b8, Space::Srgb));
    assert!(!colour::same(&srgb, MemoryFormat::R8g8b8, Space::Rec2020));
    // A profile no transform is made from -- one of other pixels than the
    // probe's -- is no space.
    let mut cmyk = ColorProfile::new_srgb();
    cmyk.color_space = DataColorSpace::Cmyk;
    let cmyk = Profile::read(&encoded(&cmyk)).expect("a CMYK header reads");
    assert!(!colour::same(&cmyk, MemoryFormat::R8g8b8, Space::Srgb));
    assert_eq!(TOLERANCE, 1);
    let profile = |description: &Description, memory| colour::profile(description, memory);
    assert!(profile(&Description::Unmanaged, MemoryFormat::R8g8b8).is_none());
    assert!(profile(&Description::Cicp([1, 13, 0, 1]), MemoryFormat::G8).is_none());
    assert!(profile(&Description::Cicp([1, 13, 0, 1]), MemoryFormat::R8g8b8).is_some());
    assert!(profile(&Description::Cicp([1, 255, 0, 1]), MemoryFormat::R8g8b8).is_none());
    assert!(profile(&Description::Cicp([1, 13, 255, 1]), MemoryFormat::R8g8b8).is_none());
    // Primaries or a transfer unspecified or reserved name nothing.
    assert!(profile(&Description::Cicp([2, 13, 0, 1]), MemoryFormat::R8g8b8).is_none());
    assert!(profile(&Description::Cicp([3, 13, 0, 1]), MemoryFormat::R8g8b8).is_none());
    assert!(profile(&Description::Cicp([1, 2, 0, 1]), MemoryFormat::R8g8b8).is_none());
    // A picture without a description is sRGB's, grey or colour.
    assert_eq!(colour::assumed(MemoryFormat::G16).kind(), Some(Kind::Grey));
    assert_eq!(
        colour::assumed(MemoryFormat::R8g8b8a8).kind(),
        Some(Kind::Rgb)
    );
}

/// Verifies: REQ-FORMAT-234, REQ-FORMAT-235 and REQ-FORMAT-283: each
/// refusal of the helper's work names its reason -- a format it does not
/// decode, a bound with the sides declared, a picture cut short or of no
/// frame. Technique: partition, one picture of each class of refusal.
/// Oracle: the refusal each class is specified to give, with the sides the
/// test wrote into the picture's header.
#[test]
fn every_refusal_of_the_work_is_said_with_its_reason() {
    let jpeg = images::photo_jpeg(64, 48);
    let request = fitted(32, 32);
    let png = images::png(8, 8, images::RGBA, 8, &quarters(8, 8), &[]);
    // A PNG a pixel wider than a side may be.
    let wide = images::png(65_536, 1, images::GREY, 8, &vec![0; 65_536], &[]);
    let side = |width, height| Sides { width, height };
    let cases: [(&str, Vec<u8>, Refusal); 6] = [
        (
            "a GIF",
            b"GIF89a\x01\x00\x01\x00".to_vec(),
            Refusal::Unsupported,
        ),
        (
            "a JPEG of too many pixels",
            images::declaring(&jpeg, 65_535, 65_535),
            Refusal::TooManyPixels(Some(side(65_535, 65_535))),
        ),
        (
            "a JPEG cut short",
            images::cut(&jpeg, jpeg.len() / 2),
            Refusal::Corrupt,
        ),
        (
            "a PNG cut short",
            images::cut(&png, png.len() - 30),
            Refusal::Corrupt,
        ),
        (
            "a PNG too wide",
            wide,
            Refusal::SideTooLong(side(65_536, 1)),
        ),
        (
            "a JPEG of no frame",
            images::cut(&jpeg, 4),
            Refusal::Corrupt,
        ),
    ];
    for (what, bytes, refusal) in cases {
        assert_eq!(answer(&bytes, request), Err(refusal), "{what}");
    }
    // The JPEG cut short is refused whether its transform reduces it -- for
    // the box above, at a half -- or it is decoded whole.
    assert_eq!(
        answer(
            &images::cut(&jpeg, jpeg.len() / 2),
            Request::whole(Colour::Native)
        ),
        Err(Refusal::Corrupt)
    );
}

/// Verifies: decision 0247's amendment of 2026-12-30 (the bound a picture
/// met, said with its sides; clarity round 46, A46-2). Technique:
/// boundary values. Oracle: the bounds as `LONGEST_SIDE` and `MOST_PIXELS`
/// state them -- a side of nought is no picture, one past 65,535 is the
/// side's bound, and only within it the count's.
#[test]
fn the_bounds_hold_each_side_and_the_pixels_together() {
    let side = |width, height| Sides { width, height };
    assert_eq!(decode::bounded(1, 1), Ok(()));
    assert_eq!(decode::bounded(65_535, 4096), Ok(()));
    assert_eq!(decode::bounded(16_384, 16_384), Ok(()));
    assert_eq!(decode::bounded(0, 1), Err(Refusal::Corrupt));
    assert_eq!(decode::bounded(1, 0), Err(Refusal::Corrupt));
    assert_eq!(
        decode::bounded(65_536, 1),
        Err(Refusal::SideTooLong(side(65_536, 1)))
    );
    assert_eq!(
        decode::bounded(1, 65_536),
        Err(Refusal::SideTooLong(side(1, 65_536)))
    );
    // Both bounds met: the side's is said, which a count of a side past
    // the protocol could not carry.
    assert_eq!(
        decode::bounded(70_000, 70_000),
        Err(Refusal::SideTooLong(side(70_000, 70_000)))
    );
    assert_eq!(
        decode::bounded(16_384, 16_385),
        Err(Refusal::TooManyPixels(Some(side(16_384, 16_385))))
    );
    assert_eq!(
        decode::bounded(65_535, 65_535),
        Err(Refusal::TooManyPixels(Some(side(65_535, 65_535))))
    );
}

/// Verifies: REQ-FORMAT-283 (decision 0247 as amended 2026-12-30, the
/// clarity round's A46-2): a picture refused for a side is said as the
/// side's bound, one refused for its count as the count's, each with the
/// sides it declares. Technique: boundary values -- 70,000 by 10 is 700,000
/// pixels, far within the count, its width past the side; 20,000 by
/// 20,000 is 400,000,000 pixels, each side within 65,535. Oracle: the
/// PNG's own `IHDR` fields, read from its bytes by their offsets in the
/// format (W3C PNG third edition, 11.2.1), not by the decoder.
#[test]
fn a_picture_refused_at_a_bound_says_which_with_the_sides_its_header_declares() {
    for (width, height, by_side) in [(70_000, 10, true), (20_000, 20_000, false)] {
        let png = images::declared_png(width, height);
        let field = |at: usize| u32::from_be_bytes(png[at..at + 4].try_into().expect("four"));
        let declared = Sides {
            width: field(16),
            height: field(20),
        };
        let expected = if by_side {
            Refusal::SideTooLong(declared)
        } else {
            Refusal::TooManyPixels(Some(declared))
        };
        assert_eq!(answer(&png, fitted(256, 256)), Err(expected));
        assert_eq!(answer(&png, Request::whole(Colour::Native)), Err(expected));
        let said = protocol::read(&Message::Refused(expected).bytes());
        assert_eq!(said, Ok(Message::Refused(expected)), "{width} by {height}");
    }
}

#[test]
fn a_frame_is_resized_by_the_one_resampler_in_its_memory_format_and_a_short_one_is_corrupt() {
    let raster = Raster {
        width: 2,
        height: 2,
        memory: MemoryFormat::G16a16,
        pixels: vec![7; 16],
    };
    assert_eq!(resized(raster.clone(), 2, 2), Ok(raster.clone()));
    let short = Raster {
        pixels: vec![0; 3],
        ..raster
    };
    assert_eq!(resized(short, 1, 1), Err(Refusal::Corrupt));
    for memory in MemoryFormat::ALL {
        let raster = Raster {
            width: 4,
            height: 4,
            memory,
            pixels: vec![200; 16 * memory.pixel_bytes()],
        };
        let resized = resized(raster, 2, 2).expect("resized");
        assert_eq!(resized.pixels.len(), 4 * memory.pixel_bytes(), "{memory:?}");
    }
}

#[test]
fn a_jpeg_is_decoded_at_the_smallest_scale_of_its_transform_that_holds_its_frame() {
    // Boundary values of the choice: each box's frame of a picture of 1600
    // by 1200 against the eighth (200 by 150), the quarter (400 by 300)
    // and the half (800 by 600) the transform can make.
    let jpeg = images::photo_jpeg(1600, 1200);
    for (within, decoded) in [
        (None, (1600, 1200)),
        (Some((1600, 1200)), (1600, 1200)),
        (Some((801, 601)), (1600, 1200)),
        (Some((800, 600)), (800, 600)),
        (Some((401, 400)), (800, 600)),
        (Some((400, 300)), (400, 300)),
        (Some((201, 200)), (400, 300)),
        (Some((200, 150)), (200, 150)),
        (Some((1, 1)), (200, 150)),
        // Either way round: fitted as it is given, this box's frame is 400
        // by 300, which the quarter holds; turned, 533 by 400, which only
        // the half does -- and the orientation is not known to the decode.
        (Some((400, 1000)), (800, 600)),
    ] {
        let made = decode::decode(Format::Jpeg, &jpeg, within).expect("decoded");
        assert_eq!(
            (made.raster.width, made.raster.height),
            decoded,
            "{within:?}"
        );
        assert_eq!((made.stored_width, made.stored_height), (1600, 1200));
        let length = usize::try_from(decoded.0 * decoded.1 * 3).expect("a length");
        assert_eq!(made.raster.pixels.len(), length);
    }
    // A PNG has no such transform: it decodes whole whatever the box.
    let png = images::png(64, 48, images::RGB, 8, &[90; 64 * 48 * 3], &[]);
    let made = decode::decode(Format::Png, &png, Some((8, 6))).expect("decoded");
    assert_eq!((made.raster.width, made.raster.height), (64, 48));
}

#[test]
fn a_frame_from_a_reduced_decode_lies_within_sight_of_the_whole_decode_resized() {
    // The oracle: the photo decoded whole and resized in linear light
    // alone. The helper's frame comes from the half its transform makes,
    // which averages the samples as they are stored over two pixels.
    let jpeg = images::photo_jpeg(1600, 1200);
    let made = made(&jpeg, fitted(700, 700));
    assert_eq!((made.header.width, made.header.height), (700, 525));
    let whole = decode::decode(Format::Jpeg, &jpeg, None).expect("decoded");
    let reference = resized(whole.raster, 700, 525).expect("resized");
    let (mean, largest) = difference::differences(&reference.pixels, &made.pixels);
    println!("CIEDE2000 from the whole decode: mean {mean:.3}, largest {largest:.3}");
    assert!(mean < 1.0, "mean {mean}");
    assert!(largest < 10.0, "largest {largest}");
}

#[test]
fn the_colour_difference_holds_to_its_published_pairs() {
    difference::the_formula_holds_to_its_published_pairs();
}

#[test]
fn a_raster_whose_samples_do_not_fill_its_pixels_is_refused_its_conversion() {
    // Five samples of a raster of RGB: a pixel and two thirds of one. The
    // engine converts whole pixels alone, at eight bits and at sixteen.
    for (memory, pixels) in [
        (MemoryFormat::R8g8b8, vec![9_u8; 5]),
        (MemoryFormat::R16g16b16, vec![9_u8; 10]),
    ] {
        let raster = Raster {
            width: 2,
            height: 1,
            memory,
            pixels,
        };
        assert_eq!(
            colour::managed(
                raster,
                &Description::Unmanaged,
                Colour::Into(Space::DisplayP3)
            ),
            Err(Refusal::Colour),
            "{memory:?}"
        );
    }
}

#[test]
fn the_limits_hold_the_largest_frame_and_the_list_reads() {
    assert_eq!(LARGEST_FRAME, (1 << 28) * 8);
    // A whole picture of the most pixels, its colours converted beside it,
    // and its file.
    const { assert!(LIMITS.address_space > 2 * LARGEST_FRAME + MAXIMUM_IMAGE_BYTES) };
    assert_eq!(LIMITS.file_size, LARGEST_FRAME);
    assert!(
        atomos_confinement::system_calls::AllowList::read(SYSTEM_CALLS).is_ok(),
        "the list reads"
    );
    assert_ne!(system_calls().entries(), []);
    // fcntl runs with F_GETFD, 1, alone: the restriction the helper lays.
    let fcntl = "fcntl".parse().expect("a call");
    assert_eq!(
        system_calls().restriction(fcntl),
        Some(
            &[atomos_confinement::system_calls::Condition {
                argument: atomos_syscall::seccomp::Argument::Second,
                values: [1].into(),
            }][..]
        )
    );
}

/// Verifies: REQ-PAINT-10. Technique: partition -- a memory open to
/// growing, and one sealed against it. Oracle: `pwrite(2)` and `fcntl(2)`:
/// the bytes from the memory's start, and `EPERM` where it may not grow.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the program's side seals the memory the helper filled, as atomos-picture's client does (decision 0247)"
)]
fn a_frames_pixels_are_written_from_the_start_of_the_memory_its_request_brought() {
    let frame = frames::memory();
    memory::written(&frame, &[1, 2, 3, 4]).expect("written");
    let mut read = [0; 4];
    frame.read_exact_at(&mut read, 0).expect("read");
    assert_eq!(read, [1, 2, 3, 4]);
    assert_eq!(frame.metadata().expect("its length").len(), 4);
    // A memory the helper may not grow takes no frame: the helper refuses
    // the request ([`Refusal::Memory`]) rather than end.
    let held = frames::memory();
    fcntl_add_seals(&held, SealFlags::GROW).expect("sealed");
    let refused = memory::written(&held, &[1, 2, 3, 4]).expect_err("refused");
    assert_eq!(
        refused.raw_os_error(),
        Some(atomos_syscall_process::Errno::PERM.raw_os_error())
    );
}

/// The messages `serve` answers `request` with on `ours`, `memories` beside
/// it, and the descriptors beside each message.
fn answered_to(ours: &Channel, request: &[u8], memories: &[&File]) -> Vec<(Message, usize)> {
    frames::asked(ours, request, memories);
    let mut messages = Vec::new();
    loop {
        let mut buffer = vec![0; LONGEST_MESSAGE];
        let received = recvmsg(ours, &mut buffer, RecvFlags::empty()).expect("received");
        assert!(!received.data_cut, "a message longer than the longest");
        let message = protocol::read(&buffer[..received.length]).expect("a message");
        let last = !matches!(message, Message::Metadata(_));
        messages.push((message, received.descriptors.len()));
        if last {
            return messages;
        }
    }
}

/// The messages `serve` answers `request` with, a memory of the program's
/// beside it, and the memory.
fn answered(ours: &Channel, request: &[u8]) -> (Vec<(Message, usize)>, File) {
    let frame = frames::memory();
    (answered_to(ours, request, &[&frame]), frame)
}

/// `serve` of `picture` on a channel of its own, on a thread of its own:
/// the program's end, and the work, which ends once that end is closed.
fn serving(
    mut picture: impl Read + Send + 'static,
) -> (Channel, std::thread::JoinHandle<Ended<Malformed>>) {
    let (ours, theirs) = pair().expect("a channel");
    let server = std::thread::spawn(move || {
        serve(
            &mut picture,
            &Channel::of(theirs, FRAMED).expect("a channel"),
        )
    });
    (ours, server)
}

/// Why the work on a JPEG ended that was sent `request` with `memories`
/// beside it, and answered nothing.
fn ended_by(request: &[u8], memories: &[&File]) -> Ended<Malformed> {
    let (ours, server) = serving(Cursor::new(images::photo_jpeg(64, 48)));
    frames::asked(&ours, request, memories);
    let ended = server.join().expect("the work ended");
    let mut buffer = [0; 1];
    assert_eq!(
        recvmsg(&ours, &mut buffer, RecvFlags::DONTWAIT).map(|received| received.length),
        Ok(0),
        "an answer to a request that ended the work"
    );
    ended
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the program's side seals the memory the helper filled, as atomos-picture's client does (decision 0247)"
)]
fn the_helper_answers_each_request_on_its_channel_until_the_channel_ends() {
    let (ours, server) = serving(Cursor::new(images::photo_jpeg(64, 48)));
    let (messages, frame) = answered(&ours, &fitted(32, 32).bytes());
    assert!(matches!(messages[0], (Message::Metadata(_), 0)));
    let (Message::Frame(header), 0) = messages[1] else {
        panic!("no frame without descriptors: {messages:?}");
    };
    assert_eq!((header.width, header.height), (32, 24));
    // The pixels are in the program's memory, exactly the frame's bytes.
    assert_eq!(frame.metadata().expect("its length").len(), header.length());
    // A memory that takes no frame is refused as such.
    let request = fitted(32, 32).bytes();
    let held = frames::memory();
    fcntl_add_seals(&held, SealFlags::GROW).expect("sealed");
    assert_eq!(
        answered_to(&ours, &request, &[&held]),
        [(Message::Refused(Refusal::Memory), 0)]
    );
    // The helper goes on serving after a refusal: the whole picture, in
    // sRGB.
    let wide = Request::whole(Colour::Into(Space::Srgb)).bytes();
    assert!(matches!(
        answered(&ours, &wide).0[1],
        (Message::Frame(_), 0)
    ));
    drop(ours);
    assert!(matches!(
        server.join().expect("the helper's work ended"),
        Ended::Closed
    ));
}

/// Verifies: decision 0350 -- a malformed request, or one beside which
/// its memory does not come alone, ends the helper's work unanswered: the
/// program sent it, so the program is broken, and nothing it says next is
/// to be trusted.
#[test]
fn a_request_that_does_not_read_or_brings_no_single_memory_ends_the_work() {
    assert!(matches!(
        ended_by(&[0; REQUEST_LENGTH], &[&frames::memory()]),
        Ended::Refused(Fault::Malformed(_))
    ));
    // A request over the bound, its memory beside it: refused by its
    // length before it is read.
    let mut long = fitted(32, 32).bytes().to_vec();
    long.push(0);
    assert!(matches!(
        ended_by(&long, &[&frames::memory()]),
        Ended::Refused(Fault::Breach(Breach::Oversized {
            length: 17,
            longest: REQUEST_LENGTH
        }))
    ));
    let request = fitted(32, 32).bytes();
    assert!(matches!(
        ended_by(&request, &[]),
        Ended::Refused(Fault::Breach(Breach::Descriptors {
            came: 0,
            expected: 1
        }))
    ));
    assert!(matches!(
        ended_by(&request, &[&frames::memory(), &frames::memory()]),
        Ended::Refused(Fault::Breach(Breach::Descriptors {
            came: 2,
            expected: 1
        }))
    ));
}

/// A picture whose reading fails.
struct Unreadable;

impl Read for Unreadable {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("unreadable"))
    }
}

#[test]
fn a_picture_that_cannot_be_read_or_is_too_long_is_refused_for_every_request() {
    let request = fitted(32, 32).bytes();
    let (ours, server) = serving(Unreadable);
    assert_eq!(
        answered(&ours, &request).0,
        [(Message::Refused(Refusal::Unreadable), 0)]
    );
    drop(ours);
    server.join().expect("ended");
    let (ours, server) = serving(io::repeat(0).take(MAXIMUM_IMAGE_BYTES + 1));
    for _ in 0..2 {
        assert_eq!(
            answered(&ours, &request).0,
            [(Message::Refused(Refusal::TooLarge), 0)]
        );
    }
    drop(ours);
    server.join().expect("ended");
}

#[test]
fn a_helper_whose_parent_closed_the_channel_ends_its_work() {
    let (ours, theirs) = pair().expect("a channel");
    drop(ours);
    let mut input = tempfile::tempfile().expect("a picture");
    let channel = Channel::of(theirs, FRAMED).expect("a channel");
    assert!(matches!(work(&mut input, &channel), Ended::Closed));
}

/// Any colour a request may ask for.
fn colours() -> impl Strategy<Value = Colour> {
    prop_oneof![
        Just(Colour::Native),
        proptest::sample::select(Space::ALL.to_vec()).prop_map(Colour::Into)
    ]
}

/// The frame `answer` made for a picture stored at `stored` that `request`
/// asked for holds to the protocol: its size the fit, its pixels its
/// header's length, its header read back as itself.
fn holds(answer: &Answer, stored: (u32, u32), request: Request) -> Result<(), TestCaseError> {
    let header = answer.header;
    prop_assert_eq!((header.stored_width, header.stored_height), stored);
    let size = match request.size() {
        Size::Fitted { width, height } => protocol::fitted(stored.0, stored.1, width, height),
        Size::Whole => stored,
    };
    prop_assert_eq!((header.width, header.height), size);
    prop_assert_eq!(answer.pixels.len() as u64, header.length());
    prop_assert_eq!(
        protocol::read(&Message::Frame(header).bytes()),
        Ok(Message::Frame(header))
    );
    if let Colour::Into(space) = request.colour() {
        prop_assert_eq!(header.space, space);
    }
    Ok(())
}

proptest! {
    // Each case encodes a picture and works it whole -- decoded, resized and
    // its colours managed; four dozen show the law.
    #![proptest_config(atomos_testkit::properties::with_cases(48))]

    #[test]
    fn any_png_is_answered_with_a_frame_that_holds_to_the_protocol(
        width in 1..=40_u32,
        height in 1..=40_u32,
        kind in proptest::sample::select(vec![
            (images::GREY, 1), (images::GREY_ALPHA, 2), (images::RGB, 3), (images::RGBA, 4),
        ]),
        sixteen in any::<bool>(),
        seed in any::<u64>(),
        box_width in 1..=64_u32,
        box_height in 1..=64_u32,
        whole in any::<bool>(),
        colour in colours(),
    ) {
        let (code, channels) = kind;
        let depth = if sixteen { 16 } else { 8 };
        let length = width as usize * height as usize * channels * usize::from(depth / 8);
        let mut noise = Seeded::new(seed);
        let data: Vec<u8> = (0..length).map(|_| noise.draw().to_be_bytes()[0]).collect();
        let png = images::png(width, height, code, depth, &data, &[]);
        let request = if whole {
            Request::whole(colour)
        } else {
            Request::fitted(box_width, box_height, colour).expect("a box")
        };
        let answer = made(&png, request);
        holds(&answer, (width, height), request)?;
        if colour == Colour::Native {
            prop_assert_eq!(answer.header.memory.channels(), channels);
            prop_assert_eq!(answer.header.memory.sixteen_bits(), sixteen);
        }
    }

    #[test]
    fn any_jpeg_is_answered_with_a_frame_of_its_fit_in_the_box_turned_by_its_orientation(
        width in 1..=96_u32,
        height in 1..=96_u32,
        turned in 1..=8_u16,
        box_width in 1..=128_u32,
        box_height in 1..=128_u32,
        colour in colours(),
    ) {
        let jpeg = images::with_exif(&images::photo_jpeg(width, height), &images::exif(turned, "Camera"));
        let request = Request::fitted(box_width, box_height, colour).expect("a box");
        let answer = made(&jpeg, request);
        let stored_box = if turned >= 5 { (box_height, box_width) } else { (box_width, box_height) };
        let stored_request = Request::fitted(stored_box.0, stored_box.1, colour).expect("a box");
        holds(&answer, (width, height), stored_request)?;
        prop_assert_eq!(answer.orientation, turn(turned));
    }
}

/// Verifies: attack-r30-1 (decision 0247 as amended 2026-12-31): a request
/// that bounds its decode is answered while the pixels decoded, their
/// colours converted beside them and the frame together hold at most its
/// bytes, and refused by its count with the sides the picture declares
/// past them, before its pixels are allocated; a JPEG fitted into a box is
/// counted at the scale it is decoded at, not whole; a request without a
/// bound keeps the helper's own. Technique: boundary value analysis at one
/// mebibyte, a picture either side of it: RGB pixels alone, three bytes a
/// pixel; the same converted into Rec. 2020 at sixteen bits beside them,
/// nine; a JPEG whole and fitted; a portrait in a landscape box. Oracle:
/// the arithmetic of the bytes each holds, written beside each case.
#[test]
fn a_bounded_request_answers_a_picture_within_its_bytes_and_refuses_one_past_them() {
    let rgb = |width: u32, height: u32| {
        let samples = usize::try_from(width * height * 3).expect("a size");
        images::png(width, height, images::RGB, 8, &vec![128; samples], &[])
    };
    let whole = |colour| Request::whole(colour).holding_at_most(NonZeroU16::MIN);
    let past = |width, height| Some(Refusal::TooManyPixels(Some(Sides { width, height })));
    let srgb = Colour::Into(Space::Srgb);
    // 512 by 682 by 3 is 1,047,552 bytes; a row more, 1,049,088.
    assert!(answer(&rgb(512, 682), whole(srgb)).is_ok());
    assert_eq!(answer(&rgb(512, 683), whole(srgb)).err(), past(512, 683));
    // Converted into Rec. 2020 at sixteen bits beside them, nine bytes a
    // pixel: 512 by 227 is 1,046,016 bytes; a row more, 1,050,624.
    let wide = Colour::Into(Space::Rec2020);
    assert!(answer(&rgb(512, 227), whole(wide)).is_ok());
    assert_eq!(answer(&rgb(512, 228), whole(wide)).err(), past(512, 228));
    // Without a bound, the helper's own holds.
    assert!(answer(&rgb(512, 683), Request::whole(srgb)).is_ok());
    // A JPEG of 1024 by 1024 is 3 MiB whole; fitted into 64, it is
    // decoded at an eighth, 128 by 128 (48 KiB), beside its frame (12 KiB).
    let photo = images::photo_jpeg(1024, 1024);
    assert_eq!(answer(&photo, whole(srgb)).err(), past(1024, 1024));
    let boxed = Request::fitted(64, 64, srgb)
        .expect("a box")
        .holding_at_most(NonZeroU16::MIN);
    let framed = answer(&photo, boxed).expect("a frame");
    assert_eq!((framed.header.width, framed.header.height), (64, 64));
    // A box that holds the picture larger turned is counted turned: a
    // portrait of 64 by 128 in a box of 64 by 32 is 16 by 32 upright and
    // 32 by 64 turned, which the bound counts.
    let landscape = Request::fitted(64, 32, srgb)
        .expect("a box")
        .holding_at_most(NonZeroU16::MIN);
    let portrait = answer(&rgb(64, 128), landscape).expect("a frame");
    assert_eq!((portrait.header.width, portrait.header.height), (16, 32));
}
