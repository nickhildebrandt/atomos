// SPDX-License-Identifier: GPL-3.0-or-later

//! The helper's work in the test's own process: what it makes of each
//! format, size, region and colour description, what it refuses, the
//! record it hands over, and its answers on a channel -- the frames' pixels
//! in the memory each request brought.

mod common;

use std::fs::File;
use std::io::{self, Cursor, Read};
use std::num::NonZeroU16;
use std::os::unix::fs::FileExt as _;

use atomos_colour::{Embedded, Kind, MOST_PROFILE_BYTES, Profile, YcbcrConversion};
use atomos_confinement::channel::{Breach, Channel, FRAMED, Fault, pair};
use atomos_confinement::helper::Ended;
use atomos_metadata::container::Part;
use atomos_metadata::{Orientation, Record};
use atomos_picture::protocol::{
    self, Colour, Dropped, Format, LONGEST_MESSAGE, MAXIMUM_IMAGE_BYTES, Malformed, Message,
    Pixels, REQUEST_LENGTH, Refusal, Request, Sides, Size,
};
use atomos_picture_loader::colour::{self, TOLERANCE};
use atomos_picture_loader::decode::{self, Wanted};
use atomos_picture_loader::{
    Answer, LARGEST_FRAME, LIMITS, SYSTEM_CALLS, answer, memory, serve, system_calls, work,
};
use atomos_raster::{
    Alpha, Channels, ChromaLocation, CodePoints, Colour as RasterColour, ColourPrimaries, Form,
    Layout, MOST_PIXELS, MatrixCoefficients, Planar, Raster, Region, Sample, SampleRange,
    Subsampling, TransferCharacteristics,
};
use atomos_syscall::fs::{SealFlags, fcntl_add_seals};
use atomos_syscall::net::{RecvFlags, recvmsg};
use atomos_syscall_process::random::Seeded;
use moxcms::{ColorProfile, DataColorSpace};
use proptest::prelude::{
    Just, Strategy, TestCaseError, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
};

use common::{difference, frames, images};

/// Finished pixels in the picture's own space.
const NATIVE: Pixels = Pixels::Finished(Colour::Native);

/// The spaces finished pixels of the picture's own colour are in: sRGB,
/// Display P3, or BT.2020's primaries with sRGB's transfer.
const NATIVE_SPACES: [CodePoints; 3] = [
    CodePoints::SRGB,
    CodePoints::DISPLAY_P3,
    CodePoints::BT2020_SRGB_TRANSFER,
];

/// Finished pixels converted into the space of `points`.
fn into(points: CodePoints) -> Pixels {
    Pixels::Finished(Colour::Into(points))
}

/// A request for a frame that fills a box of `width` by `height`, in the
/// picture's own space.
fn fitted(width: u32, height: u32) -> Request {
    Request::fitted(width, height, NATIVE).expect("a box")
}

/// A request for the whole picture, of `pixels`.
fn whole_picture(pixels: Pixels) -> Request {
    Request::whole(pixels).expect("whole")
}

/// What a decode is asked for: the whole picture, to fill the box `within`
/// where one is given.
fn within(within: Option<(u32, u32)>) -> Wanted {
    Wanted {
        region: None,
        within,
        pixels: NATIVE,
        most: None,
    }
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

/// Verifies: REQ-FORMAT-52. Technique: example -- a photo decoded without
/// a box. Oracle: the encoder's own picture: its size, three components
/// of eight bits, no profile, at its own scale.
#[test]
fn a_jpeg_is_decoded_whole_and_says_its_stored_size_and_colours() {
    let jpeg = images::photo_jpeg(1600, 1200);
    let decoded = decode::decode(Format::Jpeg, &jpeg, within(None)).expect("decoded");
    let raster = &decoded.raster;
    assert_eq!((raster.width(), raster.height()), (1600, 1200));
    assert_eq!((decoded.stored_width, decoded.stored_height), (1600, 1200));
    assert_eq!(decoded.region, Region::whole(1600, 1200));
    assert_eq!(decoded.reduction, 1);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgb));
    assert_eq!((raster.sample(), raster.alpha()), (Sample::U8, Alpha::None));
    assert_eq!(raster.colour(), &RasterColour::SRGB);
    assert_eq!(raster.packed_bytes().len(), 1600 * 1200 * 3);
    assert_eq!(decoded.profile, None);
}

/// Verifies: REQ-FORMAT-52. Technique: example. Oracle: decision 0247 §6
/// as decision 0421 point 7 amends it -- the frame is the picture at the
/// largest reduction of the transform that holds the box's fit, never
/// resized -- and the photo's own means, which a reduction keeps.
#[test]
fn a_jpeg_frame_is_the_reduction_that_holds_the_fit_and_shows_the_pictures_colours() {
    let width = 1600;
    let height = 1200;
    let pixels = images::photo(width, height);
    let jpeg = images::jpeg(width, height, &pixels, false, 90);
    let answer = made(&jpeg, fitted(500, 500));
    let header = answer.header;
    // The box's fit is 500 by 375: the quarter, 400 by 300, does not hold
    // it, the half does.
    assert_eq!(protocol::fitted(width, height, 500, 500), (500, 375));
    assert_eq!(
        (header.width, header.height, header.reduction),
        (800, 600, 2)
    );
    assert_eq!(header.region, Region::whole(width, height));
    assert_eq!((header.stored_width, header.stored_height), (1600, 1200));
    assert_eq!(header.format, Format::Jpeg);
    assert_eq!(header.layout, Layout::Interleaved(Channels::Rgb));
    assert_eq!((header.sample, header.alpha), (Sample::U8, Alpha::None));
    assert_eq!(header.colour, CodePoints::SRGB);
    assert!(!header.more_images);
    assert_eq!(answer.pixels.len(), 800 * 600 * 3);
    assert_eq!(
        u64::try_from(answer.pixels.len()).ok(),
        Some(header.length())
    );
    let shown = means(&answer.pixels, 3);
    let original = means(&pixels, 3);
    for (shown, original) in shown.iter().zip(original) {
        assert!(
            (shown - original).abs() < 2.0,
            "the frame's means {shown} against the picture's {original}"
        );
    }
    let whole = made(&jpeg, whole_picture(NATIVE));
    let header = whole.header;
    assert_eq!(
        (header.width, header.height, header.reduction),
        (1600, 1200, 1)
    );
    assert_eq!(whole.pixels.len(), 1600 * 1200 * 3);
}

/// Verifies: REQ-FORMAT-256. Technique: example. Oracle: a grey JPEG's
/// one component, kept grey at the reduction that holds the fit.
#[test]
fn a_grey_jpeg_stays_grey() {
    let jpeg = images::grey_jpeg(320, 240);
    let answer = made(&jpeg, fitted(160, 160));
    let header = answer.header;
    assert_eq!(header.layout, Layout::Interleaved(Channels::Grey));
    // The fit, 160 by 120, is the half exactly.
    assert_eq!(
        (header.width, header.height, header.reduction),
        (160, 120, 2)
    );
    assert_eq!(answer.pixels.len(), 160 * 120);
}

/// Verifies: REQ-FORMAT-51. Technique: metamorphic -- one photo with the
/// orientations 6 and 1, the same portrait box. Oracle: decision 0247 §6
/// as decision 0421 amends it: the decode does not wait for the
/// orientation, so its frame holds the box's fit either way round, and the
/// pixels are never turned.
#[test]
fn a_frame_holds_the_box_either_way_round_and_its_pixels_are_not_turned() {
    let photo = images::photo_jpeg(1600, 1200);
    let turned = made(
        &images::with_exif(&photo, &images::exif(6, "Camera")),
        fitted(300, 400),
    );
    let upright = made(
        &images::with_exif(&photo, &images::exif(1, "Camera")),
        fitted(300, 400),
    );
    // Shown turned a quarter, a portrait box of 300 by 400 fits the stored
    // landscape at 400 by 300; shown upright, at 300 by 225. The quarter
    // holds both.
    assert_eq!(protocol::fitted(1600, 1200, 400, 300), (400, 300));
    assert_eq!(protocol::fitted(1600, 1200, 300, 400), (300, 225));
    for answer in [&turned, &upright] {
        let header = answer.header;
        assert_eq!(
            (header.width, header.height, header.reduction),
            (400, 300, 4)
        );
    }
    assert!(turned.orientation.transposes());
    assert!(!upright.orientation.transposes());
    assert_eq!(turned.pixels, upright.pixels);
}

/// Verifies: REQ-FORMAT-49. Technique: round trip -- the record written
/// and read again. Oracle: the one metadata reader's own reading of the
/// file.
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
/// form read before XMP's (`Record::orientation`), and the codec's
/// reduction that holds the box's fit either way round, as the helper
/// decodes beside the metadata's read (decision 0421 point 7).
#[test]
fn an_orientation_only_xmp_names_turns_the_frame_as_the_engine_reads_it() {
    // A portrait box of 200 by 400 fits the stored landscape at 267 by 200
    // turned a quarter, at 200 by 150 upright: a quarter holds both, an
    // eighth only the upright, so the frame is a quarter whatever the
    // orientation, and the client holds the fit it turns.
    let photo = images::photo_jpeg(1600, 1200);
    for value in 1..=8 {
        let jpeg = images::with_xmp(&photo, &images::xmp(value));
        let answer = made(&jpeg, fitted(200, 400));
        assert_eq!(answer.orientation, turn(value), "XMP's {value}");
        assert_eq!(
            (
                answer.header.width,
                answer.header.height,
                answer.header.reduction
            ),
            (400, 300, 4),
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
        made(&both, fitted(200, 400)).orientation,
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

/// Verifies: REQ-FORMAT-52. Technique: equivalence partition over the
/// kinds of pixel and their depths. Oracle: PNG's kinds (ISO/IEC 15948
/// §6.1) as a raster's layouts and samples, sixteen-bit samples turned
/// little-endian, a palette with transparency expanded to RGBA.
#[test]
fn a_png_of_every_kind_of_pixel_is_decoded_to_its_layout_and_sample() {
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
    let cases: [(u8, u8, Vec<u8>, Channels, Sample); 6] = [
        (images::RGBA, 8, rgba.clone(), Channels::Rgba, Sample::U8),
        (images::RGB, 8, rgb, Channels::Rgb, Sample::U8),
        (images::GREY, 8, grey.clone(), Channels::Grey, Sample::U8),
        (
            images::GREY_ALPHA,
            8,
            grey_alpha,
            Channels::GreyAlpha,
            Sample::U8,
        ),
        (images::RGB, 16, sixteen, Channels::Rgb, Sample::U16_WHOLE),
        (
            images::GREY,
            16,
            grey.iter().flat_map(|&sample| [sample, 0]).collect(),
            Channels::Grey,
            Sample::U16_WHOLE,
        ),
    ];
    for (kind, depth, data, channels, sample) in cases {
        let png = images::png(8, 8, kind, depth, &data, &[]);
        let answer = made(&png, whole_picture(NATIVE));
        let header = answer.header;
        let alpha = if channels.alpha().is_some() {
            Alpha::Straight
        } else {
            Alpha::None
        };
        assert_eq!(
            (header.layout, header.sample, header.alpha),
            (Layout::Interleaved(channels), sample, alpha),
            "kind {kind} at {depth} bits"
        );
        assert_eq!(header.format, Format::Png);
        assert_eq!(header.colour, CodePoints::SRGB);
        assert_eq!(header.reduction, 1);
        assert_eq!(
            answer.pixels.len(),
            64 * channels.count() * sample.bytes(),
            "kind {kind} at {depth} bits"
        );
    }
    // Sixteen-bit samples are turned little-endian: 0xff12 is 12 ff.
    let red: Vec<u8> = [0xff, 0x12, 0, 0, 0, 0].repeat(4);
    let answer = made(
        &images::png(2, 2, images::RGB, 16, &red, &[]),
        whole_picture(NATIVE),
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
    let answer = made(&palette, whole_picture(NATIVE));
    assert_eq!(answer.header.layout, Layout::Interleaved(Channels::Rgba));
    assert_eq!(answer.pixels, [255, 0, 0, 255, 0, 0, 255, 0]);
}

/// Verifies: REQ-FORMAT-52. Technique: boundary value -- two entries and
/// two bytes of a third, and 257 whole entries. Oracle: a palette's chunk
/// holds whole entries, 256 at most (ISO/IEC 15948 §11.2.3).
#[test]
fn a_palette_of_broken_or_too_many_entries_is_refused_as_corrupt() {
    let indices = [0_u8; 16];
    for palette in [vec![255_u8; 8], vec![255_u8; 257 * 3]] {
        let png = images::png(4, 4, images::PALETTE, 8, &indices, &[(*b"PLTE", palette)]);
        assert_eq!(answer(&png, fitted(64, 64)), Err(Refusal::Corrupt));
    }
}

/// Verifies: REQ-FORMAT-52. Technique: example -- a box a quarter of the
/// picture's side, half the picture fully transparent green. Oracle:
/// decision 0421 point 7: the helper never resizes, and PNG has no reduced
/// decode, so the frame is the picture as stored -- its alpha straight,
/// its transparent pixels' colours as the file holds them -- and holds the
/// box's fit.
#[test]
fn a_png_is_handed_at_its_own_scale_whatever_the_box_and_its_pixels_as_stored() {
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
    let header = answer.header;
    assert_eq!((header.width, header.height, header.reduction), (64, 64, 1));
    assert_eq!(protocol::fitted(64, 64, 16, 16), (16, 16));
    assert_eq!(header.alpha, Alpha::Straight);
    assert_eq!(answer.pixels, data);
}

/// `profile` encoded as ICC bytes.
fn encoded(profile: &ColorProfile) -> Vec<u8> {
    profile.encode().expect("an ICC profile")
}

/// Verifies: REQ-FORMAT-54. Technique: example -- one photo with a Display
/// P3 profile and without. Oracle: decision 0247 §7: a picture whose
/// profile is Display P3 keeps its pixels, said by Display P3's code
/// points, and is converted where sRGB is asked for.
#[test]
fn a_display_p3_photo_keeps_its_pixels_and_says_its_space() {
    let jpeg = images::photo_jpeg(256, 192);
    let p3 = images::with_profile(&jpeg, &encoded(&ColorProfile::new_display_p3()));
    let plain = made(&jpeg, fitted(128, 128));
    let wide = made(&p3, fitted(128, 128));
    assert_eq!(wide.header.colour, CodePoints::DISPLAY_P3);
    assert_eq!(wide.header.layout, Layout::Interleaved(Channels::Rgb));
    assert_eq!(wide.header.sample, Sample::U8);
    assert_eq!(wide.pixels, plain.pixels);
    // Asked for in sRGB, its colours are converted: a saturated photo
    // moves.
    let request = Request::fitted(128, 128, into(CodePoints::SRGB)).expect("a box");
    let converted = made(&p3, request);
    assert_eq!(converted.header.colour, CodePoints::SRGB);
    assert_eq!(converted.header.layout, Layout::Interleaved(Channels::Rgb));
    assert_eq!(converted.header.sample, Sample::U8);
    assert_ne!(converted.pixels, plain.pixels);
}

/// Verifies: REQ-FORMAT-54. Technique: example -- an sRGB profile the ICC
/// engine wrote. Oracle: decision 0247 §7: a profile is judged by what it
/// does, so another hand's sRGB is sRGB, and its pixels stay.
#[test]
fn an_srgb_profile_written_by_another_hand_is_srgb_and_changes_nothing() {
    let jpeg = images::photo_jpeg(256, 192);
    let srgb = images::with_profile(&jpeg, &encoded(&ColorProfile::new_srgb()));
    let plain = made(&jpeg, fitted(128, 128));
    let profiled = made(&srgb, fitted(128, 128));
    assert_eq!(profiled.header.colour, CodePoints::SRGB);
    assert_eq!(profiled.pixels, plain.pixels);
}

/// Verifies: REQ-FORMAT-54. Technique: example -- Adobe RGB's profile,
/// and BT.2020 asked of an sRGB photo. Oracle: decision 0247 §7: any
/// other profile is converted into BT.2020's primaries with sRGB's
/// transfer, at sixteen bits so that a wide space loses no step.
#[test]
fn a_photo_of_another_profile_is_converted_into_rec2020_at_sixteen_bits() {
    let jpeg = images::photo_jpeg(256, 192);
    let adobe = images::with_profile(&jpeg, &encoded(&ColorProfile::new_adobe_rgb()));
    let answer = made(&adobe, fitted(128, 128));
    let header = answer.header;
    assert_eq!(header.colour, CodePoints::BT2020_SRGB_TRANSFER);
    assert_eq!(header.layout, Layout::Interleaved(Channels::Rgb));
    assert_eq!(header.sample, Sample::U16_WHOLE);
    assert_eq!((header.width, header.height), (128, 96));
    assert_eq!(answer.pixels.len(), 128 * 96 * 6);
    let raster = Raster::packed(header.form(), answer.pixels.as_slice()).expect("a raster");
    assert_eq!(raster.row(0, 0).map(<[u8]>::len), Some(128 * 6));
    // And an sRGB photo asked for in BT.2020 likewise.
    let request = Request::fitted(128, 128, into(CodePoints::BT2020_SRGB_TRANSFER)).expect("a box");
    let answer = made(&jpeg, request);
    assert_eq!(answer.header.colour, CodePoints::BT2020_SRGB_TRANSFER);
    assert_eq!(answer.header.sample, Sample::U16_WHOLE);
}

/// Verifies: REQ-FORMAT-55. Technique: equivalence partition -- bytes no
/// profile, and a grey profile beside RGB samples. Oracle: decision 0247
/// §7: a profile that does not read or describes other pixels is no
/// description, and the picture is sRGB's.
#[test]
fn a_profile_that_does_not_read_or_describes_other_pixels_is_no_description() {
    let jpeg = images::photo_jpeg(64, 48);
    let plain = made(&jpeg, fitted(32, 32));
    let grey_profile = encoded(&ColorProfile::new_gray_with_gamma(2.2));
    for profile in [b"not a profile".to_vec(), grey_profile] {
        let answer = made(&images::with_profile(&jpeg, &profile), fitted(32, 32));
        assert_eq!(answer.header.colour, CodePoints::SRGB);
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
    assert_eq!(answer.header.colour, CodePoints::SRGB);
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
    let decoded = decode::decode(Format::Png, &whole, within(None)).expect("decoded");
    let Some(gathered) = decoded.profile else {
        panic!("{:?}", decoded.dropped);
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
    let decoded = decode::decode(Format::Png, &damaged, within(None)).expect("decoded");
    assert!(
        decoded.profile.is_none() && decoded.dropped.is_none(),
        "{:?}, {:?}",
        decoded.profile,
        decoded.dropped
    );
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
    let decoded = decode::decode(Format::Jpeg, &at, within(None)).expect("decoded");
    let Some(gathered) = decoded.profile else {
        panic!("{:?}", decoded.dropped);
    };
    assert_eq!(gathered.bytes().len(), MOST_PROFILE_BYTES);
    let past = images::with_pieces(&jpeg, &vec![0; MOST_PROFILE_BYTES + 1]);
    let decoded = decode::decode(Format::Jpeg, &past, within(None)).expect("decoded");
    assert!(decoded.profile.is_none(), "{:?}", decoded.profile);
    assert_eq!(decoded.dropped, Some(Dropped::ProfileBound));
    let answer = made(&past, fitted(32, 32));
    assert_eq!(answer.header.dropped, Some(Dropped::ProfileBound));
    assert_eq!(answer.header.colour, CodePoints::SRGB);
}

/// Verifies: REQ-FORMAT-54. Technique: example -- a grey picture of a grey
/// profile of gamma 2.2, eight bits, and with alpha at sixteen. Oracle:
/// decision 0247 §7: a profile unlike sRGB's grey is converted, into RGB
/// of BT.2020's primaries at sixteen bits, its alpha kept.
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
    let answer = made(&png, whole_picture(NATIVE));
    assert_eq!(answer.header.colour, CodePoints::BT2020_SRGB_TRANSFER);
    assert_eq!(answer.header.layout, Layout::Interleaved(Channels::Rgb));
    assert_eq!(answer.header.sample, Sample::U16_WHOLE);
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
    let answer = made(&png, whole_picture(NATIVE));
    assert_eq!(answer.header.layout, Layout::Interleaved(Channels::Rgba));
    assert_eq!(answer.header.sample, Sample::U16_WHOLE);
    assert_eq!(answer.header.alpha, Alpha::Straight);
    assert!(
        answer
            .pixels
            .as_chunks::<8>()
            .0
            .iter()
            .all(|pixel| pixel[6..] == [0, 0x80])
    );
}

/// Verifies: REQ-FORMAT-55. Technique: decision table over `cICP` beside a
/// profile, unknown code points, BT.2020's own, and a sixteen-bit RGBA
/// picture converted. Oracle: PNG's third edition (§4.3): `cICP` comes
/// before every other description; decision 0247 §7 for the spaces.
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
    let answer = made(&png, whole_picture(NATIVE));
    assert_eq!(answer.header.colour, CodePoints::DISPLAY_P3);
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
    let answer = made(&png, whole_picture(NATIVE));
    assert_eq!(answer.header.colour, CodePoints::SRGB);
    assert_eq!(answer.pixels, rgb);
    // BT.2020's own code points keep their pixels, eight bits.
    let png = images::png(
        16,
        16,
        images::RGB,
        8,
        &rgb,
        &[(*b"cICP", vec![9, 13, 0, 1])],
    );
    let answer = made(&png, whole_picture(NATIVE));
    assert_eq!(answer.header.colour, CodePoints::BT2020_SRGB_TRANSFER);
    assert_eq!(answer.header.sample, Sample::U8);
    assert_eq!(answer.pixels, rgb);
    // A grey picture's code points describe no profile: its greys are
    // sRGB's.
    let grey: Vec<u8> = (0..=255).collect();
    let png = images::png(
        16,
        16,
        images::GREY,
        8,
        &grey,
        &[(*b"cICP", vec![12, 13, 0, 1])],
    );
    let answer = made(&png, whole_picture(NATIVE));
    assert_eq!(answer.header.colour, CodePoints::SRGB);
    assert_eq!(answer.pixels, grey);
    // A sixteen-bit RGBA picture converted keeps sixteen bits and alpha.
    let rgba16: Vec<u8> = quarters(4, 4)
        .iter()
        .flat_map(|&sample| [sample, 0])
        .collect();
    let png = images::png(4, 4, images::RGBA, 16, &rgba16, &[(*b"iCCP", adobe)]);
    let answer = made(&png, whole_picture(into(CodePoints::DISPLAY_P3)));
    assert_eq!(answer.header.colour, CodePoints::DISPLAY_P3);
    assert_eq!(answer.header.layout, Layout::Interleaved(Channels::Rgba));
    assert_eq!(answer.header.sample, Sample::U16_WHOLE);
}

/// A code of limited range at `bits`, eight or sixteen, brought to full
/// range: H.273's equations 27-29 for the identity solved for E' --
/// (code - 16 * 2^(n - 8)) / (219 * 2^(n - 8)) -- clipped to nought to one
/// and scaled to the whole depth, rounded half up in whole numbers (no
/// eight-bit code falls on a half, nor any sixteen-bit one the tests take).
fn full_from_limited(code: u16, bits: u8) -> u16 {
    let step = 1_u64 << (bits - 8);
    let most = (1_u64 << bits) - 1;
    let (black, span) = (16 * step, 219 * step);
    let above = (u64::from(code).clamp(black, black + span) - black) * most;
    u16::try_from((2 * above + span) / (2 * span)).expect("within the depth")
}

/// `stored`, a PNG's samples at `bits` (sixteen-bit ones big-endian) of
/// `channels` samples a pixel, `colour` of them colour, as a raster holds
/// them: little-endian, each colour sample brought to full range where
/// `widened`, the alpha as it is.
fn as_held(stored: &[u8], channels: usize, colour: usize, bits: u8, widened: bool) -> Vec<u8> {
    let codes: Vec<u16> = if bits == 16 {
        stored
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&sample| u16::from_be_bytes(sample))
            .collect()
    } else {
        stored.iter().map(|&sample| u16::from(sample)).collect()
    };
    let mut held = Vec::new();
    for (at, &code) in codes.iter().enumerate() {
        let code = if widened && at % channels < colour {
            full_from_limited(code, bits)
        } else {
            code
        };
        if bits == 16 {
            held.extend(code.to_le_bytes());
        } else {
            held.push(u8::try_from(code).expect("an eight-bit code"));
        }
    }
    held
}

/// Verifies: REQ-FORMAT-54, REQ-FORMAT-55. Technique: equivalence
/// partition over the kinds of pixel -- RGB and grey at eight bits, grey
/// and alpha at eight, RGBA and grey at sixteen -- each of sRGB's `cICP`
/// in limited range (the flag nought), asked for finished pixels in its
/// own space and in sRGB, and for planes. Oracle: H.273's equations 27-29
/// for the identity in limited range: black's code 16 * 2^(n - 8) is
/// nought, white's 235 * 2^(n - 8) the depth's top, codes beyond them
/// clipped, the alpha as stored; finished pixels are of full range
/// (`Pixels::Finished`), so they are said by sRGB's code points; planes
/// keep their code points and their samples as the file holds them.
#[test]
fn a_pngs_samples_of_limited_range_are_finished_in_full_range_and_planes_keep_them() {
    // The colour type and depth, the width, the bytes, the channels and the
    // count of a pixel's samples.
    type Case<'a> = (u8, u8, u32, &'a [u8], Channels, usize);
    let limited = CodePoints {
        range: SampleRange::Limited,
        ..CodePoints::SRGB
    };
    let cicp = [(*b"cICP", vec![1, 13, 0, 0])];
    // Every eight-bit code in each colour channel, a different one in
    // each, so that a channel taken for another shows.
    let rgb: Vec<u8> = (0..=255_u8)
        .flat_map(|code| [code, 255 - code, code.wrapping_mul(7)])
        .collect();
    let grey: Vec<u8> = (0..=255).collect();
    let grey_alpha: Vec<u8> = (0..=255_u8).flat_map(|code| [code, 255 - code]).collect();
    // Black, white and beyond each, and codes between, at sixteen bits.
    let sixteen: [u16; 8] = [0, 4096, 4097, 20_000, 32_768, 60_160, 60_161, 65_535];
    let rgba16: Vec<u8> = (0..8)
        .flat_map(|at| {
            [
                sixteen[at],
                sixteen[(at + 3) % 8],
                sixteen[(at + 5) % 8],
                0x1234 + u16::try_from(at).expect("a small index"),
            ]
        })
        .flat_map(u16::to_be_bytes)
        .collect();
    let grey16: Vec<u8> = sixteen.iter().flat_map(|code| code.to_be_bytes()).collect();
    let cases: [Case; 5] = [
        (images::RGB, 8, 16, rgb.as_slice(), Channels::Rgb, 3),
        (images::GREY, 8, 16, grey.as_slice(), Channels::Grey, 1),
        (
            images::GREY_ALPHA,
            8,
            16,
            grey_alpha.as_slice(),
            Channels::GreyAlpha,
            1,
        ),
        (images::RGBA, 16, 2, rgba16.as_slice(), Channels::Rgba, 3),
        (images::GREY, 16, 2, grey16.as_slice(), Channels::Grey, 1),
    ];
    for (kind, depth, side, data, channels, colours) in cases {
        let height = u32::try_from(data.len() / channels.count() / usize::from(depth / 8))
            .expect("a height")
            / side;
        let png = images::png(side, height, kind, depth, data, &cicp);
        let sample = if depth == 16 {
            Sample::U16_WHOLE
        } else {
            Sample::U8
        };
        let full = as_held(data, channels.count(), colours, depth, true);
        for pixels in [NATIVE, into(CodePoints::SRGB)] {
            let answer = made(&png, whole_picture(pixels));
            let header = answer.header;
            assert_eq!(
                (header.layout, header.sample, header.colour),
                (Layout::Interleaved(channels), sample, CodePoints::SRGB),
                "kind {kind} at {depth} bits, {pixels:?}"
            );
            assert_eq!(
                answer.pixels, full,
                "kind {kind} at {depth} bits, {pixels:?}"
            );
        }
        let answer = made(&png, whole_picture(Pixels::Planes));
        let header = answer.header;
        assert_eq!(
            (header.layout, header.sample, header.colour),
            (Layout::Interleaved(channels), sample, limited),
            "kind {kind} at {depth} bits, planes"
        );
        assert_eq!(
            answer.pixels,
            as_held(data, channels.count(), colours, depth, false),
            "kind {kind} at {depth} bits, planes"
        );
    }
    // The ends by H.273 itself: black's code nought, white's the top, the
    // middle code 128 (128 - 16) * 255 / 219, 130.4, rounded.
    assert_eq!(
        [16, 235, 128, 0, 255].map(|code| full_from_limited(code, 8)),
        [0, 255, 130, 0, 255]
    );
    assert_eq!(
        [4096, 60_160].map(|code| full_from_limited(code, 16)),
        [0, 65_535]
    );
}

/// Verifies: REQ-FORMAT-54, REQ-FORMAT-55. Technique: metamorphic -- one
/// picture of Display P3's `cICP` in limited range, and the same brought
/// to full range by hand and said in full range. Oracle: the two are one
/// colour, so each is finished alike: in its own space Display P3's, its
/// pixels kept; converted into sRGB, the same converted pixels.
#[test]
fn a_picture_of_limited_range_is_converted_as_its_full_range_twin() {
    let rgb: Vec<u8> = (0..=255_u8)
        .flat_map(|code| [code, 255 - code, code.wrapping_mul(7)])
        .collect();
    let full = as_held(&rgb, 3, 3, 8, true);
    let limited = images::png(
        16,
        16,
        images::RGB,
        8,
        &rgb,
        &[(*b"cICP", vec![12, 13, 0, 0])],
    );
    let twin = images::png(
        16,
        16,
        images::RGB,
        8,
        &full,
        &[(*b"cICP", vec![12, 13, 0, 1])],
    );
    let native = made(&limited, whole_picture(NATIVE));
    assert_eq!(native.header.colour, CodePoints::DISPLAY_P3);
    assert_eq!(native.pixels, full);
    let converted = made(&limited, whole_picture(into(CodePoints::SRGB)));
    let twins = made(&twin, whole_picture(into(CodePoints::SRGB)));
    assert_eq!(converted.header.colour, CodePoints::SRGB);
    assert_eq!(converted.header, twins.header);
    assert_eq!(converted.pixels, twins.pixels);
    assert_ne!(converted.pixels, full);
}

/// Verifies: REQ-FORMAT-54, REQ-FORMAT-55. Technique: equivalence
/// partition over a PNG's profile asked for planes -- bytes no profile, a
/// grey profile beside RGB samples, and Adobe RGB's. Oracle: decision 0247
/// point 7 as decision 0421 amends it: a profile that does not read or
/// describes other pixels is no description, and the planes are handed as
/// stored, sRGB's; one only a profile describes is converted into
/// BT.2020's primaries with sRGB's transfer at sixteen bits.
#[test]
fn planes_of_a_png_whose_profile_is_no_description_are_handed_as_stored() {
    let rgb = images::photo(16, 16);
    let planes = whole_picture(Pixels::Planes);
    let grey_profile = encoded(&ColorProfile::new_gray_with_gamma(2.2));
    for profile in [b"not a profile".to_vec(), grey_profile] {
        let png = images::png(
            16,
            16,
            images::RGB,
            8,
            &rgb,
            &[(*b"iCCP", images::iccp(&profile))],
        );
        let answer = made(&png, planes);
        assert_eq!(answer.header.layout, Layout::Interleaved(Channels::Rgb));
        assert_eq!(answer.header.colour, CodePoints::SRGB);
        assert_eq!(answer.pixels, rgb);
    }
    let adobe = images::iccp(&encoded(&ColorProfile::new_adobe_rgb()));
    let png = images::png(16, 16, images::RGB, 8, &rgb, &[(*b"iCCP", adobe)]);
    let answer = made(&png, planes);
    assert_eq!(answer.header.colour, CodePoints::BT2020_SRGB_TRANSFER);
    assert_eq!(answer.header.sample, Sample::U16_WHOLE);
}

/// Verifies: REQ-FORMAT-54. Technique: equivalence partition over rasters
/// no decoder hands the colour management: planes of Y'CbCr asked for
/// finished pixels, without a profile and with one, and interleaved RGB of
/// the document's colour. Oracle: decision 0421 point 1: finished pixels
/// are made of grey or RGB interleaved, and anything else is the colours'
/// refusal; a raster that states no colour of its own is taken as sRGB,
/// as every viewer takes a picture without a description, its pixels as
/// they are.
#[test]
fn the_colour_management_refuses_planes_to_finish_and_takes_the_unstated_as_srgb() {
    let planar = Raster::packed(
        Form {
            width: 2,
            height: 2,
            layout: Layout::Planar(Planar {
                subsampling: Subsampling::Chroma444,
                siting: ChromaLocation::Centre,
                alpha: false,
            }),
            sample: Sample::U8,
            alpha: Alpha::None,
            colour: RasterColour::CodePoints(CodePoints {
                matrix: MatrixCoefficients::Bt470Bg,
                ..CodePoints::SRGB
            }),
        },
        vec![128; 12],
    )
    .expect("planes of Y'CbCr");
    let srgb = encoded(&ColorProfile::new_srgb());
    let srgb = Embedded::joined(&[srgb.as_slice()]).expect("within the bound");
    for profile in [None, Some(&srgb)] {
        assert_eq!(
            colour::managed(planar.clone(), profile, NATIVE),
            Err(Refusal::Colour),
            "profile {}",
            profile.is_some()
        );
    }
    let stored: Vec<u8> = (0..12).collect();
    let unstated = Raster::packed(
        Form {
            width: 2,
            height: 2,
            layout: Layout::Interleaved(Channels::Rgb),
            sample: Sample::U8,
            alpha: Alpha::None,
            colour: RasterColour::Unstated,
        },
        stored.clone(),
    )
    .expect("RGB of the document's colour");
    let finished = colour::managed(unstated, None, NATIVE).expect("finished");
    assert_eq!(finished.colour(), &RasterColour::SRGB);
    assert_eq!(finished.into_packed_bytes(), stored);
}

/// Verifies: REQ-FORMAT-54, REQ-FORMAT-55. Technique: equivalence
/// partition over profiles, spaces and code points. Oracle: decision 0247
/// §7: a profile is a space where no colour of the probe moves by more
/// than one step; code points describe a colour where they read, name the
/// identity matrix and specify primaries and transfer.
#[test]
fn a_profile_is_a_space_only_where_no_colour_moves_by_more_than_the_tolerance() {
    let srgb = Profile::srgb();
    let p3 = Profile::display_p3();
    let rgb = Channels::Rgb;
    assert!(colour::same(&srgb, rgb, &Profile::srgb()));
    assert!(colour::same(&p3, rgb, &Profile::display_p3()));
    assert!(!colour::same(&p3, rgb, &Profile::srgb()));
    assert!(!colour::same(&srgb, rgb, &Profile::rec2020_srgb_transfer()));
    // A profile no transform is made from -- one of other pixels than the
    // probe's -- is no space.
    let mut cmyk = ColorProfile::new_srgb();
    cmyk.color_space = DataColorSpace::Cmyk;
    let cmyk = Profile::read(&encoded(&cmyk)).expect("a CMYK header reads");
    assert!(!colour::same(&cmyk, rgb, &Profile::srgb()));
    assert_eq!(TOLERANCE, 1);
    // A profile is usable only where it reads and describes the pixels.
    assert!(colour::usable(&encoded(&ColorProfile::new_srgb()), rgb).is_some());
    assert!(colour::usable(b"not a profile", rgb).is_none());
    let grey = encoded(&ColorProfile::new_gray_with_gamma(2.2));
    assert!(colour::usable(&grey, rgb).is_none());
    assert!(colour::usable(&grey, Channels::Grey).is_some());
    // Code points that read, name the identity and specify primaries and
    // transfer describe a colour; any other is taken as sRGB.
    assert_eq!(
        decode::stated([12, 13, 0, 1]),
        RasterColour::CodePoints(CodePoints::DISPLAY_P3)
    );
    assert_eq!(decode::stated([1, 13, 0, 1]), RasterColour::SRGB);
    // Primaries or a transfer unspecified or reserved, a reserved matrix
    // and one that is not the identity name nothing.
    for unusable in [
        [12, 255, 0, 1],
        [12, 13, 255, 1],
        [2, 13, 0, 1],
        [3, 13, 0, 1],
        [12, 2, 0, 1],
        [12, 13, 1, 1],
    ] {
        assert_eq!(decode::stated(unusable), RasterColour::SRGB, "{unusable:?}");
    }
    // A picture without a description is sRGB's, grey or colour.
    assert_eq!(colour::assumed(Channels::Grey).kind(), Some(Kind::Grey));
    assert_eq!(colour::assumed(Channels::Rgba).kind(), Some(Kind::Rgb));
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
        answer(&images::cut(&jpeg, jpeg.len() / 2), whole_picture(NATIVE)),
        Err(Refusal::Corrupt)
    );
    // A region that lies outside the picture, of either format: the JPEG
    // is 64 pixels wide, the PNG 8.
    let outside = Region {
        x: 60,
        y: 0,
        width: 8,
        height: 8,
    };
    for (what, bytes) in [("a JPEG", &jpeg), ("a PNG", &png)] {
        let request = fitted(32, 32).of_region(outside).expect("a region");
        assert_eq!(answer(bytes, request), Err(Refusal::Region), "{what}");
    }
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
    assert_eq!(16_384 * 16_384, MOST_PIXELS);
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
        assert_eq!(answer(&png, whole_picture(NATIVE)), Err(expected));
        let said = protocol::read(&Message::Refused(expected).bytes());
        assert_eq!(said, Ok(Message::Refused(expected)), "{width} by {height}");
    }
}

/// Verifies: REQ-FORMAT-52. Technique: example -- a raster of 4 by 3, a
/// picture of 8 by 6 decoded at a half, and regions of it. Oracle:
/// `protocol::reduced`: a region's frame is the reduced picture's pixels
/// it touches; a raster not of the size its reduction makes, which a
/// decoder's never is, is corrupt; a region not within the picture is
/// refused as such.
#[test]
fn a_region_is_cut_from_the_decode_at_its_reduction_and_a_raster_short_of_it_is_corrupt() {
    let form = Form {
        width: 4,
        height: 3,
        layout: Layout::Interleaved(Channels::Grey),
        sample: Sample::U8,
        alpha: Alpha::None,
        colour: RasterColour::SRGB,
    };
    let raster = Raster::packed(form, (0..12).collect::<Vec<u8>>()).expect("a raster");
    // The whole picture at a half is the raster itself.
    assert_eq!(
        decode::cut(raster.clone(), Region::whole(8, 6), 2),
        Ok(raster.clone())
    );
    // Columns 3 to 6 and rows 1 to 4 touch the reduced columns 1 to 3 and
    // rows 0 to 2.
    let region = Region {
        x: 3,
        y: 1,
        width: 4,
        height: 4,
    };
    let cut = decode::cut(raster.clone(), region, 2).expect("cut");
    assert_eq!((cut.width(), cut.height()), (3, 3));
    assert_eq!(cut.packed_bytes(), [1, 2, 3, 5, 6, 7, 9, 10, 11]);
    assert_eq!(
        decode::cut(raster, Region::whole(16, 12), 2),
        Err(Refusal::Corrupt)
    );
    let wanted = Wanted {
        region: Some(region),
        within: None,
        pixels: NATIVE,
        most: None,
    };
    assert_eq!(decode::region(wanted, 8, 6), Ok(region));
    assert_eq!(decode::region(wanted, 6, 6), Err(Refusal::Region));
    assert_eq!(decode::region(within(None), 8, 6), Ok(Region::whole(8, 6)));
}

/// Verifies: REQ-FORMAT-52, REQ-FORMAT-259. Technique: boundary value --
/// each box against the eighth (200 by 150), the quarter (400 by 300) and
/// the half (800 by 600) the transform makes of a picture of 1600 by 1200.
/// Oracle: decision 0247 §6: the largest reduction whose frame holds the
/// box's fit either way round; a PNG whole whatever the box.
#[test]
fn a_jpeg_is_decoded_at_the_smallest_scale_of_its_transform_that_holds_its_frame() {
    let jpeg = images::photo_jpeg(1600, 1200);
    for (box_size, decoded, reduction) in [
        (None, (1600, 1200), 1),
        (Some((1600, 1200)), (1600, 1200), 1),
        (Some((801, 601)), (1600, 1200), 1),
        (Some((800, 600)), (800, 600), 2),
        (Some((401, 400)), (800, 600), 2),
        (Some((400, 300)), (400, 300), 4),
        (Some((201, 200)), (400, 300), 4),
        (Some((200, 150)), (200, 150), 8),
        (Some((1, 1)), (200, 150), 8),
        // Either way round: fitted as it is given, this box's frame is 400
        // by 300, which the quarter holds; turned, 533 by 400, which only
        // the half does -- and the orientation is not known to the decode.
        (Some((400, 1000)), (800, 600), 2),
    ] {
        let made = decode::decode(Format::Jpeg, &jpeg, within(box_size)).expect("decoded");
        assert_eq!(
            (made.raster.width(), made.raster.height(), made.reduction),
            (decoded.0, decoded.1, reduction),
            "{box_size:?}"
        );
        assert_eq!((made.stored_width, made.stored_height), (1600, 1200));
        assert_eq!(made.region, Region::whole(1600, 1200));
        let length = usize::try_from(decoded.0 * decoded.1 * 3).expect("a length");
        assert_eq!(made.raster.packed_bytes().len(), length);
    }
    // A PNG has no such transform: it decodes whole whatever the box.
    let png = images::png(64, 48, images::RGB, 8, &[90; 64 * 48 * 3], &[]);
    let made = decode::decode(Format::Png, &png, within(Some((8, 6)))).expect("decoded");
    assert_eq!(
        (made.raster.width(), made.raster.height(), made.reduction),
        (64, 48, 1)
    );
}

/// Verifies: REQ-FORMAT-52. Technique: differential -- the answer against
/// the decode alone, and against the whole decode averaged in linear
/// light. Oracle: decision 0421 point 7: the frame is the decode at the
/// codec's reduction, no resize after it, byte for byte for a photo in
/// sRGB; and the reduced transform, which averages code values, lies
/// within sight of the light averaged (CIEDE2000, mean under one).
#[test]
fn a_frame_is_the_decode_at_its_reduction_and_lies_within_sight_of_the_whole_decode() {
    let jpeg = images::photo_jpeg(1600, 1200);
    let made = made(&jpeg, fitted(700, 700));
    // The box's fit is 700 by 525, which the half holds.
    let header = made.header;
    assert_eq!(
        (header.width, header.height, header.reduction),
        (800, 600, 2)
    );
    let reduced = decode::decode(Format::Jpeg, &jpeg, within(Some((700, 700)))).expect("decoded");
    assert_eq!(reduced.reduction, 2);
    assert_eq!(made.pixels, reduced.raster.packed_bytes());
    let whole = decode::decode(Format::Jpeg, &jpeg, within(None)).expect("decoded");
    let reference =
        difference::averaged_in_linear_light(&whole.raster.packed_bytes(), 1600, 1200, 2);
    let (mean, largest) = difference::differences(&reference, &made.pixels);
    assert!(mean < 1.0, "mean {mean}");
    assert!(largest < 10.0, "largest {largest}");
}

/// Technique: example -- three of Sharma, Wu and Dalal's pairs. Oracle:
/// their published differences, to four places.
#[test]
fn the_colour_difference_holds_to_its_published_pairs() {
    difference::the_formula_holds_to_its_published_pairs();
}

/// Verifies: REQ-FORMAT-52, REQ-FORMAT-54. Technique: example -- a colour
/// JPEG, a grey one, and a colour one of a Display P3 profile, asked for
/// planes. Oracle: the protocol (`Pixels::Planes`) and ITU-T T.871: a
/// colour JPEG's planes are its luma and colour differences as the decoder
/// makes them, each at the luma's size, BT.601's in full range, which
/// T.871's conversion makes the finished pixels within the decoders'
/// rounding; a grey JPEG has no planes but its grey, and one whose colour
/// only its profile says is finished in the space the profile is.
#[test]
fn a_jpeg_asked_for_planes_is_handed_as_its_decoder_makes_it() {
    let planes = Request::fitted(128, 128, Pixels::Planes).expect("a box");
    let jpeg = images::photo_jpeg(256, 192);
    let answer = made(&jpeg, planes);
    let header = answer.header;
    assert_eq!(
        header.layout,
        Layout::Planar(Planar {
            subsampling: Subsampling::Chroma444,
            siting: ChromaLocation::Centre,
            alpha: false,
        })
    );
    assert_eq!((header.sample, header.alpha), (Sample::U8, Alpha::None));
    assert_eq!(
        header.colour,
        CodePoints {
            primaries: ColourPrimaries::Bt709,
            transfer: TransferCharacteristics::Srgb,
            matrix: MatrixCoefficients::Bt470Bg,
            range: SampleRange::Full,
        }
    );
    assert_eq!(
        (header.width, header.height, header.reduction),
        (128, 96, 2)
    );
    assert_eq!(answer.pixels.len(), 3 * 128 * 96);
    assert_eq!(
        u64::try_from(answer.pixels.len()).ok(),
        Some(header.length())
    );
    let [luma, blue, red] = [0, 1, 2].map(|plane| {
        answer
            .pixels
            .get(plane * 128 * 96..(plane + 1) * 128 * 96)
            .expect("a plane")
    });
    let mut converted: Vec<u8> = luma
        .iter()
        .zip(blue)
        .zip(red)
        .flat_map(|((y, cb), cr)| [*y, *cb, *cr])
        .collect();
    YcbcrConversion::bt601_full_range().rgb_of_interleaved(&mut converted);
    let finished = made(&jpeg, fitted(128, 128)).pixels;
    assert_eq!(converted.len(), finished.len());
    let largest = converted
        .iter()
        .zip(&finished)
        .map(|(ours, theirs)| ours.abs_diff(*theirs))
        .max();
    assert!(largest <= Some(2), "T.871's pixels differ by {largest:?}");
    let grey = images::grey_jpeg(256, 192);
    let answer = made(&grey, planes);
    assert_eq!(answer.header.layout, Layout::Interleaved(Channels::Grey));
    assert_eq!(answer.header.colour, CodePoints::SRGB);
    assert_eq!(answer.pixels, made(&grey, fitted(128, 128)).pixels);
    let p3 = images::with_profile(&jpeg, &encoded(&ColorProfile::new_display_p3()));
    let answer = made(&p3, planes);
    assert_eq!(answer.header.layout, Layout::Interleaved(Channels::Rgb));
    assert_eq!(answer.header.colour, CodePoints::DISPLAY_P3);
    assert_eq!(answer.pixels, finished);
}

/// Verifies: REQ-FORMAT-52. Technique: metamorphic -- a region asked for
/// against the whole picture decoded at the same reduction and cut.
/// Oracle: decision 0421 point 7 and `protocol::reduced`: the region's
/// frame is the reduced picture's pixels it touches, from its first
/// pixel's reduced column and row, rounded down, to its end's, rounded up.
#[test]
fn a_regions_frame_is_the_cut_of_the_whole_decode_at_the_same_reduction() {
    let jpeg = images::photo_jpeg(1600, 1200);
    let region = Region {
        x: 101,
        y: 203,
        width: 700,
        height: 500,
    };
    let answer = made(&jpeg, fitted(300, 300).of_region(region).expect("a region"));
    let header = answer.header;
    // The box's fit of the region is 300 by 214: the quarter makes 176
    // columns of it, the half 351 by 251.
    assert_eq!(protocol::fitted(700, 500, 300, 300), (300, 214));
    assert_eq!(header.region, region);
    assert_eq!(
        (header.width, header.height, header.reduction),
        (351, 251, 2)
    );
    assert_eq!((header.stored_width, header.stored_height), (1600, 1200));
    let whole = decode::decode(Format::Jpeg, &jpeg, within(Some((800, 600)))).expect("decoded");
    assert_eq!(whole.reduction, 2);
    // From column 101 / 2 = 50 and row 203 / 2 = 101, rounded down, to
    // 801 / 2 = 401 and 703 / 2 = 352, rounded up.
    let cut = whole
        .raster
        .region(Region {
            x: 50,
            y: 101,
            width: 351,
            height: 251,
        })
        .expect("the cut");
    assert_eq!(answer.pixels, cut.packed_bytes());
}

/// Verifies: REQ-SEC-84. Technique: example. Oracle: REQ-SEC-84's limits:
/// the helper's address space holds two of the largest frame and the
/// picture's file, its file size the largest frame; and decision 0247 as
/// amended 2026-12-23: its list reads, `fcntl` restricted to `F_GETFD`.
#[test]
fn the_limits_hold_the_largest_frame_and_the_list_reads() {
    assert_eq!(LARGEST_FRAME, MOST_PIXELS * 8);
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

/// Verifies: REQ-PAINT-10, REQ-FORMAT-47. Technique: state transition --
/// a frame, a memory that takes no frame, a frame again, and the
/// channel's end. Oracle: the protocol: each answer on the channel, no
/// descriptor beside any, the pixels the frame's bytes in the program's
/// memory, the work going on after a refusal and ending with the channel.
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
    // The box's fit, 32 by 24, is the half exactly.
    assert_eq!((header.width, header.height, header.reduction), (32, 24, 2));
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
    let wide = whole_picture(into(CodePoints::SRGB)).bytes();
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
            length,
            longest: REQUEST_LENGTH
        })) if length == REQUEST_LENGTH + 1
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

/// Verifies: REQ-FORMAT-47. Technique: boundary value -- a picture that
/// cannot be read, and one a byte longer than the helper reads. Oracle:
/// the protocol's refusals `Unreadable` and `TooLarge`, said for every
/// request.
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

/// Verifies: REQ-SEC-85. Technique: fault injection -- descriptors that
/// could not be taken. Oracle: `work`'s contract: a helper without its
/// descriptors has nothing to answer on, and returns.
#[test]
fn a_helper_whose_parent_closed_the_channel_ends_its_work() {
    let (ours, theirs) = pair().expect("a channel");
    drop(ours);
    let mut input = tempfile::tempfile().expect("a picture");
    let channel = Channel::of(theirs, FRAMED).expect("a channel");
    assert!(matches!(work(&mut input, &channel), Ended::Closed));
}

/// Any pixels a request may ask for: finished in the picture's own space
/// or converted into one of the three, or planes.
fn pixels() -> impl Strategy<Value = Pixels> {
    prop_oneof![
        Just(NATIVE),
        proptest::sample::select(NATIVE_SPACES.to_vec()).prop_map(into),
        Just(Pixels::Planes),
    ]
}

/// The frame `answer` made for a picture stored at `stored` that `request`
/// asked for holds to the protocol: of the whole picture, its size the
/// picture's at its reduction, holding the box's fit either way round or
/// at its own scale where the whole was asked for; its pixels its header's
/// length; its header read back as itself; its colour the one asked for.
fn holds(answer: &Answer, stored: (u32, u32), request: Request) -> Result<(), TestCaseError> {
    let header = answer.header;
    prop_assert_eq!((header.stored_width, header.stored_height), stored);
    prop_assert_eq!(header.region, Region::whole(stored.0, stored.1));
    prop_assert_eq!(
        (header.width, header.height),
        protocol::reduced(header.region, header.reduction)
    );
    match request.size() {
        Size::Fitted { width, height } => {
            let least = protocol::least(stored.0, stored.1, width, height);
            prop_assert!(
                header.width >= least.0 && header.height >= least.1,
                "a frame of {} by {} short of {least:?}",
                header.width,
                header.height
            );
            // The reduction said holds the fit by the region's own sides,
            // as the client holds it.
            let reduction = u64::from(header.reduction);
            prop_assert!(
                u64::from(header.region.width) >= u64::from(least.0) * reduction
                    && u64::from(header.region.height) >= u64::from(least.1) * reduction,
                "a reduction of {} past {least:?}",
                header.reduction
            );
        }
        Size::Whole => {
            prop_assert_eq!(header.reduction, 1);
        }
    }
    prop_assert_eq!(
        u64::try_from(answer.pixels.len()).ok(),
        Some(header.length())
    );
    prop_assert_eq!(
        protocol::read(&Message::Frame(header).bytes()),
        Ok(Message::Frame(header))
    );
    match request.pixels() {
        Pixels::Finished(Colour::Into(points)) => {
            prop_assert_eq!(header.colour, points);
        }
        Pixels::Finished(Colour::Native) => {
            prop_assert!(NATIVE_SPACES.contains(&header.colour));
        }
        Pixels::Planes => {
            prop_assert!(
                header.colour.primaries != ColourPrimaries::Unspecified
                    && header.colour.transfer != TransferCharacteristics::Unspecified
            );
        }
    }
    Ok(())
}

/// Verifies: REQ-FORMAT-51, REQ-FORMAT-52. Technique: boundary value
/// analysis -- every JPEG of 1 to 8 pixels a side, in boxes of 1 and 2,
/// where a smaller scale of the transform makes the same frame as the one
/// the box asks. Oracle: the protocol ([`holds`]): the reduction said
/// holds the fit by the picture's own sides, as the client holds it.
#[test]
fn a_jpeg_of_a_few_pixels_says_the_reduction_its_frame_holds_the_fit_at() {
    for width in 1..=8 {
        for height in 1..=8 {
            let jpeg = images::photo_jpeg(width, height);
            for (box_width, box_height) in [(1, 1), (1, 2), (2, 1), (2, 2)] {
                let request = Request::fitted(box_width, box_height, NATIVE).expect("a box");
                let held = holds(&made(&jpeg, request), (width, height), request);
                if let Err(TestCaseError::Fail(why) | TestCaseError::Reject(why)) = held {
                    let why = why.message();
                    panic!("{width} by {height} in {box_width} by {box_height}: {why}");
                }
            }
        }
    }
}

proptest! {
    // Each case encodes a picture and works it whole -- decoded at its
    // reduction and its colours managed; four dozen show the law.
    #![proptest_config(atomos_testkit::properties::with_cases(48))]

    /// Verifies: REQ-FORMAT-52, REQ-FORMAT-55. Technique: property --
    /// any PNG of up to 40 by 40, any kind and depth, any box and pixels.
    /// Oracle: the protocol ([`holds`]); a PNG at its own scale, its
    /// pixels' kind kept where its own space or planes are asked for.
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
        asked in pixels(),
    ) {
        let (code, channels) = kind;
        let depth = if sixteen { 16 } else { 8 };
        let length = width as usize * height as usize * channels * usize::from(depth / 8);
        let mut noise = Seeded::new(seed);
        let data: Vec<u8> = (0..length).map(|_| noise.draw().to_be_bytes()[0]).collect();
        let png = images::png(width, height, code, depth, &data, &[]);
        let request = if whole {
            Request::whole(asked).expect("whole")
        } else {
            Request::fitted(box_width, box_height, asked).expect("a box")
        };
        let answer = made(&png, request);
        holds(&answer, (width, height), request)?;
        prop_assert_eq!((answer.header.width, answer.header.height), (width, height));
        if asked == NATIVE || asked == Pixels::Planes {
            let Layout::Interleaved(kept) = answer.header.layout else {
                return Err(TestCaseError::fail(format!("planes of a PNG: {:?}", answer.header)));
            };
            prop_assert_eq!(kept.count(), channels);
            prop_assert_eq!(answer.header.sample == Sample::U16_WHOLE, sixteen);
        }
    }

    /// Verifies: REQ-FORMAT-51, REQ-FORMAT-52. Technique: property -- any
    /// JPEG of up to 96 by 96, as often of up to 8, any orientation, box
    /// (as often of 1 or 2 a side) and pixels. Oracle:
    /// the protocol ([`holds`]): the frame holds the box's fit either way
    /// round, so the box turned by the orientation too.
    #[test]
    fn any_jpeg_is_answered_with_a_frame_of_its_fit_in_the_box_turned_by_its_orientation(
        // As often a few pixels, a picture smaller than a reduction of
        // the transform, as up to 96.
        width in prop_oneof![1..=8_u32, 1..=96_u32],
        height in prop_oneof![1..=8_u32, 1..=96_u32],
        turned in 1..=8_u16,
        box_width in prop_oneof![1..=2_u32, 1..=128_u32],
        box_height in prop_oneof![1..=2_u32, 1..=128_u32],
        asked in pixels(),
    ) {
        let jpeg = images::with_exif(&images::photo_jpeg(width, height), &images::exif(turned, "Camera"));
        let request = Request::fitted(box_width, box_height, asked).expect("a box");
        let answer = made(&jpeg, request);
        holds(&answer, (width, height), request)?;
        let stored_box = if turned >= 5 { (box_height, box_width) } else { (box_width, box_height) };
        let fit = protocol::fitted(width, height, stored_box.0, stored_box.1);
        prop_assert!(answer.header.width >= fit.0 && answer.header.height >= fit.1);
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
/// nine; a JPEG whole and fitted; a PNG in a smaller box, answered whole
/// (decision 0247 as amended 2026-12-31: the helper resizes nothing).
/// Oracle: the arithmetic of the bytes each holds, written beside each
/// case.
#[test]
fn a_bounded_request_answers_a_picture_within_its_bytes_and_refuses_one_past_them() {
    let rgb = |width: u32, height: u32| {
        let samples = usize::try_from(width * height * 3).expect("a size");
        images::png(width, height, images::RGB, 8, &vec![128; samples], &[])
    };
    let whole = |pixels| {
        Request::whole(pixels)
            .expect("a colour asked")
            .holding_at_most(NonZeroU16::MIN)
    };
    let past = |width, height| Some(Refusal::TooManyPixels(Some(Sides { width, height })));
    let srgb = into(CodePoints::SRGB);
    // 512 by 682 by 3 is 1,047,552 bytes; a row more, 1,049,088.
    assert!(answer(&rgb(512, 682), whole(srgb)).is_ok());
    assert_eq!(answer(&rgb(512, 683), whole(srgb)).err(), past(512, 683));
    // Converted into Rec. 2020 at sixteen bits beside them, nine bytes a
    // pixel: 512 by 227 is 1,046,016 bytes; a row more, 1,050,624.
    let wide = into(CodePoints::BT2020_SRGB_TRANSFER);
    assert!(answer(&rgb(512, 227), whole(wide)).is_ok());
    assert_eq!(answer(&rgb(512, 228), whole(wide)).err(), past(512, 228));
    // Without a bound, the helper's own holds.
    assert!(answer(&rgb(512, 683), whole_picture(srgb)).is_ok());
    // A JPEG of 1024 by 1024 is 3 MiB whole; fitted into 64, it is
    // decoded at an eighth, 128 by 128 (48 KiB), which is its frame.
    let photo = images::photo_jpeg(1024, 1024);
    assert_eq!(answer(&photo, whole(srgb)).err(), past(1024, 1024));
    let boxed = Request::fitted(64, 64, srgb)
        .expect("a box")
        .holding_at_most(NonZeroU16::MIN);
    let framed = answer(&photo, boxed).expect("a frame");
    assert_eq!((framed.header.width, framed.header.height), (128, 128));
    // A PNG has no reduced scale: a portrait of 64 by 128 in a box of 64
    // by 32 is answered whole, 24 KiB, which the bound counts.
    let landscape = Request::fitted(64, 32, srgb)
        .expect("a box")
        .holding_at_most(NonZeroU16::MIN);
    let portrait = answer(&rgb(64, 128), landscape).expect("a frame");
    assert_eq!((portrait.header.width, portrait.header.height), (64, 128));
}
