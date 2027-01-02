// SPDX-License-Identifier: GPL-3.0-or-later

//! The Document Scanner's pages decoded by the decode helper end to end:
//! the scanner's own decoder (`atomos_document_scanner_model::pixels::
//! Helper`) against the helper's program as Cargo built it -- a consumer's
//! call held by the program's own tests (§5d rule 4). A page is decoded
//! to the pixels the app decoded in its own process before the helper took
//! the work (decision 0246, as amended 2026-12-30): JPEG in colour and in
//! grey, PNG of every colour type and depth, each page and its preview the
//! same sample for sample, their CRC-32s taken of the app's own decoding
//! on the commit before (`PROVED`). A page past a bound, cut short or
//! broken is refused with the helper's reason, a page that is not the
//! format its media type names is said to be so, and the app goes on to
//! the next page; a page saved as PNG decodes to the page as shown and
//! says its resolution.

mod common;

use std::io;
use std::path::Path;

use atomos_document_scanner_model::export::{self, Codecs, Encoded, JpegEncoder, Saving};
use atomos_document_scanner_model::page::{CropChoice, Page, Scan};
use atomos_document_scanner_model::pixels::{
    self, Colour, Colours, Decoder, Format, Helper, Pixels, Undecodable,
};
use atomos_picture::protocol::{self, Refusal, Sides};
use atomos_picture_loader::decode::Wanted;
use atomos_raster::{Channels, CodePoints, Colour as RasterColour, Sample};
use atomos_syscall_process::random::Seeded;
use atomos_testkit::timeout::Timeout;
use moxcms::ColorProfile;

use common::images;

/// The helper, as Cargo built it for the tests.
const HELPER: &str = env!("CARGO_BIN_EXE_atomos-picture-loader");

/// The longest side of a page's preview in the app
/// (`atomos_document_scanner::page_item::PREVIEW_PIXELS`).
const PREVIEW: u32 = 1600;

/// The scanner's decoder, the helper as Cargo built it, given a helper's
/// answer's time for a page.
fn helper() -> Helper {
    Helper::new(Path::new(HELPER), Timeout::Answer.duration())
}

/// The pixels of the page of `bytes` in `media`, as the scanner has the
/// helper decode them.
fn decoded(media: &str, bytes: &[u8]) -> Result<Pixels, Undecodable> {
    helper().decoded(media, bytes).map(|decoded| decoded.pixels)
}

/// The CRC-32 of `samples`, as a PNG's chunk of them carries it: the last
/// four bytes of the chunk the one writer of a PNG's framing frames,
/// taken over its type and its data (decisions 0251 and 0234).
fn crc(samples: &[u8]) -> u32 {
    let framed = atomos_png::framed(*b"IDAT", samples).expect("a chunk of a short length");
    let mut last = [0; 4];
    last.copy_from_slice(&framed[framed.len() - 4..]);
    u32::from_be_bytes(last)
}

/// The pages of the proof, each named and in its media type, made by the
/// tests' own encoders (`common::images`): JPEG in colour, 4:2:0, and in
/// grey; PNG of every colour type, of one, eight and sixteen bits; a page
/// of each kind longer than the preview's bound, so that its preview is
/// reduced.
fn pages() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let grey = |width: u32, height: u32| -> Vec<u8> {
        images::photo(width, height)
            .as_chunks::<3>()
            .0
            .iter()
            .map(|pixel| pixel[1])
            .collect()
    };
    // Sixteen bits a sample, big-endian, the low byte other than the high.
    let wide = |samples: &[u8]| -> Vec<u8> {
        samples
            .iter()
            .flat_map(|sample| [*sample, sample ^ 0x5a])
            .collect()
    };
    // An alpha of noise after every pixel of `kept` samples, clear ones
    // among them.
    let with_alpha = |samples: &[u8], kept: usize| -> Vec<u8> {
        let mut noise = Seeded::new(7);
        samples
            .chunks_exact(kept)
            .flat_map(|pixel| {
                let mut pixel = pixel.to_vec();
                pixel.push(noise.draw().to_be_bytes()[0]);
                pixel
            })
            .collect()
    };
    let palette: Vec<u8> = (0..=255_u8)
        .flat_map(|index| [index, 255 - index, index / 2])
        .collect();
    let mut noise = Seeded::new(11);
    let bits: Vec<u8> = (0..9 * 8).map(|_| noise.draw().to_be_bytes()[0]).collect();
    vec![
        ("photo-jpeg", "image/jpeg", images::photo_jpeg(1700, 1100)),
        ("grey-jpeg", "image/jpeg", images::grey_jpeg(640, 480)),
        (
            "grey-png",
            "image/png",
            images::png(300, 200, images::GREY, 8, &grey(300, 200), &[]),
        ),
        (
            "rgb-png",
            "image/png",
            images::png(1800, 60, images::RGB, 8, &images::photo(1800, 60), &[]),
        ),
        (
            "grey16-png",
            "image/png",
            images::png(64, 48, images::GREY, 16, &wide(&grey(64, 48)), &[]),
        ),
        (
            "rgb16-png",
            "image/png",
            images::png(64, 48, images::RGB, 16, &wide(&images::photo(64, 48)), &[]),
        ),
        (
            "grey-alpha-png",
            "image/png",
            images::png(
                64,
                48,
                images::GREY_ALPHA,
                8,
                &with_alpha(&grey(64, 48), 1),
                &[],
            ),
        ),
        (
            "rgba-png",
            "image/png",
            images::png(
                64,
                48,
                images::RGBA,
                8,
                &with_alpha(&images::photo(64, 48), 3),
                &[],
            ),
        ),
        (
            "palette-png",
            "image/png",
            images::png(
                64,
                48,
                images::PALETTE,
                8,
                &grey(64, 48),
                &[(*b"PLTE", palette)],
            ),
        ),
        (
            "bit-png",
            "image/png",
            images::png(61, 9, images::GREY, 1, &bits, &[]),
        ),
    ]
}

/// What the app decoded itself, in its own process, on the commit before
/// the helper took the work (895eae55328): each page's name, its size and
/// samples, and the CRC-32s of its samples and of its preview's. Taken
/// again on 2026-12-31 of the pages as the tests draw them since their
/// noise comes from `Seeded` (336c5a6e807): that commit's
/// `pixels::decode` and `Pixels::reduced` run on a build VM over these
/// pages' bytes.
const PROVED: [(&str, u32, u32, Colour, u32, u32); 10] = [
    (
        "photo-jpeg",
        1700,
        1100,
        Colour::Rgb,
        0x5ce3_0888,
        0xb97d_a020,
    ),
    (
        "grey-jpeg",
        640,
        480,
        Colour::Grey,
        0x69ed_ad4f,
        0x69ed_ad4f,
    ),
    ("grey-png", 300, 200, Colour::Grey, 0xd352_84a7, 0xd352_84a7),
    ("rgb-png", 1800, 60, Colour::Rgb, 0x7346_8294, 0xdc41_b0a9),
    ("grey16-png", 64, 48, Colour::Grey, 0xb651_5b18, 0xb651_5b18),
    ("rgb16-png", 64, 48, Colour::Rgb, 0xb749_5111, 0xb749_5111),
    (
        "grey-alpha-png",
        64,
        48,
        Colour::Grey,
        0xb651_5b18,
        0xb651_5b18,
    ),
    ("rgba-png", 64, 48, Colour::Rgb, 0xb749_5111, 0xb749_5111),
    ("palette-png", 64, 48, Colour::Rgb, 0xb198_c28e, 0xb198_c28e),
    ("bit-png", 61, 9, Colour::Grey, 0xfabe_9550, 0xfabe_9550),
];

/// Verifies: REQ-SEC-183 (decision 0246 as amended 2026-12-30): a page a
/// scanner sent is decoded by the decode helper's program, through the
/// scanner's own `pixels::Helper`, to the pixels the app decoded in its
/// own process before -- JPEG in colour (4:2:0) and grey, PNG of every
/// colour type at one, eight and sixteen bits -- and its preview, reduced
/// to the app's bound, is the same sample for sample. Technique:
/// equivalence classes, one page of each format, colour type and depth,
/// two of them longer than the preview's bound so that their previews are
/// reduced. Oracle: the CRC-32s of each page's samples and its preview's,
/// taken of the app's own in-process decoding on commit 895eae55328
/// (`PROVED`).
#[test]
fn every_page_decodes_to_what_the_app_decoded_itself_and_so_does_its_preview() {
    let pages = pages();
    assert_eq!(pages.len(), PROVED.len());
    for ((name, media, bytes), proved) in pages.into_iter().zip(PROVED) {
        assert_eq!(name, proved.0);
        let page = decoded(media, &bytes)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let preview = page.reduced(PREVIEW);
        assert_eq!(
            (
                name,
                page.width,
                page.height,
                page.colour,
                crc(&page.samples),
                crc(&preview.samples)
            ),
            proved,
            "{name}"
        );
    }
}

/// A page the helper decodes, by which a test knows the app goes on.
fn going_on() {
    let page = images::png(4, 2, images::GREY, 8, &[1, 2, 3, 4, 5, 6, 7, 8], &[]);
    assert_eq!(
        decoded("image/png", &page).ok(),
        Some(Pixels {
            width: 4,
            height: 2,
            colour: Colour::Grey,
            samples: vec![1, 2, 3, 4, 5, 6, 7, 8]
        })
    );
}

/// Verifies: REQ-SEC-183 (decision 0246 as amended 2026-12-30): a page
/// past one of the helper's bounds -- a side, the pixels in all --, cut
/// short, or breaking its format is refused in the confined helper with
/// the helper's reason, and the app's next page decodes. Technique:
/// boundary values (a side of 70,000, a JPEG declaring 65,535 by 65,535)
/// and error guessing (a JPEG and a PNG cut short, a palette that breaks
/// off within an entry, a GIF). Oracle: the refusal each case's
/// construction implies, its sides as the page declares them, and a known
/// page's samples after each.
#[test]
fn a_page_past_a_bound_cut_short_or_broken_is_refused_and_the_app_goes_on() {
    let jpeg = images::photo_jpeg(64, 48);
    let png = images::png(8, 8, images::RGB, 8, &images::photo(8, 8), &[]);
    let side = |width, height| Sides { width, height };
    let cases: [(&str, &str, Vec<u8>, Refusal); 6] = [
        (
            "a PNG a side too long",
            "image/png",
            images::declared_png(70_000, 10),
            Refusal::SideTooLong(side(70_000, 10)),
        ),
        (
            "a JPEG of too many pixels",
            "image/jpeg",
            images::declaring(&jpeg, 65_535, 65_535),
            Refusal::TooManyPixels(Some(side(65_535, 65_535))),
        ),
        (
            "a JPEG cut short",
            "image/jpeg",
            images::cut(&jpeg, jpeg.len() / 2),
            Refusal::Corrupt,
        ),
        (
            "a PNG cut short",
            "image/png",
            images::cut(&png, png.len() - 30),
            Refusal::Corrupt,
        ),
        (
            "a PNG whose palette breaks off within an entry",
            "image/png",
            images::png(
                4,
                4,
                images::PALETTE,
                8,
                &[0; 16],
                &[(*b"PLTE", vec![255; 8])],
            ),
            Refusal::Corrupt,
        ),
        (
            "neither a JPEG nor a PNG",
            "image/png",
            b"GIF89a\x01\x00\x01\x00".to_vec(),
            Refusal::Unsupported,
        ),
    ];
    for (what, media, bytes, refusal) in cases {
        let refused = decoded(media, &bytes);
        assert!(
            matches!(&refused, Err(Undecodable::Refused { refusal: said, .. }) if *said == refusal),
            "{what}: {refused:?}"
        );
        going_on();
    }
}

/// Verifies: attack-r30-1 (decision 0247 as amended 2026-12-31): the
/// attack's picture as a scanned page -- a file of megabytes stating
/// 16,384 by 16,384 RGBA at sixteen bits, BT.2020 with PQ's transfer, a
/// frame of 2 GiB the helper's own bound lets through -- is refused by its
/// count with the sides it declares, from its header, by the app's bound
/// on its requests ([`pixels::MOST_MEBIBYTES`]), so that no frame of it
/// lands in the app's memory; the bound is the size of the largest page
/// the app kept before, the helper's most pixels at eight bits RGB, which
/// it counts as within and the same pixels with alpha as past; and the
/// app's next page decodes.
/// Technique: error guessing, the attack's picture; boundary value
/// analysis at the bound, as the app asks (`pixels::request`), its own
/// colours nothing converted. Oracle: the PNG's IHDR sides, and the
/// arithmetic written here: 2^28 pixels of three bytes are 768 MiB, of
/// four 1 GiB.
#[test]
fn the_attack_s_picture_as_a_page_is_refused_by_its_count_and_the_app_goes_on() {
    let stated = Sides {
        width: 16_384,
        height: 16_384,
    };
    let refused = decoded("image/png", &images::noughts_png(stated.width, 16, true));
    assert!(
        matches!(&refused, Err(Undecodable::Refused { refusal, .. }) if *refusal == Refusal::TooManyPixels(Some(stated))),
        "{refused:?}"
    );
    going_on();
    let counted = |channels| {
        counted_as_asked(
            protocol::Colour::Native,
            stated,
            (channels, Sample::U8),
            CodePoints::SRGB,
        )
    };
    assert_eq!(counted(Channels::Rgb), Ok(()));
    assert_eq!(
        counted(Channels::Rgba),
        Err(Refusal::TooManyPixels(Some(stated)))
    );
}

/// Verifies: decision 0246 as amended 2026-12-31 and the interdiff
/// review's decision 1, (a): the app's bound counts what the helper holds,
/// not the page the app keeps, so a page the app took when it decoded it
/// itself -- A4 at 1200 dpi in 48-bit RGB, 9,921 by 14,031 -- is refused by
/// its count with the sides it declares, from its header, and the app's
/// next page decodes; the most such a page may hold is 2^27 pixels.
/// Technique: boundary value analysis at the bound for sixteen-bit RGB,
/// six bytes a pixel, as the app asks (`pixels::request`): the page
/// through the helper, and 8,192 by 16,384 (2^27 pixels, 805,306,368 bytes,
/// exactly the bound) counted as within. Oracle: the PNG's IHDR sides, and
/// the arithmetic written here: 9,921 by 14,031 by 6 is 835,209,306 bytes,
/// past 768 MiB, 805,306,368.
#[test]
fn a_48_bit_a4_page_at_1200_dpi_is_refused_by_its_count_and_the_app_goes_on() {
    let a4 = Sides {
        width: 9_921,
        height: 14_031,
    };
    let page = images::declaring_png(a4.width, a4.height, images::RGB, 16);
    let refused = decoded("image/png", &page);
    assert!(
        matches!(&refused, Err(Undecodable::Refused { refusal, .. }) if *refusal == Refusal::TooManyPixels(Some(a4))),
        "{refused:?}"
    );
    going_on();
    let counted = |sides: Sides| {
        counted_as_asked(
            protocol::Colour::Native,
            sides,
            (Channels::Rgb, Sample::U16_WHOLE),
            CodePoints::SRGB,
        )
    };
    assert_eq!(counted(a4), Err(Refusal::TooManyPixels(Some(a4))));
    assert_eq!(
        counted(Sides {
            width: 8_192,
            height: 16_384,
        }),
        Ok(())
    );
}

/// What the app's request in `colour` counts a page of `sides`, its
/// pixels of `pixels` in the colour of `points` and no profile, as
/// holding: within the bound, or refused by its count
/// ([`pixels::request`]). A whole page's frame is its decoded pixels.
fn counted_as_asked(
    colour: protocol::Colour,
    sides: Sides,
    pixels: (Channels, Sample),
    points: CodePoints,
) -> Result<(), Refusal> {
    Wanted::of(pixels::request(colour).expect("a colour the app asks")).bounded(
        sides,
        (sides.width, sides.height),
        (sides.width, sides.height),
        pixels,
        &RasterColour::CodePoints(points),
        None,
    )
}

/// Verifies: the interdiff review 2's finding 1: a page tagged Display P3
/// is held as it is on the app's first request, in its own colours, and
/// counted with its colours converted beside it on the second, in sRGB --
/// three bytes a pixel and three at eight bits, so refused past 2^27
/// pixels, A4 at 1200 dpi in 24-bit RGB among them; six and six at sixteen
/// bits, so refused past 2^26 -- as `pixels::MOST_MEBIBYTES` says.
/// Technique: boundary value analysis at the bound, the largest page of
/// whole rows within and a row more, for each depth, on each request.
/// Oracle: the arithmetic written here: 8,192 by 16,384 by 6 and 8,192 by
/// 8,192 by 12 are each 805,306,368 bytes, 768 MiB; 9,921 by 14,031 by 3
/// is 417,604,653 bytes, by 6 835,209,306.
#[test]
fn a_display_p3_page_is_counted_with_its_colours_converted_on_the_app_s_srgb_request() {
    let p3 = CodePoints::DISPLAY_P3;
    let native = protocol::Colour::Native;
    let srgb = protocol::Colour::Into(CodePoints::SRGB);
    let side = |width, height| Sides { width, height };
    let past = |sides: Sides| Err(Refusal::TooManyPixels(Some(sides)));
    for (memory, within, beyond) in [
        (
            (Channels::Rgb, Sample::U8),
            side(8_192, 16_384),
            side(8_192, 16_385),
        ),
        (
            (Channels::Rgb, Sample::U16_WHOLE),
            side(8_192, 8_192),
            side(8_192, 8_193),
        ),
    ] {
        assert_eq!(
            counted_as_asked(srgb, within, memory, p3),
            Ok(()),
            "{memory:?}"
        );
        assert_eq!(
            counted_as_asked(srgb, beyond, memory, p3),
            past(beyond),
            "{memory:?}"
        );
        assert_eq!(
            counted_as_asked(native, beyond, memory, p3),
            Ok(()),
            "{memory:?}"
        );
    }
    let a4 = side(9_921, 14_031);
    assert_eq!(
        counted_as_asked(native, a4, (Channels::Rgb, Sample::U8), p3),
        Ok(())
    );
    assert_eq!(
        counted_as_asked(srgb, a4, (Channels::Rgb, Sample::U8), p3),
        past(a4)
    );
}

/// Verifies: REQ-SEC-183 (decision 0246 as amended 2026-12-30): a page is
/// decoded by the helper whatever its media type says, and a page whose
/// media type names another format than the helper found is said to be
/// mislabelled, so that a PDF passes through only a JPEG the helper read
/// as JPEG. Technique: error guessing, a PNG named `image/jpeg`. Oracle:
/// the format the media type names, and a known page decoded after it.
#[test]
fn a_page_of_another_format_than_its_media_type_names_is_said_to_be_so() {
    let png = images::png(4, 2, images::GREY, 8, &[0; 8], &[]);
    let refused = decoded("image/jpeg", &png);
    assert!(
        matches!(
            refused,
            Err(Undecodable::Mislabelled {
                format: Format::Jpeg
            })
        ),
        "{refused:?}"
    );
    going_on();
}

/// A JPEG encoder a PNG never asks.
struct Unasked;

impl JpegEncoder for Unasked {
    fn encode(&self, _pixels: &Pixels, _quality: u8, _resolution: u32) -> io::Result<Encoded> {
        Err(io::Error::other("a PNG asks no JPEG encoder"))
    }
}

/// The page of `bytes` in `media`, scanned at `resolution`, decoded by the
/// helper as the app takes it in.
fn page(media: &str, bytes: Vec<u8>, resolution: u32) -> Page {
    let (scan, _) = Scan::taken(&helper(), media, bytes, resolution)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Page::new(scan)
}

/// `page` saved as page 1 of PNG.
fn saved_as_png(page: &Page) -> Vec<u8> {
    let saving = Saving {
        quality: 85,
        created: export::moment(2026, 12, 30, 9, 5, 7, 60),
    };
    let helper = helper();
    let codecs = Codecs {
        decoder: &helper,
        encoder: &Unasked,
    };
    let mut written = Vec::new();
    export::image(page, 1, Format::Png, &saving, codecs, &mut written)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    written
}

/// Verifies: REQ-SEC-183 (decision 0246 as amended 2026-12-30): a page
/// taken in and saved by the decode helper's decoding -- turned and
/// cropped, or a JPEG as it was sent -- is a PNG that decodes to the page
/// as shown, its resolution in its `pHYs` chunk. Technique: equivalence
/// classes, a PNG page turned and cropped and a JPEG page untouched.
/// Oracle: the page as shown (`Page::composed`) and the JPEG's own
/// decoding; 300 dpi as 11,811 pixels a metre, read from the chunk by the
/// one PNG framing reader.
#[test]
fn a_page_saved_as_png_decodes_to_the_page_as_shown_and_says_its_resolution() {
    let samples: Vec<u8> = (0..35).map(|sample| sample * 7).collect();
    let mut page = page(
        "image/png",
        images::png(7, 5, images::GREY, 8, &samples, &[]),
        300,
    );
    page.set_crop(CropChoice::Custom);
    page.rotate_right();
    let shown = page
        .composed(&helper())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let written = saved_as_png(&page);
    assert_eq!(decoded("image/png", &written).ok(), Some(shown));
    // 300 dots per inch: 11 811 a metre, across and down.
    let physical: Vec<Vec<u8>> = atomos_png::read(&written)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .filter_map(|chunk| {
            chunk
                .ok()
                .filter(|chunk| chunk.kind == *b"pHYs")
                .map(|chunk| chunk.data.to_vec())
        })
        .collect();
    let mut expected = 11_811_u32.to_be_bytes().repeat(2);
    expected.push(1);
    assert_eq!(physical, [expected]);
    // A JPEG page as PNG: its pixels, in colour.
    let jpeg = images::photo_jpeg(64, 48);
    let written = saved_as_png(&page_of_jpeg(&jpeg));
    assert_eq!(
        decoded("image/png", &written).ok(),
        decoded("image/jpeg", &jpeg).ok()
    );
}

/// The JPEG `bytes` as a page scanned at 600 dpi.
fn page_of_jpeg(bytes: &[u8]) -> Page {
    page("image/jpeg", bytes.to_vec(), 600)
}

/// A JPEG encoder whose every JPEG is larger than the page's samples
/// deflated: a PDF holds the page deflated, its colour space the page's.
struct Larger;

impl JpegEncoder for Larger {
    fn encode(&self, pixels: &Pixels, _quality: u8, _resolution: u32) -> io::Result<Encoded> {
        Ok(Encoded {
            bytes: vec![0xff; pixels.samples.len() * 2 + 1024],
            colour: pixels.colour,
        })
    }
}

/// `page` saved as a PDF of one page, its pages decoded by the helper.
fn saved_as_pdf(page: &Page) -> Vec<u8> {
    let saving = Saving {
        quality: 85,
        created: export::moment(2026, 12, 30, 9, 5, 7, 60),
    };
    let helper = helper();
    let codecs = Codecs {
        decoder: &helper,
        encoder: &Larger,
    };
    let mut written = Vec::new();
    export::pdf(std::slice::from_ref(page), &saving, codecs, &mut written)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    written
}

/// Whether `bytes` hold `part`.
fn contains(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

/// Verifies: REQ-SEC-183 (decision 0246 as amended 2026-12-30): a grey
/// JPEG whose profile is a grey unlike sRGB's is decoded by the helper as
/// colour-managed, converted into sRGB, and its PDF holds the converted
/// pixels deflated in the colour space they are in, the scanner's JPEG
/// left out; the same JPEG with no profile keeps its colours as stored,
/// and its PDF holds the scanner's JPEG as `DeviceGray`. Technique:
/// equivalence classes, one grey JPEG with and one without a grey profile
/// of gamma 2.2. Oracle: the colours the helper says it answered in
/// (decision 0247, section 7), and the PDF's image dictionary read for
/// its colour space and its filter.
#[test]
fn a_grey_jpeg_of_another_profile_is_colour_managed_and_written_from_its_pixels() {
    let plain = images::grey_jpeg(64, 48);
    let profile = ColorProfile::new_gray_with_gamma(2.2)
        .encode()
        .expect("an ICC profile");
    let profiled = images::with_profile(&plain, &profile);
    let managed = page("image/jpeg", profiled.clone(), 300);
    assert_eq!(managed.scan().colours(), Colours::Converted);
    let space = match managed.scan().header().colour {
        Colour::Grey => b"/ColorSpace /DeviceGray".as_slice(),
        Colour::Rgb => b"/ColorSpace /DeviceRGB".as_slice(),
    };
    let pdf = saved_as_pdf(&managed);
    assert!(!contains(&pdf, &profiled), "the scanner's JPEG is left out");
    assert!(contains(&pdf, space));
    assert!(contains(&pdf, b"/Filter /FlateDecode"));
    assert!(!contains(&pdf, b"/Filter /DCTDecode"), "no JPEG image");
    let stored = page("image/jpeg", plain.clone(), 300);
    assert_eq!(stored.scan().colours(), Colours::Stored);
    assert_eq!(stored.scan().header().colour, Colour::Grey);
    let pdf = saved_as_pdf(&stored);
    assert!(contains(&pdf, &plain), "the scanner's JPEG, passed through");
    assert!(contains(&pdf, b"/ColorSpace /DeviceGray"));
    assert!(contains(&pdf, b"/Filter /DCTDecode"));
}

/// Verifies: the interdiff review 2's finding 2: a PNG `declaring_png`
/// builds holds a whole row of its pixels at every depth, a row of fewer
/// than eight bits a pixel rounded up to whole bytes, so that a picture
/// declared one row high is the picture it declares: ten pixels of grey at
/// one bit a sample, two bytes a row, decode as the page of ten grey
/// noughts. Technique: boundary value analysis, a depth below a byte and a
/// width not a multiple of eight. Oracle: the samples the PNG's row holds,
/// all nought.
#[test]
fn a_page_declared_one_row_high_at_one_bit_a_sample_decodes_whole() {
    assert_eq!(
        decoded("image/png", &images::declaring_png(10, 1, images::GREY, 1)).ok(),
        Some(Pixels {
            width: 10,
            height: 1,
            colour: Colour::Grey,
            samples: vec![0; 10],
        })
    );
}
