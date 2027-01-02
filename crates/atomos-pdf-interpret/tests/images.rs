// SPDX-License-Identifier: Apache-2.0

//! Images drawn as items whose sources decode at the size they are drawn
//! at: their samples through `/Decode` and their colour space into sRGB,
//! their opacity from a soft mask, a stencil mask or a colour key, a
//! stencil painted with the fill, inline images, and the one rule for a
//! refused image and for the rest of one decoded in part.

mod common;

use atomos_budget::{Budget, Limits};
use atomos_paint::kurbo::{Affine, Rect, Shape as _};
use atomos_paint::list::colour::ColourSpace;
use atomos_paint::list::image::Image;
use atomos_paint::list::paint::Paint;
use atomos_paint::list::{Item, Kind};
use atomos_pdf_interpret::Interpretation;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_raster::{Channels, Colour, Layout, Raster};

use common::{Pdf, interpreted_document, walk};

/// The page's images, in the order drawn.
fn images(interpretation: &Interpretation) -> Vec<&Image> {
    walk(&interpretation.list.items)
        .into_iter()
        .filter_map(|(_, item): (usize, &Item)| match &item.kind {
            Kind::Image(image) => Some(image),
            _ => None,
        })
        .collect()
}

/// The page of `pdf`'s one image decoded at its stored size -- none where
/// it has nothing to draw -- with the codes of the interpretation's and
/// the decode's findings.
fn decoded_if_any(pdf: &Pdf) -> (Option<Raster<'static>>, Vec<Code>) {
    let (_document, interpretation) = interpreted_document(pdf);
    let found = images(&interpretation);
    let [image] = found.as_slice() else {
        panic!("one image, not {}", found.len());
    };
    let (width, height) = image.source.size();
    let raster = image
        .source
        .decoded(width, height, &Budget::new(Limits::UNLIMITED))
        .expect("an unlimited budget decodes");
    let codes = interpretation
        .findings
        .kept()
        .iter()
        .chain(interpretation.decoding.findings().kept())
        .map(|finding| finding.code)
        .collect();
    (raster, codes)
}

/// The page of `pdf`'s one image decoded at its stored size, with the
/// codes of the interpretation's and the decode's findings.
fn decoded(pdf: &Pdf) -> (Raster<'static>, Vec<Code>) {
    let (raster, codes) = decoded_if_any(pdf);
    (raster.expect("the image has pixels to draw"), codes)
}

/// A page drawing the image `dictionary` with `data` as `/Im` at 10 by 20.
fn page(dictionary: &str, data: &[u8]) -> Pdf {
    let mut pdf = Pdf::page(b"q 10 0 0 20 30 40 cm /Im Do Q", "");
    let image = pdf.stream(
        &format!("/Type /XObject /Subtype /Image {dictionary}"),
        data,
    );
    pdf.page = format!("/Resources << /XObject << /Im {image} 0 R >> >>");
    pdf
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (an image of
/// `DeviceRGB` of eight bits, the device space drawn as sRGB). Oracle:
/// specification (section 8.9.4: the unit square, its first row at its
/// top, through the CTM; section 8.9.5: the samples in order).
#[test]
fn an_rgb_image_is_its_samples_on_the_unit_square_through_the_matrix() {
    let pdf = page(
        "/Width 2 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8",
        b"\xff\x00\x00\x00\x80\xff",
    );
    let (_document, interpretation) = interpreted_document(&pdf);
    let found = images(&interpretation);
    let [image] = found.as_slice() else {
        panic!("one image");
    };
    assert_eq!(image.source.size(), (2, 1));
    assert!(matches!(image.space, ColourSpace::Rgb));
    assert!(image.stencil.is_none());
    let expected = Affine::new([10.0, 0.0, 0.0, 20.0, 30.0, 40.0])
        * Affine::new([1.0, 0.0, 0.0, -1.0, 0.0, 1.0]);
    assert_eq!(image.transform, expected);
    let (raster, codes) = decoded(&pdf);
    assert_eq!((raster.width(), raster.height()), (2, 1));
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgb));
    assert_eq!(raster.packed_bytes(), [255, 0, 0, 0, 128, 255]);
    // A device space's samples are drawn as sRGB's.
    assert_eq!(*raster.colour(), Colour::SRGB);
    assert!(codes.is_empty(), "{codes:?}");
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (samples of
/// one, two, four and sixteen bits; a `/Decode` array that inverts).
/// Oracle: specification (section 8.9.5.2, Table 88: `Dmin + s * (Dmax -
/// Dmin) / (2^bpc - 1)`).
#[test]
fn samples_of_every_depth_are_taken_through_the_decode_array() {
    // Four pixels of one bit, inverted: 1 0 1 1 -> 0 1 0 0.
    let (raster, _) = decoded(&page(
        "/Width 4 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 1 /Decode [1 0]",
        b"\xb0",
    ));
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Grey));
    assert_eq!(raster.packed_bytes(), [0, 255, 0, 0]);
    // Two bits: 0 1 2 3.
    let (raster, _) = decoded(&page(
        "/Width 4 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 2",
        b"\x1b",
    ));
    assert_eq!(raster.packed_bytes(), [0, 85, 170, 255]);
    // Four bits, two rows of one pixel each, each row its own byte.
    let (raster, _) = decoded(&page(
        "/Width 1 /Height 2 /ColorSpace /DeviceGray /BitsPerComponent 4",
        b"\xf0\x80",
    ));
    assert_eq!(raster.packed_bytes(), [255, 136]);
    // Sixteen bits, big-endian.
    let (raster, _) = decoded(&page(
        "/Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 16",
        b"\x80\x00",
    ));
    assert_eq!(raster.packed_bytes(), [128]);
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (spaces the
/// source converts: `DeviceCMYK`, `Indexed`). Oracle: specification (section
/// 10.4.2.4's naive CMYK to RGB that `atomos-paint` applies; section
/// 8.6.6.3: an index into the lookup table, default `/Decode [0 2^bpc-1]`).
#[test]
fn an_image_of_another_space_is_handed_on_in_srgb() {
    let (raster, _) = decoded(&page(
        "/Width 2 /Height 1 /ColorSpace /DeviceCMYK /BitsPerComponent 8",
        b"\x00\x00\x00\xff\xff\x00\x00\x00",
    ));
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgb));
    assert_eq!(raster.packed_bytes(), [0, 0, 0, 0, 255, 255]);
    let (raster, _) = decoded(&page(
        "/Width 3 /Height 1 /ColorSpace [/Indexed /DeviceRGB 2 <ff000000ff000000ff>] \
         /BitsPerComponent 2",
        b"\x18",
    ));
    assert_eq!(raster.packed_bytes(), [255, 0, 0, 0, 255, 0, 0, 0, 255]);
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (a stencil
/// mask, plain and inverted). Oracle: specification (section 8.9.6.2: a
/// sample of nought paints the fill colour, one leaves the page; `/Decode
/// [1 0]` the other way).
#[test]
fn a_stencil_mask_is_its_coverage_painted_with_the_fill() {
    let mut pdf = page("/Width 4 /Height 1 /ImageMask true", b"\x50");
    pdf.content = b"0 0 1 rg q 10 0 0 20 30 40 cm /Im Do Q".to_vec();
    let (_document, interpretation) = interpreted_document(&pdf);
    let found = images(&interpretation);
    let [image] = found.as_slice() else {
        panic!("one image");
    };
    let Some(Paint::Solid(colour)) = &image.stencil else {
        panic!("a stencil painted with a colour");
    };
    assert_eq!(colour.components.as_ref(), [0.0, 0.0, 1.0]);
    let (raster, _) = decoded(&pdf);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Grey));
    assert_eq!(raster.packed_bytes(), [255, 0, 255, 0]);
    let (raster, _) = decoded(&page(
        "/Width 4 /Height 1 /ImageMask true /Decode [1 0]",
        b"\x50",
    ));
    assert_eq!(raster.packed_bytes(), [0, 255, 0, 255]);
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (a soft mask
/// of the image's size and of another, a stencil `/Mask`, a colour key
/// `/Mask`). Oracle: specification (sections 11.6.5.3 and 8.9.6.3/4: the
/// mask's samples are the opacity, a stencil's nought paints, a key's
/// range is not painted).
#[test]
fn an_images_opacity_comes_from_its_masks() {
    let mut pdf = page("", b"");
    let mask = pdf.stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 1 /ColorSpace /DeviceGray \
         /BitsPerComponent 8",
        b"\x00\x80",
    );
    let image = pdf.stream(
        &format!(
            "/Type /XObject /Subtype /Image /Width 2 /Height 1 /ColorSpace /DeviceGray \
             /BitsPerComponent 8 /SMask {mask} 0 R"
        ),
        b"\x10\x20",
    );
    pdf.page = format!("/Resources << /XObject << /Im {image} 0 R >> >>");
    let (raster, _) = decoded(&pdf);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::GreyAlpha));
    assert_eq!(raster.packed_bytes(), [16, 0, 32, 128]);

    // A soft mask of one pixel over an image of two: taken to its size.
    let mut pdf = page("", b"");
    let mask = pdf.stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray \
         /BitsPerComponent 8",
        b"\x40",
    );
    let image = pdf.stream(
        &format!(
            "/Type /XObject /Subtype /Image /Width 2 /Height 1 /ColorSpace /DeviceGray \
             /BitsPerComponent 8 /SMask {mask} 0 R"
        ),
        b"\x10\x20",
    );
    pdf.page = format!("/Resources << /XObject << /Im {image} 0 R >> >>");
    assert_eq!(decoded(&pdf).0.packed_bytes(), [16, 64, 32, 64]);

    // A stencil mask: its first pixel paints, its second does not.
    let mut pdf = page("", b"");
    let mask = pdf.stream(
        "/Type /XObject /Subtype /Image /Width 2 /Height 1 /ImageMask true",
        b"\x40",
    );
    let image = pdf.stream(
        &format!(
            "/Type /XObject /Subtype /Image /Width 2 /Height 1 /ColorSpace /DeviceGray \
             /BitsPerComponent 8 /Mask {mask} 0 R"
        ),
        b"\x10\x20",
    );
    pdf.page = format!("/Resources << /XObject << /Im {image} 0 R >> >>");
    assert_eq!(decoded(&pdf).0.packed_bytes(), [16, 255, 32, 0]);

    // A colour key: samples 16 to 20 are not painted.
    let (raster, _) = decoded(&page(
        "/Width 2 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Mask [16 20]",
        b"\x10\x20",
    ));
    assert_eq!(raster.packed_bytes(), [16, 0, 32, 255]);
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (an inline
/// image of abbreviated keys and names). Oracle: specification (section
/// 8.9.7, Tables 91 and 92).
#[test]
fn an_inline_image_is_drawn_as_an_image_object_is() {
    let pdf = Pdf::page(
        b"q 10 0 0 10 0 0 cm BI /W 2 /H 1 /CS /G /BPC 8 ID \x00\xff EI Q",
        "",
    );
    let (raster, codes) = decoded(&pdf);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Grey));
    assert_eq!(raster.packed_bytes(), [0, 255]);
    assert!(codes.is_empty(), "{codes:?}");
}

/// The white pixel a refused image of grey, or converted into sRGB, is drawn as.
const WHITE_PIXEL: [u8; 1] = [255];

/// The page's white fills, each a transform of the unit square.
fn white_squares(interpretation: &Interpretation) -> Vec<Affine> {
    walk(&interpretation.list.items)
        .into_iter()
        .filter_map(|(_, item)| match &item.kind {
            Kind::Fill {
                path,
                paint: Paint::Solid(colour),
                transform,
                ..
            } if colour
                .components
                .iter()
                .all(|component| component.total_cmp(&1.0).is_eq())
                && path.bounding_box() == Rect::new(0.0, 0.0, 1.0, 1.0) =>
            {
                Some(*transform)
            }
            _ => None,
        })
        .collect()
}

/// Verifies: REQ-PDF-245, REQ-PDF-243. Technique: equivalence
/// partitioning (data that ends early, at a row's end and within one; data
/// of no sample; a space that cannot be read; no space; no width). Oracle:
/// specification (the crate's image rule, ruling 8(a) of the review: the
/// rest of a short image is white, said; a refused image is white over its
/// whole area, said).
#[test]
fn a_refused_image_is_white_and_so_is_the_rest_of_a_short_one() {
    // Two of four samples: the second row white, and said.
    let (raster, codes) = decoded(&page(
        "/Width 2 /Height 2 /ColorSpace /DeviceGray /BitsPerComponent 8",
        b"\x10\x20",
    ));
    assert_eq!(raster.packed_bytes(), [16, 32, 255, 255]);
    assert_eq!(codes, [Code::ImageIncomplete]);
    // Four and a half of six RGB samples' bytes: the first pixel kept,
    // the second -- of which one component is there -- white.
    let (raster, codes) = decoded(&page(
        "/Width 2 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8",
        b"\x10\x20\x30\x40",
    ));
    assert_eq!(raster.packed_bytes(), [16, 32, 48, 255, 255, 255]);
    assert_eq!(codes, [Code::ImageIncomplete]);
    // No sample at all: one white pixel over the image's area.
    let (raster, codes) = decoded(&page(
        "/Width 2 /Height 2 /ColorSpace /DeviceGray /BitsPerComponent 8",
        b"",
    ));
    assert_eq!(raster.packed_bytes(), WHITE_PIXEL);
    assert_eq!((raster.width(), raster.height()), (1, 1));
    assert_eq!(codes, [Code::ImageRefused]);
    // A depth no image has.
    let (raster, codes) = decoded(&page(
        "/Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 3",
        b"\xff",
    ));
    assert_eq!(raster.packed_bytes(), WHITE_PIXEL);
    assert_eq!(codes, [Code::ImageRefused]);
    // No colour space, one that cannot be read, no width: refused when
    // the page is interpreted, the image's square white in its stead.
    for dictionary in [
        "/Width 1 /Height 1 /BitsPerComponent 8",
        "/Width 1 /Height 1 /ColorSpace /Nothing /BitsPerComponent 8",
        "/Width 0 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8",
    ] {
        let (_document, interpretation) = interpreted_document(&page(dictionary, b"\xff"));
        assert!(images(&interpretation).is_empty());
        assert_eq!(white_squares(&interpretation).len(), 1, "{dictionary}");
        assert!(interpretation.findings.contains(Code::ImageRefused));
    }
}

/// Verifies: REQ-PDF-245. Technique: state-transition testing (a decode
/// said once, however often the image is decoded again). Oracle:
/// specification (`Decoding` keeps each finding once).
#[test]
fn a_finding_of_an_image_is_kept_once_however_often_it_is_decoded() {
    let pdf = page(
        "/Width 2 /Height 2 /ColorSpace /DeviceGray /BitsPerComponent 8",
        b"\x10",
    );
    let (_document, interpretation) = interpreted_document(&pdf);
    let found = images(&interpretation);
    let budget = Budget::new(Limits::UNLIMITED);
    for _ in 0..3 {
        found[0].source.decoded(2, 2, &budget).expect("decodes");
    }
    assert_eq!(interpretation.decoding.findings().kept().len(), 1);
}

/// Verifies: REQ-PDF-57. Technique: state-transition testing (the
/// document let go before the list is drawn). Oracle: specification
/// (`Source::decoded`: a source that cannot decode answers nothing to
/// draw).
#[test]
fn an_image_whose_document_is_gone_has_no_pixel() {
    let pdf = page(
        "/Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8",
        b"\x10",
    );
    let (document, interpretation) = interpreted_document(&pdf);
    drop(document);
    let found = images(&interpretation);
    let raster = found[0]
        .source
        .decoded(1, 1, &Budget::new(Limits::UNLIMITED))
        .expect("no budget stops it");
    assert_eq!(raster, None);
}

/// Verifies: REQ-PDF-245, REQ-PDF-243. Technique: boundary value analysis
/// (a width of nought) and equivalence partitioning (an inline image whose
/// space cannot be read; a stencil under a fill that marks nothing).
/// Oracle: specification (the crate's image rule: an image of no sample is
/// refused when the page is interpreted, said with its object, none for an
/// inline image; ISO 32000-2 section 8.9.6.2: a stencil paints the fill).
#[test]
fn an_image_refused_when_its_page_is_interpreted_makes_no_item() {
    let (_document, empty) = interpreted_document(&page(
        "/Width 0 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8",
        b"\x00",
    ));
    assert_eq!(images(&empty).len(), 0);
    let findings = empty.findings.kept();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, Code::ImageRefused);
    assert_eq!(findings[0].object.map(|object| object.number), Some(5));

    let (_document, inline) = interpreted_document(&Pdf::page(
        b"BI /W 1 /H 1 /CS /Nothing /BPC 8 ID \x00 EI",
        "",
    ));
    assert_eq!(images(&inline).len(), 0);
    let said: Vec<(Code, bool)> = inline
        .findings
        .kept()
        .iter()
        .map(|finding| (finding.code, finding.object.is_some()))
        .collect();
    assert_eq!(
        said,
        [
            (Code::ColourSpaceUnreadable, false),
            (Code::ImageRefused, false)
        ]
    );

    let mut stencil = page("/Width 1 /Height 1 /ImageMask true", b"\x00");
    stencil.content = b"/Pattern cs q 10 0 0 20 30 40 cm /Im Do Q".to_vec();
    let (_document, unmarked) = interpreted_document(&stencil);
    assert_eq!(images(&unmarked).len(), 0);
    assert_eq!(unmarked.findings.kept(), []);
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (an image
/// object; inline images of the same bytes at two places). Oracle:
/// specification (`atomos-paint`'s source identity: an inline image's
/// carries bit 63, which no object's does, and its place).
#[test]
fn an_images_identity_tells_objects_and_inline_images_apart() {
    let (_document, object) = interpreted_document(&page(
        "/Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8",
        b"\x10",
    ));
    let identity = images(&object)[0].source.identity();
    assert_eq!(identity >> 63, 0);
    let (_document, inline) = interpreted_document(&Pdf::page(
        b"BI /W 1 /H 1 /CS /G /BPC 8 ID \x10 EI BI /W 1 /H 1 /CS /G /BPC 8 ID \x10 EI",
        "",
    ));
    let found = images(&inline);
    let identities: Vec<u64> = found.iter().map(|image| image.source.identity()).collect();
    assert_eq!(identities.len(), 2);
    assert!(identities.iter().all(|identity| identity >> 63 == 1));
    assert_ne!(identities[0], identities[1]);
}

/// Verifies: REQ-PDF-245. Technique: equivalence partitioning (a stencil
/// of no data; one whose data ends after its first byte). Oracle:
/// specification (the crate's image rule: no sample is refused, said; the
/// rest of a short one is samples of nought -- painted, for a stencil --
/// said).
#[test]
fn a_stencil_refused_or_short_follows_the_image_rule() {
    let (raster, codes) = decoded_if_any(&page("/Width 16 /Height 2 /ImageMask true", b""));
    assert_eq!(raster, None);
    assert_eq!(codes, [Code::ImageRefused]);
    let (raster, codes) = decoded(&page("/Width 16 /Height 2 /ImageMask true", b"\xff"));
    assert_eq!(codes, [Code::ImageIncomplete]);
    let mut wanted = vec![0_u8; 8];
    wanted.resize(32, 255);
    assert_eq!(raster.packed_bytes(), wanted);
}

/// Verifies: REQ-PDF-248, REQ-PDF-245. Technique: boundary value analysis
/// (a side of 65,535 samples, and one of 65,536 across or down, of grey
/// of one bit, RGB of eight and grey of sixteen, and of a stencil).
/// Oracle: specification (`atomos-raster`'s bounds, a side of at most
/// 65,535: an image past them is drawn reduced within them, each pixel
/// the mean of the pixels it covers -- 65,536 reduced to 65,535, the
/// first reduced pixel the mean of the first two, each other one pixel;
/// the samples the data held are the first, the rest white, said
/// incomplete).
#[test]
fn an_image_past_a_rasters_bounds_is_drawn_reduced_within_them() {
    let (raster, codes) = decoded(&page(
        "/Width 65535 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 1",
        b"\x00",
    ));
    assert_eq!((raster.width(), raster.height()), (65_535, 1));
    assert_eq!(codes, [Code::ImageIncomplete]);
    // One byte of data: the first row's eight black samples, the rest
    // white -- across, eight pixels, the first two in one; down, the first
    // row's one, with the white second in one grey.
    for (size, side, first) in [
        ("/Width 65536 /Height 1", (65_535, 1), [0_u8; 7].as_slice()),
        ("/Width 1 /Height 65536", (1, 65_535), [128].as_slice()),
    ] {
        let (raster, codes) = decoded(&page(
            &format!("{size} /ColorSpace /DeviceGray /BitsPerComponent 1"),
            b"\x00",
        ));
        assert_eq!((raster.width(), raster.height()), side, "{size}");
        assert_eq!(codes, [Code::ImageIncomplete], "{size}");
        let mut wanted = first.to_vec();
        wanted.resize(65_535, 255);
        assert_eq!(raster.packed_bytes(), wanted, "{size}");
    }
    // Eight bits of RGB, and sixteen of grey: two pixels each, in one.
    for (dictionary, data, first) in [
        (
            "/ColorSpace /DeviceRGB /BitsPerComponent 8",
            b"\xff\x00\x00\x00\x80\xff".as_slice(),
            [128, 64, 128].as_slice(),
        ),
        (
            "/ColorSpace /DeviceGray /BitsPerComponent 16",
            b"\xff\xff\x00\x00".as_slice(),
            [128].as_slice(),
        ),
    ] {
        let (raster, codes) = decoded(&page(&format!("/Width 65536 /Height 1 {dictionary}"), data));
        assert_eq!(
            (raster.width(), raster.height()),
            (65_535, 1),
            "{dictionary}"
        );
        assert_eq!(codes, [Code::ImageIncomplete], "{dictionary}");
        let bytes = raster.packed_bytes();
        assert_eq!(&bytes[..first.len()], first, "{dictionary}");
        assert!(
            bytes[first.len()..].iter().all(|&sample| sample == 255),
            "{dictionary}"
        );
    }
    let (raster, codes) = decoded(&page("/Width 65536 /Height 1 /ImageMask true", b"\x00"));
    assert_eq!((raster.width(), raster.height()), (65_535, 1));
    assert_eq!(codes, [Code::ImageIncomplete]);
}

/// Verifies: REQ-PDF-248. Technique: example (an image of 65,536 by 1
/// and its mask of the same size, past a raster's bounds: a red pixel
/// opaque and a blue one clear, the first two, which reduce to one) and
/// equivalence partitioning (a soft mask, a stencil mask). Oracle:
/// specification (the crate's image rule: an image past the bounds is
/// reduced with its opacity, each reduced pixel the mean of its pixels,
/// their colours weighed by each pixel's own opacity -- the mask made at
/// its own size and fitted to the image's before the reduction; ISO
/// 32000-2 section 8.9.6.3: a stencil mask's sample 0 paints): red at half
/// the opacity, the clear blue not showing through.
#[test]
fn a_masked_image_past_the_bounds_weighs_each_colour_by_its_own_opacity() {
    let mut colours = vec![255_u8; 65_536 * 3];
    colours[..6].copy_from_slice(&[255, 0, 0, 0, 0, 255]);
    let mut opacity = vec![255_u8; 65_536];
    opacity[1] = 0;
    // A stencil's pixel 0 paints, pixel 1 does not, the rest paint.
    let mut stencil = vec![0_u8; 65_536 / 8];
    stencil[0] = 0x40;
    let masks = [
        (
            "/SMask",
            "/ColorSpace /DeviceGray /BitsPerComponent 8",
            opacity,
        ),
        ("/Mask", "/ImageMask true", stencil),
    ];
    for (entry, kind, samples) in masks {
        let mut pdf = page("", b"");
        let mask = pdf.stream(
            &format!("/Type /XObject /Subtype /Image /Width 65536 /Height 1 {kind}"),
            &samples,
        );
        let image = pdf.stream(
            &format!(
                "/Type /XObject /Subtype /Image /Width 65536 /Height 1 /ColorSpace /DeviceRGB \
                 /BitsPerComponent 8 {entry} {mask} 0 R"
            ),
            &colours,
        );
        pdf.page = format!("/Resources << /XObject << /Im {image} 0 R >> >>");
        let (raster, codes) = decoded(&pdf);
        assert_eq!(codes, [], "{entry}");
        assert_eq!((raster.width(), raster.height()), (65_535, 1), "{entry}");
        assert_eq!(
            raster.layout(),
            Layout::Interleaved(Channels::Rgba),
            "{entry}"
        );
        let bytes = raster.packed_bytes();
        assert_eq!(&bytes[..8], [255, 0, 0, 128, 255, 255, 255, 255], "{entry}");
        assert!(bytes[4..].iter().all(|&sample| sample == 255), "{entry}");
    }
}

/// The bytes of this crate's JPEG 2000 fixture `name`.
fn jpx(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/jpx/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a fixture")
}

/// A page drawing the JPEG 2000 image `data` of `dictionary`'s further
/// entries, which name no colour space.
fn jpx_page(dictionary: &str, data: &[u8]) -> Pdf {
    let mut pdf = Pdf::page(b"q 10 0 0 20 30 40 cm /Im Do Q", "");
    let mut stream = format!(
        "<< /Type /XObject /Subtype /Image /Filter /JPXDecode {dictionary} /Length {} >>\nstream\n",
        data.len()
    )
    .into_bytes();
    stream.extend_from_slice(data);
    stream.extend_from_slice(b"\nendstream");
    let image = pdf.object(&stream);
    pdf.page = format!("/Resources << /XObject << /Im {image} 0 R >> >>");
    pdf
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning, a class per
/// colour a JPEG 2000 image's data names (grey, sRGB, RGB with an
/// opacity, CMYK, an ICC profile). Oracle: specification (ISO 32000-2 section 8.9.5.4: a
/// `JPXDecode` image without `/ColorSpace` is in its data's space; the
/// pictures the fixtures were written from).
#[test]
fn a_jpeg2000_image_without_a_space_is_in_its_datas_space() {
    let (raster, codes) = decoded(&jpx_page("/Width 16 /Height 8", &jpx("indices.j2k")));
    assert_eq!(codes, []);
    assert_eq!((raster.width(), raster.height()), (16, 8));
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgb));
    assert_eq!(&raster.packed_bytes()[..9], [0, 0, 0, 1, 1, 1, 2, 2, 2]);
    assert_eq!(&raster.packed_bytes()[3 * 17..3 * 18], [17, 17, 17]);

    let (raster, codes) = decoded(&jpx_page("/Width 32 /Height 24", &jpx("rgb.jp2")));
    assert_eq!(codes, []);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgb));
    // (8x, 10y, 4(x + y)) at (1, 0) and at (0, 1).
    assert_eq!(&raster.packed_bytes()[3..6], [8, 0, 4]);
    assert_eq!(&raster.packed_bytes()[3 * 32..3 * 32 + 3], [0, 10, 4]);

    let (raster, codes) = decoded(&jpx_page("/Width 32 /Height 24", &jpx("rgba.j2k")));
    assert_eq!(codes, []);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgb));
    assert_eq!(raster.packed_bytes().len(), 32 * 24 * 3);

    let (raster, codes) = decoded(&jpx_page("/Width 128 /Height 96", &jpx("cmyk.jp2")));
    assert_eq!(codes, []);
    assert_eq!((raster.width(), raster.height()), (128, 96));
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgb));

    // The profiled picture is 128 by 96, as its header box says.
    let (raster, codes) = decoded(&jpx_page("/Width 128 /Height 96", &jpx("icc-grey.jp2")));
    assert_eq!(codes, []);
    assert_eq!((raster.width(), raster.height()), (128, 96));
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgb));
    assert_eq!(raster.packed_bytes().len(), 128 * 96 * 3);
}

/// Verifies: REQ-PDF-57, REQ-PDF-245. Technique: equivalence partitioning
/// (opacity in the data, under `/SMaskInData` and without it; a profile
/// that cannot be read). Oracle: specification (ISO 32000-2 section
/// 8.9.5.4 and Table 89: `/SMaskInData` makes the data's opacity the
/// image's; the crate's image rule: an image of no space it can use is
/// refused, said).
#[test]
fn a_jpeg2000_images_opacity_is_its_own_under_smask_in_data() {
    let (raster, codes) = decoded(&jpx_page(
        "/Width 32 /Height 24 /SMaskInData 1",
        &jpx("rgba.jp2"),
    ));
    assert_eq!(codes, []);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgba));
    // Pixel (2, 3): (16, 30, 20), its opacity 2 * 3.
    let at = 4 * (3 * 32 + 2);
    assert_eq!(&raster.packed_bytes()[at..at + 4], [16, 30, 20, 6]);

    let (raster, _) = decoded(&jpx_page("/Width 32 /Height 24", &jpx("rgba.jp2")));
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgb));

    let mut broken = jpx("icc-grey.jp2");
    let signature = broken
        .windows(4)
        .position(|window| window == b"acsp")
        .expect("the profile's signature");
    broken[signature..signature + 4].copy_from_slice(b"xxxx");
    let (raster, codes) = decoded(&jpx_page("/Width 128 /Height 96", &broken));
    assert_eq!(raster.packed_bytes(), WHITE_PIXEL);
    assert_eq!(codes, [Code::ImageRefused]);
}

/// The bytes of the JPEG decoder's picture `name` (its crate's data).
fn jpeg(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../atomos-jpeg/data/pictures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a picture of the JPEG decoder's data")
}

/// Verifies: REQ-PDF-57, REQ-PDF-245. Technique: equivalence partitioning
/// (a JPEG of one component under `DeviceGray`, and under `DeviceRGB`).
/// Oracle: specification (ISO 32000-2 section 8.9.5.1: the codec's
/// samples in the image's space; the crate's image rule: samples of
/// another count of components than the space's are refused, said; the
/// picture's first block (200, 30, 40), its luminance 82).
#[test]
fn a_codecs_samples_are_drawn_in_the_space_of_as_many_components() {
    let picture = jpeg("grey.jpg");
    let dictionary = |space: &str| {
        let mut stream = format!(
            "<< /Type /XObject /Subtype /Image /Filter /DCTDecode /Width 32 /Height 24 \
             /ColorSpace /{space} /BitsPerComponent 8 /Length {} >>\nstream\n",
            picture.len()
        )
        .into_bytes();
        stream.extend_from_slice(&picture);
        stream.extend_from_slice(b"\nendstream");
        let mut pdf = Pdf::page(b"q 10 0 0 20 30 40 cm /Im Do Q", "");
        let image = pdf.object(&stream);
        pdf.page = format!("/Resources << /XObject << /Im {image} 0 R >> >>");
        pdf
    };
    let (raster, codes) = decoded(&dictionary("DeviceGray"));
    assert_eq!(codes, []);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Grey));
    assert_eq!((raster.width(), raster.height()), (32, 24));
    assert!(
        raster.packed_bytes()[0].abs_diff(82) <= 3,
        "{}",
        raster.packed_bytes()[0]
    );

    let (raster, codes) = decoded(&dictionary("DeviceRGB"));
    assert_eq!(raster.packed_bytes(), [u8::MAX; 3]);
    assert_eq!(codes, [Code::ImageRefused]);
}

/// A page of the image `image`'s entries and data, `mask` its object 5,
/// `image` object 6.
fn masked(mask: (&str, &[u8]), image: (&str, &[u8])) -> Pdf {
    let mut pdf = page("", b"");
    let first = pdf.stream(
        &format!("/Type /XObject /Subtype /Image {}", mask.0),
        mask.1,
    );
    let second = pdf.stream(
        &format!("/Type /XObject /Subtype /Image {}", image.0),
        image.1,
    );
    assert_eq!((first, second), (6, 7));
    pdf.page = format!("/Resources << /XObject << /Im {second} 0 R >> >>");
    pdf
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (a soft mask
/// with `/Matte`, at no opacity and at a half; an RGB image under a soft
/// mask; soft and stencil masks of `/Decode [1 0]`). Oracle: specification
/// (ISO 32000-2 section 11.6.5.3: a colour premultiplied with the matte
/// is `m + (c - m) / a` again, a pixel of no opacity left; section
/// 8.9.6.2 and Table 87: `/Decode [1 0]` inverts a mask's samples).
#[test]
fn a_masks_matte_and_decode_shape_the_images_opacity() {
    const GREY: &str = "/Width 2 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8";
    let matted = masked(
        (&format!("{GREY} /Matte [0.5]"), b"\x00\x80"),
        (&format!("{GREY} /SMask 6 0 R"), b"\x40\x40"),
    );
    let (raster, codes) = decoded(&matted);
    assert_eq!(codes, []);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::GreyAlpha));
    assert_eq!(raster.packed_bytes(), [64, 0, 1, 128]);

    let coloured = masked(
        (
            "/Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8",
            b"\x80",
        ),
        (
            "/Width 1 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8 /SMask 6 0 R",
            b"\xff\x00\x00",
        ),
    );
    let (raster, _) = decoded(&coloured);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgba));
    assert_eq!(raster.packed_bytes(), [255, 0, 0, 128]);

    let soft = masked(
        (&format!("{GREY} /Decode [1 0]"), b"\x00\x80"),
        (&format!("{GREY} /SMask 6 0 R"), b"\x10\x20"),
    );
    assert_eq!(decoded(&soft).0.packed_bytes(), [16, 255, 32, 127]);

    let stencil = masked(
        ("/Width 2 /Height 1 /ImageMask true /Decode [1 0]", b"\x40"),
        (&format!("{GREY} /Mask 6 0 R"), b"\x10\x20"),
    );
    assert_eq!(decoded(&stencil).0.packed_bytes(), [16, 0, 32, 255]);
}

/// Verifies: REQ-PDF-57. Technique: equivalence partitioning (a soft mask
/// that is no object of the file; one of no data). Oracle: specification
/// (the crate's rule: a mask that cannot be decoded masks nothing, the
/// image drawn opaque).
#[test]
fn a_mask_that_cannot_be_decoded_masks_nothing() {
    let (raster, codes) = decoded(&page(
        "/Width 2 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /SMask 99 0 R",
        b"\x10\x20",
    ));
    assert_eq!(codes, []);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Grey));
    assert_eq!(raster.packed_bytes(), [16, 32]);

    let empty = masked(
        (
            "/Width 2 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8",
            b"",
        ),
        (
            "/Width 2 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /SMask 6 0 R",
            b"\x10\x20",
        ),
    );
    let (raster, _) = decoded(&empty);
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Grey));
    assert_eq!(raster.packed_bytes(), [16, 32]);
}

/// Verifies: REQ-PDF-57, REQ-PDF-245. Technique: boundary value analysis
/// (an `Indexed` space of one entry, its range of no span) and equivalence
/// partitioning (an image without `/BitsPerComponent` and no codec).
/// Oracle: specification (ISO 32000-2 section 8.6.6.3: an index past
/// `hival` is `hival`; section 8.9.5: a sample's depth is required where no
/// filter gives it, the crate's image rule refusing it, said).
#[test]
fn an_index_of_no_range_is_its_one_entry_and_no_depth_is_refused() {
    let (raster, codes) = decoded(&page(
        "/Width 2 /Height 1 /ColorSpace [/Indexed /DeviceRGB 0 <ff8000>] /BitsPerComponent 8",
        b"\x00\x05",
    ));
    assert_eq!(codes, []);
    assert_eq!(raster.packed_bytes(), [255, 128, 0, 255, 128, 0]);

    let (raster, codes) = decoded(&page("/Width 1 /Height 1 /ColorSpace /DeviceGray", b"\x10"));
    assert_eq!(raster.packed_bytes(), WHITE_PIXEL);
    assert_eq!(codes, [Code::ImageRefused]);
}

/// Verifies: REQ-PDF-246, REQ-PDF-245. Technique: boundary value analysis
/// (the document's budget with no byte left when the list is drawn).
/// Oracle: specification (the crate's image rule: an image the budget
/// refuses every sample of is refused, said, a raster of no pixel).
#[test]
fn an_image_decoded_when_the_documents_budget_is_spent_is_refused() {
    use std::sync::Arc;

    use atomos_budget::Resource;
    use atomos_pdf_font::Fonts;
    use atomos_pdf_font::substitute::SystemFonts;
    use atomos_pdf_interpret::{Purpose, interpret};
    use atomos_pdf_syntax::context::{Context, Limits as SyntaxLimits};
    use atomos_pdf_syntax::document::Document;

    let object = page(
        "/Width 2 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 \
         /Filter /ASCIIHexDecode",
        b"1020>",
    );
    let inline = Pdf::page(b"BI /W 2 /H 1 /CS /G /BPC 8 /F /AHx ID 1020> EI", "");
    for pdf in [object, inline] {
        let budget = Budget::new(Limits {
            bytes: 1 << 30,
            work: u64::MAX,
        });
        let context = Context::new(budget.clone(), SyntaxLimits::DEFAULT);
        let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
        let document = Arc::new(Document::read(pdf.bytes(), context).expect("the file reads"));
        let interpretation = interpret(&document, &fonts, 0, Purpose::Display).expect("a page");
        let found = images(&interpretation);
        let [image] = found.as_slice() else {
            panic!("one image");
        };
        // Decoded once while the budget has bytes, so that what is read
        // again is the document's already; then none left.
        let whole = image
            .source
            .decoded(2, 1, &Budget::new(Limits::UNLIMITED))
            .expect("a budget of its own")
            .expect("pixels to draw");
        assert_eq!(whole.packed_bytes(), [16, 32]);
        let _spent = budget
            .reserve(budget.available(Resource::Bytes))
            .expect("what is left");
        let raster = image
            .source
            .decoded(2, 1, &Budget::new(Limits::UNLIMITED))
            .expect("a budget of its own")
            .expect("a white pixel to draw");
        assert_eq!(raster.packed_bytes(), WHITE_PIXEL);
        let codes: Vec<Code> = interpretation
            .decoding
            .findings()
            .kept()
            .iter()
            .map(|finding| finding.code)
            .collect();
        assert_eq!(codes, [Code::ImageRefused]);
    }
}

/// The ICC profile of `ProPhoto` RGB, a profile of RGB data (the JPEG 2000
/// decoder's data).
const PROPHOTO_PROFILE: &[u8] =
    include_bytes!("../../atomos-jpeg2000/data/profiles/ProPhoto-v2-micro.icc");

/// The name of the kind of `space`, in a word.
fn space_kind(space: &ColourSpace) -> &'static str {
    match space {
        ColourSpace::Grey => "grey",
        ColourSpace::Rgb => "rgb",
        ColourSpace::Cmyk => "cmyk",
        ColourSpace::Icc(_) => "icc",
        ColourSpace::Mapped(_) => "mapped",
    }
}

/// The page's one image's space, in a word, and its raster decoded at
/// its stored size with the findings' codes.
fn drawn_in(pdf: &Pdf) -> (&'static str, Raster<'static>, Vec<Code>) {
    let (_document, interpretation) = interpreted_document(pdf);
    let found = images(&interpretation);
    let [image] = found.as_slice() else {
        panic!("one image, not {}", found.len());
    };
    let kind = space_kind(&image.space);
    let (raster, codes) = decoded(pdf);
    (kind, raster, codes)
}

/// Verifies: REQ-PDF-89, REQ-PDF-245. Technique: equivalence partitioning
/// (spaces a raster carries -- `Lab`, `CalGray`, `CalRGB`, an ICC profile of
/// RGB data -- and one it does not, a `Separation`; whole, short and
/// refused). Oracle: specification (REQ-PDF-89: colours stay in their
/// source space, converted at the item; the crate's image rule: what is
/// missing or refused is the space's white -- `Lab`'s L* 100, a* and b*
/// nought, held over its ranges -- and sRGB's white where the image is
/// converted).
#[test]
fn an_image_keeps_its_space_where_a_raster_carries_it() {
    let lab = "/ColorSpace [/Lab << /WhitePoint [0.9505 1 1.089] /Range [-100 100 -100 100] >>] \
               /BitsPerComponent 8";
    let (kind, raster, codes) = drawn_in(&page(
        &format!("/Width 2 /Height 1 {lab}"),
        b"\xff\x80\x80\x00\x40\xc0",
    ));
    assert_eq!(kind, "mapped");
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgb));
    assert_eq!(raster.packed_bytes(), [255, 128, 128, 0, 64, 192]);
    // Its samples are the space's, which governs them.
    assert_eq!(*raster.colour(), Colour::Unstated);
    assert_eq!(codes, []);
    // Short: the second pixel the space's white.
    let (_, raster, codes) = drawn_in(&page(
        &format!("/Width 2 /Height 1 {lab}"),
        b"\x00\x40\xc0\x10",
    ));
    assert_eq!(raster.packed_bytes(), [0, 64, 192, 255, 128, 128]);
    assert_eq!(codes, [Code::ImageIncomplete]);
    // Refused (a depth no image has): one pixel of the space's white.
    let (_, raster, codes) = drawn_in(&page(
        "/Width 1 /Height 1 /ColorSpace [/Lab << /WhitePoint [0.9505 1 1.089] >>] \
         /BitsPerComponent 3",
        b"\xff",
    ));
    assert_eq!(raster.layout(), Layout::Interleaved(Channels::Rgb));
    assert_eq!(raster.packed_bytes(), [255, 128, 128]);
    assert_eq!(codes, [Code::ImageRefused]);

    let (kind, raster, _) = drawn_in(&page(
        "/Width 2 /Height 1 /ColorSpace [/CalGray << /WhitePoint [0.9505 1 1.089] /Gamma 2.2 >>] \
         /BitsPerComponent 8",
        b"\x10\xf0",
    ));
    assert_eq!(
        (kind, raster.layout()),
        ("mapped", Layout::Interleaved(Channels::Grey))
    );
    assert_eq!(raster.packed_bytes(), [16, 240]);
    let (kind, raster, _) = drawn_in(&page(
        "/Width 1 /Height 1 /ColorSpace [/CalRGB << /WhitePoint [0.9505 1 1.089] >>] \
         /BitsPerComponent 8",
        b"\x10\x20\x30",
    ));
    assert_eq!(
        (kind, raster.layout()),
        ("mapped", Layout::Interleaved(Channels::Rgb))
    );
    assert_eq!(raster.packed_bytes(), [16, 32, 48]);

    let mut pdf = Pdf::page(b"q 10 0 0 20 30 40 cm /Im Do Q", "");
    let profile = pdf.stream("/N 3", PROPHOTO_PROFILE);
    let image = pdf.stream(
        &format!(
            "/Type /XObject /Subtype /Image /Width 1 /Height 1 \
             /ColorSpace [/ICCBased {profile} 0 R] /BitsPerComponent 8"
        ),
        b"\x10\x20\x30",
    );
    pdf.page = format!("/Resources << /XObject << /Im {image} 0 R >> >>");
    let (kind, raster, _) = drawn_in(&pdf);
    assert_eq!(
        (kind, raster.layout()),
        ("icc", Layout::Interleaved(Channels::Rgb))
    );
    assert_eq!(raster.packed_bytes(), [16, 32, 48]);

    // A space of inks: its white its mapping's alone, so converted.
    let (kind, raster, _) = drawn_in(&page(
        "/Width 1 /Height 1 /ColorSpace [/Separation /Spot /DeviceGray \
         << /FunctionType 2 /Domain [0 1] /C0 [1] /C1 [0] /N 1 >>] /BitsPerComponent 8",
        b"\xff",
    ));
    assert_eq!(
        (kind, raster.layout()),
        ("rgb", Layout::Interleaved(Channels::Rgb))
    );
    assert_eq!(raster.packed_bytes(), [0, 0, 0]);
    assert_eq!(*raster.colour(), Colour::SRGB);
}
