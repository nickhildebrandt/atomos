// SPDX-License-Identifier: GPL-3.0-or-later

//! The document saved: a PDF read back by the one reader of PDF -- its
//! pages, their turn, their size in points and their images: the
//! scanner's JPEG passed through where the page is not cropped, pixels
//! deflated or encoded anew where it is, whichever is smaller, nothing
//! cropped away left in the file; its document information naming the
//! program and the moment -- and a page saved as an image file: the
//! scanner's JPEG itself where nothing was done to the page, or the page
//! as shown encoded anew. The program's JPEG encoder and its decode helper
//! are stand-ins of the tests'; that a page saved as PNG decodes to the
//! page as shown is held by the decode helper's tests, which decode it
//! (`atomos-picture-loader`'s `tests/scanned.rs`).

mod common {
    pub(crate) mod pages;
}

use std::cell::RefCell;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_document_scanner_model::export::{
    self, Codecs, Encoded, Error, JpegEncoder, Kind, Saving,
};
use atomos_document_scanner_model::page::{CropChoice, Page, Scan};
use atomos_document_scanner_model::pixels::{
    Colour, Colours, Decoded, Decoder, Format, Pixels, Undecodable,
};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{DateTime, ObjectIdentifier};
use atomos_pdf_write::image::Unwritten;
use atomos_pdf_write::object::{Dictionary, Indirect, Object, Reference, read_indirect};
use atomos_picture::protocol::Refusal;
use atomos_syscall_process::random::Seeded;
use proptest::prelude::{prop_assert_eq, proptest};

use common::pages::{GREY_JPEG, RGB_JPEG, StandIn, encoded, jpeg_page, page_of, pattern};

/// An encoder that answers every page with the same JPEG, saying its
/// samples are of `colour`, and keeps what it was asked.
struct Fixed {
    jpeg: Vec<u8>,
    colour: Colour,
    asked: RefCell<Vec<(Pixels, u8, u32)>>,
}

impl Fixed {
    fn new(jpeg: &[u8], colour: Colour) -> Self {
        Self {
            jpeg: jpeg.to_vec(),
            colour,
            asked: RefCell::new(Vec::new()),
        }
    }
}

impl JpegEncoder for Fixed {
    fn encode(&self, pixels: &Pixels, quality: u8, resolution: u32) -> io::Result<Encoded> {
        self.asked
            .borrow_mut()
            .push((pixels.clone(), quality, resolution));
        Ok(Encoded {
            bytes: self.jpeg.clone(),
            colour: self.colour,
        })
    }
}

/// An encoder that fails.
struct Failing;

impl JpegEncoder for Failing {
    fn encode(&self, _pixels: &Pixels, _quality: u8, _resolution: u32) -> io::Result<Encoded> {
        Err(io::Error::other("the encoder failed"))
    }
}

/// The stand-in decoder, refusing as corrupt the page of `bytes` alone: a
/// page taken in whole whose decode fails when the document is saved.
struct RefusingOne {
    bytes: Vec<u8>,
}

impl Decoder for RefusingOne {
    fn decoded(&self, media: &str, bytes: &[u8]) -> Result<Decoded, Undecodable> {
        if bytes == self.bytes {
            return Err(Undecodable::Refused {
                format: Format::of(media).unwrap_or(Format::Png),
                refusal: Refusal::Corrupt,
            });
        }
        StandIn.decoded(media, bytes)
    }
}

/// The stand-in decoder, its pages colour-managed: a grey page converted
/// into RGB, as the decode helper converts a grey page of a profile
/// unlike sRGB's grey.
struct Managed;

impl Decoder for Managed {
    fn decoded(&self, media: &str, bytes: &[u8]) -> Result<Decoded, Undecodable> {
        let pixels = StandIn::pixels(media, bytes)?;
        Ok(Decoded {
            pixels: Pixels {
                samples: pixels.rgb(),
                colour: Colour::Rgb,
                ..pixels
            },
            colours: Colours::Converted,
        })
    }
}

/// The stand-in decoder beside `encoder`.
fn codecs(encoder: &dyn JpegEncoder) -> Codecs<'_> {
    Codecs {
        decoder: &StandIn,
        encoder,
    }
}

/// A file that takes nothing.
struct Full;

impl Write for Full {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::StorageFull.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What a save came to, said: an error with every cause under it.
fn outcome(result: &Result<(), Error>) -> String {
    match result {
        Ok(()) => "saved".to_owned(),
        Err(error) => atomos_error::said(error),
    }
}

/// What the tests save with: in Berlin's winter, an hour east of UTC.
fn saving() -> Saving {
    Saving {
        quality: 85,
        created: export::moment(2026, 12, 21, 9, 5, 7, 60),
    }
}

/// Noise no deflate makes smaller than a small JPEG: each sample the top
/// byte of a draw of the workspace's seeded stream.
fn noise(width: u32, height: u32) -> Pixels {
    let mut stream = Seeded::new(0x2545_f491);
    let samples = (0..width * height * 3)
        .map(|_| stream.draw().to_be_bytes()[0])
        .collect();
    Pixels {
        width,
        height,
        colour: Colour::Rgb,
        samples,
    }
}

/// `pages` as a PDF, saved with `encoder`.
fn pdf_of(pages: &[Page], encoder: &dyn JpegEncoder) -> Vec<u8> {
    let mut written = Vec::new();
    export::pdf(pages, &saving(), codecs(encoder), &mut written).expect("the PDF is saved");
    written
}

/// The position of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// `pdf` opened by the one reader of PDF.
fn read(pdf: &[u8]) -> Document {
    let context = Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT);
    Document::read(pdf.to_vec(), context).expect("the PDF reads")
}

/// The dictionary of object `number` of `document`, or its stream's.
fn dictionary(document: &Document, number: u32) -> Dictionary {
    read_indirect(document.cross_reference(), Reference::new(number))
        .expect("an object")
        .dictionary()
        .expect("a dictionary")
        .clone()
}

/// The page dictionary of page `index` (from nought) of `document`, by the
/// page tree.
fn page_at(document: &Document, index: usize) -> Dictionary {
    let catalogue = dictionary(document, document.cross_reference().catalogue().number);
    let tree = dictionary(
        document,
        catalogue.reference(b"Pages").expect("a page tree").number,
    );
    let Some(Object::Array(kids)) = tree.get(b"Kids") else {
        panic!("no kids: {tree:?}");
    };
    let Some(Object::Reference(kid)) = kids.get(index) else {
        panic!("no page {index}: {kids:?}");
    };
    dictionary(document, kid.number)
}

/// The image page `page` draws: its dictionary, its data as the file holds
/// it, and its data decoded by the one reader, an image filter's left as
/// the file holds it.
fn image_of(document: &Document, page: &Dictionary) -> (Dictionary, Vec<u8>, Vec<u8>) {
    let resources = page
        .get(b"Resources")
        .and_then(Object::as_dictionary)
        .expect("resources");
    let images = resources
        .get(b"XObject")
        .and_then(Object::as_dictionary)
        .expect("images");
    let number = images.reference(b"Im0").expect("an image").number;
    let Ok(Indirect::Stream(stream)) =
        read_indirect(document.cross_reference(), Reference::new(number))
    else {
        panic!("the image is a stream");
    };
    let decoded = document
        .cross_reference()
        .get::<atomos_pdf_syntax::object::Stream<'_>>(ObjectIdentifier::new(number, 0))
        .expect("a stream")
        .decode(document.context(), None)
        .into_bytes();
    (stream.dictionary().clone(), stream.data().to_vec(), decoded)
}

/// The name at `key` of `dictionary`, as text.
fn name(dictionary: &Dictionary, key: &[u8]) -> String {
    String::from_utf8_lossy(dictionary.name(key).expect("a name").as_bytes()).into_owned()
}

/// The page's `/MediaBox`, its numbers.
fn media_box(page: &Dictionary) -> Vec<f64> {
    let Some(Object::Array(corners)) = page.get(b"MediaBox") else {
        panic!("no media box: {page:?}");
    };
    corners
        .iter()
        .map(|corner| match corner {
            Object::Integer(value) => i32::try_from(*value).map(f64::from).expect("small"),
            Object::Real(value) => value.get(),
            other => panic!("a corner {other:?}"),
        })
        .collect()
}

/// The bytes of the string at `key` of the document information of
/// `document`.
fn information(document: &Document, key: &[u8]) -> Vec<u8> {
    let trailer = document.cross_reference().trailer().expect("a trailer");
    let info = trailer.reference(b"Info").expect("document information");
    match dictionary(document, info.number).get(key) {
        Some(Object::String(string)) => string.as_bytes().to_vec(),
        other => panic!("no string: {other:?}"),
    }
}

#[test]
fn the_formats_are_named_by_media_type_and_extension() {
    assert_eq!(Kind::ALL, [Kind::Pdf, Kind::Jpeg, Kind::Png]);
    for (kind, media, extension) in [
        (Kind::Pdf, "application/pdf", "pdf"),
        (Kind::Png, "image/png", "png"),
        (Kind::Jpeg, "image/jpeg", "jpg"),
    ] {
        assert_eq!(kind.media(), media);
        assert_eq!(Kind::of(media), Some(kind));
        assert_eq!(kind.extension(), extension);
    }
    assert_eq!(Kind::Pdf.image(), None);
    assert_eq!(Kind::Png.image(), Some(Format::Png));
    assert_eq!(Kind::Jpeg.image(), Some(Format::Jpeg));
    assert_eq!(Kind::of("image/webp"), None);
    for (name, kind) in [
        ("scan.pdf", Some(Kind::Pdf)),
        ("Scan.PDF", Some(Kind::Pdf)),
        ("a.b.png", Some(Kind::Png)),
        ("photo.jpg", Some(Kind::Jpeg)),
        ("photo.JPEG", Some(Kind::Jpeg)),
        ("photo.webp", None),
        ("scan", None),
    ] {
        assert_eq!(Kind::of_name(name), kind, "{name}");
    }
}

/// Verifies: REQ-PDF-235. Technique: partition, boundary. Oracle:
/// specification (ISO 32000-1 section 7.9.4): a local time's offset from
/// UTC in minutes is its hours and minutes, both of its sign -- east,
/// west, under an hour west, at UTC -- and an offset of a day or more is
/// left for the writer to refuse; the date the PDF says, read back by the
/// one reader of PDF.
#[test]
fn a_date_is_written_as_a_pdf_writes_it_with_its_offset() {
    let offset = |minutes: i16| {
        let date = export::moment(2026, 12, 21, 9, 5, 7, minutes);
        (date.utc_offset_hour, date.utc_offset_minute)
    };
    assert_eq!(offset(60), (1, 0));
    assert_eq!(offset(-210), (-3, -30));
    assert_eq!(offset(-30), (0, -30));
    assert_eq!(offset(0), (0, 0));
    assert_eq!(offset(1440), (24, 0));
    assert_eq!(offset(i16::MAX), (i8::MAX, 7));
    let date = export::moment(2026, 12, 21, 9, 5, 7, 60);
    assert_eq!(
        (
            date.year,
            date.month,
            date.day,
            date.hour,
            date.minute,
            date.second
        ),
        (2026, 12, 21, 9, 5, 7)
    );
    let pdf = pdf_of(&[jpeg_page(RGB_JPEG, 72)], &Failing);
    let document = read(&pdf);
    for key in [&b"CreationDate"[..], b"ModDate"] {
        let said = information(&document, key);
        assert_eq!(said, b"D:20261221090507+01'00'");
        assert_eq!(DateTime::read(&said).expect("a date"), saving().created);
    }
    let far = Saving {
        created: export::moment(2026, 12, 21, 9, 5, 7, 1440),
        ..saving()
    };
    let refused = export::pdf(
        &[jpeg_page(RGB_JPEG, 72)],
        &far,
        codecs(&Failing),
        &mut Vec::new(),
    );
    assert!(
        matches!(refused, Err(Error::Pdf(Unwritten::Date))),
        "{}",
        outcome(&refused)
    );
}

#[test]
fn the_file_of_each_page_is_named_by_its_number_as_wide_as_the_count() {
    let path = Path::new("/home/a/Scans/Scan.png");
    assert_eq!(export::indexed(path, 0, 1), path);
    assert_eq!(
        export::indexed(path, 0, 2),
        PathBuf::from("/home/a/Scans/Scan-1.png")
    );
    assert_eq!(
        export::indexed(path, 8, 12),
        PathBuf::from("/home/a/Scans/Scan-09.png")
    );
    assert_eq!(
        export::indexed(Path::new("Scan"), 2, 3),
        PathBuf::from("Scan-3")
    );
    assert_eq!(
        export::indexed(Path::new("/"), 0, 2),
        PathBuf::from("/-1"),
        "a path without a name is a name of the number alone"
    );
}

/// Verifies: each error of a save says which page failed and why, its
/// cause under it -- the helper's reason for a page it refused (section
/// 5d rule 39). Technique: equivalence classes, one of each kind of
/// error. Oracle: the sentences written out in full.
#[test]
fn errors_say_which_page_and_what_failed() {
    let page = Error::Page {
        page: 2,
        resolution: 300,
        source: Undecodable::Refused {
            format: Format::Png,
            refusal: Refusal::Corrupt,
        },
    };
    assert_eq!(page.to_string(), "page 2 could not be decoded");
    assert_eq!(
        atomos_error::said(&page),
        "page 2 could not be decoded: a page's PNG could not be decoded: the decoder refused the picture"
    );
    assert_eq!(
        Error::Encoding {
            page: 3,
            source: io::Error::other("x")
        }
        .to_string(),
        "page 3 could not be encoded"
    );
    assert_eq!(
        atomos_error::said(&Error::Pdf(Unwritten::Size { page: 4 })),
        "the PDF could not be made: page 4 is not 3 to 14 400 points each way at its resolution"
    );
    assert_eq!(
        Error::Write(io::ErrorKind::StorageFull.into()).to_string(),
        "the file could not be written"
    );
    assert_eq!(
        Error::Empty.to_string(),
        "a document of no pages is not saved"
    );
}

/// Verifies: REQ-PDF-235. Technique: example, each kind of page (the
/// scanner's JPEG at each turn, pixels deflated, pixels encoded as JPEG).
/// Oracle: the PDF read back by the one reader of PDF: the scanner's JPEG
/// byte for byte with the page's turn its `/Rotate`; the deflated samples
/// as the page shows them; the encoder's JPEG where it is the smaller, in
/// the colour space the encoder says it wrote; each page's size its pixels times 72/dpi points (arithmetic); the
/// document information naming this program and atomos as its producer.
#[test]
fn a_pdf_holds_every_page_its_turn_its_size_and_its_image() {
    // The scanner's JPEG, turned each way but not cropped: passed through.
    let mut turned = Vec::new();
    for turns in 0..4 {
        let mut page = jpeg_page(RGB_JPEG, 72);
        for _ in 0..turns {
            page.rotate_right();
        }
        turned.push(page);
    }
    // A grey page of one sample: deflated, far smaller than any JPEG.
    let flat = Pixels {
        width: 20,
        height: 10,
        colour: Colour::Grey,
        samples: vec![200; 200],
    };
    // Noise: the encoder's JPEG is the smaller.
    let noisy = noise(32, 32);
    let mut pages = turned;
    pages.push(page_of(&flat, 150));
    pages.push(page_of(&noisy, 600));
    let encoder = Fixed::new(GREY_JPEG, Colour::Grey);
    let pdf = pdf_of(&pages, &encoder);
    assert!(pdf.starts_with(b"%PDF-1.7\n"));
    let document = read(&pdf);
    assert_eq!(document.page_count(), 6);
    assert_eq!(
        information(&document, b"Creator"),
        b"atomos Document Scanner"
    );
    assert_eq!(information(&document, b"Producer"), b"atomos");
    // The first four: 16 by 8 pixels at 72 dpi are 16 by 8 points, the
    // page's quarter turns its /Rotate, the image the scanner's JPEG.
    for (index, degrees) in [0, 90, 180, 270].into_iter().enumerate() {
        let page = page_at(&document, index);
        assert_eq!(media_box(&page), [0.0, 0.0, 16.0, 8.0]);
        assert_eq!(page.get(b"Rotate"), Some(&Object::Integer(degrees)));
        let (image, data, _) = image_of(&document, &page);
        assert_eq!(
            (
                name(&image, b"Filter"),
                name(&image, b"ColorSpace"),
                image.get(b"Width"),
                image.get(b"Height"),
            ),
            (
                "DCTDecode".to_owned(),
                "DeviceRGB".to_owned(),
                Some(&Object::Integer(16)),
                Some(&Object::Integer(8)),
            )
        );
        assert_eq!(data, RGB_JPEG, "the scanner's own JPEG");
    }
    // The fifth: deflated, as it was; 20 by 10 pixels at 150 dpi are 9.6
    // by 4.8 points.
    let page = page_at(&document, 4);
    assert_eq!(
        media_box(&page),
        [0.0, 0.0, 20.0 * 72.0 / 150.0, 10.0 * 72.0 / 150.0]
    );
    assert_eq!(page.get(b"Rotate"), Some(&Object::Integer(0)));
    let (image, _, samples) = image_of(&document, &page);
    assert_eq!(name(&image, b"ColorSpace"), "DeviceGray");
    assert_eq!(name(&image, b"Filter"), "FlateDecode");
    assert_eq!(samples, flat.samples);
    // The sixth: the encoder's JPEG, its colour space the one the encoder
    // says it wrote; 32 pixels at 600 dpi are 3.84 points.
    let page = page_at(&document, 5);
    assert_eq!(
        media_box(&page),
        [0.0, 0.0, 32.0 * 72.0 / 600.0, 32.0 * 72.0 / 600.0]
    );
    let (image, data, _) = image_of(&document, &page);
    assert_eq!(image.get(b"Width"), Some(&Object::Integer(32)));
    assert_eq!(name(&image, b"ColorSpace"), "DeviceGray");
    assert_eq!(name(&image, b"Filter"), "DCTDecode");
    assert_eq!(data, GREY_JPEG);
    // The encoder was asked for the pages it did not pass through, at the
    // person's quality and each page's resolution.
    let asked = encoder.asked.borrow();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0], (flat, 85, 150));
    assert_eq!(asked[1], (noisy, 85, 600));
}

/// Verifies: REQ-PDF-235. Technique: example, both outcomes of the
/// weighing. Oracle: the PDF read back by the one reader of PDF: the
/// cropped pixels as composed, deflated where that is no larger than the
/// encoder's JPEG, else the encoder's JPEG in the colour space the encoder
/// says it wrote; the scanner's JPEG nowhere in the file.
#[test]
fn a_cropped_jpeg_page_is_written_anew_with_nothing_cropped_away() {
    for encoder in [
        Fixed::new(GREY_JPEG, Colour::Grey),
        Fixed::new(&[0xff; 4096], Colour::Rgb),
    ] {
        let mut cropped = jpeg_page(RGB_JPEG, 72);
        cropped.set_crop(CropChoice::Custom);
        let composed = cropped.composed(&StandIn).expect("composed");
        assert_eq!((composed.width, composed.height), (13, 6));
        let pdf = pdf_of(std::slice::from_ref(&cropped), &encoder);
        assert_eq!(find(&pdf, RGB_JPEG), None, "the scanner's JPEG is gone");
        let document = read(&pdf);
        let (image, data, decoded) = image_of(&document, &page_at(&document, 0));
        assert_eq!(image.get(b"Width"), Some(&Object::Integer(13)));
        assert_eq!(image.get(b"Height"), Some(&Object::Integer(6)));
        match name(&image, b"Filter").as_str() {
            "FlateDecode" => {
                assert_eq!(name(&image, b"ColorSpace"), "DeviceRGB");
                assert_eq!(decoded, composed.samples);
                assert!(data.len() <= encoder.jpeg.len());
            }
            "DCTDecode" => {
                assert_eq!(name(&image, b"ColorSpace"), "DeviceGray");
                assert_eq!(data, encoder.jpeg.as_slice());
            }
            other => panic!("filter {other}"),
        }
        assert_eq!(encoder.asked.borrow().len(), 1);
    }
}

/// Verifies: a JPEG page whose colours the decode helper converted into
/// sRGB is written into a PDF from its converted pixels, in the colour
/// space they are in, and the scanner's JPEG -- whose samples stand for
/// other colours -- is left out of the file (decision 0246 as amended
/// 2026-12-30). Technique: error guessing, a grey JPEG page decoded as
/// colour-managed RGB, as the helper decodes a grey page of a profile
/// unlike sRGB's. Oracle: the converted pixels, read back deflated by the
/// one reader of PDF, and the colour space of RGB.
#[test]
fn a_page_colour_managed_is_written_from_its_converted_pixels() {
    let (scan, converted) = Scan::taken(&Managed, "image/jpeg", GREY_JPEG.to_vec(), 72)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(scan.colours(), Colours::Converted);
    assert_eq!(scan.header().colour, Colour::Rgb);
    let page = Page::new(scan);
    let encoder = Fixed::new(&[0xff; 4096], Colour::Rgb);
    let mut pdf = Vec::new();
    export::pdf(
        std::slice::from_ref(&page),
        &saving(),
        Codecs {
            decoder: &Managed,
            encoder: &encoder,
        },
        &mut pdf,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        find(&pdf, GREY_JPEG),
        None,
        "the scanner's JPEG is left out"
    );
    let document = read(&pdf);
    let (image, _, samples) = image_of(&document, &page_at(&document, 0));
    assert_eq!(name(&image, b"ColorSpace"), "DeviceRGB");
    assert_eq!(name(&image, b"Filter"), "FlateDecode");
    assert_eq!(samples, converted.samples);
}

/// Verifies: REQ-PDF-235. Technique: partition. Oracle: specification:
/// no pages, a full disk, an encoder that fails, a page its decoder
/// refuses when it is saved and a page smaller than PDF/A's 3 points (ISO
/// 19005-2 section 6.1.13) are each refused, named by their page, the
/// decoder's refusal by its reason.
#[test]
fn a_pdf_of_no_pages_a_page_that_fails_or_a_full_disk_is_refused() {
    assert!(matches!(
        export::pdf(&[], &saving(), codecs(&Failing), &mut Vec::new()),
        Err(Error::Empty)
    ));
    let good = jpeg_page(GREY_JPEG, 72);
    let written = export::pdf(
        std::slice::from_ref(&good),
        &saving(),
        codecs(&Failing),
        &mut Full,
    );
    assert!(
        matches!(&written, Err(Error::Write(error)) if error.kind() == io::ErrorKind::StorageFull),
        "{}",
        outcome(&written)
    );
    let flat = page_of(&pattern(4, 4, Colour::Grey), 300);
    let failed = export::pdf(
        &[good.clone(), flat],
        &saving(),
        codecs(&Failing),
        &mut Vec::new(),
    );
    assert!(
        matches!(&failed, Err(Error::Encoding { page: 2, source }) if source.to_string() == "the encoder failed"),
        "{}",
        outcome(&failed)
    );
    // A page whose pixels cannot be decoded when it is saved, cropped so
    // that they are needed.
    let pixels = pattern(4, 4, Colour::Rgb);
    let mut broken = page_of(&pixels, 300);
    broken.set_crop(CropChoice::Custom);
    let refusing = RefusingOne {
        bytes: encoded(&pixels),
    };
    let encoder = Fixed::new(GREY_JPEG, Colour::Grey);
    let failed = export::pdf(
        &[good.clone(), broken],
        &saving(),
        Codecs {
            decoder: &refusing,
            encoder: &encoder,
        },
        &mut Vec::new(),
    );
    assert!(
        matches!(
            &failed,
            Err(Error::Page {
                page: 2,
                resolution: _,
                source: Undecodable::Refused {
                    format: Format::Png,
                    refusal: Refusal::Corrupt
                }
            })
        ),
        "{}",
        outcome(&failed)
    );
    // 8 pixels at 300 dpi are 1.92 points: smaller than a PDF/A page.
    let small = jpeg_page(GREY_JPEG, 300);
    let refused = export::pdf(&[good, small], &saving(), codecs(&Failing), &mut Vec::new());
    assert!(
        matches!(&refused, Err(Error::Pdf(Unwritten::Size { page: 2 }))),
        "{}",
        outcome(&refused)
    );
    assert!(format!("{:?}", codecs(&encoder)).starts_with("Codecs"));
}

/// Verifies: a JPEG page saved as a JPEG, upright and whole, is the
/// scanner's own file, byte for byte, the encoder's list of pages empty;
/// a full disk is said as the write's (decision 0246). Technique:
/// equivalence classes, a page untouched and a full disk. Oracle: the
/// scanner's bytes.
#[test]
fn a_jpeg_page_nothing_was_done_to_is_saved_as_the_scanner_s_own_file() {
    let page = jpeg_page(RGB_JPEG, 300);
    let encoder = Fixed::new(GREY_JPEG, Colour::Grey);
    let mut written = Vec::new();
    export::image(
        &page,
        1,
        Format::Jpeg,
        &saving(),
        codecs(&encoder),
        &mut written,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(written, RGB_JPEG);
    assert!(encoder.asked.borrow().is_empty());
    let full = export::image(
        &page,
        1,
        Format::Jpeg,
        &saving(),
        codecs(&encoder),
        &mut Full,
    );
    assert!(matches!(full, Err(Error::Write(_))), "{}", outcome(&full));
}

/// Verifies: a JPEG page whose colours the decode helper converted into
/// sRGB, saved as a JPEG upright and whole, is the scanner's own file,
/// byte for byte -- its profile kept with it, no pixel of it encoded again
/// (decision 0246 as amended 2026-12-30, the coordinator's ruling of that
/// day: only a format that carries no profile is converted). Technique:
/// error guessing, a grey JPEG page decoded as colour-managed RGB, as the
/// helper decodes a grey page of a profile unlike sRGB's. Oracle: the
/// scanner's bytes, and the encoder's list of pages empty.
#[test]
fn a_colour_managed_jpeg_page_nothing_was_done_to_is_saved_as_the_scanner_s_own_file() {
    let (scan, _) = Scan::taken(&Managed, "image/jpeg", GREY_JPEG.to_vec(), 300)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(scan.colours(), Colours::Converted);
    let page = Page::new(scan);
    let encoder = Fixed::new(RGB_JPEG, Colour::Rgb);
    let mut written = Vec::new();
    export::image(
        &page,
        1,
        Format::Jpeg,
        &saving(),
        Codecs {
            decoder: &Managed,
            encoder: &encoder,
        },
        &mut written,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(written, GREY_JPEG);
    assert!(encoder.asked.borrow().is_empty());
}

/// Verifies: a page turned or cropped is saved as its pixels as shown,
/// encoded at the person's quality and the page's resolution, and each
/// failure is said with its page (decision 0246). Technique: equivalence
/// classes, a JPEG and a PNG file, a failing encoder and a full disk.
/// Oracle: the page composed, and what the encoder was asked.
#[test]
fn a_page_turned_or_cropped_is_encoded_as_it_is_shown() {
    let mut page = jpeg_page(RGB_JPEG, 300);
    page.rotate_left();
    let composed = page.composed(&StandIn).expect("composed");
    let encoder = Fixed::new(GREY_JPEG, Colour::Grey);
    let mut written = Vec::new();
    export::image(
        &page,
        4,
        Format::Jpeg,
        &saving(),
        codecs(&encoder),
        &mut written,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(written, GREY_JPEG);
    assert_eq!(encoder.asked.borrow().as_slice(), [(composed, 85, 300)]);
    let failed = export::image(
        &page,
        4,
        Format::Jpeg,
        &saving(),
        codecs(&Failing),
        &mut Vec::new(),
    );
    assert!(
        matches!(&failed, Err(Error::Encoding { page: 4, .. })),
        "{}",
        outcome(&failed)
    );
    let full = export::image(
        &page,
        4,
        Format::Png,
        &saving(),
        codecs(&Failing),
        &mut Full,
    );
    assert!(matches!(full, Err(Error::Write(_))), "{}", outcome(&full));
}

/// Verifies: a page whose decoder refuses it when it is saved is said
/// with its page and the decoder's reason, and the save stops there
/// (decision 0246). Technique: error guessing, a turned JPEG page its
/// decoder refuses. Oracle: the refusal injected and the page's number.
#[test]
fn a_page_whose_pixels_cannot_be_decoded_is_not_saved() {
    let mut broken = jpeg_page(RGB_JPEG, 300);
    broken.rotate_right();
    let refusing = RefusingOne {
        bytes: RGB_JPEG.to_vec(),
    };
    let failed = export::image(
        &broken,
        7,
        Format::Png,
        &saving(),
        Codecs {
            decoder: &refusing,
            encoder: &Failing,
        },
        &mut Vec::new(),
    );
    assert!(
        matches!(
            &failed,
            Err(Error::Page {
                page: 7,
                resolution: _,
                source: Undecodable::Refused {
                    format: Format::Jpeg,
                    refusal: Refusal::Corrupt
                }
            })
        ),
        "{}",
        outcome(&failed)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn each_page_s_file_has_a_name_of_its_own_in_the_same_folder_and_format(
        count in 1..2000_usize,
        stem in "[a-zA-Z][a-zA-Z0-9 ]{0,10}",
        extension in proptest::sample::select(vec!["pdf", "png", "jpg"]),
    ) {
        let path = PathBuf::from(format!("/home/a/Scans/{stem}.{extension}"));
        let mut names = std::collections::BTreeSet::new();
        let indices = [0, count / 2, count - 1];
        for index in indices {
            let named = export::indexed(&path, index, count);
            prop_assert_eq!(named.parent(), path.parent());
            prop_assert_eq!(named.extension(), path.extension());
            prop_assert_eq!(Kind::of_name(&named.to_string_lossy()), Kind::of_name(&path.to_string_lossy()));
            if count > 1 {
                let name = named.file_stem().expect("a stem").to_string_lossy().into_owned();
                let number = name
                    .strip_prefix(&format!("{stem}-"))
                    .expect("the stem, a dash and the number");
                prop_assert_eq!(number.len(), count.to_string().len());
                prop_assert_eq!(number.parse::<usize>().ok(), Some(index + 1));
            }
            names.insert(named);
        }
        let distinct: std::collections::BTreeSet<usize> = indices.into_iter().collect();
        prop_assert_eq!(names.len(), distinct.len());
    }
}
