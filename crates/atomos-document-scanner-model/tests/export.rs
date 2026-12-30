// SPDX-License-Identifier: GPL-3.0-or-later

//! The document saved: a PDF read back here object by object -- its
//! cross-reference table pointing at each object, its pages, their turn,
//! their size in points and their images: the scanner's JPEG passed through
//! where the page is not cropped, pixels deflated or encoded anew where it
//! is, whichever is smaller, nothing cropped away left in the file -- and a
//! page saved as an image file: the scanner's JPEG itself where nothing was
//! done to the page, a PNG that decodes to the page as shown and says its
//! resolution. The program's JPEG encoder is a stand-in of the test's.

mod common {
    pub(crate) mod pages;
}

use std::cell::RefCell;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Zlib;
use atomos_document_scanner_model::export::{self, Created, Error, JpegEncoder, Kind, Saving};
use atomos_document_scanner_model::page::{CropChoice, Page};
use atomos_document_scanner_model::pixels::{Colour, Format, Pixels, Undecodable};
use atomos_syscall_process::random::Seeded;
use proptest::prelude::{prop_assert_eq, proptest};

use common::pages::{GREY_JPEG, RGB_JPEG, jpeg_page, page_of, pattern};

/// An encoder that answers every page with the same JPEG, and keeps what
/// it was asked.
struct Fixed {
    jpeg: Vec<u8>,
    asked: RefCell<Vec<(Pixels, u8, u32)>>,
}

impl Fixed {
    fn new(jpeg: &[u8]) -> Self {
        Self {
            jpeg: jpeg.to_vec(),
            asked: RefCell::new(Vec::new()),
        }
    }
}

impl JpegEncoder for Fixed {
    fn encode(&self, pixels: &Pixels, quality: u8, resolution: u32) -> io::Result<Vec<u8>> {
        self.asked
            .borrow_mut()
            .push((pixels.clone(), quality, resolution));
        Ok(self.jpeg.clone())
    }
}

/// An encoder that fails.
struct Failing;

impl JpegEncoder for Failing {
    fn encode(&self, _pixels: &Pixels, _quality: u8, _resolution: u32) -> io::Result<Vec<u8>> {
        Err(io::Error::other("the encoder failed"))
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

/// What the tests save with.
fn saving() -> Saving {
    Saving {
        quality: 85,
        created: Created {
            year: 2026,
            month: 12,
            day: 21,
            hour: 9,
            minute: 5,
            second: 7,
            offset: 60,
        },
        identifier: [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ],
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
    export::pdf(pages, &saving(), encoder, &mut written)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    written
}

/// The position of `needle` in `haystack` from `from`.
fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| position + from)
}

/// The number after `key` in `text`, up to the next space, `]` or `>`.
fn after<'a>(text: &'a str, key: &str) -> &'a str {
    let start = text
        .find(key)
        .unwrap_or_else(|| panic!("no {key} in {text}"))
        + key.len();
    let rest = &text[start..];
    let end = rest.find([' ', ']', '>', '\n']).unwrap_or(rest.len());
    &rest[..end]
}

/// A PDF read back: its objects' dictionaries and streams, by the offsets
/// of its cross-reference table, and its trailer.
struct Read {
    objects: Vec<(String, Option<Vec<u8>>)>,
    trailer: String,
}

impl Read {
    /// Object `number`: its dictionary and stream.
    fn object(&self, number: usize) -> &(String, Option<Vec<u8>>) {
        &self.objects[number - 1]
    }
}

/// `pdf` read back, every offset checked to point at its object.
fn read(pdf: &[u8]) -> Read {
    assert!(pdf.starts_with(b"%PDF-1.3\n%\xe2\xe3\xcf\xd3\n"));
    assert!(pdf.ends_with(b"%%EOF\n"));
    let at = find(pdf, b"startxref\n", 0).expect("a startxref");
    let tail = std::str::from_utf8(&pdf[at..]).expect("text");
    let start: usize = tail
        .lines()
        .nth(1)
        .and_then(|line| line.parse().ok())
        .expect("the table's offset");
    let table = std::str::from_utf8(&pdf[start..]).expect("the table is text");
    let mut lines = table.lines();
    assert_eq!(lines.next(), Some("xref"));
    let count: usize = lines
        .next()
        .and_then(|line| line.strip_prefix("0 "))
        .and_then(|count| count.parse().ok())
        .expect("the table's count");
    assert_eq!(lines.next(), Some("0000000000 65535 f "));
    let mut objects = Vec::new();
    for number in 1..count {
        let entry = lines.next().expect("an entry");
        assert_eq!(
            entry.len(),
            19,
            "{entry:?}: twenty bytes with its end of line"
        );
        assert!(entry.ends_with(" 00000 n "), "{entry:?}");
        let offset: usize = entry[..10].parse().expect("an offset");
        let begun = format!("{number} 0 obj\n");
        assert!(
            pdf[offset..].starts_with(begun.as_bytes()),
            "object {number} at {offset}"
        );
        let body = offset + begun.len();
        let stream = find(pdf, b">>\nstream\n", body);
        let end = find(pdf, b"endobj\n", body).expect("its end");
        if let Some(stream) = stream.filter(|stream| *stream < end) {
            let dictionary = std::str::from_utf8(&pdf[body..stream + 2])
                .expect("a dictionary")
                .to_owned();
            let length: usize = after(&dictionary, "/Length ").parse().expect("a length");
            let data = stream + ">>\nstream\n".len();
            let stream_end = data + length;
            assert!(
                pdf[stream_end..].starts_with(b"\nendstream\nendobj\n")
                    || pdf[stream_end..].starts_with(b"endstream\nendobj\n"),
                "object {number} ends after its length"
            );
            objects.push((dictionary, Some(pdf[data..stream_end].to_vec())));
        } else {
            let dictionary = std::str::from_utf8(&pdf[body..end])
                .expect("a dictionary")
                .to_owned();
            objects.push((dictionary, None));
        }
    }
    let trailer = lines.collect::<Vec<_>>().join("\n");
    assert!(trailer.starts_with("trailer\n"), "{trailer}");
    Read { objects, trailer }
}

/// `data` inflated.
fn inflated(data: &[u8]) -> Vec<u8> {
    let bounds = Bounds {
        expanded_bytes: u64::MAX,
        memory_bytes: PRESET_MEMORY,
    };
    decode(Zlib::default(), data, bounds)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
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

#[test]
fn a_date_is_written_as_a_pdf_writes_it_with_its_offset() {
    assert_eq!(saving().created.pdf(), "D:20261221090507+01'00'");
    let west = Created {
        offset: -210,
        ..saving().created
    };
    assert_eq!(west.pdf(), "D:20261221090507-03'30'");
    let utc = Created {
        offset: 0,
        ..saving().created
    };
    assert_eq!(utc.pdf(), "D:20261221090507+00'00'");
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

#[test]
fn errors_say_which_page_and_what_failed() {
    let page = Error::Page {
        page: 2,
        source: Undecodable::Corrupt(Format::Png),
    };
    assert_eq!(page.to_string(), "page 2 could not be decoded");
    assert_eq!(
        atomos_error::said(&page),
        "page 2 could not be decoded: a page's PNG could not be decoded"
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
        Error::Write(io::ErrorKind::StorageFull.into()).to_string(),
        "the file could not be written"
    );
    assert_eq!(
        Error::Empty.to_string(),
        "a document of no pages is not saved"
    );
}

#[test]
fn a_pdf_holds_every_page_its_turn_its_size_and_its_image() {
    // The scanner's JPEG, turned but not cropped: passed through.
    let mut turned = jpeg_page(RGB_JPEG, 300);
    turned.rotate_right();
    // A grey page of one sample: deflated, far smaller than any JPEG.
    let flat = Pixels {
        width: 20,
        height: 10,
        colour: Colour::Grey,
        samples: vec![200; 200],
    };
    let flat_page = page_of(&flat, 150);
    // Noise: the encoder's JPEG is the smaller.
    let noisy = noise(32, 32);
    let noisy_page = page_of(&noisy, 600);
    let encoder = Fixed::new(GREY_JPEG);
    let pdf = pdf_of(&[turned, flat_page, noisy_page], &encoder);
    let read = read(&pdf);
    assert_eq!(read.objects.len(), 3 + 3 * 3);
    assert_eq!(read.object(1).0, "<< /Type /Catalog /Pages 2 0 R >>\n");
    assert_eq!(
        read.object(2).0,
        "<< /Type /Pages /Kids [4 0 R 7 0 R 10 0 R] /Count 3 >>\n"
    );
    assert_eq!(
        read.object(3).0,
        "<< /Creator (atomos Document Scanner) /Producer (atomos Document Scanner) /CreationDate (D:20261221090507+01'00') /ModDate (D:20261221090507+01'00') >>\n"
    );
    assert_eq!(
        read.trailer,
        format!(
            "trailer\n<< /Size 13 /Root 1 0 R /Info 3 0 R /ID [<00112233445566778899AABBCCDDEEFF> <00112233445566778899AABBCCDDEEFF>] >>\nstartxref\n{}\n%%EOF",
            find(&pdf, b"xref\n", 0).expect("the table")
        )
    );
    // The first page: 16 by 8 pixels at 300 dpi are 3.84 by 1.92 points,
    // its quarter turn its /Rotate.
    let (page, _) = read.object(4);
    assert_eq!(
        page,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 3.84 1.92] /Rotate 90 /Resources << /XObject << /Im0 6 0 R >> >> /Contents 5 0 R >>\n"
    );
    let (content, drawn) = read.object(5);
    assert_eq!(
        drawn.as_deref(),
        Some(&b"q\n3.84 0 0 1.92 0 0 cm\n/Im0 Do\nQ\n"[..])
    );
    assert_eq!(
        content,
        &format!("<< /Length {} >>", drawn.as_ref().map_or(0, Vec::len))
    );
    let (image, data) = read.object(6);
    assert_eq!(
        image,
        &format!(
            "<< /Type /XObject /Subtype /Image /Width 16 /Height 8 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {} >>",
            RGB_JPEG.len()
        )
    );
    assert_eq!(data.as_deref(), Some(RGB_JPEG), "the scanner's own JPEG");
    // The second: deflated, as it was.
    let (page, _) = read.object(7);
    assert!(
        page.contains("/MediaBox [0 0 9.60 4.80] /Rotate 0 "),
        "{page}"
    );
    assert!(page.contains("/Im1 9 0 R"), "{page}");
    let (image, data) = read.object(9);
    assert_eq!(after(image, "/Width "), "20");
    assert_eq!(after(image, "/Height "), "10");
    assert_eq!(after(image, "/ColorSpace /"), "DeviceGray");
    assert_eq!(after(image, "/Filter /"), "FlateDecode");
    assert_eq!(inflated(data.as_deref().expect("a stream")), flat.samples);
    // The third: the encoder's JPEG, its colour space read from it.
    let (page, _) = read.object(10);
    assert!(
        page.contains("/MediaBox [0 0 3.84 3.84] /Rotate 0 "),
        "{page}"
    );
    let (image, data) = read.object(12);
    assert_eq!(after(image, "/Width "), "32");
    assert_eq!(after(image, "/ColorSpace /"), "DeviceGray");
    assert_eq!(after(image, "/Filter /"), "DCTDecode");
    assert_eq!(data.as_deref(), Some(GREY_JPEG));
    // The encoder was asked for the pages it did not pass through, at the
    // person's quality and each page's resolution.
    let asked = encoder.asked.borrow();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0], (flat, 85, 150));
    assert_eq!(asked[1], (noisy, 85, 600));
}

#[test]
fn a_cropped_jpeg_page_is_written_anew_with_nothing_cropped_away() {
    for encoder in [Fixed::new(GREY_JPEG), Fixed::new(&[0xff; 4096])] {
        let mut cropped = jpeg_page(RGB_JPEG, 300);
        cropped.set_crop(CropChoice::Custom);
        let composed = cropped.composed().expect("composed");
        assert_eq!((composed.width, composed.height), (13, 6));
        let pdf = pdf_of(std::slice::from_ref(&cropped), &encoder);
        assert_eq!(find(&pdf, RGB_JPEG, 0), None, "the scanner's JPEG is gone");
        let read = read(&pdf);
        let (image, data) = read.object(6);
        assert_eq!(after(image, "/Width "), "13");
        assert_eq!(after(image, "/Height "), "6");
        let data = data.as_deref().expect("a stream");
        match after(image, "/Filter /") {
            "FlateDecode" => {
                assert_eq!(after(image, "/ColorSpace /"), "DeviceRGB");
                assert_eq!(inflated(data), composed.samples);
                assert!(data.len() <= encoder.jpeg.len());
            }
            "DCTDecode" => assert_eq!(data, encoder.jpeg.as_slice()),
            other => panic!("filter {other}"),
        }
        assert_eq!(encoder.asked.borrow().len(), 1);
    }
}

#[test]
fn a_pdf_of_no_pages_a_page_that_fails_or_a_full_disk_is_refused() {
    assert!(matches!(
        export::pdf(&[], &saving(), &Failing, &mut Vec::new()),
        Err(Error::Empty)
    ));
    let good = jpeg_page(GREY_JPEG, 300);
    let written = export::pdf(std::slice::from_ref(&good), &saving(), &Failing, &mut Full);
    assert!(
        matches!(&written, Err(Error::Write(error)) if error.kind() == io::ErrorKind::StorageFull),
        "{}",
        outcome(&written)
    );
    let flat = page_of(&pattern(4, 4, Colour::Grey), 300);
    let failed = export::pdf(&[good.clone(), flat], &saving(), &Failing, &mut Vec::new());
    assert!(
        matches!(&failed, Err(Error::Encoding { page: 2, source }) if source.to_string() == "the encoder failed"),
        "{}",
        outcome(&failed)
    );
    // A JPEG the encoder made that is none: refused as the page's.
    let noisy = page_of(&noise(32, 32), 300);
    let garbage = export::pdf(
        &[good.clone(), noisy],
        &saving(),
        &Fixed::new(b"no"),
        &mut Vec::new(),
    );
    assert!(
        matches!(
            &garbage,
            Err(Error::Page {
                page: 2,
                source: Undecodable::Corrupt(Format::Jpeg)
            })
        ),
        "{}",
        outcome(&garbage)
    );
    // A page whose pixels cannot be decoded, cropped so that they are.
    let scan = GREY_JPEG
        .windows(2)
        .position(|marker| marker == [0xff, 0xda])
        .expect("a start of scan");
    let mut broken = jpeg_page(&GREY_JPEG[..scan + 12], 300);
    broken.set_crop(CropChoice::Custom);
    let failed = export::pdf(
        &[good, broken],
        &saving(),
        &Fixed::new(GREY_JPEG),
        &mut Vec::new(),
    );
    assert!(
        matches!(
            &failed,
            Err(Error::Page {
                page: 2,
                source: Undecodable::Corrupt(Format::Jpeg)
            })
        ),
        "{}",
        outcome(&failed)
    );
}

#[test]
fn a_jpeg_page_nothing_was_done_to_is_saved_as_the_scanner_s_own_file() {
    let page = jpeg_page(RGB_JPEG, 300);
    let encoder = Fixed::new(GREY_JPEG);
    let mut written = Vec::new();
    export::image(&page, 1, Format::Jpeg, &saving(), &encoder, &mut written)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(written, RGB_JPEG);
    assert!(encoder.asked.borrow().is_empty());
    let full = export::image(&page, 1, Format::Jpeg, &saving(), &encoder, &mut Full);
    assert!(matches!(full, Err(Error::Write(_))), "{}", outcome(&full));
}

#[test]
fn a_page_turned_or_cropped_is_encoded_as_it_is_shown() {
    let mut page = jpeg_page(RGB_JPEG, 300);
    page.rotate_left();
    let composed = page.composed().expect("composed");
    let encoder = Fixed::new(GREY_JPEG);
    let mut written = Vec::new();
    export::image(&page, 4, Format::Jpeg, &saving(), &encoder, &mut written)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(written, GREY_JPEG);
    assert_eq!(encoder.asked.borrow().as_slice(), [(composed, 85, 300)]);
    let failed = export::image(&page, 4, Format::Jpeg, &saving(), &Failing, &mut Vec::new());
    assert!(
        matches!(&failed, Err(Error::Encoding { page: 4, .. })),
        "{}",
        outcome(&failed)
    );
    let full = export::image(&page, 4, Format::Png, &saving(), &Failing, &mut Full);
    assert!(matches!(full, Err(Error::Write(_))), "{}", outcome(&full));
}

#[test]
fn a_page_saved_as_png_decodes_to_its_pixels_and_says_its_resolution() {
    let pixels = pattern(7, 5, Colour::Grey);
    let mut page = page_of(&pixels, 300);
    page.set_crop(CropChoice::Custom);
    page.rotate_right();
    let composed = page.composed().expect("composed");
    let mut written = Vec::new();
    export::image(&page, 1, Format::Png, &saving(), &Failing, &mut written)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let decoded = atomos_document_scanner_model::pixels::decode("image/png", &written)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(decoded, composed);
    let reader = png::Decoder::new(io::Cursor::new(&written))
        .read_info()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // 300 dots per inch: 11 811 a metre.
    let dimensions = reader.info().pixel_dims.expect("a pHYs chunk");
    assert_eq!(
        (dimensions.xppu, dimensions.yppu, dimensions.unit),
        (11_811, 11_811, png::Unit::Meter)
    );
    // A JPEG page as PNG: its pixels, in colour.
    let mut written = Vec::new();
    export::image(
        &jpeg_page(RGB_JPEG, 600),
        1,
        Format::Png,
        &saving(),
        &Failing,
        &mut written,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let decoded = atomos_document_scanner_model::pixels::decode("image/png", &written)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        Ok(decoded),
        atomos_document_scanner_model::pixels::decode("image/jpeg", RGB_JPEG)
    );
}

#[test]
fn a_page_whose_pixels_cannot_be_decoded_is_not_saved() {
    let scan = RGB_JPEG
        .windows(2)
        .position(|marker| marker == [0xff, 0xda])
        .expect("a start of scan");
    let mut broken = jpeg_page(&RGB_JPEG[..scan + 16], 300);
    broken.rotate_right();
    let failed = export::image(
        &broken,
        7,
        Format::Png,
        &saving(),
        &Failing,
        &mut Vec::new(),
    );
    assert!(
        matches!(
            &failed,
            Err(Error::Page {
                page: 7,
                source: Undecodable::Corrupt(Format::Jpeg)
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
